// @vitest-environment node
/**
 * Concurrency: parallel benign traffic keeps IDs/audit consistent; the
 * configured in-flight budget load-sheds excess chat/MCP requests with 503
 * CONCURRENCY_LIMIT instead of queueing, executing or duplicating work.
 */
import { afterEach, describe, expect, it } from 'vitest';
import {
  AGENTS,
  MODELS,
  chatBody,
  createHarness,
  type Harness,
} from '../helpers/v1-harness';

const GATEWAY_STAGES = ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'];
const DOCS_ARGS = { query: 'network isolation', targetResource: 'knowledge://confluence' };
let h: Harness | null = null;

afterEach(async () => {
  if (h) {
    await h.close();
    h = null;
  }
});

function gatewayAudit(harness: Harness, requestId: string): any[] {
  return harness.auditByRequest(requestId).filter((event) => GATEWAY_STAGES.includes(event.stage));
}

describe('parallel traffic', () => {
  it('serves eight parallel chats and four parallel MCP reads with unique IDs, one upstream call per chat and a valid audit chain', async () => {
    h = await createHarness();
    await h.login();
    const key = (await h.createAgentKey(AGENTS.atlas)).plaintext;

    const chatPromises = Array.from({ length: 8 }, (_, index) => h!.chat(key, chatBody(MODELS.gpt52, `parallel benign chat ${index}`)));
    const mcpPromises = Array.from({ length: 4 }, (_, index) => h!.mcp(key, 'tools/call', { name: 'docs.read', arguments: DOCS_ARGS }, { id: 100 + index }));
    const [chats, reads] = await Promise.all([Promise.all(chatPromises), Promise.all(mcpPromises)]);

    // Every chat succeeded exactly once with a unique request/trace ID and one upstream call per chat.
    const chatRequestIds: string[] = [];
    const chatTraceIds: string[] = [];
    for (const [index, response] of chats.entries()) {
      expect(response.status, `chat ${index}`).toBe(200);
      expect(response.body.choices[0].message.content).toContain('Mock upstream completion');
      expect(response.body._asg.requestId).toMatch(/^req-[a-f0-9]+$/);
      chatRequestIds.push(response.body._asg.requestId);
      chatTraceIds.push(response.body._asg.traceId);
      const requestRow = h.one<any>('SELECT * FROM requests WHERE request_id = ?', response.body._asg.requestId);
      expect(requestRow).toMatchObject({ agent_id: AGENTS.atlas, execution_status: 'succeeded', http_status: 200, protocol: 'openai.chat.completions' });
      expect(gatewayAudit(h, response.body._asg.requestId).map((event) => event.stage)).toEqual(GATEWAY_STAGES);
      // Each request has its own decision pair (2 decisions) and no cross-talk.
      const decisionIds = h.all<any>('SELECT decision_id FROM decisions WHERE request_id = ?', response.body._asg.requestId).map((row) => row.decision_id);
      expect(decisionIds).toHaveLength(2);
      expect(decisionIds).toContain(response.body._asg.inboundDecisionId);
      expect(decisionIds).toContain(response.body._asg.decisionId);
      expect(response.body._asg.inboundDecisionId).not.toBe(response.body._asg.decisionId);
    }
    expect(new Set(chatRequestIds).size).toBe(8);
    expect(new Set(chatTraceIds).size).toBe(8);
    expect(h.started!.mock!.stats.callCount).toBe(8);
    expect(h.started!.mock!.stats.requests).toHaveLength(8);

    // Every MCP read executed once, returned allowed output and has its own request/trace/decision IDs.
    const mcpRequestIds: string[] = [];
    for (const [index, response] of reads.entries()) {
      expect(response.status, `read ${index}`).toBe(200);
      expect(response.body.id).toBe(100 + index);
      expect(response.rpcError).toBeUndefined();
      const meta = response.rpcResult._meta;
      expect(meta).toMatchObject({ enforcement: 'allowed', executionResult: 'succeeded' });
      expect(meta.executionId).toMatch(/^exec-/);
      expect(meta.requestId).toMatch(/^req-[a-f0-9]+$/);
      mcpRequestIds.push(meta.requestId);
      expect(h.count('tool_executions', 'request_id = ?', meta.requestId)).toBe(1);
      expect(gatewayAudit(h, meta.requestId).map((event) => event.stage)).toEqual(GATEWAY_STAGES);
      expect(h.count('requests', 'request_id = ?', meta.requestId)).toBe(1);
    }
    expect(new Set(mcpRequestIds).size).toBe(4);
    expect(new Set([...chatRequestIds, ...mcpRequestIds]).size).toBe(12);
    expect(h.count('tool_executions')).toBe(4);
    expect(h.count('requests')).toBe(12);
    expect(h.count('threats')).toBe(0);
    expect(h.count('incidents')).toBe(0);

    // Audit evidence is complete and the hash chain is valid under parallel writes.
    expect(h.count('audit_events', "event_type = 'gateway.detection.clean'")).toBe(12);
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.status).toBe(200);
    expect(verify.body.verified).toBe(true);
    expect(verify.body.checkedEvents).toBe(h.count('audit_events'));
    expect(verify.body.brokenAtEventId).toBeUndefined();
    const rows = h.all<any>('SELECT prev_hash, event_hash FROM audit_events ORDER BY id ASC');
    expect(rows[0].prev_hash).toBe('0'.repeat(64));
    for (let index = 1; index < rows.length; index += 1) {
      expect(rows[index].prev_hash).toBe(rows[index - 1].event_hash);
    }
  });
});

describe('bounded concurrency (ASG_MAX_CONCURRENCY=1) — load shedding, not queueing', () => {
  it('rejects excess chat and MCP tool calls with 503 CONCURRENCY_LIMIT/Retry-After while one slow chat is in flight, without upstream/tool execution; recovery after completion works', async () => {
    h = await createHarness({ maxConcurrency: 1 });
    await h.login();
    const key = (await h.createAgentKey(AGENTS.atlas)).plaintext;

    // Start one slow chat: it holds the single in-flight slot while the mock upstream delays.
    const slow = h.chat(key, chatBody(MODELS.gpt52, '[[DELAY:900]] slow request that holds the slot'));
    await h.waitFor(() => (h!.started.mock!.stats.callCount >= 1 ? true : undefined), 'slow chat reached the upstream');
    expect(h.started.mock!.stats.callCount).toBe(1);

    // Two excess chats are load-shed immediately with the OpenAI-compatible 503 envelope.
    const [busyA, busyB] = await Promise.all([
      h.chat(key, chatBody(MODELS.gpt52, 'excess chat A')),
      h.chat(key, chatBody(MODELS.gpt52, 'excess chat B')),
    ]);
    for (const [label, busy] of [['A', busyA], ['B', busyB]] as const) {
      expect(busy.status, `chat ${label}`).toBe(503);
      expect(busy.body.error.code, `chat ${label}`).toBe('CONCURRENCY_LIMIT');
      expect(busy.body.error.type, `chat ${label}`).toBe('gateway_error');
      expect(busy.body.error.message, `chat ${label}`).toContain('not executed');
      expect(busy.body.error.requestId, `chat ${label}`).toMatch(/^req-[a-f0-9]+$/);
      expect(busy.body.error.traceId, `chat ${label}`).toMatch(/^trc-[a-f0-9]+$/);
      expect(busy.body.choices, `chat ${label}`).toBeUndefined();
      expect(busy.headers.get('retry-after')).toBe('1');
    }
    expect(busyA.body.error.requestId).not.toBe(busyB.body.error.requestId);

    // MCP tools/call shares the same budget: rejected with JSON-RPC -32000, HTTP 503.
    const busyMcp = await h.mcp(key, 'tools/call', { name: 'docs.read', arguments: DOCS_ARGS }, { id: 77 });
    expect(busyMcp.status).toBe(503);
    expect(busyMcp.body.id).toBe(77);
    expect(busyMcp.rpcError.code).toBe(-32000);
    expect(busyMcp.rpcError.data.code).toBe('CONCURRENCY_LIMIT');
    expect(busyMcp.rpcError.data.execution).toBe('not_executed');
    expect(busyMcp.rpcError.data.requestId).toMatch(/^req-[a-f0-9]+$/);
    expect(busyMcp.rpcError.data.traceId).toMatch(/^trc-[a-f0-9]+$/);
    expect(busyMcp.headers.get('retry-after')).toBe('1');
    expect(busyMcp.body.result).toBeUndefined();

    // Non-tool MCP methods (tools/list) are not gated by the tool-call budget.
    const list = await h.mcp(key, 'tools/list');
    expect(list.status).toBe(200);
    expect(list.rpcResult.tools.map((tool: any) => tool.name)).toContain('docs.read');

    // Only the slow chat ever reached upstream / executed; the load-shed requests created no execution at all.
    expect(h.started.mock!.stats.callCount).toBe(1);
    expect(h.count('tool_executions')).toBe(0);
    // In-flight: the slow chat already has its in_progress row plus the tools/list row (not gated).
    // Load-shed requests never get a requests row.
    expect(h.count('requests')).toBe(2);
    expect(h.count('requests', "protocol = 'mcp.tools.list'")).toBe(1);
    expect(h.count('requests', "protocol = 'openai.chat.completions' AND execution_status = 'in_progress'")).toBe(1);
    const slowResponse = await slow;
    expect(slowResponse.status).toBe(200);
    expect(slowResponse.body.choices[0].message.content).toContain('Mock upstream completion');
    expect(h.started.mock!.stats.callCount).toBe(1);
    expect(h.count('requests')).toBe(2);
    expect(h.count('requests', "execution_status = 'succeeded'")).toBe(2);
    expect(h.count('tool_executions')).toBe(0);

    // Load-shed requests are audited as rejected before policy/execution, with the generated IDs returned to the caller.
    const loadshed = h.all<any>("SELECT * FROM audit_events WHERE error_code = 'CONCURRENCY_LIMIT' ORDER BY id");
    expect(loadshed).toHaveLength(3);
    for (const event of loadshed) {
      expect(event.event_type).toBe('gateway.request_rejected');
      expect(event.outcome).toBe('blocked');
      expect(event.execution_result).toBe('not_executed');
      expect(event.agent_id).toBe(AGENTS.atlas);
      expect(event.identity_id).toBe('idn-atlas-01');
      expect(event.request_id).toMatch(/^req-[a-f0-9]+$/);
      expect(event.trace_id).toMatch(/^trc-[a-f0-9]+$/);
      expect(event.summary).toContain('concurrency limit');
    }
    expect(loadshed.map((event) => event.request_id).sort()).toEqual([busyA.body.error.requestId, busyB.body.error.requestId, busyMcp.rpcError.data.requestId].sort());
    expect(loadshed.filter((event) => event.route === '/mcp')).toHaveLength(1);
    expect(loadshed.filter((event) => event.route === '/v1/chat/completions')).toHaveLength(2);
    // No decisions, threats, incidents or policy hits were created for load-shed requests.
    expect(h.count('decisions', 'request_id IN (?, ?, ?)', busyA.body.error.requestId, busyB.body.error.requestId, busyMcp.rpcError.data.requestId)).toBe(0);
    expect(h.count('threats', 'request_id IN (?, ?, ?)', busyA.body.error.requestId, busyB.body.error.requestId, busyMcp.rpcError.data.requestId)).toBe(0);
    expect(h.count('policy_hits', 'request_id IN (?, ?, ?)', busyA.body.error.requestId, busyB.body.error.requestId, busyMcp.rpcError.data.requestId)).toBe(0);

    // The budget is released after the slow request completes: new chat and MCP calls succeed.
    const afterChat = await h.chat(key, chatBody(MODELS.gpt52, 'chat after the slow request completed'));
    expect(afterChat.status).toBe(200);
    const afterMcp = await h.mcp(key, 'tools/call', { name: 'docs.read', arguments: DOCS_ARGS });
    expect(afterMcp.rpcError).toBeUndefined();
    expect(afterMcp.rpcResult._meta.enforcement).toBe('allowed');
    expect(h.count('requests')).toBe(4); // tools/list + slow chat + post-recovery chat + post-recovery tool call
    expect(h.count('tool_executions')).toBe(1);
    expect(h.started.mock!.stats.callCount).toBe(2);

    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.body.verified).toBe(true);
    expect(verify.body.checkedEvents).toBe(h.count('audit_events'));
  });

  it('does not leak the concurrency slot when a request fails (policy block) and continues serving after a burst larger than the budget', async () => {
    h = await createHarness({ maxConcurrency: 2 });
    await h.login();
    const key = (await h.createAgentKey(AGENTS.atlas)).plaintext;

    // 10 parallel benign chats against a budget of 2: every request must settle (200 or 503), none hang or crash.
    const burst = await Promise.all(Array.from({ length: 10 }, (_, index) => h!.chat(key, chatBody(MODELS.gpt52, `burst ${index}`))));
    const ok = burst.filter((response) => response.status === 200);
    const shed = burst.filter((response) => response.status === 503);
    expect(ok.length + shed.length).toBe(10);
    expect(ok.length).toBeGreaterThanOrEqual(1);
    expect(ok.length).toBeLessThanOrEqual(2); // never more than the in-flight budget executing at once
    expect(shed.length).toBeGreaterThanOrEqual(1); // excess was load-shed, not queued
    for (const response of ok) {
      expect(response.body.choices[0].message.content).toContain('Mock upstream completion');
      expect(gatewayAudit(h, response.body._asg.requestId).map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    }
    for (const response of shed) {
      expect(response.body.error.code).toBe('CONCURRENCY_LIMIT');
      expect(response.headers.get('retry-after')).toBe('1');
    }
    // Exactly one upstream call per accepted chat; no duplicate or lost execution.
    expect(h.started.mock!.stats.callCount).toBe(ok.length);
    expect(h.count('requests')).toBe(ok.length);
    expect(h.count('requests', "execution_status = 'succeeded'")).toBe(ok.length);
    expect(h.count('audit_events', "error_code = 'CONCURRENCY_LIMIT'")).toBe(shed.length);

    // A blocked (denied) request releases its slot too: the next requests succeed.
    const blocked = await h.chat(key, chatBody(MODELS.gpt52, '[[TOOL_CALL]] direct tool call attack'));
    expect(blocked.status).toBe(403);
    expect(blocked.body.error.code).toBe('TOOL_CALLS_NOT_RELAYED');
    for (let index = 0; index < 4; index += 1) {
      const response = await h.chat(key, chatBody(MODELS.gpt52, `sequential after blocked ${index}`));
      expect(response.status).toBe(200);
    }
    // Upstream calls: one per accepted chat + one for the blocked [[TOOL_CALL]] upstream response + four sequential chats.
    expect(h.started.mock!.stats.callCount).toBe(ok.length + 1 + 4);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });
});
