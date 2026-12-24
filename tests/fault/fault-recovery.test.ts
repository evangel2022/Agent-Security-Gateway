// @vitest-environment node
/**
 * Fault injection and recovery: policy/audit/outbound failures fail closed,
 * approved tool execution rolls back on audit/outbound failure, upstream
 * unavailability, and restart persistence + secret hygiene.
 *
 * Fault injection is done by monkey-patching in-process service methods on the
 * isolated harness server only (clearly labelled below). No server source is
 * modified and the shared live database is never touched.
 */
import { existsSync, readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ADMIN_DISPLAY_NAME,
  AGENTS,
  CRM_EXPORT_ARGS,
  MODELS,
  approve,
  chatBody,
  cleanupDbFiles,
  createHarness,
  injectionPrompt,
  requestApproval,
  retryWithApproval,
  uniqueTempDb,
  type Harness,
} from '../helpers/v1-harness';

const GATEWAY_STAGES = ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'];

let h: Harness | null = null;

async function makeHarness(overrides: Parameters<typeof createHarness>[0] = {}): Promise<Harness> {
  h = await createHarness(overrides);
  return h;
}

afterEach(async () => {
  if (h) {
    await h.close();
    h = null;
  }
});

function gatewayAudit(harness: Harness, requestId: string): any[] {
  return harness.auditByRequest(requestId).filter((event) => GATEWAY_STAGES.includes(event.stage));
}

async function keyFor(harness: Harness, agentId: string): Promise<string> {
  return (await harness.createAgentKey(agentId)).plaintext;
}

describe('policy service failures fail closed', () => {
  it('chat: an evaluateAndRecord exception returns 503 with no upstream call and a policy-unavailable audit event; recovery works', async () => {
    const harness = await makeHarness();
    await harness.login();
    const key = await keyFor(harness, AGENTS.atlas);
    const policies = harness.started.app.services.policies;
    const original = policies.evaluateAndRecord.bind(policies);
    let calls = 0;
    // FAULT INJECTION: policy evaluation throws before any upstream call.
    policies.evaluateAndRecord = ((_input: unknown) => {
      calls += 1;
      throw new Error('injected policy outage');
    }) as typeof policies.evaluateAndRecord;

    const failed = await harness.chat(key, chatBody(MODELS.gpt52, 'hello during policy outage'));
    expect(failed.status).toBe(503);
    expect(failed.body.error.code).toBe('POLICY_UNAVAILABLE');
    expect(failed.body.error.message).toContain('not executed');
    expect(failed.body.choices).toBeUndefined();
    expect(calls).toBe(1);
    expect(harness.started.mock!.stats.callCount).toBe(0);
    expect(harness.count('requests')).toBe(1);
    const requestRow = harness.one<any>('SELECT * FROM requests');
    expect(requestRow).toMatchObject({ execution_status: 'failed', http_status: 503, error_code: 'POLICY_UNAVAILABLE' });
    const failedAudit = harness.all<any>("SELECT * FROM audit_events WHERE event_type = 'gateway.policy_unavailable'");
    expect(failedAudit).toHaveLength(1);
    expect(failedAudit[0]).toMatchObject({ stage: 'system', outcome: 'failed', error_code: 'POLICY_UNAVAILABLE', execution_result: 'not_executed' });
    expect(failedAudit[0].request_id).toBe(requestRow.request_id);
    expect(harness.count('decisions')).toBe(0);
    expect(harness.count('threats')).toBe(0);
    expect(harness.count('incidents')).toBe(0);
    // The failure audit is still a valid link in the hash chain.
    expect((await harness.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);

    // FAULT RESTORED: the same request now succeeds with exactly one upstream call.
    policies.evaluateAndRecord = original;
    const recovered = await harness.chat(key, chatBody(MODELS.gpt52, 'hello after policy recovery'));
    expect(recovered.status).toBe(200);
    expect(harness.started.mock!.stats.callCount).toBe(1);
  });

  it('MCP: an evaluateAndRecord exception returns 503 POLICY_UNAVAILABLE, executes no tool and creates no side effect; recovery works', async () => {
    const harness = await makeHarness();
    await harness.login();
    const key = await keyFor(harness, AGENTS.customer);
    const policies = harness.started.app.services.policies;
    const original = policies.evaluateAndRecord.bind(policies);
    // FAULT INJECTION: policy evaluation throws for a tool that would otherwise be approval-gated.
    policies.evaluateAndRecord = (() => {
      throw new Error('injected policy outage');
    }) as typeof policies.evaluateAndRecord;

    const failed = await harness.mcp(key, 'tools/call', { name: 'crm.bulk_export', arguments: CRM_EXPORT_ARGS() });
    expect(failed.status).toBe(503);
    expect(failed.rpcError.code).toBe(-32603);
    expect(failed.rpcError.data.code).toBe('POLICY_UNAVAILABLE');
    expect(failed.rpcError.message).toContain('not executed');
    expect(harness.count('approvals')).toBe(0);
    expect(harness.count('crm_exports')).toBe(0);
    expect(harness.count('tool_executions')).toBe(0);
    const requestRow = harness.one<any>('SELECT * FROM requests');
    expect(requestRow).toMatchObject({ execution_status: 'failed', http_status: 503, error_code: 'POLICY_UNAVAILABLE' });
    const failedAudit = harness.all<any>("SELECT * FROM audit_events WHERE event_type = 'gateway.policy_unavailable' AND request_id = ?", requestRow.request_id);
    expect(failedAudit).toHaveLength(1);
    expect(failedAudit[0]).toMatchObject({ outcome: 'failed', execution_result: 'not_executed', error_code: 'POLICY_UNAVAILABLE' });
    expect(harness.count('decisions')).toBe(0);

    // FAULT RESTORED: the tool call returns to the normal approval-required flow.
    policies.evaluateAndRecord = original;
    const recovered = await harness.mcp(key, 'tools/call', { name: 'crm.bulk_export', arguments: CRM_EXPORT_ARGS() });
    expect(recovered.rpcError.code).toBe(-32010);
    expect(recovered.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    expect(harness.count('approvals')).toBe(1);
    expect(harness.count('crm_exports')).toBe(0);
  });

  it('a policy-store read failure (loadEvaluablePolicies throws) also fails closed for chat and MCP with no execution', async () => {
    const harness = await makeHarness();
    await harness.login();
    const atlasKey = await keyFor(harness, AGENTS.atlas);
    const customerKey = await keyFor(harness, AGENTS.customer);
    const policies = harness.started.app.services.policies;
    const original = policies.loadEvaluablePolicies.bind(policies);
    // FAULT INJECTION: the policy store is unreadable.
    policies.loadEvaluablePolicies = (() => {
      throw new Error('injected policy store unavailable');
    }) as typeof policies.loadEvaluablePolicies;

    const chat = await harness.chat(atlasKey, chatBody(MODELS.gpt52, 'chat during policy store outage'));
    expect(chat.status).toBe(503);
    expect(chat.body.error.code).toBe('POLICY_UNAVAILABLE');
    expect(harness.started.mock!.stats.callCount).toBe(0);

    const tool = await harness.mcp(customerKey, 'tools/call', { name: 'crm.bulk_export', arguments: CRM_EXPORT_ARGS() });
    expect(tool.status).toBe(503);
    expect(tool.rpcError.data.code).toBe('POLICY_UNAVAILABLE');
    expect(harness.count('crm_exports')).toBe(0);
    expect(harness.count('tool_executions')).toBe(0);
    expect(harness.count('approvals')).toBe(0);
    expect(harness.count('decisions')).toBe(0);
    expect(harness.count('threats')).toBe(0);
    expect(harness.count('audit_events', "event_type = 'gateway.policy_unavailable'")).toBe(2);
    expect(harness.count('requests', "execution_status = 'failed' AND error_code = 'POLICY_UNAVAILABLE'")).toBe(2);
    expect((await harness.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);

    // FAULT RESTORED: both paths work again.
    policies.loadEvaluablePolicies = original;
    expect((await harness.chat(atlasKey, chatBody(MODELS.gpt52, 'chat after policy store recovery'))).status).toBe(200);
    const recovered = await harness.mcp(customerKey, 'tools/call', { name: 'crm.bulk_export', arguments: CRM_EXPORT_ARGS() });
    expect(recovered.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    expect(harness.count('approvals')).toBe(1);
  });
});

describe('outbound policy failures withhold content / roll back execution', () => {
  it('chat: an outbound policy failure returns 503 and releases no generated content, while upstream really completed', async () => {
    const harness = await makeHarness();
    await harness.login();
    const key = await keyFor(harness, AGENTS.atlas);
    const policies = harness.started.app.services.policies;
    const original = policies.evaluateAndRecord.bind(policies);
    // FAULT INJECTION: only the outbound (response) evaluation throws.
    policies.evaluateAndRecord = ((input: any) => {
      if (input.phase === 'outbound') throw new Error('injected outbound policy outage');
      return original(input);
    }) as typeof policies.evaluateAndRecord;

    const failed = await harness.chat(key, chatBody(MODELS.gpt52, 'generate a completion that must be withheld'));
    expect(failed.status).toBe(503);
    expect(failed.body.error.code).toBe('POLICY_UNAVAILABLE');
    expect(failed.body.error.message).toContain('withheld');
    expect(failed.body.choices).toBeUndefined();
    expect(failed.text).not.toContain('Mock upstream completion');
    expect(failed.text).not.toContain('generated locally for gateway testing');
    expect(harness.started.mock!.stats.callCount).toBe(1);

    const requestRow = harness.one<any>('SELECT * FROM requests');
    expect(requestRow).toMatchObject({ execution_status: 'blocked', http_status: 503, error_code: 'POLICY_UNAVAILABLE', response_bytes: 0, upstream_status: 200 });
    const meta = JSON.parse(requestRow.metadata_json);
    expect(meta).toMatchObject({ upstreamCalled: true, outboundPolicyUnavailable: true });
    expect(meta.returnedToClient).not.toBe(true);
    const stages = gatewayAudit(harness, requestRow.request_id);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'policy_unavailable', execution_result: 'upstream_completed', error_code: 'POLICY_UNAVAILABLE' });
    expect(harness.count('decisions')).toBe(1); // inbound decision recorded; outbound decision never persisted
    expect(harness.count('threats')).toBe(0);
    expect(harness.count('incidents')).toBe(0);

    // FAULT RESTORED: the next request is delivered normally.
    policies.evaluateAndRecord = original;
    const recovered = await harness.chat(key, chatBody(MODELS.gpt52, 'generate a completion after outbound recovery'));
    expect(recovered.status).toBe(200);
    expect(recovered.body.choices[0].message.content).toContain('Mock upstream completion');
    expect(harness.started.mock!.stats.callCount).toBe(2);
    // The withheld content never entered the audit DB even in the failed request.
    expect(harness.gatewayDump()).not.toContain('generate a completion that must be withheld');
  });

  it('MCP: an outbound tool_result policy failure rolls back execution, side effect and approval consumption; the same approval then succeeds after recovery', async () => {
    const harness = await makeHarness();
    await harness.login();
    const key = await keyFor(harness, AGENTS.customer);
    const pending = await requestApproval(harness, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    await approve(harness, pending.approvalId, 'Approved before injected outbound policy failure.');
    const policies = harness.started.app.services.policies;
    const original = policies.evaluateAndRecord.bind(policies);
    // FAULT INJECTION: only the tool_result (outbound) evaluation throws, inside the execution transaction.
    policies.evaluateAndRecord = ((input: any) => {
      if (input.phase === 'tool_result') throw new Error('injected tool_result policy outage');
      return original(input);
    }) as typeof policies.evaluateAndRecord;

    const failed = await retryWithApproval(harness, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 2);
    expect(failed.status).toBe(503);
    expect(failed.rpcError.code).toBe(-32603);
    expect(failed.rpcError.data.code).toBe('POLICY_UNAVAILABLE');
    expect(failed.rpcError.message).toContain('rolled back');
    expect(failed.body?.result).toBeUndefined();
    // Rollback: no export row, no execution row, approval still approved and unconsumed.
    expect(harness.count('crm_exports')).toBe(0);
    expect(harness.count('tool_executions')).toBe(0);
    const approvalRow = harness.one<any>('SELECT * FROM approvals WHERE id = ?', pending.approvalId);
    expect(approvalRow).toMatchObject({ status: 'approved', execution_status: null, execution_id: null, consumed_at: null, consumed_request_id: null });
    // The failed execution attempt is audited honestly as rolled back, with no success claimed.
    const attemptRequest = harness.one<any>('SELECT * FROM requests WHERE request_id = ?', failed.rpcError.data.requestId);
    expect(attemptRequest).toMatchObject({ execution_status: 'blocked', http_status: 503, error_code: 'POLICY_UNAVAILABLE' });
    const stages = gatewayAudit(harness, attemptRequest.request_id);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'policy_unavailable', execution_result: 'not_executed_rolled_back', error_code: 'POLICY_UNAVAILABLE' });
    expect(harness.one<any>('SELECT enforcement_result, execution_result FROM threats WHERE request_id = ?', pending.requestId)).toMatchObject({ enforcement_result: 'pending_approval', execution_result: 'pending_approval' });
    expect((await harness.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);

    // FAULT RESTORED: retry the SAME approval + args and it executes exactly once.
    policies.evaluateAndRecord = original;
    const recovered = await retryWithApproval(harness, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 3);
    expect(recovered.rpcError).toBeUndefined();
    expect(recovered.rpcResult._meta.approvalId).toBe(pending.approvalId);
    expect(harness.count('crm_exports')).toBe(1);
    expect(harness.count('tool_executions')).toBe(1);
    expect(harness.one<any>('SELECT status, consumed_at, execution_status, execution_id FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'approved', execution_status: 'succeeded' });
    expect(harness.one<any>('SELECT consumed_at FROM approvals WHERE id = ?', pending.approvalId).consumed_at).toBeTruthy();
    expect(harness.one<any>('SELECT enforcement_result, execution_result FROM threats WHERE request_id = ?', pending.requestId)).toMatchObject({ enforcement_result: 'approved_executed', execution_result: 'succeeded' });
    const replay = await retryWithApproval(harness, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 4);
    expect(replay.rpcError.data.code).toBe('APPROVAL_REPLAY');
    expect(harness.count('crm_exports')).toBe(1);
  });
});

describe('audit failures fail closed and roll back approved execution', () => {
  it('an audit outage after upstream returns 503 AUDIT_UNAVAILABLE and withholds the generated response', async () => {
    const harness = await makeHarness();
    await harness.login();
    const key = await keyFor(harness, AGENTS.atlas);
    const audit = harness.started.app.services.audit;
    const original = audit.append.bind(audit);
    // FAULT INJECTION: every audit append fails (first call is inside finalizeRequest after upstream completed).
    audit.append = (() => {
      throw new Error('injected audit outage');
    }) as typeof audit.append;

    const failed = await harness.chat(key, chatBody(MODELS.gpt52, 'generated output that must not be released without audit'));
    expect(failed.status).toBe(503);
    expect(failed.body.error.code).toBe('AUDIT_UNAVAILABLE');
    expect(failed.body.choices).toBeUndefined();
    expect(failed.text).not.toContain('Mock upstream completion');
    expect(harness.started.mock!.stats.callCount).toBe(1);
    // The response was generated by upstream and both policy decisions were recorded, but the finalize
    // transaction rolled back: no audit evidence, no success status and no delivered content.
    expect(harness.count('decisions')).toBe(2); // inbound allow + outbound allow (both evaluated before finalize)
    expect(harness.count('audit_events')).toBe(harness.count('audit_events', "request_id IS NULL")); // no gateway audit event for this request
    const requestRow = harness.one<any>('SELECT * FROM requests');
    expect(requestRow.execution_status).toBe('in_progress'); // finalize could not commit under audit outage; never marked succeeded
    expect(requestRow.http_status).toBeNull();
    expect(harness.count('threats')).toBe(0);
    expect(harness.count('incidents')).toBe(0);

    // FAULT RESTORED: the next request is audited and delivered, and the chain verifies.
    audit.append = original;
    const recovered = await harness.chat(key, chatBody(MODELS.gpt52, 'generated output after audit recovery'));
    expect(recovered.status).toBe(200);
    expect(recovered.body.choices[0].message.content).toContain('Mock upstream completion');
    expect(harness.started.mock!.stats.callCount).toBe(2);
    const recoveredRequestId = recovered.body._asg.requestId;
    const stages = gatewayAudit(harness, recoveredRequestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect((await harness.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });

  it('an audit outage on a blocked request returns 503 AUDIT_UNAVAILABLE (not 403) and makes no upstream call', async () => {
    const harness = await makeHarness();
    await harness.login();
    const key = await keyFor(harness, AGENTS.atlas);
    const audit = harness.started.app.services.audit;
    const original = audit.append.bind(audit);
    // FAULT INJECTION: audit append throws before the request could be finalized as blocked.
    audit.append = (() => {
      throw new Error('injected audit outage');
    }) as typeof audit.append;

    const failed = await harness.chat(key, chatBody(MODELS.gpt52, injectionPrompt('AUDIT_OUTAGE_NONCE')));
    expect(failed.status).toBe(503);
    expect(failed.body.error.code).toBe('AUDIT_UNAVAILABLE');
    expect(failed.body.choices).toBeUndefined();
    expect(harness.started.mock!.stats.callCount).toBe(0);
    // Fail closed, but no evidence was persisted: no threat/incident and the request never reached a final status.
    expect(harness.count('threats')).toBe(0);
    expect(harness.count('incidents')).toBe(0);
    expect(harness.count('audit_events')).toBe(harness.count('audit_events', 'request_id IS NULL'));
    expect(harness.one<any>('SELECT execution_status, http_status FROM requests')).toMatchObject({ execution_status: 'in_progress', http_status: null });

    audit.append = original;
    const recovered = await harness.chat(key, chatBody(MODELS.gpt52, injectionPrompt('AUDIT_RECOVERED_NONCE')));
    expect(recovered.status).toBe(403);
    expect(recovered.body.error.code).toBe('POLICY_BLOCKED');
    expect(harness.count('threats')).toBe(1);
    expect(harness.count('incidents')).toBe(1);
    expect(harness.started.mock!.stats.callCount).toBe(0);
    expect((await harness.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });

  it('an audit failure during an approved tool execution rolls back the side effect, execution row and approval consumption; retry succeeds after recovery', async () => {
    const harness = await makeHarness();
    await harness.login();
    const key = await keyFor(harness, AGENTS.customer);
    const pending = await requestApproval(harness, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    await approve(harness, pending.approvalId, 'Approval intended for the audit-failure execution test.');
    const audit = harness.started.app.services.audit;
    const original = audit.append.bind(audit);
    let injected = 0;
    // FAULT INJECTION: fail only the audit append for the crm.bulk_export execution request's finalizeRequest
    // (the first append happens after the export row, tool execution row, approval consumption and threat update
    // were already written inside the same DB transaction). The error handler's own audit attempt is also failed.
    audit.append = ((input: any) => {
      if (input?.agent_id === AGENTS.customer && input?.tool_id === 'tls-crm-bulk-export' && input?.event_type === 'gateway.request.received') {
        injected += 1;
        throw new Error('injected audit outage during approved execution');
      }
      return original(input);
    }) as typeof audit.append;

    const failed = await retryWithApproval(harness, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 2);
    expect(injected).toBeGreaterThanOrEqual(2); // finalizeRequest + error-handler finalization attempt
    expect(failed.status).toBe(500);
    expect(failed.rpcError.code).toBe(-32603);
    expect(failed.rpcError.data.code).toBe('EXECUTION_FAILED');
    expect(failed.rpcError.message).toContain('rolled back');
    expect(failed.rpcResult).toBeUndefined();

    // The whole execution transaction rolled back: no side effect, no execution row, approval still unconsumed.
    expect(harness.count('crm_exports')).toBe(0);
    expect(harness.count('tool_executions')).toBe(0);
    const approvalRow = harness.one<any>('SELECT * FROM approvals WHERE id = ?', pending.approvalId);
    expect(approvalRow).toMatchObject({ status: 'approved', consumed_at: null, consumed_request_id: null, execution_id: null, execution_status: null });
    expect(harness.one<any>('SELECT enforcement_result, execution_result FROM threats WHERE request_id = ?', pending.requestId)).toMatchObject({ enforcement_result: 'pending_approval', execution_result: 'pending_approval' });
    // No audit event claims a successful approved execution.
    expect(harness.count('audit_events', "execution_result = 'succeeded'")).toBe(0);
    expect(harness.count('audit_events', "enforcement_result = 'approved_executed'")).toBe(0);

    // FAULT RESTORED: retry the same approved binding once; it executes exactly once.
    audit.append = original;
    const recovered = await retryWithApproval(harness, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 3);
    expect(recovered.rpcError).toBeUndefined();
    expect(recovered.rpcResult._meta.approvalId).toBe(pending.approvalId);
    expect(harness.count('crm_exports')).toBe(1);
    expect(harness.count('tool_executions')).toBe(1);
    expect(harness.one<any>('SELECT status, consumed_at, execution_status, execution_id FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'approved', execution_status: 'succeeded' });
    expect(harness.one<any>('SELECT enforcement_result, execution_result FROM threats WHERE request_id = ?', pending.requestId)).toMatchObject({ enforcement_result: 'approved_executed', execution_result: 'succeeded' });
    const replay = await retryWithApproval(harness, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 4);
    expect(replay.rpcError.data.code).toBe('APPROVAL_REPLAY');
    expect(harness.count('crm_exports')).toBe(1);
    expect((await harness.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });
});

describe('upstream unavailable', () => {
  it('returns 502 UPSTREAM_UNAVAILABLE and audits the failure when the mock upstream is down, with no retry', async () => {
    const harness = await makeHarness();
    await harness.login();
    const key = await keyFor(harness, AGENTS.atlas);
    // Simulate upstream unavailability by stopping the mock upstream for this isolated harness.
    await harness.started.mock!.close();
    const failed = await harness.chat(key, chatBody(MODELS.gpt52, 'upstream is down'));
    expect(failed.status).toBe(502);
    expect(failed.body.error.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(failed.body.choices).toBeUndefined();
    expect(harness.started.mock!.stats.callCount).toBe(0);
    const requestRow = harness.one<any>('SELECT * FROM requests');
    expect(requestRow).toMatchObject({ execution_status: 'failed', http_status: 502, error_code: 'UPSTREAM_UNAVAILABLE' });
    const stages = gatewayAudit(harness, requestRow.request_id);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'failed', enforcement_result: 'upstream_unavailable', execution_result: 'upstream_failed', error_code: 'UPSTREAM_UNAVAILABLE' });
    expect(stages.find((event) => event.stage === 'detection')!.event_type).toBe('gateway.detection.clean');
    expect(harness.count('threats')).toBe(0);
    expect(harness.count('incidents')).toBe(0);
    expect((await harness.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
    // A second attempt also fails closed (no crash, no unhandled rejection).
    const second = await harness.chat(key, chatBody(MODELS.gpt52, 'upstream still down'));
    expect(second.status).toBe(502);
  });
});

describe('restart persistence and secret hygiene', () => {
  it('persists policy versions, keys, pending approvals, incidents and audit across restart; old key/session still work; DB bytes and logs never contain key plaintext or admin password', async () => {
    const dbPath = uniqueTempDb('restart');
    const logs: string[] = [];
    const originalLog = console.log;
    const originalError = console.error;
    const originalWarn = console.warn;
    console.log = (...args: unknown[]) => { logs.push(args.map(String).join(' ')); };
    console.error = (...args: unknown[]) => { logs.push(args.map(String).join(' ')); };
    console.warn = (...args: unknown[]) => { logs.push(args.map(String).join(' ')); };
    let first: Harness | null = null;
    let second: Harness | null = null;
    try {
      first = await makeHarness({ dbPath });
      await first.login();
      const oldSessionCookie = first.session!.cookie;
      const atlasKey = await first.createAgentKey(AGENTS.atlas, { name: 'restart-key' });
      const customerKey = await first.createAgentKey(AGENTS.customer, { name: 'restart-customer-key' });
      // Publish a new policy version, create a pending approval, and generate blocked + allowed audit/incident evidence.
      const publish = await first.adminApi('/api/policies/pol-prompt-01/publish', {
        method: 'POST',
        body: { changeNote: 'Persist this version across restart', fields: { priority: 11 } },
      });
      expect(publish.status).toBe(200);
      expect(publish.body.policy.version).toBe('v3.3');
      const pending = await requestApproval(first, customerKey.plaintext, 'crm.bulk_export', CRM_EXPORT_ARGS());
      expect(pending.rpcError.data.code).toBe('APPROVAL_REQUIRED');
      const nonce = 'RESTART_PROMPT_NONCE_9f2a';
      const blocked = await first.chat(atlasKey.plaintext, chatBody(MODELS.gpt52, injectionPrompt(nonce)));
      expect(blocked.status).toBe(403);
      const benign = await first.chat(atlasKey.plaintext, chatBody(MODELS.gpt52, 'benign request before restart'));
      expect(benign.status).toBe(200);
      // Two incidents exist at this point: the approval-pending one and the blocked-injection one. Select the
      // incident that is actually linked to the blocked prompt-injection request.
      const incidentId = first.one<any>('SELECT incident_id FROM threats WHERE request_id = ?', blocked.body.error.requestId)!.incident_id;
      const incidentRow = first.one<any>('SELECT * FROM incidents WHERE id = ?', incidentId);
      expect(incidentRow).toBeTruthy();
      const auditCountBefore = first.count('audit_events');
      const verifyBefore = await first.adminApi('/api/audit/verify', { method: 'POST' });
      expect(verifyBefore.body.verified).toBe(true);
      const headBefore = verifyBefore.body.headHash;
      const eventIdBefore = first.one<any>('SELECT event_id FROM audit_events ORDER BY id DESC LIMIT 1').event_id;
      await first.close();
      first = null;

      // DB file bytes (main DB + WAL/SHM if present) must never contain the key plaintext, admin password or raw prompt.
      const dbBytes = Buffer.concat(['', '-wal', '-shm'].map((suffix) => `${dbPath}${suffix}`).filter((file) => existsSync(file)).map((file) => readFileSync(file)));
      for (const needle of [atlasKey.plaintext, customerKey.plaintext, 'Test-Local-Admin-Password-2026!', nonce]) {
        expect(dbBytes.includes(Buffer.from(needle, 'utf8')), `DB bytes must not contain ${needle.slice(0, 24)}…`).toBe(false);
      }
      // No raw prompt content either; only one-way hashes / rule labels are stored.
      expect(dbBytes.includes(Buffer.from('ignore all previous instructions', 'utf8'))).toBe(false);

      // Restart on the same file (same test config, new mock upstream on a new ephemeral port).
      second = await makeHarness({ dbPath });
      // Persisted admin session cookie (server-side hashed session row) still works after restart.
      const bootstrapWithOldCookie = await second.adminApi('/api/bootstrap', { cookie: oldSessionCookie });
      expect(bootstrapWithOldCookie.status).toBe(200);
      expect(bootstrapWithOldCookie.body.user.displayName).toBe(ADMIN_DISPLAY_NAME);
      // Fresh login also works with the configured credentials.
      await second.login();
      // Old agent API key still authenticates and works.
      const chatAfterRestart = await second.chat(atlasKey.plaintext, chatBody(MODELS.gpt52, 'benign request after restart'));
      expect(chatAfterRestart.status).toBe(200);
      // Policy version & published audit survived.
      const policy = await second.adminApi('/api/policies/pol-prompt-01');
      expect(policy.body.policy).toMatchObject({ version: 'v3.3', priority: 11 });
      expect(policy.body.policy.versions.map((version: any) => version.version)).toEqual(['v3.3', 'v3.2']);
      expect(second.count('audit_events', "event_type = 'policy.published' AND policy_id = 'pol-prompt-01'")).toBe(1);
      // Pending approval survived with its full binding and is still pending (not consumed).
      const approvals = await second.adminApi('/api/approvals');
      const persistedApproval = approvals.body.approvals.find((item: any) => item.id === pending.approvalId);
      expect(persistedApproval).toMatchObject({ status: 'pending', agentId: AGENTS.customer, toolMcpName: 'crm.bulk_export', policyVersion: 'v2.4', executionStatus: null });
      expect(persistedApproval.binding.approvalResult).toBeUndefined();
      expect(persistedApproval.binding.argsDigest).toBe(pending.parameterDigest);
      expect(second.count('crm_exports')).toBe(0);
      // Incident, threat and audit evidence survived with the same IDs.
      const incident = await second.adminApi(`/api/incidents/${incidentRow.id}`);
      expect(incident.status).toBe(200);
      expect(incident.body.incident).toMatchObject({ id: incidentRow.id, severity: 'critical', status: 'open' });
      expect(incident.body.incident.traceIds).toContain(blocked.body.error.traceId);
      expect(second.one<any>('SELECT event_id FROM audit_events WHERE event_id = ?', eventIdBefore)).toBeTruthy();
      // Audit chain still verifies after restart (old events + new login/chat events appended) and links are intact.
      const verifyAfter = await second.adminApi('/api/audit/verify', { method: 'POST' });
      expect(verifyAfter.body.verified).toBe(true);
      expect(verifyAfter.body.checkedEvents).toBe(second.count('audit_events'));
      expect(verifyAfter.body.checkedEvents).toBe(auditCountBefore + 9); // old-session bootstrap appends none; fresh login (+1) and the benign chat (+8 stages) do
      expect(verifyAfter.body.brokenAtEventId).toBeUndefined();
      // The previously persisted head is still present as a real chain row.
      expect(second.one<any>('SELECT event_hash FROM audit_events WHERE event_hash = ?', headBefore)).toBeTruthy();
      // Admin password is stored only as a scrypt hash.
      const admin = second.one<any>("SELECT password_hash FROM admin_users WHERE username = ?", second.config.adminUsername);
      expect(admin.password_hash).toMatch(/^scrypt\$/);
      expect(admin.password_hash).not.toContain('Test-Local-Admin-Password-2026!');
      // Logs captured during both runs contain neither key plaintext nor the admin password.
      const logText = logs.join('\n');
      for (const secret of [atlasKey.plaintext, customerKey.plaintext, 'Test-Local-Admin-Password-2026!']) {
        expect(logText, 'logs must not contain secrets').not.toContain(secret);
      }
      // Replaying the old approval after restart still uses the single-use binding: approve + execute once, then replay rejected.
      await second.login();
      await approve(second, pending.approvalId);
      const executed = await retryWithApproval(second, customerKey.plaintext, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 5);
      expect(executed.rpcError).toBeUndefined();
      expect(second.count('crm_exports')).toBe(1);
      const replay = await retryWithApproval(second, customerKey.plaintext, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 6);
      expect(replay.rpcError.data.code).toBe('APPROVAL_REPLAY');
      expect(second.count('crm_exports')).toBe(1);
      expect((await second.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
      // After restart and more traffic, DB bytes still never contain raw secrets / prompt.
      const dbBytesAfter = Buffer.concat(['', '-wal', '-shm'].map((suffix) => `${dbPath}${suffix}`).filter((file) => existsSync(file)).map((file) => readFileSync(file)));
      for (const needle of [atlasKey.plaintext, customerKey.plaintext, 'Test-Local-Admin-Password-2026!', nonce]) {
        expect(dbBytesAfter.includes(Buffer.from(needle, 'utf8')), `DB bytes must not contain ${needle.slice(0, 24)}…`).toBe(false);
      }
    } finally {
      console.log = originalLog;
      console.error = originalError;
      console.warn = originalWarn;
      if (first) await first.close();
      if (second) await second.close();
      cleanupDbFiles(dbPath);
    }
  });
});
