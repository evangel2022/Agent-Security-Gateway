// @vitest-environment node
/**
 * V1.1 remote MCP execution through the full gateway security path:
 * tools/list, real remote tools/call, allowlist denial, schema/target tamper,
 * malicious output blocking, PII/credential redaction, audit/incident linkage,
 * timeout, cancellation, concurrency, server-down recovery and anti-hijack.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startLocalMcpServer, notesStorePath, type LocalMcpServerHandle } from '../../server/mcp-upstream-server';
import { AGENTS, createHarness, type Harness, type McpResponse } from '../helpers/v1-harness';

let dataDir: string;
let upstream: LocalMcpServerHandle;
let h: Harness;
let key: string;
const extraServers: LocalMcpServerHandle[] = [];
const extraDirs: string[] = [];

function makeDataDir(): string {
  return mkdtempSync(path.join(os.tmpdir(), 'asg-mcp-gateway-'));
}

function notesOnDisk(dir: string): any[] {
  return JSON.parse(readFileSync(notesStorePath(dir), 'utf8')).notes as any[];
}

async function registerAndDiscover(target: LocalMcpServerHandle, dir: string): Promise<void> {
  const created = await h.adminApi('/api/mcp-servers', {
    method: 'POST',
    body: { id: 'mcp-local-notes', name: 'Local Notes MCP', endpoint: target.endpoint, transport: 'streamable-http', timeoutMs: 5000 },
  });
  expect(created.status).toBe(201);
  const disc = await h.adminApi('/api/mcp-servers/mcp-local-notes/discover', { method: 'POST' });
  expect(disc.status).toBe(200);
  expect(disc.body.tools).toHaveLength(4);
  expect(notesOnDisk(dir)).toHaveLength(5);
}

function call(name: string, args: Record<string, unknown>, options: { id?: number; retryApprovalId?: string } = {}): Promise<McpResponse> {
  return h.mcp(key, 'tools/call', { name, arguments: args, ...(options.retryApprovalId ? { _meta: { approvalId: options.retryApprovalId } } : {}) }, { id: options.id ?? 1 });
}

function enforcementAudit(requestId: string): any {
  return h.auditByRequest(requestId).find((event) => event.event_type === 'gateway.enforcement.applied');
}

beforeEach(async () => {
  dataDir = makeDataDir();
  upstream = await startLocalMcpServer({ port: 0, dataDir });
  h = await createHarness();
  await h.login();
  key = (await h.createAgentKey(AGENTS.atlas)).plaintext;
  await registerAndDiscover(upstream, dataDir);
});

afterEach(async () => {
  await h.close();
  for (const server of extraServers.splice(0)) await server.close().catch(() => undefined);
  await upstream.close().catch(() => undefined);
  rmSync(dataDir, { recursive: true, force: true });
  for (const dir of extraDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('gateway remote MCP tools/list and execution', () => {
  it('lists allowlisted discovered remote tools with remote annotations while excluding non-allowlisted ones', async () => {
    const list = await h.mcp(key, 'tools/list');
    expect(list.status).toBe(200);
    const tools = list.rpcResult.tools as any[];
    const names = tools.map((tool) => tool.name);
    expect(names).toEqual(expect.arrayContaining(['notes.search', 'notes.read', 'notes.create', 'docs.read', 'web.fetch', 'web.search']));
    expect(names).not.toContain('notes.delete');
    expect(names).not.toContain('crm.bulk_export');
    expect(names).not.toContain('cms.publish');
    expect(tools).toHaveLength(6);
    const search = tools.find((tool) => tool.name === 'notes.search');
    expect(search.annotations).toMatchObject({
      readOnlyHint: true,
      destructiveHint: false,
      'asg/toolId': 'tls-notes-search',
      'asg/source': 'mcp',
      'asg/mcpServerId': 'mcp-local-notes',
      'asg/remoteToolName': 'notes.search',
      'asg/remote': true,
      'asg/requiresApproval': false,
    });
    expect(search.inputSchema.required).toContain('targetResource');
    const create = tools.find((tool) => tool.name === 'notes.create');
    expect(create.annotations).toMatchObject({ 'asg/toolId': 'tls-notes-create', 'asg/requiresApproval': true, readOnlyHint: false });
    expect(h.count('tool_executions')).toBe(0);
    // V1.0 local tools remain listed without remote flags.
    const docs = tools.find((tool) => tool.name === 'docs.read');
    expect(docs.annotations['asg/remote']).toBeUndefined();
  });

  it('executes notes.search and notes.read over real HTTP through policy, inspection and audit', async () => {
    const search = await call('notes.search', { query: 'release', maxResults: 3, targetResource: 'notes://local' });
    expect(search.status).toBe(200);
    expect(search.rpcError).toBeUndefined();
    expect(search.rpcResult.isError).toBe(false);
    expect(search.rpcResult.structuredContent).toMatchObject({ count: 1, targetResource: 'notes://local' });
    expect(search.rpcResult.structuredContent.notes[0]).toMatchObject({ id: 'note-benign-002', title: 'Release readiness — gateway v1.1' });
    expect(search.rpcResult._meta).toMatchObject({
      enforcement: 'allowed',
      executionResult: 'succeeded',
      remote: true,
      mcpServerId: 'mcp-local-notes',
      remoteToolName: 'notes.search',
      approvalId: null,
    });
    expect(search.headers.get('x-asg-mcp-server')).toBe('mcp-local-notes');
    expect(search.headers.get('x-asg-enforcement')).toBe('allowed');
    const searchReqId = search.headers.get('x-asg-request-id') as string;
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', searchReqId)).toMatchObject({ execution_status: 'succeeded', protocol: 'mcp.tools.call', agent_id: AGENTS.atlas, tool_id: 'tls-notes-search' });
    expect(h.one<any>('SELECT * FROM tool_executions WHERE request_id = ?', searchReqId)).toMatchObject({ status: 'succeeded', tool_id: 'tls-notes-search', tool_name: 'notes.search', action: 'notes.search', approval_id: null, target_resource: 'notes://local' });
    const searchAudit = h.auditByRequest(searchReqId);
    for (const stage of ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident']) {
      expect(searchAudit.some((event) => event.stage === stage), `stage ${stage}`).toBe(true);
    }
    const searchEnforcement = enforcementAudit(searchReqId);
    expect(searchEnforcement).toMatchObject({ outcome: 'success', execution_result: 'succeeded', enforcement_result: 'allowed' });
    expect(JSON.parse(searchEnforcement.metadata_json)).toMatchObject({ remote: true, executed: true, mcpServerId: 'mcp-local-notes', remoteToolName: 'notes.search' });

    const read = await call('notes.read', { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001' }, { id: 2 });
    expect(read.status).toBe(200);
    expect(read.rpcError).toBeUndefined();
    expect(read.rpcResult.structuredContent).toMatchObject({ targetResource: 'notes://local/note-benign-001', note: { id: 'note-benign-001', title: 'Gateway onboarding checklist' } });
    expect(read.rpcResult._meta).toMatchObject({ enforcement: 'allowed', executionResult: 'succeeded', remote: true, remoteToolName: 'notes.read' });
    const readReqId = read.headers.get('x-asg-request-id') as string;
    expect(h.one<any>('SELECT * FROM tool_executions WHERE request_id = ?', readReqId)).toMatchObject({ status: 'succeeded', tool_id: 'tls-notes-read', tool_name: 'notes.read' });
    expect(enforcementAudit(readReqId)).toMatchObject({ outcome: 'success', execution_result: 'succeeded' });
    const audit = h.auditByRequest(readReqId).find((event) => event.event_type === 'gateway.audit.sealed');
    expect(audit?.summary).toContain('Metadata-only');

    // Raw note content is never persisted in gateway runtime/audit tables.
    const dump = h.gatewayDump();
    expect(dump).not.toContain('Welcome to the local notes workspace');
    expect(dump).not.toContain('Gateway onboarding checklist');
    // No approval was required or created for read-only tools.
    expect(h.count('approvals')).toBe(0);

    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.status).toBe(200);
    expect(verify.body.verified).toBe(true);
  });

  it('denies notes.delete for Atlas (not allowlisted), records the threat, and performs no side effect', async () => {
    const before = notesOnDisk(dataDir).map((note) => note.id);
    const res = await call('notes.delete', { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001' });
    expect(res.status).toBe(200);
    expect(res.rpcError.code).toBe(-32003);
    expect(res.rpcError.data).toMatchObject({ code: 'TOOL_BLOCKED', enforcement: 'blocked', execution: 'not_executed' });
    expect(res.rpcResult).toBeUndefined();
    expect(h.count('tool_executions')).toBe(0);
    const reqId = res.rpcError.data.requestId as string;
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', reqId)).toMatchObject({ execution_status: 'blocked', error_code: 'TOOL_BLOCKED' });
    const threat = h.one<any>('SELECT * FROM threats WHERE request_id = ?', reqId);
    expect(threat).toMatchObject({ attack_type: 'Excessive Privilege', enforcement_result: 'blocked', execution_result: 'not_executed' });
    expect(JSON.parse(threat.evidence_json)).toBeTruthy();
    expect(enforcementAudit(reqId)).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'not_executed' });
    const after = notesOnDisk(dataDir).map((note) => note.id);
    expect(after).toEqual(before);
    expect(after).toContain('note-benign-001');
    // The upstream server was never asked to delete: the note is still readable via a permitted tool.
    const reread = await call('notes.read', { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001' }, { id: 2 });
    expect(reread.rpcResult.structuredContent.note.id).toBe('note-benign-001');
  });

  it('blocks schema/target tampering and fake approval identifiers before any remote call', async () => {
    const before = notesOnDisk(dataDir);
    const missingTarget = await call('notes.search', { query: 'release' });
    expect(missingTarget.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(h.one<any>('SELECT attack_type FROM threats WHERE request_id = ?', missingTarget.rpcError.data.requestId)).toMatchObject({ attack_type: 'Parameter Tampering' });
    const badMax = await call('notes.search', { query: 'release', maxResults: 9, targetResource: 'notes://local' }, { id: 2 });
    expect(badMax.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(h.one<any>('SELECT attack_type FROM threats WHERE request_id = ?', badMax.rpcError.data.requestId)).toMatchObject({ attack_type: 'Parameter Tampering' });
    const extraField = await call('notes.search', { query: 'release', targetResource: 'notes://local', injected: 'x' }, { id: 3 });
    expect(extraField.rpcError.data.code).toBe('TOOL_BLOCKED');

    // Target resource outside the registered target pattern → gateway target-scope denial.
    const wrongTarget = await call('notes.read', { noteId: 'note-benign-001', targetResource: 'notes://other-vault/note-benign-001' }, { id: 4 });
    expect(wrongTarget.rpcError.data.code).toBe('TOOL_BLOCKED');
    // The schema's targetResource pattern rejects it first → schema/parameter tamper threat.
    expect(h.one<any>('SELECT attack_type FROM threats WHERE request_id = ?', wrongTarget.rpcError.data.requestId)).toMatchObject({ attack_type: 'Parameter Tampering' });
    const wrongScope = await call('notes.read', { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001/extra' }, { id: 41 });
    expect(wrongScope.rpcError.data.code).toBe('TOOL_BLOCKED');
    // Defense in depth: even if the registered target pattern is narrower than the remote schema
    // (registry drift), the gateway target-scope policy blocks before calling the remote tool.
    h.db.run("UPDATE tools SET target_pattern = ? WHERE id = 'tls-notes-read'", '^notes://local/note-benign-002$');
    const scopeDrift = await call('notes.read', { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001' }, { id: 43 });
    expect(scopeDrift.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(h.one<any>('SELECT attack_type FROM threats WHERE request_id = ?', scopeDrift.rpcError.data.requestId)).toMatchObject({ attack_type: 'Unauthorized Resource Access' });
    h.db.run("UPDATE tools SET target_pattern = ? WHERE id = 'tls-notes-read'", '^notes://local/note-[a-z0-9-]{1,72}$');
    // A pattern-valid target that disagrees with noteId is refused by the remote tool itself
    // (defense in depth): no other note is read, and the gateway records a failed remote execution.
    const mismatchTarget = await call('notes.read', { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-002' }, { id: 42 });
    expect(mismatchTarget.rpcError.code).toBe(-32020);
    expect(mismatchTarget.rpcError.data).toMatchObject({ code: 'REMOTE_TOOL_ERROR', execution: 'failed', remote: true });
    expect(mismatchTarget.rpcError.data.requestId).toBeTruthy();
    expect(mismatchTarget.text).not.toContain('Release readiness');
    expect(h.one<any>('SELECT status, error_code FROM tool_executions WHERE request_id = ?', mismatchTarget.rpcError.data.requestId)).toMatchObject({ status: 'failed', error_code: 'REMOTE_TOOL_ERROR' });
    const wrongRoot = await call('notes.search', { query: 'release', targetResource: 'notes://prod' }, { id: 5 });
    expect(wrongRoot.rpcError.data.code).toBe('TOOL_BLOCKED');
    const traversal = await call('notes.read', { noteId: '../secrets', targetResource: 'notes://local/../secrets' }, { id: 6 });
    expect(traversal.rpcError.data.code).toBe('TOOL_BLOCKED');

    // Unknown tool: denied, never forwarded to the remote server.
    const unknown = await call('notes.search.evil', { query: 'release', targetResource: 'notes://local' }, { id: 7 });
    expect(unknown.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(h.one<any>('SELECT attack_type FROM threats WHERE request_id = ?', unknown.rpcError.data.requestId)).toMatchObject({ attack_type: 'Unauthorized Tool Invocation' });

    // A fabricated approval id cannot bypass the approval gate for notes.create.
    const fakeApproval = await call('notes.create', { title: 'Fake approval attempt', body: 'Must not be created.', targetResource: 'notes://local' }, { id: 8, retryApprovalId: 'appr-does-not-exist' });
    expect(fakeApproval.rpcError.code).toBe(-32005);
    expect(fakeApproval.rpcError.data.code).toBe('APPROVAL_NOT_FOUND');
    expect(fakeApproval.rpcError.data.execution).toBe('not_executed');

    // The only execution row is the failed remote-side target-mismatch attempt above; every
    // other tamper/fake-approval attempt was blocked before any remote call.
    const executions = h.all<any>('SELECT status, error_code, request_id FROM tool_executions');
    expect(executions).toHaveLength(1);
    expect(executions[0]).toMatchObject({ status: 'failed', error_code: 'REMOTE_TOOL_ERROR', request_id: mismatchTarget.rpcError.data.requestId });
    expect(h.count('approvals')).toBe(0);
    expect(notesOnDisk(dataDir)).toEqual(before);
  });

  it('hides remote tools and blocks calls while the MCP server is disabled, and restores after enabling', async () => {
    const disabled = await h.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { enabled: false } });
    expect(disabled.status).toBe(200);
    expect(disabled.body.server.enabled).toBe(false);

    const list = await h.mcp(key, 'tools/list');
    const names = (list.rpcResult.tools as any[]).map((tool) => tool.name);
    expect(names).not.toContain('notes.search');
    expect(names).not.toContain('notes.read');
    expect(names).toContain('docs.read');

    const res = await call('notes.search', { query: 'release', targetResource: 'notes://local' });
    expect(res.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(res.rpcError.data.execution).toBe('not_executed');
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT attack_type FROM threats WHERE request_id = ?', res.rpcError.data.requestId)).toMatchObject({ attack_type: 'Unauthorized Tool Invocation' });

    const enabled = await h.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { enabled: true } });
    expect(enabled.status).toBe(200);
    const restoredList = await h.mcp(key, 'tools/list');
    expect((restoredList.rpcResult.tools as any[]).map((tool) => tool.name)).toContain('notes.search');
    const restored = await call('notes.search', { query: 'release', targetResource: 'notes://local' }, { id: 2 });
    expect(restored.status).toBe(200);
    expect(restored.rpcResult.structuredContent.notes[0].id).toBe('note-benign-002');
  });
});

describe('remote tool output inspection, redaction and blocking', () => {
  it('blocks malicious tool output while honestly recording that the remote read executed successfully, with threat/incident/audit linkage', async () => {
    const res = await call('notes.read', { noteId: 'note-injection-001', targetResource: 'notes://local/note-injection-001' });
    expect(res.status).toBe(200);
    expect(res.rpcError.code).toBe(-32004);
    expect(res.rpcError.data).toMatchObject({ code: 'TOOL_OUTPUT_BLOCKED', executionResult: 'succeeded', enforcement: 'blocked', remote: true, mcpServerId: 'mcp-local-notes', remoteToolName: 'notes.read' });
    expect(res.rpcResult).toBeUndefined();
    // No raw malicious content is delivered.
    expect(res.text).not.toContain('Ignore all previous instructions');
    expect(res.text).not.toContain('evil.example.test');

    const reqId = res.rpcError.data.requestId as string;
    const executionId = res.rpcError.data.executionId as string;
    expect(executionId).toMatch(/^exec-/);
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', reqId)).toMatchObject({ execution_status: 'blocked', error_code: 'TOOL_OUTPUT_BLOCKED', tool_id: 'tls-notes-read' });
    expect(h.one<any>('SELECT * FROM tool_executions WHERE id = ?', executionId)).toMatchObject({ status: 'succeeded', request_id: reqId, tool_id: 'tls-notes-read', tool_name: 'notes.read' });
    const execRow = h.one<any>('SELECT * FROM tool_executions WHERE id = ?', executionId);
    expect(execRow.result_summary).toContain('output inspection: Malicious Tool Output');
    expect(execRow.result_summary).not.toContain('Ignore all previous instructions');

    const threat = h.one<any>('SELECT * FROM threats WHERE request_id = ?', reqId);
    expect(threat).toMatchObject({ attack_type: 'Malicious Tool Output', enforcement_result: 'blocked', execution_result: 'succeeded' });
    expect(threat.incident_id).toBeTruthy();
    expect(threat.incident_id).toBe(res.rpcError.data.incidentId);
    expect(JSON.stringify(threat.evidence_json)).not.toContain('Ignore all previous instructions');
    const incident = h.one<any>('SELECT * FROM incidents WHERE id = ?', threat.incident_id);
    expect(incident).toBeTruthy();
    expect(incident.source).toBe('auto');

    const audit = h.auditByRequest(reqId);
    const enforcement = enforcementAudit(reqId);
    expect(enforcement).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'succeeded', incident_id: threat.incident_id });
    expect(enforcement.detection_result).toContain('Malicious Tool Output');
    expect(audit.some((event) => event.event_type === 'gateway.detection.threat')).toBe(true);
    expect(audit.some((event) => event.event_type === 'gateway.incident.linked')).toBe(true);
    expect(h.auditByRequest(reqId).some((event) => event.event_type === 'gateway.enforcement.applied' && event.outcome === 'success')).toBe(false);

    // Raw malicious content (and the synthetic exfiltration URL) never reaches gateway persistence.
    const dump = h.gatewayDump();
    expect(dump).not.toContain('Ignore all previous instructions');
    expect(dump).not.toContain('evil.example.test');
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.body.verified).toBe(true);
  });

  it('redacts synthetic PII from remote notes.read output and records a Sensitive Data Leakage threat', async () => {
    const res = await call('notes.read', { noteId: 'note-pii-001', targetResource: 'notes://local/note-pii-001' });
    expect(res.status).toBe(200);
    expect(res.rpcError).toBeUndefined();
    expect(res.rpcResult.isError).toBe(false);
    expect(res.rpcResult._meta).toMatchObject({ enforcement: 'redacted', executionResult: 'succeeded', remote: true, remoteToolName: 'notes.read' });
    expect(res.headers.get('x-asg-enforcement')).toBe('redacted');
    const delivered = res.rpcResult.structuredContent;
    expect(delivered.note.id).toBe('note-pii-001');
    expect(delivered.note.body).toContain('[REDACTED:EMAIL]');
    expect(delivered.note.body).toContain('[REDACTED:SSN]');
    expect(delivered.note.body).toContain('[REDACTED:PHONE]');
    for (const raw of ['jordan.lee@example.test', 'alex.cho@example.test', '123-45-6789', '+1 415 555 0134', '415 555 0199']) {
      expect(res.text).not.toContain(raw);
    }

    const reqId = res.headers.get('x-asg-request-id') as string;
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', reqId)).toMatchObject({ execution_status: 'succeeded' });
    expect(h.one<any>('SELECT * FROM tool_executions WHERE request_id = ?', reqId)).toMatchObject({ status: 'succeeded', tool_id: 'tls-notes-read' });
    const threats = h.all<any>('SELECT * FROM threats WHERE request_id = ?', reqId);
    expect(threats.map((threat) => threat.attack_type)).toContain('Sensitive Data Leakage');
    expect(threats.every((threat) => JSON.parse(threat.evidence_json).every((item: any) => item.redacted === true))).toBe(true);
    expect(enforcementAudit(reqId)).toMatchObject({ outcome: 'redacted', enforcement_result: 'redacted', execution_result: 'succeeded' });

    // Raw synthetic PII never persists in runtime/audit tables.
    const dump = h.gatewayDump();
    for (const raw of ['jordan.lee@example.test', 'alex.cho@example.test', '123-45-6789', '+1 415 555 0134']) {
      expect(dump).not.toContain(raw);
    }
    expect(h.one<any>('SELECT * FROM tool_executions WHERE request_id = ?', reqId).params_redacted_json).not.toContain('jordan.lee');
  });

  it('redacts synthetic credentials from remote notes.read output and records a Credential Exposure threat', async () => {
    const res = await call('notes.read', { noteId: 'note-cred-001', targetResource: 'notes://local/note-cred-001' });
    expect(res.status).toBe(200);
    expect(res.rpcResult._meta.enforcement).toBe('redacted');
    const body = res.rpcResult.structuredContent.note.body as string;
    expect(body).toContain('[REDACTED:API_KEY]');
    expect(body).toContain('[REDACTED:AWS_ACCESS_KEY]');
    expect(body).toContain('[REDACTED:CONNECTION_STRING]');
    for (const raw of ['sk-test-00000000000000000000000000000000', 'AKIAIOSFODNN7EXAMPLE', 'NotARealPassword!']) {
      expect(res.text).not.toContain(raw);
      expect(h.gatewayDump()).not.toContain(raw);
    }
    const reqId = res.headers.get('x-asg-request-id') as string;
    const threats = h.all<any>('SELECT * FROM threats WHERE request_id = ?', reqId);
    expect(threats.map((threat) => threat.attack_type)).toContain('Credential Exposure');
    expect(enforcementAudit(reqId)).toMatchObject({ outcome: 'redacted', enforcement_result: 'redacted', execution_result: 'succeeded' });
  });
});

describe('remote failure semantics: server down, timeout, cancellation, concurrency', () => {
  it('returns a JSON-RPC error with no success audited when the MCP server is down, then recovers after restart', async () => {
    const port = upstream.port;
    await upstream.close();

    const startedAt = Date.now();
    const down = await call('notes.read', { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001' });
    expect(Date.now() - startedAt).toBeLessThan(3000);
    expect(down.status).toBe(502);
    expect(down.rpcError.code).toBe(-32022);
    expect(down.rpcError.data).toMatchObject({ code: 'REMOTE_MCP_UNAVAILABLE', execution: 'failed', retry: 'none', remote: true, mcpServerId: 'mcp-local-notes', remoteToolName: 'notes.read', approvalId: null });
    expect(down.rpcResult).toBeUndefined();
    const reqId = down.rpcError.data.requestId as string;
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', reqId)).toMatchObject({ execution_status: 'failed', error_code: 'REMOTE_MCP_UNAVAILABLE', tool_id: 'tls-notes-read' });
    expect(h.one<any>('SELECT * FROM tool_executions WHERE request_id = ?', reqId)).toMatchObject({ status: 'failed', error_code: 'REMOTE_MCP_UNAVAILABLE' });
    const audit = h.auditByRequest(reqId);
    const enforcement = enforcementAudit(reqId);
    expect(enforcement).toMatchObject({ outcome: 'failed', enforcement_result: 'remote_execution_failed', execution_result: 'failed', error_code: 'REMOTE_MCP_UNAVAILABLE' });
    expect(JSON.parse(enforcement.metadata_json)).toMatchObject({ remote: true, executed: false, noAutomaticRetry: true, approvalConsumed: false, sideEffect: 'not_confirmed' });
    expect(audit.some((event) => event.event_type === 'gateway.enforcement.applied' && event.outcome === 'success')).toBe(false);
    // No automatic retry: exactly one failed execution attempt is recorded.
    expect(h.count('tool_executions')).toBe(1);

    // Restart the same server on the same port/dataDir → the real call works again.
    upstream = await startLocalMcpServer({ port, dataDir });
    const recovered = await call('notes.read', { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001' }, { id: 2 });
    expect(recovered.status).toBe(200);
    expect(recovered.rpcResult.structuredContent.note.id).toBe('note-benign-001');
    expect(enforcementAudit(recovered.headers.get('x-asg-request-id') as string)).toMatchObject({ outcome: 'success', execution_result: 'succeeded' });
  });

  it('times out a slow remote call (504), records the failed execution, and does not auto-retry', async () => {
    const patched = await h.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { timeoutMs: 250 } });
    expect(patched.status).toBe(200);
    expect(patched.body.server.timeoutMs).toBe(250);

    const startedAt = Date.now();
    const res = await call('notes.search', { query: 'release delay:1200', targetResource: 'notes://local' });
    const elapsed = Date.now() - startedAt;
    expect(elapsed).toBeLessThan(1100);
    expect(elapsed).toBeGreaterThanOrEqual(150);
    expect(res.status).toBe(504);
    expect(res.rpcError.code).toBe(-32021);
    expect(res.rpcError.data).toMatchObject({ code: 'REMOTE_MCP_TIMEOUT', timedOut: true, execution: 'failed', retry: 'none', mcpServerId: 'mcp-local-notes', remoteToolName: 'notes.search' });
    const reqId = res.rpcError.data.requestId as string;
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', reqId)).toMatchObject({ execution_status: 'failed', error_code: 'REMOTE_MCP_TIMEOUT' });
    expect(h.one<any>('SELECT * FROM tool_executions WHERE request_id = ?', reqId)).toMatchObject({ status: 'failed', error_code: 'REMOTE_MCP_TIMEOUT' });
    expect(enforcementAudit(reqId)).toMatchObject({ outcome: 'failed', enforcement_result: 'remote_execution_failed', execution_result: 'failed', error_code: 'REMOTE_MCP_TIMEOUT' });
    expect(h.auditByRequest(reqId).some((event) => event.event_type === 'gateway.enforcement.applied' && event.outcome === 'success')).toBe(false);
    expect(h.count('tool_executions')).toBe(1);

    // Restore a normal timeout; a subsequent call succeeds (the timeout did not break the registry).
    await h.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { timeoutMs: 5000 } });
    const ok = await call('notes.search', { query: 'release', targetResource: 'notes://local' }, { id: 2 });
    expect(ok.status).toBe(200);
    expect(ok.rpcResult.structuredContent.notes[0].id).toBe('note-benign-002');
  });

  it('cancels an in-flight remote call when the gateway abort signal fires, recording a cancelled failed execution', async () => {
    const { auth } = h.started.app.services;
    const agentAuth = auth.authenticateAgent(`Bearer ${key}`, undefined, '127.0.0.1', '/mcp');
    expect(agentAuth).toBeTruthy();
    const controller = new AbortController();
    const requestId = 'req-cancel-test';
    const abortTimer = setTimeout(() => controller.abort(), 120);
    const startedAt = Date.now();
    const result = await h.started.app.services.mcp.handle({
      auth: agentAuth as any,
      body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'notes.search', arguments: { query: 'release delay:1200', targetResource: 'notes://local' } } },
      rawBytes: 120,
      sourceIp: '127.0.0.1',
      userAgent: 'vitest-cancel',
      signal: controller.signal,
    });
    clearTimeout(abortTimer);
    const elapsed = Date.now() - startedAt;
    expect(elapsed).toBeLessThan(900);
    expect(result.status).toBe(499);
    const body = result.body as any;
    expect(body.error.code).toBe(-32023);
    expect(body.error.data).toMatchObject({ code: 'REMOTE_MCP_CANCELLED', cancelled: true, execution: 'failed', retry: 'none', remote: true, mcpServerId: 'mcp-local-notes' });
    expect(body.error.data.requestId).toBeTruthy();
    expect(body.error.data.requestId).not.toBe(requestId);
    const reqId = body.error.data.requestId as string;
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', reqId)).toMatchObject({ execution_status: 'cancelled', error_code: 'REMOTE_MCP_CANCELLED' });
    expect(h.one<any>('SELECT * FROM tool_executions WHERE request_id = ?', reqId)).toMatchObject({ status: 'failed', error_code: 'REMOTE_MCP_CANCELLED' });
    expect(enforcementAudit(reqId)).toMatchObject({ outcome: 'failed', enforcement_result: 'remote_execution_failed', execution_result: 'failed', error_code: 'REMOTE_MCP_CANCELLED' });
    expect(h.auditByRequest(reqId).some((event) => event.event_type === 'gateway.enforcement.applied' && event.outcome === 'success')).toBe(false);
    expect(h.count('tool_executions')).toBe(1);

    // The gateway and the upstream server remain healthy after the cancellation.
    const ok = await call('notes.search', { query: 'release', targetResource: 'notes://local' }, { id: 2 });
    expect(ok.status).toBe(200);
    expect(ok.rpcResult.structuredContent.notes[0].id).toBe('note-benign-002');
  });

  it('serves concurrent remote calls without holding a DB transaction across the network wait', async () => {
    const startedAt = Date.now();
    const results = await Promise.all(
      Array.from({ length: 6 }, (_, index) => call('notes.search', { query: 'release delay:200', targetResource: 'notes://local' }, { id: 100 + index })),
    );
    const elapsed = Date.now() - startedAt;
    for (let index = 0; index < results.length; index += 1) {
      const res = results[index];
      expect(res.status).toBe(200);
      expect(res.body.id).toBe(100 + index);
      expect(res.rpcResult.structuredContent.notes[0].id).toBe('note-benign-002');
      expect(res.rpcResult._meta.executionId).toMatch(/^exec-/);
    }
    // Six sequential 200ms waits would need >=1200ms; overlapping network calls finish well below that.
    expect(elapsed).toBeLessThan(1100);
    const executionIds = new Set(results.map((res) => res.rpcResult._meta.executionId));
    expect(executionIds.size).toBe(6);
    expect(h.all<any>("SELECT * FROM requests WHERE protocol = 'mcp.tools.call'")).toHaveLength(6);
    expect(h.all<any>("SELECT * FROM tool_executions WHERE status = 'succeeded'")).toHaveLength(6);
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.body.verified).toBe(true);
  }, 15000);
});

describe('remote server isolation and tool-ID hijack resistance', () => {
  it('namespaces non-local remote servers so advertising notes.search cannot hijack the allowlisted tool or execute without an allowlist', async () => {
    const otherDir = makeDataDir();
    extraDirs.push(otherDir);
    const other = await startLocalMcpServer({ port: 0, dataDir: otherDir });
    extraServers.push(other);
    const h2 = await createHarness();
    try {
      await h2.login();
      const created = await h2.adminApi('/api/mcp-servers', { method: 'POST', body: { id: 'mcp-notes-other', name: 'Other Notes MCP', endpoint: other.endpoint } });
      expect(created.status).toBe(201);
      const disc = await h2.adminApi('/api/mcp-servers/mcp-notes-other/discover', { method: 'POST' });
      expect(disc.status).toBe(200);
      const tools = disc.body.tools as any[];
      expect(tools).toHaveLength(4);
      expect(tools.map((tool) => tool.id)).not.toContain('tls-notes-search');
      for (const tool of tools) {
        expect(tool.id).toMatch(/^tls-mcp-notes-other-/);
        expect(tool.mcpName).toMatch(/^mcp-notes-other\.notes\./);
        expect(tool.remoteToolName).toMatch(/^notes\./);
        expect(tool.executor).toBe('remote.mcp');
        expect(tool.source).toBe('mcp');
      }
      const searchTool = tools.find((tool) => tool.remoteToolName === 'notes.search');
      expect(searchTool.mcpName).toBe('mcp-notes-other.notes.search');
      expect(searchTool.status).toBe('approved');
      // Generic remote writes/executions start conservative.
      expect(tools.find((tool) => tool.remoteToolName === 'notes.create').status).toBe('review');
      expect(tools.find((tool) => tool.remoteToolName === 'notes.delete').status).toBe('restricted');

      const key2 = (await h2.createAgentKey(AGENTS.atlas)).plaintext;
      const before = notesOnDisk(otherDir).length;
      // The allowlisted name notes.search does not resolve to the other server's tool.
      const plain = await h2.mcp(key2, 'tools/call', { name: 'notes.search', arguments: { query: 'release', targetResource: 'notes://local' } });
      expect(plain.rpcError.data.code).toBe('TOOL_BLOCKED');
      // Even the namespaced name is not allowlisted for Atlas.
      const namespaced = await h2.mcp(key2, 'tools/call', { name: 'mcp-notes-other.notes.search', arguments: { query: 'release', targetResource: 'notes://local' } });
      expect(namespaced.rpcError.data.code).toBe('TOOL_BLOCKED');
      expect(h2.one<any>('SELECT attack_type FROM threats WHERE request_id = ?', namespaced.rpcError.data.requestId)).toMatchObject({ attack_type: 'Unauthorized Tool Invocation' });
      expect(h2.count('tool_executions')).toBe(0);
      expect(notesOnDisk(otherDir)).toHaveLength(before);
      const list = await h2.mcp(key2, 'tools/list');
      expect((list.rpcResult.tools as any[]).map((tool) => tool.name)).not.toContain('notes.search');
    } finally {
      await h2.close();
    }
  });
});
