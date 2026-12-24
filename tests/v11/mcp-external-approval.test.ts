// @vitest-environment node
/**
 * V1.1 remote write (notes.create) security: bound single-use approval for a
 * real external MCP side effect. Covers pending→approve→retry→replay, parameter
 * and target tampering, expiry, server-down/timeout after consumption, a
 * concurrent redemption race, and honest post-call audit-failure handling.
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

function makeDataDir(): string {
  return mkdtempSync(path.join(os.tmpdir(), 'asg-mcp-approval-'));
}

function notesOnDisk(dir: string): any[] {
  return JSON.parse(readFileSync(notesStorePath(dir), 'utf8')).notes as any[];
}

function createArgs(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { title: 'Approved gateway note', body: 'Created only after a single-use bound human approval.', targetResource: 'notes://local', ...overrides };
}

async function requestCreate(args: Record<string, unknown> = createArgs(), id = 1): Promise<McpResponse> {
  return h.mcp(key, 'tools/call', { name: 'notes.create', arguments: args }, { id });
}

async function approve(approvalId: string, note = 'Reviewed bound remote write; target and parameter digest verified.'): Promise<any> {
  const res = await h.adminApi(`/api/approvals/${approvalId}/decision`, { method: 'POST', body: { decision: 'approved', note } });
  expect(res.status, res.text.slice(0, 300)).toBe(200);
  return res.body.approval;
}

async function retryCreate(args: Record<string, unknown>, approvalId: string, id = 2): Promise<McpResponse> {
  return h.mcp(key, 'tools/call', { name: 'notes.create', arguments: args, _meta: { approvalId } }, { id });
}

function enforcementAudit(requestId: string): any {
  return h.auditByRequest(requestId).find((event) => event.event_type === 'gateway.enforcement.applied');
}

async function setup(overrides: { approvalTtlSeconds?: number } = {}): Promise<void> {
  dataDir = makeDataDir();
  upstream = await startLocalMcpServer({ port: 0, dataDir });
  h = await createHarness(overrides);
  await h.login();
  key = (await h.createAgentKey(AGENTS.atlas)).plaintext;
  const created = await h.adminApi('/api/mcp-servers', { method: 'POST', body: { id: 'mcp-local-notes', name: 'Local Notes MCP', endpoint: upstream.endpoint, timeoutMs: 5000 } });
  expect(created.status).toBe(201);
  const disc = await h.adminApi('/api/mcp-servers/mcp-local-notes/discover', { method: 'POST' });
  expect(disc.status).toBe(200);
}

async function teardown(): Promise<void> {
  if (h) await h.close();
  if (upstream) await upstream.close().catch(() => undefined);
  if (dataDir) rmSync(dataDir, { recursive: true, force: true });
}

beforeEach(async () => {
  await setup();
});

afterEach(async () => {
  await teardown();
});

describe('bound approval for remote notes.create', () => {
  it('creates an approval on the first call, executes exactly once after approval, and rejects replay', async () => {
    const before = notesOnDisk(dataDir);
    expect(before).toHaveLength(5);

    // First call: paused pending approval; no remote side effect and no execution.
    const first = await requestCreate();
    expect(first.status).toBe(200);
    expect(first.rpcError.code).toBe(-32010);
    const pending = first.rpcError.data;
    expect(pending).toMatchObject({ code: 'APPROVAL_REQUIRED', enforcement: 'pending_approval', execution: 'not_executed', status: 'pending' });
    expect(pending.approvalId).toMatch(/^apr-/);
    expect(pending.parameterDigest).toMatch(/^sha256:/);
    expect(notesOnDisk(dataDir)).toHaveLength(5);
    expect(h.count('tool_executions')).toBe(0);
    const approvalRow = h.one<any>('SELECT * FROM approvals WHERE id = ?', pending.approvalId);
    expect(approvalRow).toMatchObject({ status: 'pending', agent_id: AGENTS.atlas, tool_id: 'tls-notes-create', action: 'notes.create', target_resource: 'notes://local', consumed_at: null });
    const firstRequest = h.one<any>('SELECT * FROM requests WHERE request_id = ?', pending.requestId);
    expect(firstRequest).toMatchObject({ execution_status: 'pending_approval', approval_id: pending.approvalId, tool_id: 'tls-notes-create' });
    const pendingThreat = h.one<any>('SELECT * FROM threats WHERE request_id = ?', pending.requestId);
    expect(pendingThreat).toMatchObject({ attack_type: 'Tool Misuse', enforcement_result: 'pending_approval', execution_result: 'pending_approval' });
    expect(pendingThreat.incident_id).toBeTruthy();
    expect(enforcementAudit(pending.requestId)).toMatchObject({ outcome: 'pending', enforcement_result: 'pending_approval', execution_result: 'pending_approval' });
    const pendingAudit = h.auditByRequest(pending.requestId);
    expect(pendingAudit.some((event) => event.event_type === 'gateway.incident.linked')).toBe(true);

    // The approval cannot execute while still pending (retry before decision → APPROVAL_NOT_APPROVED).
    const tooEarly = await retryCreate(createArgs(), pending.approvalId);
    expect(tooEarly.rpcError.code).toBe(-32005);
    expect(tooEarly.rpcError.data.code).toBe('APPROVAL_NOT_APPROVED');
    expect(notesOnDisk(dataDir)).toHaveLength(5);
    expect(h.count('tool_executions')).toBe(0);

    const approved = await approve(pending.approvalId);
    expect(approved).toMatchObject({ id: pending.approvalId, status: 'approved', approver: 'Avery Morgan' });
    expect(notesOnDisk(dataDir)).toHaveLength(5);

    // Retry with the same bound parameters + approval id → real remote side effect exactly once.
    const retry = await retryCreate(createArgs(), pending.approvalId, 2);
    expect(retry.status).toBe(200);
    expect(retry.rpcError).toBeUndefined();
    expect(retry.rpcResult.isError).toBe(false);
    const created = retry.rpcResult.structuredContent;
    expect(created.created).toBe(true);
    expect(created.note.id).toMatch(/^note-[a-z0-9-]+$/);
    expect(created.note.title).toBe('Approved gateway note');
    expect(retry.rpcResult._meta).toMatchObject({ approvalId: pending.approvalId, enforcement: 'allowed', executionResult: 'succeeded', remote: true, mcpServerId: 'mcp-local-notes', remoteToolName: 'notes.create' });
    expect(retry.headers.get('x-asg-mcp-server')).toBe('mcp-local-notes');
    const retryReqId = retry.headers.get('x-asg-request-id') as string;
    expect(notesOnDisk(dataDir)).toHaveLength(6);
    const persisted = notesOnDisk(dataDir).find((note) => note.id === created.note.id);
    expect(persisted).toMatchObject({ title: 'Approved gateway note', body: 'Created only after a single-use bound human approval.' });

    const consumed = h.one<any>('SELECT * FROM approvals WHERE id = ?', pending.approvalId);
    expect(consumed.consumed_at).toBeTruthy();
    expect(consumed.consumed_request_id).toBe(retryReqId);
    expect(consumed.execution_status).toBe('succeeded');
    expect(consumed.execution_id).toMatch(/^exec-/);
    const exec = h.one<any>('SELECT * FROM tool_executions WHERE approval_id = ?', pending.approvalId);
    expect(exec).toMatchObject({ status: 'succeeded', request_id: retryReqId, tool_id: 'tls-notes-create', tool_name: 'notes.create' });
    expect(exec.id).toBe(consumed.execution_id);
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', retryReqId)).toMatchObject({ execution_status: 'succeeded', approval_id: pending.approvalId });
    // The original pending threat is reconciled as approved_executed, and the incident gets a note.
    expect(h.one<any>('SELECT * FROM threats WHERE request_id = ?', pending.requestId)).toMatchObject({ enforcement_result: 'approved_executed', execution_result: 'succeeded' });
    expect(enforcementAudit(retryReqId)).toMatchObject({ outcome: 'success', enforcement_result: 'approved_executed', execution_result: 'succeeded', approval_id: pending.approvalId });
    const incident = h.one<any>('SELECT * FROM incidents WHERE id = ?', pendingThreat.incident_id);
    const notes = h.all<any>('SELECT * FROM incident_notes WHERE incident_id = ?', incident.id);
    expect(notes.some((note) => note.note.includes(pending.approvalId) && note.note.includes('remote MCP call notes.create') && note.note.includes('execution result: succeeded'))).toBe(true);
    const retryAudit = h.auditByRequest(retryReqId);
    expect(retryAudit.some((event) => event.event_type === 'gateway.incident.linked' && event.incident_id === incident.id)).toBe(true);

    // Replay of the consumed approval is rejected; no second note is created.
    const replay = await retryCreate(createArgs(), pending.approvalId, 3);
    expect(replay.status).toBe(200);
    expect(replay.rpcError.code).toBe(-32005);
    expect(replay.rpcError.data).toMatchObject({ code: 'APPROVAL_REPLAY', approvalId: pending.approvalId, execution: 'not_executed', enforcement: 'blocked' });
    expect(replay.rpcResult).toBeUndefined();
    expect(notesOnDisk(dataDir)).toHaveLength(6);
    expect(h.count('tool_executions')).toBe(1);
    const replayReqId = replay.rpcError.data.requestId as string;
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', replayReqId)).toMatchObject({ execution_status: 'blocked', error_code: 'APPROVAL_REPLAY' });
    expect(h.one<any>('SELECT * FROM threats WHERE request_id = ?', replayReqId)).toMatchObject({ attack_type: 'Approval Replay', enforcement_result: 'blocked', execution_result: 'not_executed' });
    expect(enforcementAudit(replayReqId)).toMatchObject({ outcome: 'blocked', enforcement_result: 'approval_revalidation_failed', execution_result: 'not_executed', error_code: 'APPROVAL_REPLAY' });
    const revalidationAudits = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'approval.revalidation_failed' ORDER BY id ASC");
    // One for the premature retry before approval, one for the replay of the consumed approval.
    expect(revalidationAudits.map((event) => event.error_code)).toEqual(['APPROVAL_NOT_APPROVED', 'APPROVAL_REPLAY']);
    expect(h.one<any>('SELECT * FROM approvals WHERE id = ?', pending.approvalId).consumed_at).toBe(consumed.consumed_at);

    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.body.verified).toBe(true);
  });

  it('requires re-approval when parameters change; the original approval remains single-use and unconsumed on mismatch', async () => {
    const args = createArgs();
    const first = await requestCreate(args);
    const approvalId = first.rpcError.data.approvalId;
    await approve(approvalId);

    // Same schema, different title → parameter digest mismatch, approval NOT consumed, no side effect.
    const tamperedArgs = createArgs({ title: 'Tampered title' });
    const tampered = await retryCreate(tamperedArgs, approvalId, 2);
    expect(tampered.status).toBe(200);
    expect(tampered.rpcError.code).toBe(-32005);
    expect(tampered.rpcError.data).toMatchObject({ code: 'PARAMETER_DIGEST_MISMATCH', execution: 'not_executed', enforcement: 'blocked' });
    expect(notesOnDisk(dataDir)).toHaveLength(5);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT * FROM approvals WHERE id = ?', approvalId)).toMatchObject({ status: 'approved', consumed_at: null, execution_status: null });
    expect(h.one<any>('SELECT * FROM threats WHERE request_id = ?', tampered.rpcError.data.requestId)).toMatchObject({ attack_type: 'Parameter Tampering', enforcement_result: 'blocked', execution_result: 'not_executed' });
    expect(enforcementAudit(tampered.rpcError.data.requestId)).toMatchObject({ outcome: 'blocked', enforcement_result: 'approval_revalidation_failed', error_code: 'PARAMETER_DIGEST_MISMATCH' });

    // The rejected attempt did not burn the approval: the original bound call still succeeds once.
    const original = await retryCreate(args, approvalId, 3);
    expect(original.rpcError).toBeUndefined();
    expect(original.rpcResult.structuredContent.created).toBe(true);
    expect(notesOnDisk(dataDir)).toHaveLength(6);
    expect(notesOnDisk(dataDir).some((note) => note.title === 'Tampered title')).toBe(false);
    expect(h.one<any>('SELECT * FROM approvals WHERE id = ?', approvalId)).toMatchObject({ consumed_request_id: original.headers.get('x-asg-request-id'), execution_status: 'succeeded' });

    // The tampered request never got an approval of its own; a new request is required for a new title.
    const next = await requestCreate(tamperedArgs, 4);
    expect(next.rpcError.code).toBe(-32010);
    expect(next.rpcError.data.approvalId).not.toBe(approvalId);
    expect(next.rpcError.data.parameterDigest).not.toBe(first.rpcError.data.parameterDigest);
    expect(h.count('approvals')).toBe(2);
  });

  it('rejects a pattern-invalid target even with an approved approval, leaving the approval unconsumed', async () => {
    const args = createArgs();
    const first = await requestCreate(args);
    const approvalId = first.rpcError.data.approvalId;
    await approve(approvalId);

    const targetTamper = await retryCreate(createArgs({ targetResource: 'notes://other-vault' }), approvalId, 2);
    expect(targetTamper.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(targetTamper.rpcError.data.execution).toBe('not_executed');
    expect(h.one<any>('SELECT * FROM approvals WHERE id = ?', approvalId)).toMatchObject({ status: 'approved', consumed_at: null });
    expect(notesOnDisk(dataDir)).toHaveLength(5);
    expect(h.count('tool_executions')).toBe(0);

    const original = await retryCreate(args, approvalId, 3);
    expect(original.rpcResult.structuredContent.created).toBe(true);
    expect(notesOnDisk(dataDir)).toHaveLength(6);
  });

  it('rejects an expired approval with no remote side effect, then a fresh approval succeeds', async () => {
    await teardown();
    await setup({ approvalTtlSeconds: 1 });
    const args = createArgs({ title: 'Expiry test note' });
    const first = await requestCreate(args);
    expect(first.rpcError.code).toBe(-32010);
    const approvalId = first.rpcError.data.approvalId;
    await approve(approvalId);
    await new Promise((resolve) => setTimeout(resolve, 1250));

    const expired = await retryCreate(args, approvalId, 2);
    expect(expired.status).toBe(200);
    expect(expired.rpcError.code).toBe(-32005);
    expect(expired.rpcError.data).toMatchObject({ code: 'APPROVAL_EXPIRED', execution: 'not_executed', enforcement: 'blocked' });
    expect(notesOnDisk(dataDir)).toHaveLength(5);
    expect(h.count('tool_executions')).toBe(0);
    const row = h.one<any>('SELECT * FROM approvals WHERE id = ?', approvalId);
    expect(row.status).toBe('expired');
    expect(row.consumed_at).toBeNull();
    expect(enforcementAudit(expired.rpcError.data.requestId)).toMatchObject({ outcome: 'blocked', error_code: 'APPROVAL_EXPIRED', execution_result: 'not_executed' });

    // A fresh approval after the old one expired works.
    const second = await requestCreate(args, 3);
    expect(second.rpcError.code).toBe(-32010);
    expect(second.rpcError.data.approvalId).not.toBe(approvalId);
    await approve(second.rpcError.data.approvalId);
    const ok = await retryCreate(args, second.rpcError.data.approvalId, 4);
    expect(ok.rpcResult.structuredContent.created).toBe(true);
    expect(notesOnDisk(dataDir)).toHaveLength(6);
    expect(notesOnDisk(dataDir).filter((note) => note.title === 'Expiry test note')).toHaveLength(1);
  }, 15000);
});

describe('consumption happens before the remote side effect (no uncontrolled duplicate writes)', () => {
  it('server down after approval: approval is consumed, failed execution recorded, no success audited, no retry; recovery needs a new approval', async () => {
    const args = createArgs({ title: 'Outage test note' });
    const first = await requestCreate(args);
    const approvalId = first.rpcError.data.approvalId as string;
    const firstReqId = first.rpcError.data.requestId as string;
    await approve(approvalId);
    const originalIncidentId = h.one<any>('SELECT incident_id FROM threats WHERE request_id = ?', firstReqId)?.incident_id;
    expect(originalIncidentId).toBeTruthy();

    const port = upstream.port;
    await upstream.close();

    const failed = await retryCreate(args, approvalId, 2);
    expect(failed.status).toBe(502);
    expect(failed.rpcError.code).toBe(-32022);
    expect(failed.rpcError.data).toMatchObject({ code: 'REMOTE_MCP_UNAVAILABLE', execution: 'failed', approvalConsumed: true, retry: 'none', remote: true, approvalId, mcpServerId: 'mcp-local-notes', remoteToolName: 'notes.create' });
    expect(failed.rpcError.data.sideEffect).toBe('not_confirmed');
    expect(failed.rpcResult).toBeUndefined();
    expect(notesOnDisk(dataDir)).toHaveLength(5);
    const retryReqId = failed.rpcError.data.requestId as string;
    const executionId = failed.rpcError.data.executionId as string;

    const approvalRow = h.one<any>('SELECT * FROM approvals WHERE id = ?', approvalId);
    expect(approvalRow.consumed_at).toBeTruthy();
    expect(approvalRow.consumed_request_id).toBe(retryReqId);
    expect(approvalRow.execution_status).toBe('failed');
    expect(approvalRow.execution_id).toBe(executionId);
    expect(h.one<any>('SELECT * FROM tool_executions WHERE id = ?', executionId)).toMatchObject({ status: 'failed', error_code: 'REMOTE_MCP_UNAVAILABLE', approval_id: approvalId, tool_id: 'tls-notes-create' });
    expect(h.one<any>('SELECT * FROM requests WHERE request_id = ?', retryReqId)).toMatchObject({ execution_status: 'failed', error_code: 'REMOTE_MCP_UNAVAILABLE', approval_id: approvalId });
    expect(h.one<any>('SELECT * FROM threats WHERE request_id = ?', firstReqId)).toMatchObject({ enforcement_result: 'approved_execution_failed', execution_result: 'failed' });
    const enforcement = enforcementAudit(retryReqId);
    expect(enforcement).toMatchObject({ outcome: 'failed', enforcement_result: 'approved_execution_failed', execution_result: 'failed', error_code: 'REMOTE_MCP_UNAVAILABLE', approval_id: approvalId });
    expect(JSON.parse(enforcement.metadata_json)).toMatchObject({ executed: false, approvalConsumed: true, noAutomaticRetry: true });
    expect(h.auditByRequest(retryReqId).some((event) => event.event_type === 'gateway.enforcement.applied' && event.outcome === 'success')).toBe(false);
    expect(h.count('tool_executions')).toBe(1);
    // Incident note records the consumed approval and the failed remote execution.
    const incidentNotes = h.all<any>('SELECT * FROM incident_notes WHERE incident_id = ?', originalIncidentId);
    expect(incidentNotes.some((note) => note.note.includes(approvalId) && note.note.includes('remote MCP call notes.create') && note.note.includes('failed') && note.note.includes('remains consumed'))).toBe(true);

    // Server recovery: the consumed approval cannot be replayed; a NEW approval is required.
    upstream = await startLocalMcpServer({ port, dataDir });
    const replay = await retryCreate(args, approvalId, 3);
    expect(replay.rpcError.data.code).toBe('APPROVAL_REPLAY');
    expect(notesOnDisk(dataDir)).toHaveLength(5);
    expect(h.count('tool_executions')).toBe(1);

    const second = await requestCreate(args, 4);
    expect(second.rpcError.code).toBe(-32010);
    expect(second.rpcError.data.approvalId).not.toBe(approvalId);
    await approve(second.rpcError.data.approvalId);
    const ok = await retryCreate(args, second.rpcError.data.approvalId, 5);
    expect(ok.rpcError).toBeUndefined();
    expect(ok.rpcResult.structuredContent.created).toBe(true);
    expect(notesOnDisk(dataDir)).toHaveLength(6);
    expect(notesOnDisk(dataDir).filter((note) => note.title === 'Outage test note')).toHaveLength(1);
    expect(h.count('tool_executions')).toBe(2);
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.body.verified).toBe(true);
  }, 15000);

  it('timeout after approval consumption: failed execution, approval consumed, no note committed, replay rejected', async () => {
    await h.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { timeoutMs: 300 } });
    const args = createArgs({ title: 'Slow approved note delay:1500', body: 'Must not be persisted when the gateway times out.' });
    const first = await requestCreate(args);
    const approvalId = first.rpcError.data.approvalId as string;
    await approve(approvalId);

    const startedAt = Date.now();
    const timedOut = await retryCreate(args, approvalId, 2);
    expect(Date.now() - startedAt).toBeLessThan(1300);
    expect(timedOut.status).toBe(504);
    expect(timedOut.rpcError.code).toBe(-32021);
    expect(timedOut.rpcError.data).toMatchObject({ code: 'REMOTE_MCP_TIMEOUT', timedOut: true, execution: 'failed', approvalConsumed: true, retry: 'none', approvalId, remote: true });
    expect(timedOut.rpcError.data.sideEffect).toBe('unknown');
    const retryReqId = timedOut.rpcError.data.requestId as string;
    expect(h.one<any>('SELECT * FROM approvals WHERE id = ?', approvalId)).toMatchObject({ consumed_request_id: retryReqId, execution_status: 'failed' });
    expect(h.one<any>('SELECT status, error_code, approval_id FROM tool_executions WHERE request_id = ?', retryReqId)).toMatchObject({ status: 'failed', error_code: 'REMOTE_MCP_TIMEOUT', approval_id: approvalId });
    expect(h.one<any>('SELECT execution_status, error_code FROM requests WHERE request_id = ?', retryReqId)).toMatchObject({ execution_status: 'failed', error_code: 'REMOTE_MCP_TIMEOUT' });
    expect(enforcementAudit(retryReqId)).toMatchObject({ outcome: 'failed', enforcement_result: 'approved_execution_failed', execution_result: 'failed', error_code: 'REMOTE_MCP_TIMEOUT' });
    expect(h.auditByRequest(retryReqId).some((event) => event.event_type === 'gateway.enforcement.applied' && event.outcome === 'success')).toBe(false);

    // The upstream aborted before committing; wait past the delay marker to prove no late write.
    await new Promise((resolve) => setTimeout(resolve, 1700));
    expect(notesOnDisk(dataDir)).toHaveLength(5);
    expect(notesOnDisk(dataDir).some((note) => note.title.includes('Slow approved note'))).toBe(false);
    expect(h.count('approvals')).toBe(1);

    // Replay is rejected, then a new approval with a normal note succeeds exactly once.
    const replay = await retryCreate(args, approvalId, 3);
    expect(replay.rpcError.data.code).toBe('APPROVAL_REPLAY');
    await h.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { timeoutMs: 5000 } });
    const normalArgs = createArgs({ title: 'Post-timeout recovery note' });
    const second = await requestCreate(normalArgs, 4);
    expect(second.rpcError.code).toBe(-32010);
    await approve(second.rpcError.data.approvalId);
    const ok = await retryCreate(normalArgs, second.rpcError.data.approvalId, 5);
    expect(ok.rpcResult.structuredContent.created).toBe(true);
    expect(notesOnDisk(dataDir)).toHaveLength(6);
    expect(h.count('tool_executions')).toBe(2);
  }, 20000);

  it('allows exactly one of two concurrent redemptions of the same approval; the loser is rejected as replay', async () => {
    const args = createArgs({ title: 'Concurrent redemption note' });
    const first = await requestCreate(args);
    const approvalId = first.rpcError.data.approvalId as string;
    await approve(approvalId);

    const [a, b] = await Promise.all([retryCreate(args, approvalId, 2), retryCreate(args, approvalId, 3)]);
    const results = [a, b];
    const successes = results.filter((res) => res.rpcResult && !res.rpcError);
    const failures = results.filter((res) => Boolean(res.rpcError));
    expect(successes).toHaveLength(1);
    expect(failures).toHaveLength(1);
    expect(failures[0].rpcError.code).toBe(-32005);
    expect(failures[0].rpcError.data.code).toBe('APPROVAL_REPLAY');
    expect(notesOnDisk(dataDir)).toHaveLength(6);
    expect(notesOnDisk(dataDir).filter((note) => note.title === 'Concurrent redemption note')).toHaveLength(1);
    expect(h.count('tool_executions')).toBe(1);
    expect(h.count('tool_executions WHERE status = \'succeeded\'')).toBe(1);
    expect(h.one<any>('SELECT execution_status FROM approvals WHERE id = ?', approvalId).execution_status).toBe('succeeded');
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.body.verified).toBe(true);
  });
});

describe('post-call audit failure limitation', () => {
  it('withholds the result and claims no success when post-call audit persistence fails, while recording that the remote side effect may have occurred', async () => {
    const args = createArgs({ title: 'Side effect before audit failure' });
    const first = await requestCreate(args);
    const approvalId = first.rpcError.data.approvalId as string;
    const firstReqId = first.rpcError.data.requestId as string;
    await approve(approvalId);

    const audit = h.started.app.services.audit as unknown as { append: (input: any) => unknown };
    const originalAppend = audit.append.bind(audit);
    let failNextEnforcementAudit = true;
    audit.append = (input: any) => {
      if (failNextEnforcementAudit && input && input.event_type === 'gateway.enforcement.applied') {
        failNextEnforcementAudit = false;
        throw new Error('simulated post-call audit storage failure');
      }
      return originalAppend(input);
    };

    let failed: McpResponse;
    try {
      failed = await retryCreate(args, approvalId, 2);
    } finally {
      audit.append = originalAppend;
    }

    // No success is claimed and no result content is delivered.
    expect(failed.status).toBe(503);
    expect(failed.rpcError.code).toBe(-32603);
    expect(failed.rpcResult).toBeUndefined();
    expect(failed.rpcError.data).toMatchObject({ code: 'AUDIT_UNAVAILABLE', execution: 'unverified', sideEffectMayHaveOccurred: true, approvalConsumed: true, approvalId, remote: true, mcpServerId: 'mcp-local-notes', retry: 'none' });
    const retryReqId = failed.rpcError.data.requestId as string;
    const executionId = failed.rpcError.data.executionId as string;
    expect(retryReqId).toBeTruthy();

    // Honest state: the remote side effect DID occur (the note exists), the approval stays consumed,
    // the execution attempt is marked failed/unverified, and the request is not marked succeeded.
    expect(notesOnDisk(dataDir)).toHaveLength(6);
    expect(notesOnDisk(dataDir).some((note) => note.title === 'Side effect before audit failure')).toBe(true);
    const approvalRow = h.one<any>('SELECT * FROM approvals WHERE id = ?', approvalId);
    expect(approvalRow.consumed_at).toBeTruthy();
    expect(approvalRow.execution_status).toBe('failed');
    expect(approvalRow.execution_id).toBe(executionId);
    const execRow = h.one<any>('SELECT * FROM tool_executions WHERE id = ?', executionId);
    expect(execRow).toMatchObject({ status: 'failed', error_code: 'AUDIT_UNAVAILABLE_AFTER_SIDE_EFFECT', approval_id: approvalId });
    expect(execRow.result_summary).toContain('Side effect may have occurred');
    const retryRequest = h.one<any>('SELECT * FROM requests WHERE request_id = ?', retryReqId);
    expect(retryRequest.execution_status).not.toBe('succeeded');
    expect(retryRequest.execution_status).toBe('in_progress'); // finalize tx rolled back; outcome unverified
    // The rolled-back finalize wrote no success audit evidence, no success threat reconciliation.
    expect(h.auditByRequest(retryReqId).some((event) => event.event_type === 'gateway.enforcement.applied')).toBe(false);
    expect(h.one<any>('SELECT enforcement_result FROM threats WHERE request_id = ?', firstReqId).enforcement_result).toBe('pending_approval');
    // The audit chain is still intact after the simulated failure.
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.body.verified).toBe(true);

    // Retrying the consumed approval is rejected (no uncontrolled duplicate side effect).
    const replay = await retryCreate(args, approvalId, 3);
    expect(replay.rpcError.data.code).toBe('APPROVAL_REPLAY');
    expect(notesOnDisk(dataDir)).toHaveLength(6);
    expect(h.count('tool_executions')).toBe(1);

    // A fresh approval after reconciliation works normally, with audit evidence restored.
    const second = await requestCreate(args, 4);
    expect(second.rpcError.code).toBe(-32010);
    await approve(second.rpcError.data.approvalId);
    const ok = await retryCreate(args, second.rpcError.data.approvalId, 5);
    expect(ok.rpcResult.structuredContent.created).toBe(true);
    expect(notesOnDisk(dataDir)).toHaveLength(7);
    expect(notesOnDisk(dataDir).filter((note) => note.title === 'Side effect before audit failure')).toHaveLength(2); // the unaudited side effect + the reconciled retry
    expect(h.auditByRequest(ok.headers.get('x-asg-request-id') as string).some((event) => event.event_type === 'gateway.enforcement.applied' && event.outcome === 'success')).toBe(true);
    const verifyAfter = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verifyAfter.body.verified).toBe(true);
  }, 15000);
});
