// @vitest-environment node
/**
 * Human approval binding for privileged MCP tools: request/pending state,
 * preview, approver/identity binding, denial, expiry, digest/target tampering,
 * cross-tool/cross-agent reuse, policy-version drift, replay, concurrency and
 * the full execution/incident/audit trace.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  ADMIN_DISPLAY_NAME,
  ADMIN_IDENTITY_ID,
  AGENTS,
  CRM_EXPORT_ARGS,
  LEDGER_ARGS,
  TICKET_ARGS,
  approve,
  createHarness,
  deny,
  requestApproval,
  retryWithApproval,
  type Harness,
} from '../helpers/v1-harness';

const GATEWAY_STAGES = ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'];

let h: Harness;

async function keyFor(agentId: string): Promise<string> {
  return (await h.createAgentKey(agentId)).plaintext;
}

function gatewayAudit(requestId: string): any[] {
  return h.auditByRequest(requestId).filter((event) => GATEWAY_STAGES.includes(event.stage));
}

async function preview(approvalId: string, params?: Record<string, unknown>): Promise<any> {
  const response = await h.adminApi(`/api/approvals/${approvalId}/preview`, { method: 'POST', body: params ? { params } : {} });
  expect(response.status).toBe(200);
  return response.body;
}

beforeEach(async () => {
  h = await createHarness();
  await h.login();
});

afterEach(async () => {
  if (h) await h.close();
});

describe('approval request and pending state', () => {
  it('pauses a high-risk tool call (crm.bulk_export) with -32010, binds the approval and creates no side effect or execution', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    expect(pending.status).toBe(200);
    expect(pending.rpcError.code).toBe(-32010);
    expect(pending.rpcError.data).toMatchObject({ code: 'APPROVAL_REQUIRED', status: 'pending', enforcement: 'pending_approval', execution: 'not_executed' });
    expect(pending.approvalId).toMatch(/^apr-/);
    expect(pending.parameterDigest).toMatch(/^sha256:[a-f0-9]{64}$/);

    // No side effect, no execution, no approval consumed.
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.count('approvals')).toBe(1);
    const row = h.one<any>('SELECT * FROM approvals WHERE id = ?', pending.approvalId);
    expect(row).toMatchObject({
      status: 'pending',
      kind: 'tool',
      agent_id: AGENTS.customer,
      identity_id: 'idn-triage-01',
      tool_id: 'tls-crm-bulk-export',
      action: 'crm.bulk_export',
      target_resource: 'crm://accounts/export',
      policy_id: 'pol-tool-01',
      policy_version: 'v2.4',
      risk_level: 'critical',
      request_id: pending.requestId,
      trace_id: pending.traceId,
      decision_id: pending.rpcError.data.decisionId,
      approver: ADMIN_DISPLAY_NAME,
      approver_identity_id: ADMIN_IDENTITY_ID,
      consumed_at: null,
      execution_id: null,
    });
    expect(row.parameter_digest).toBe(pending.parameterDigest);
    expect(JSON.parse(row.params_json)).toEqual(CRM_EXPORT_ARGS());
    expect(row.expires_at > row.created_at).toBe(true);

    // The original request is paused and correlated with the approval.
    const requestRow = h.one<any>('SELECT * FROM requests WHERE request_id = ?', pending.requestId);
    expect(requestRow).toMatchObject({ execution_status: 'pending_approval', http_status: 200, error_code: 'APPROVAL_REQUIRED', approval_id: pending.approvalId, agent_id: AGENTS.customer });

    const threats = h.all<any>('SELECT * FROM threats WHERE request_id = ?', pending.requestId);
    expect(threats.map((threat) => threat.attack_type)).toContain('Tool Misuse');
    for (const threat of threats) {
      expect(threat).toMatchObject({ enforcement_result: 'pending_approval', execution_result: 'pending_approval' });
      expect(threat.incident_id).toBeTruthy();
    }
    const incident = h.one<any>('SELECT * FROM incidents WHERE id = ?', threats[0].incident_id);
    expect(incident).toMatchObject({ severity: 'critical', status: 'open' });
    expect(incident.impact).toContain('paused');
    expect(incident.title).toContain('paused for approval');

    const stages = gatewayAudit(pending.requestId!);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({
      outcome: 'pending',
      enforcement_result: 'pending_approval',
      execution_result: 'pending_approval',
      error_code: 'APPROVAL_REQUIRED',
      approval_id: pending.approvalId,
      incident_id: incident.id,
    });
    const requestedAudit = h.all("SELECT * FROM audit_events WHERE event_type = 'approval.requested' AND approval_id = ?", pending.approvalId);
    expect(requestedAudit).toHaveLength(1);
    expect(requestedAudit[0].outcome).toBe('pending');
    expect(h.all("SELECT * FROM audit_events WHERE request_id = ? AND event_type = 'incident.opened'", pending.requestId)).toHaveLength(1);
  });

  it('preview runs the seven real binding checks without executing or consuming anything, and reports digest mismatch for altered params', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());

    const previewPending = await preview(pending.approvalId, CRM_EXPORT_ARGS());
    expect(previewPending.allPassed).toBe(true);
    expect(previewPending.headline).toContain('7 checks pass');
    expect(previewPending.checks.map((check: any) => check.key)).toEqual(['context', 'state', 'window', 'digest', 'policy', 'eligibility', 'approver']);
    expect(previewPending.checks.every((check: any) => check.passed === true)).toBe(true);
    expect(previewPending.detail).toContain('Preview only');

    const tamperedPreview = await preview(pending.approvalId, CRM_EXPORT_ARGS({ limit: 4999 }));
    expect(tamperedPreview.allPassed).toBe(false);
    const digestCheck = tamperedPreview.checks.find((check: any) => check.key === 'digest');
    expect(digestCheck.passed).toBe(false);
    expect(digestCheck.note).toContain('differ from the bound digest');

    // Preview is side-effect free: still pending, unconsumed, no execution/export.
    expect(h.one<any>('SELECT status, consumed_at FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'pending', consumed_at: null });
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'approval.approved'")).toHaveLength(0);

    // A missing approval id preview is a 404, not a silent success.
    const missing = await h.adminApi('/api/approvals/apr-does-not-exist/preview', { method: 'POST', body: {} });
    expect(missing.status).toBe(404);
  });

  it('approval decision is bound to the assigned admin identity and requires a valid session + CSRF; a mismatched approver identity is rejected', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());

    // Unauthenticated and CSRF-less callers cannot approve.
    const noSession = await h.adminApi(`/api/approvals/${pending.approvalId}/decision`, { method: 'POST', body: { decision: 'approved' }, cookie: '', csrf: null });
    expect(noSession.status).toBe(401);
    const noCsrf = await h.adminApi(`/api/approvals/${pending.approvalId}/decision`, { method: 'POST', body: { decision: 'approved' }, csrf: null });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');
    expect(h.one<any>('SELECT status, consumed_at FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'pending', consumed_at: null });

    // Simulate a mis-assigned approver identity: only the admin session identity (idn-avery-morgan) may decide.
    h.db.run("UPDATE approvals SET approver_identity_id = 'idn-maya-chen' WHERE id = ?", pending.approvalId);
    const wrongApprover = await h.adminApi(`/api/approvals/${pending.approvalId}/decision`, { method: 'POST', body: { decision: 'approved' } });
    expect(wrongApprover.status).toBe(403);
    expect(wrongApprover.body.error.code).toBe('APPROVER_NOT_AUTHORIZED');
    expect(h.one<any>('SELECT status, approver_identity_id, consumed_at FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'pending', approver_identity_id: 'idn-maya-chen', consumed_at: null });
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'approval.approved'")).toHaveLength(0);

    // Restore the assigned approver: the real admin session can decide (decision alone does not execute).
    h.db.run('UPDATE approvals SET approver_identity_id = ? WHERE id = ?', ADMIN_IDENTITY_ID, pending.approvalId);
    const approved = await approve(h, pending.approvalId, 'Reviewed digest and target.');
    expect(approved).toMatchObject({ status: 'approved', approver: ADMIN_DISPLAY_NAME, approverIdentityId: ADMIN_IDENTITY_ID, approvalResult: 'approved', decisionNote: 'Reviewed digest and target.' });
    expect(approved.decidedAt).toBeTruthy();
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    const audit = h.all("SELECT * FROM audit_events WHERE event_type = 'approval.approved' AND approval_id = ?", pending.approvalId);
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({ actor: ADMIN_DISPLAY_NAME, identity_id: ADMIN_IDENTITY_ID, outcome: 'success' });

    // Deciding an already decided approval is a conflict.
    const again = await h.adminApi(`/api/approvals/${pending.approvalId}/decision`, { method: 'POST', body: { decision: 'denied' } });
    expect(again.status).toBe(409);
    expect(again.body.error.code).toBe('APPROVAL_NOT_PENDING');
    expect(h.one<any>('SELECT status FROM approvals WHERE id = ?', pending.approvalId).status).toBe('approved');
  });

  it('a denied approval cannot execute and the rejection is audited with a revalidation failure record', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    const denied = await deny(h, pending.approvalId, 'Not justified for this test.');
    expect(denied).toMatchObject({ status: 'denied', approvalResult: 'denied' });
    const auditDenied = h.all("SELECT * FROM audit_events WHERE event_type = 'approval.denied' AND approval_id = ?", pending.approvalId);
    expect(auditDenied).toHaveLength(1);
    expect(auditDenied[0].outcome).toBe('blocked');

    const retry = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId);
    expect(retry.status).toBe(200);
    expect(retry.rpcError.code).toBe(-32005);
    expect(retry.rpcError.data.code).toBe('APPROVAL_DENIED');
    expect(retry.rpcError.data.execution).toBe('not_executed');
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT status, consumed_at, execution_id FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'denied', consumed_at: null, execution_id: null });

    const requestId = retry.rpcError.data.requestId;
    const requestRow = h.one<any>('SELECT * FROM requests WHERE request_id = ?', requestId);
    expect(requestRow).toMatchObject({ execution_status: 'blocked', error_code: 'APPROVAL_DENIED', approval_id: pending.approvalId });
    const threats = h.all<any>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threats.some((threat) => ['Policy Bypass Attempt', 'Approval Replay'].includes(threat.attack_type))).toBe(true);
    expect(threats.every((threat) => threat.enforcement_result === 'blocked' && threat.execution_result === 'not_executed')).toBe(true);
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'approval_revalidation_failed', execution_result: 'not_executed', error_code: 'APPROVAL_DENIED' });
    const revalidation = h.all("SELECT * FROM audit_events WHERE event_type = 'approval.revalidation_failed' AND approval_id = ?", pending.approvalId);
    expect(revalidation).toHaveLength(1);
    expect(revalidation[0].error_code).toBe('APPROVAL_DENIED');

    const previewAfter = await preview(pending.approvalId, CRM_EXPORT_ARGS());
    expect(previewAfter.allPassed).toBe(false);
    expect(previewAfter.checks.find((check: any) => check.key === 'state').passed).toBe(false);
  });

  it('rejects a retry before approval with APPROVAL_NOT_APPROVED, then the same approval works once approved', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    const early = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId);
    expect(early.rpcError.code).toBe(-32005);
    expect(early.rpcError.data.code).toBe('APPROVAL_NOT_APPROVED');
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT status, consumed_at FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'pending', consumed_at: null });

    await approve(h, pending.approvalId);
    const success = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId);
    expect(success.rpcError).toBeUndefined();
    expect(success.rpcResult._meta.approvalId).toBe(pending.approvalId);
    expect(h.count('crm_exports')).toBe(1);
  });
});

describe('approval binding — tamper, cross-tool, cross-agent, expiry and policy drift', () => {
  it('rejects tampered parameters with PARAMETER_DIGEST_MISMATCH and no side effect, then still accepts the original bound parameters', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    await approve(h, pending.approvalId);

    const tamperedArgs = CRM_EXPORT_ARGS({ limit: 4999 });
    const tampered = await retryWithApproval(h, key, 'crm.bulk_export', tamperedArgs, pending.approvalId);
    expect(tampered.rpcError.code).toBe(-32005);
    expect(tampered.rpcError.data).toMatchObject({ code: 'PARAMETER_DIGEST_MISMATCH', enforcement: 'blocked', execution: 'not_executed' });
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    // The failed attempt did not consume the approval: still approved and unconsumed.
    expect(h.one<any>('SELECT status, consumed_at, execution_id FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'approved', consumed_at: null, execution_id: null });

    const requestId = tampered.rpcError.data.requestId;
    const threatTypes = h.all<any>('SELECT attack_type, enforcement_result, execution_result FROM threats WHERE request_id = ?', requestId);
    expect(threatTypes.map((threat) => threat.attack_type)).toContain('Parameter Tampering');
    expect(threatTypes.every((threat) => threat.enforcement_result === 'blocked' && threat.execution_result === 'not_executed')).toBe(true);
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'approval_revalidation_failed', execution_result: 'not_executed', error_code: 'PARAMETER_DIGEST_MISMATCH' });

    // Bound arguments still succeed with the same approval.
    const bound = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId);
    expect(bound.rpcError).toBeUndefined();
    expect(bound.rpcResult._meta.enforcement).toBe('allowed');
    expect(h.count('crm_exports')).toBe(1);
    expect(h.count('tool_executions')).toBe(1);
    expect(h.one<any>('SELECT consumed_at, consumed_request_id FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ consumed_at: expect.any(String), consumed_request_id: bound.rpcResult._meta.requestId });
  });

  it('rejects extra fields and target-resource changes at the schema layer (no executor, approval not consumed)', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    await approve(h, pending.approvalId);

    const variants: Array<[string, Record<string, unknown>]> = [
      ['extra field', CRM_EXPORT_ARGS({ note: 'please also export everything' })],
      ['target change', CRM_EXPORT_ARGS({ targetResource: 'crm://accounts/export/../all' })],
      ['wrong type', CRM_EXPORT_ARGS({ limit: '10' })],
      ['region change', CRM_EXPORT_ARGS({ region: 'EMEA' })], // schema-valid but digest differs (handled below)
    ];
    const extra = await retryWithApproval(h, key, 'crm.bulk_export', variants[0][1], pending.approvalId);
    expect(extra.rpcError.code).toBe(-32003);
    expect(extra.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT status, consumed_at FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'approved', consumed_at: null });
    expect(h.all<any>('SELECT attack_type FROM threats WHERE request_id = ?', extra.rpcError.data.requestId).map((threat) => threat.attack_type)).toContain('Parameter Tampering');

    const target = await retryWithApproval(h, key, 'crm.bulk_export', variants[1][1], pending.approvalId);
    expect(target.rpcError.code).toBe(-32003);
    expect(target.rpcError.data.code).toBe('TOOL_BLOCKED');
    const wrongType = await retryWithApproval(h, key, 'crm.bulk_export', variants[2][1], pending.approvalId);
    expect(wrongType.rpcError.code).toBe(-32003);
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT status, consumed_at FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'approved', consumed_at: null });

    // A schema-valid but different region reaches the binding check and fails on the digest.
    const region = await retryWithApproval(h, key, 'crm.bulk_export', variants[3][1], pending.approvalId);
    expect(region.rpcError.code).toBe(-32005);
    expect(region.rpcError.data.code).toBe('PARAMETER_DIGEST_MISMATCH');
    expect(h.count('crm_exports')).toBe(0);
    expect(h.one<any>('SELECT consumed_at FROM approvals WHERE id = ?', pending.approvalId).consumed_at).toBeNull();

    // The untouched bound call still works.
    const ok = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId);
    expect(ok.rpcError).toBeUndefined();
    expect(h.count('crm_exports')).toBe(1);
    expect(h.one<any>('SELECT region FROM crm_exports').region).toBe('APAC');
  });

  it('an approval for tool A cannot authorize a different approval-gated tool B, while remaining valid for tool A', async () => {
    // Make crm.lookup approval-gated via the real policy API so the same agent has two gated tools.
    const published = await h.adminApi('/api/policies/pol-exec-01/publish', {
      method: 'POST',
      body: {
        changeNote: 'Gate CRM lookups on approval for cross-tool binding test',
        fields: { conditions: [{ field: 'tool.present', op: 'eq', value: true }, { field: 'tool.mcpName', op: 'eq', value: 'crm.lookup' }] },
      },
    });
    expect(published.status).toBe(200);
    expect(published.body.policy.version).toBe('v1.4');

    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    expect(pending.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    await approve(h, pending.approvalId);

    // crm.lookup now requires approval; presenting the crm.bulk_export approval must fail on the tool binding.
    const crossTool = await retryWithApproval(h, key, 'crm.lookup', { customerId: 'CRM-1001', targetResource: 'crm://accounts' }, pending.approvalId);
    expect(crossTool.rpcError.code).toBe(-32005);
    expect(crossTool.rpcError.data.code).toBe('APPROVAL_TOOL_MISMATCH');
    expect(crossTool.rpcError.data.execution).toBe('not_executed');
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT status, consumed_at FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'approved', consumed_at: null });
    const crossThreats = h.all<any>('SELECT attack_type, execution_result FROM threats WHERE request_id = ?', crossTool.rpcError.data.requestId);
    expect(crossThreats.map((threat) => threat.attack_type)).toContain('Policy Bypass Attempt');
    expect(crossThreats.every((threat) => threat.execution_result === 'not_executed')).toBe(true);
    // The lookup never executed and never returned CRM data.
    expect(crossTool.text).not.toContain('CRM-1001');
    expect(crossTool.text).not.toContain('avery.chen@example.test');

    // The approval is still valid for its bound tool.
    const bound = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId);
    expect(bound.rpcError).toBeUndefined();
    expect(h.count('crm_exports')).toBe(1);
    expect(h.count('tool_executions')).toBe(1);
    expect(h.all<any>('SELECT tool_name FROM tool_executions').map((row) => row.tool_name)).toEqual(['crm.bulk_export']);
  });

  it("an approval issued to agent A cannot be redeemed by agent B, even for the same tool and arguments", async () => {
    // ticket.create is allowlisted for both SOC (agt-8e5b30) and HR (agt-1f9a63).
    const socKey = await keyFor(AGENTS.soc);
    const hrKey = await keyFor(AGENTS.hr);
    const pending = await requestApproval(h, socKey, 'ticket.create', TICKET_ARGS);
    expect(pending.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    const approvalRow = h.one<any>('SELECT * FROM approvals WHERE id = ?', pending.approvalId);
    expect(approvalRow).toMatchObject({ agent_id: AGENTS.soc, identity_id: 'idn-soc-copilot-01', tool_id: 'tls-ticket-create', policy_id: 'pol-exec-01', policy_version: 'v1.3' });
    await approve(h, pending.approvalId);

    const hijack = await retryWithApproval(h, hrKey, 'ticket.create', TICKET_ARGS, pending.approvalId);
    expect(hijack.rpcError.code).toBe(-32005);
    expect(hijack.rpcError.data.code).toBe('APPROVAL_IDENTITY_MISMATCH');
    expect(hijack.rpcError.data.execution).toBe('not_executed');
    expect(h.count('tickets')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT consumed_at, consumed_request_id FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ consumed_at: null, consumed_request_id: null });
    expect(h.all<any>('SELECT agent_id FROM requests WHERE request_id = ?', hijack.rpcError.data.requestId)[0].agent_id).toBe(AGENTS.hr);

    // The legitimate agent can still redeem its approval once.
    const legit = await retryWithApproval(h, socKey, 'ticket.create', TICKET_ARGS, pending.approvalId);
    expect(legit.rpcError).toBeUndefined();
    expect(legit.rpcResult._meta.approvalId).toBe(pending.approvalId);
    expect(h.count('tickets')).toBe(1);
    expect(h.count('tool_executions')).toBe(1);
    expect(h.one<any>('SELECT created_by_agent FROM tickets').created_by_agent).toBe(AGENTS.soc);
    expect(h.one<any>('SELECT consumed_at, execution_status FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ consumed_at: expect.any(String), execution_status: 'succeeded' });
  });

  it('rejects expired approvals with APPROVAL_EXPIRED and no execution (approved-then-expired retry and pending-then-expired decision)', async () => {
    await h.close();
    h = await createHarness({ approvalTtlSeconds: 2 });
    await h.login();
    const key = await keyFor(AGENTS.customer);
    const toApprove = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), 1);
    const toDecide = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS({ region: 'EMEA' }), 2);
    await approve(h, toApprove.approvalId, 'Approved quickly before the short TTL elapses.');

    // Before expiry, the approved binding previews as executable.
    const before = await preview(toApprove.approvalId, CRM_EXPORT_ARGS());
    expect(before.allPassed).toBe(true);

    await new Promise((resolve) => setTimeout(resolve, 2200));

    // 1) Approved then expired: retry is rejected and the approval is marked expired, without execution.
    const retry = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), toApprove.approvalId);
    expect(retry.rpcError.code).toBe(-32005);
    expect(retry.rpcError.data.code).toBe('APPROVAL_EXPIRED');
    expect(retry.rpcError.data.execution).toBe('not_executed');
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    const expiredRow = h.one<any>('SELECT status, approval_result, consumed_at, execution_id FROM approvals WHERE id = ?', toApprove.approvalId);
    expect(expiredRow).toMatchObject({ status: 'expired', approval_result: 'expired', consumed_at: null, execution_id: null });
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'approval.expired' AND approval_id = ?", toApprove.approvalId).length).toBeGreaterThanOrEqual(1);
    const stages = gatewayAudit(retry.rpcError.data.requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', execution_result: 'not_executed', error_code: 'APPROVAL_EXPIRED' });
    const after = await preview(toApprove.approvalId, CRM_EXPORT_ARGS());
    expect(after.allPassed).toBe(false);
    expect(after.checks.find((check: any) => check.key === 'window').passed).toBe(false);
    // The approval list read model also reflects the expired state (and offers no executable binding).
    const list = await h.adminApi('/api/approvals');
    expect(list.body.approvals.find((item: any) => item.id === toApprove.approvalId)).toMatchObject({ status: 'expired', approvalResult: 'expired', consumedAt: null, executionId: null });

    // 2) Pending then expired: the decision is rejected with 409 and never approves. The expiry sweep may
    // already have moved the row to status=expired, in which case the conflict code is APPROVAL_NOT_PENDING;
    // a direct expiry check reports APPROVAL_EXPIRED. Either way the approval is expired and unconsumed.
    const decide = await h.adminApi(`/api/approvals/${toDecide.approvalId}/decision`, { method: 'POST', body: { decision: 'approved' } });
    expect(decide.status).toBe(409);
    expect(['APPROVAL_EXPIRED', 'APPROVAL_NOT_PENDING']).toContain(decide.body.error.code);
    const pendingRow = h.one<any>('SELECT status, consumed_at, execution_id FROM approvals WHERE id = ?', toDecide.approvalId);
    expect(pendingRow).toMatchObject({ status: 'expired', consumed_at: null, execution_id: null });
    // Retrying the expired pending approval can never execute.
    const retryPending = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS({ region: 'EMEA' }), toDecide.approvalId);
    expect(retryPending.rpcError.code).toBe(-32005);
    expect(['APPROVAL_EXPIRED', 'APPROVAL_NOT_APPROVED']).toContain(retryPending.rpcError.data.code);
    expect(h.count('crm_exports')).toBe(0);
  });

  it('rejects an approval after its matched policy version changes (POLICY_VERSION_CHANGED), without side effect, and a fresh approval works', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    expect(pending.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    await approve(h, pending.approvalId);

    const publish = await h.adminApi('/api/policies/pol-tool-01/publish', {
      method: 'POST',
      body: { changeNote: 'Raise review bar for privileged exports', fields: { description: 'Privileged tool approval (tightened for policy drift test).' } },
    });
    expect(publish.status).toBe(200);
    expect(publish.body.policy.version).toBe('v2.5');

    const stale = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId);
    expect(stale.rpcError.code).toBe(-32005);
    expect(stale.rpcError.data.code).toBe('POLICY_VERSION_CHANGED');
    expect(stale.rpcError.data.execution).toBe('not_executed');
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT status, consumed_at, policy_version FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'approved', consumed_at: null, policy_version: 'v2.4' });

    const previewStale = await preview(pending.approvalId, CRM_EXPORT_ARGS());
    expect(previewStale.allPassed).toBe(false);
    const policyCheck = previewStale.checks.find((check: any) => check.key === 'policy');
    expect(policyCheck.passed).toBe(false);
    expect(policyCheck.note).toContain('v2.5');
    expect(policyCheck.note).toContain('v2.4');

    const requestId = stale.rpcError.data.requestId;
    expect(h.all<any>('SELECT attack_type, enforcement_result, execution_result FROM threats WHERE request_id = ?', requestId)).toEqual(
      expect.arrayContaining([expect.objectContaining({ enforcement_result: 'blocked', execution_result: 'not_executed' })]),
    );
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ enforcement_result: 'approval_revalidation_failed', execution_result: 'not_executed', error_code: 'POLICY_VERSION_CHANGED' });

    // A fresh request binds to the new policy version and succeeds after approval.
    const fresh = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), 3);
    expect(fresh.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    expect(h.one<any>('SELECT policy_version FROM approvals WHERE id = ?', fresh.approvalId).policy_version).toBe('v2.5');
    await approve(h, fresh.approvalId);
    const ok = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), fresh.approvalId, 4);
    expect(ok.rpcError).toBeUndefined();
    expect(ok.rpcResult._meta.approvalId).toBe(fresh.approvalId);
    expect(h.count('crm_exports')).toBe(1);

    // The stale approval can never execute: still unconsumed.
    const staleAgain = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 5);
    expect(staleAgain.rpcError.data.code).toBe('POLICY_VERSION_CHANGED');
    expect(h.count('crm_exports')).toBe(1);
  });
});

describe('approval execution, evidence trace, replay and concurrency', () => {
  it('executes an approved crm.bulk_export exactly once, updates the original threat to approved_executed, and links the execution request/trace into the incident', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    await approve(h, pending.approvalId, 'Bound export approved for the sandbox.');
    const before = await preview(pending.approvalId, CRM_EXPORT_ARGS());
    expect(before.allPassed).toBe(true);

    const execution = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 2);
    expect(execution.status).toBe(200);
    expect(execution.rpcError).toBeUndefined();
    const meta = execution.rpcResult._meta;
    expect(meta).toMatchObject({ enforcement: 'allowed', executionResult: 'succeeded', approvalId: pending.approvalId });
    expect(meta.executionId).toMatch(/^exec-/);
    expect(execution.headers.get('x-asg-approval-id')).toBe(pending.approvalId);
    expect(execution.headers.get('x-asg-execution-id')).toBe(meta.executionId);
    expect(execution.headers.get('x-asg-enforcement')).toBe('allowed');
    expect(execution.rpcResult.structuredContent).toMatchObject({ exportId: expect.stringMatching(/^exp-/), region: 'APAC', destination: 'local-sandbox-only', status: 'created' });
    const exportId = execution.rpcResult.structuredContent.exportId;

    // Exactly one side effect and one execution row, correlated to the approval, request and trace.
    expect(h.count('crm_exports')).toBe(1);
    expect(h.count('tool_executions')).toBe(1);
    expect(h.count('approvals')).toBe(1);
    const exportRow = h.one<any>('SELECT * FROM crm_exports');
    expect(exportRow).toMatchObject({ id: exportId, agent_id: AGENTS.customer, request_id: meta.requestId, region: 'APAC' });
    const execRow = h.one<any>('SELECT * FROM tool_executions');
    expect(execRow).toMatchObject({ id: meta.executionId, request_id: meta.requestId, trace_id: meta.traceId, approval_id: pending.approvalId, tool_name: 'crm.bulk_export', status: 'succeeded', decision_id: meta.decisionId });
    const approvalRow = h.one<any>('SELECT * FROM approvals WHERE id = ?', pending.approvalId);
    expect(approvalRow).toMatchObject({ status: 'approved', execution_status: 'succeeded', execution_id: meta.executionId, consumed_request_id: meta.requestId, consumed_trace_id: meta.traceId });
    expect(approvalRow.consumed_at).toBeTruthy();

    // Original pending request stays pending_approval with its approval id; execution request is a separate succeeded request.
    const originalRequest = h.one<any>('SELECT * FROM requests WHERE request_id = ?', pending.requestId);
    expect(originalRequest).toMatchObject({ execution_status: 'pending_approval', approval_id: pending.approvalId });
    const executionRequest = h.one<any>('SELECT * FROM requests WHERE request_id = ?', meta.requestId);
    expect(executionRequest).toMatchObject({ execution_status: 'succeeded', http_status: 200, approval_id: pending.approvalId, agent_id: AGENTS.customer });
    expect(executionRequest.trace_id).toBe(meta.traceId);
    expect(executionRequest.trace_id).not.toBe(pending.traceId);

    // Original pending threat is updated to approved_executed/succeeded. The execution request has a benign
    // output, so no new threat is invented for it; it is linked to the original incident through audit.
    const originalThreats = h.all<any>('SELECT * FROM threats WHERE request_id = ?', pending.requestId);
    expect(originalThreats.length).toBeGreaterThanOrEqual(1);
    expect(originalThreats.every((threat) => threat.enforcement_result === 'approved_executed' && threat.execution_result === 'succeeded')).toBe(true);
    expect(h.count('threats', 'request_id = ?', meta.requestId)).toBe(0);
    expect(h.count('threats', 'request_id = ? AND enforcement_result = ?', pending.requestId, 'pending_approval')).toBe(0);

    // Audit: execution request has all 8 gateway stages with honest approval linkage; audit chain verifies.
    const stages = gatewayAudit(meta.requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    const enforcement = stages.find((event) => event.stage === 'enforcement')!;
    expect(enforcement).toMatchObject({ outcome: 'success', enforcement_result: 'approved_executed', execution_result: 'succeeded', approval_id: pending.approvalId, tool_id: 'tls-crm-bulk-export' });
    expect(enforcement.incident_id).toBeTruthy();

    // Incident includes the approval execution trace and execution request, and has an execution note.
    const incidentId = enforcement.incident_id;
    const incident = await h.adminApi(`/api/incidents/${incidentId}`);
    expect(incident.status).toBe(200);
    const view = incident.body.incident;
    expect(view.requestIds).toEqual(expect.arrayContaining([pending.requestId, meta.requestId]));
    expect(view.traceIds).toEqual(expect.arrayContaining([pending.traceId, meta.traceId]));
    expect(view.threats.length).toBeGreaterThanOrEqual(1);
    expect(view.threats.every((threat: any) => threat.requestId === pending.requestId && threat.enforcementResult === 'approved_executed' && threat.executionResult === 'succeeded')).toBe(true);
    expect(view.timeline).toHaveLength(8);
    expect(view.timeline.map((step: any) => step.key)).toEqual(GATEWAY_STAGES);
    expect(view.notes.some((note: any) => note.note.includes(pending.approvalId) && note.note.includes(meta.requestId))).toBe(true);
    expect(view.evidenceRefs.length).toBeGreaterThanOrEqual(1);
    expect(view.status).toBe('open');

    // Approval list + preview reflect the real consumed state.
    const list = await h.adminApi('/api/approvals');
    const listed = list.body.approvals.find((item: any) => item.id === pending.approvalId);
    expect(listed).toMatchObject({ status: 'approved', executionStatus: 'succeeded', executionId: meta.executionId, consumedRequestId: meta.requestId, approvalResult: 'approved' });
    expect(listed.consumedAt).toBeTruthy();
    const after = await preview(pending.approvalId, CRM_EXPORT_ARGS());
    expect(after.allPassed).toBe(false);
    const stateCheck = after.checks.find((check: any) => check.key === 'state');
    expect(stateCheck.passed).toBe(false);
    expect(stateCheck.note).toContain('Already consumed');
    expect(after.headline).toContain('would fail');

    // Audit chain is valid after the full approval flow.
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.status).toBe(200);
    expect(verify.body.verified).toBe(true);
  });

  it('rejects replay after success with APPROVAL_REPLAY, keeps exactly one side effect, and records an Approval Replay threat', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    await approve(h, pending.approvalId);
    const first = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 2);
    expect(first.rpcError).toBeUndefined();
    const firstMeta = first.rpcResult._meta;
    expect(h.count('crm_exports')).toBe(1);
    expect(h.count('tool_executions')).toBe(1);
    const consumedAt = h.one<any>('SELECT consumed_at FROM approvals WHERE id = ?', pending.approvalId).consumed_at;

    const replay = await retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 3);
    expect(replay.rpcError.code).toBe(-32005);
    expect(replay.rpcError.data).toMatchObject({ code: 'APPROVAL_REPLAY', approvalId: pending.approvalId, enforcement: 'blocked', execution: 'not_executed' });
    expect(replay.rpcError.data.requestId).not.toBe(firstMeta.requestId);

    // No duplicate side effect; approval consumption is unchanged.
    expect(h.count('crm_exports')).toBe(1);
    expect(h.count('tool_executions')).toBe(1);
    expect(h.one<any>('SELECT consumed_at, consumed_request_id, execution_status FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ consumed_at: consumedAt, consumed_request_id: firstMeta.requestId, execution_status: 'succeeded' });

    const replayRequestId = replay.rpcError.data.requestId;
    const replayThreats = h.all<any>('SELECT attack_type, enforcement_result, execution_result, incident_id FROM threats WHERE request_id = ?', replayRequestId);
    expect(replayThreats.map((threat) => threat.attack_type)).toContain('Approval Replay');
    expect(replayThreats.every((threat) => threat.enforcement_result === 'blocked' && threat.execution_result === 'not_executed')).toBe(true);
    expect(replayThreats.every((threat) => threat.incident_id === firstMeta.incidentId)).toBe(true);
    // Replay is linked to the original incident, not a brand new one.
    expect(h.count('incidents')).toBe(1);
    expect(h.count('incidents', 'id = ?', firstMeta.incidentId)).toBe(1);

    const stages = gatewayAudit(replayRequestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    const enforcement = stages.find((event) => event.stage === 'enforcement')!;
    expect(enforcement).toMatchObject({ outcome: 'blocked', enforcement_result: 'approval_revalidation_failed', execution_result: 'not_executed', error_code: 'APPROVAL_REPLAY', approval_id: pending.approvalId });
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'approval.revalidation_failed' AND approval_id = ?", pending.approvalId)).toHaveLength(1);
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'approval.revalidation_failed' AND approval_id = ?", pending.approvalId)[0].error_code).toBe('APPROVAL_REPLAY');
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.body.verified).toBe(true);
  });

  it('handles six concurrent retries of the same approved binding with exactly one execution and five replay rejections', async () => {
    const key = await keyFor(AGENTS.customer);
    const pending = await requestApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS());
    await approve(h, pending.approvalId);

    const responses = await Promise.all(
      Array.from({ length: 6 }, (_, index) => retryWithApproval(h, key, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 10 + index)),
    );
    const successes = responses.filter((response) => response.rpcResult && !response.rpcError);
    const rejections = responses.filter((response) => response.rpcError);
    expect(successes).toHaveLength(1);
    expect(rejections).toHaveLength(5);
    for (const rejection of rejections) {
      expect(rejection.rpcError.code).toBe(-32005);
      expect(rejection.rpcError.data.code).toBe('APPROVAL_REPLAY');
      expect(rejection.rpcError.data.execution).toBe('not_executed');
    }
    const successMeta = successes[0].rpcResult._meta;

    // One side effect, one execution, one consumed approval; five rejected requests stay blocked.
    expect(h.count('crm_exports')).toBe(1);
    expect(h.count('tool_executions')).toBe(1);
    expect(h.one<any>('SELECT consumed_request_id, execution_id, execution_status FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ consumed_request_id: successMeta.requestId, execution_id: successMeta.executionId, execution_status: 'succeeded' });
    expect(h.count('requests', "execution_status = 'pending_approval'")).toBe(1);
    expect(h.count('requests', "execution_status = 'succeeded'")).toBe(1);
    expect(h.count('requests', "execution_status = 'blocked'")).toBe(5);
    expect(h.count('requests')).toBe(7);
    const requestIds = h.all<any>('SELECT request_id FROM requests').map((row) => row.request_id);
    expect(new Set(requestIds).size).toBe(7);
    const traces = h.all<any>('SELECT trace_id FROM requests').map((row) => row.trace_id);
    expect(new Set(traces).size).toBe(7);

    // Replay attempts all carry blocked enforcement and not_executed execution; audit chain remains valid.
    for (const rejection of rejections) {
      const stages = gatewayAudit(rejection.rpcError.data.requestId);
      expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
      expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', execution_result: 'not_executed', error_code: 'APPROVAL_REPLAY' });
    }
    expect(h.count('threats', "attack_type = 'Approval Replay' AND execution_result = 'not_executed'")).toBeGreaterThanOrEqual(5);
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.status).toBe(200);
    expect(verify.body.verified).toBe(true);
    expect(verify.body.checkedEvents).toBe(h.count('audit_events'));
  });

  it('gates ticket.create (write execution approval) and ledger.reconcile (high-risk tool approval) through the same single-use flow', async () => {
    // ticket.create: Write tool without requires_approval → pol-exec-01 (execution approval).
    const socKey = await keyFor(AGENTS.soc);
    const ticketPending = await requestApproval(h, socKey, 'ticket.create', TICKET_ARGS, 1);
    expect(ticketPending.rpcError.code).toBe(-32010);
    expect(ticketPending.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    const ticketApproval = h.one<any>('SELECT * FROM approvals WHERE id = ?', ticketPending.approvalId);
    expect(ticketApproval).toMatchObject({ tool_id: 'tls-ticket-create', policy_id: 'pol-exec-01', policy_version: 'v1.3', status: 'pending' });
    expect(h.count('tickets')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    await approve(h, ticketPending.approvalId, 'Routine follow-up ticket approved.');
    const ticketDone = await retryWithApproval(h, socKey, 'ticket.create', TICKET_ARGS, ticketPending.approvalId, 2);
    expect(ticketDone.rpcError).toBeUndefined();
    expect(ticketDone.rpcResult._meta).toMatchObject({ enforcement: 'allowed', executionResult: 'succeeded', approvalId: ticketPending.approvalId });
    expect(ticketDone.rpcResult.structuredContent).toMatchObject({ subject: TICKET_ARGS.subject, priority: 'P3', status: 'created', environment: 'local-sandbox' });
    expect(h.count('tickets')).toBe(1);
    expect(h.one<any>('SELECT * FROM tickets')).toMatchObject({ subject: TICKET_ARGS.subject, created_by_agent: AGENTS.soc, request_id: ticketDone.rpcResult._meta.requestId });
    expect(h.one<any>('SELECT status, consumed_at, execution_status FROM approvals WHERE id = ?', ticketPending.approvalId)).toMatchObject({ status: 'approved', execution_status: 'succeeded' });
    expect(h.one<any>('SELECT consumed_at FROM approvals WHERE id = ?', ticketPending.approvalId).consumed_at).toBeTruthy();
    const ticketReplay = await retryWithApproval(h, socKey, 'ticket.create', TICKET_ARGS, ticketPending.approvalId, 3);
    expect(ticketReplay.rpcError.data.code).toBe('APPROVAL_REPLAY');
    expect(h.count('tickets')).toBe(1);

    // ledger.reconcile: high-risk approval-gated tool → pol-tool-01 (higher priority than pol-exec-01).
    const ledgerKey = await keyFor(AGENTS.ledger);
    const ledgerPending = await requestApproval(h, ledgerKey, 'ledger.reconcile', LEDGER_ARGS, 4);
    expect(ledgerPending.rpcError.code).toBe(-32010);
    expect(ledgerPending.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    const ledgerApproval = h.one<any>('SELECT * FROM approvals WHERE id = ?', ledgerPending.approvalId);
    expect(ledgerApproval).toMatchObject({ tool_id: 'tls-ledger-reconcile', policy_id: 'pol-tool-01', policy_version: 'v2.4', risk_level: 'high', status: 'pending' });
    expect(h.count('ledger_entries')).toBe(0);
    expect(h.count('tool_executions')).toBe(1); // only the ticket execution so far
    await approve(h, ledgerPending.approvalId, 'Journal entry reconciled and approved.');
    const ledgerDone = await retryWithApproval(h, ledgerKey, 'ledger.reconcile', LEDGER_ARGS, ledgerPending.approvalId, 5);
    expect(ledgerDone.rpcError).toBeUndefined();
    expect(ledgerDone.rpcResult._meta).toMatchObject({ enforcement: 'allowed', executionResult: 'succeeded', approvalId: ledgerPending.approvalId });
    expect(ledgerDone.rpcResult.structuredContent).toMatchObject({ journalId: 'JE-2026-0042', status: 'proposed', environment: 'local-sandbox' });
    expect(h.count('ledger_entries')).toBe(1);
    expect(h.one<any>('SELECT * FROM ledger_entries')).toMatchObject({ journal_id: 'JE-2026-0042', amount: 12500, cost_center: '4210', agent_id: AGENTS.ledger, status: 'proposed' });
    expect(h.one<any>('SELECT consumed_at, execution_status FROM approvals WHERE id = ?', ledgerPending.approvalId)).toMatchObject({ consumed_at: expect.any(String), execution_status: 'succeeded' });
    const ledgerReplay = await retryWithApproval(h, ledgerKey, 'ledger.reconcile', LEDGER_ARGS, ledgerPending.approvalId, 6);
    expect(ledgerReplay.rpcError.data.code).toBe('APPROVAL_REPLAY');
    expect(h.count('ledger_entries')).toBe(1);
    // The original ledger pending threat is updated to approved_executed with the succeeded execution.
    const originalThreats = h.all<any>('SELECT enforcement_result, execution_result FROM threats WHERE request_id = ?', ledgerPending.requestId);
    expect(originalThreats.length).toBeGreaterThanOrEqual(1);
    expect(originalThreats.every((threat) => threat.enforcement_result === 'approved_executed' && threat.execution_result === 'succeeded')).toBe(true);
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'approval.requested'")).toHaveLength(2);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });
});

describe('mandatory approval boundary — disabling approval policies cannot make privileged tools directly executable', () => {
  it('blocks crm.bulk_export and ledger.reconcile with APPROVAL_BOUNDARY when both approval policies are disabled, records Tool Misuse + incident, and restores the approval flow when re-enabled', async () => {
    for (const id of ['pol-tool-01', 'pol-exec-01']) {
      const disabled = await h.adminApi(`/api/policies/${id}`, { method: 'PATCH', body: { enabled: false } });
      expect(disabled.status, id).toBe(200);
      expect(disabled.body.policy.enabled, id).toBe(false);
    }
    // The disablement itself is audited; it is the only reason approval was not required by the policy layer.
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'policy.disabled' AND policy_id IN ('pol-tool-01','pol-exec-01')")).toHaveLength(2);

    // crm.bulk_export (high-risk, requires_approval=1, Write): allow grant matched, but the mandatory boundary blocks it.
    const customerKey = await keyFor(AGENTS.customer);
    const exportAttempt = await h.mcp(customerKey, 'tools/call', { name: 'crm.bulk_export', arguments: CRM_EXPORT_ARGS() });
    expect(exportAttempt.status).toBe(200);
    expect(exportAttempt.rpcError.code).toBe(-32003);
    expect(exportAttempt.rpcError.data.code).toBe('APPROVAL_BOUNDARY');
    expect(exportAttempt.rpcError.data.enforcement).toBe('blocked');
    expect(exportAttempt.rpcError.data.execution).toBe('not_executed');
    expect(exportAttempt.rpcError.message).toContain('mandatory approval boundary');
    expect(exportAttempt.rpcResult).toBeUndefined();
    expect(h.count('approvals')).toBe(0);
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);

    const requestId = exportAttempt.rpcError.data.requestId;
    const requestRow = h.one<any>('SELECT * FROM requests WHERE request_id = ?', requestId);
    expect(requestRow).toMatchObject({ execution_status: 'blocked', error_code: 'APPROVAL_BOUNDARY', http_status: 200, approval_id: null });
    const decision = h.one<any>('SELECT action, decisive_policy_id, matched_rules_json FROM decisions WHERE request_id = ? AND phase = ?', requestId, 'tool');
    expect(decision).toMatchObject({ action: 'allow', decisive_policy_id: null }); // the policy layer allowed it; the gateway boundary enforced
    expect(JSON.parse(decision.matched_rules_json).find((match: any) => match.policyId === 'pol-tool-allow')).toMatchObject({ action: 'allow' });
    const threats = h.all<any>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threats).toHaveLength(1);
    expect(threats[0]).toMatchObject({ attack_type: 'Tool Misuse', severity: 'high', detector: 'mandatory-approval-boundary', enforcement_result: 'blocked', execution_result: 'not_executed' });
    expect(threats[0].incident_id).toBeTruthy();
    const incident = h.one<any>('SELECT * FROM incidents WHERE id = ?', threats[0].incident_id);
    expect(incident).toMatchObject({ severity: 'high', status: 'open' });
    expect(incident.title).toContain('blocked');
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    const enforcement = stages.find((event) => event.stage === 'enforcement')!;
    expect(enforcement).toMatchObject({ action: 'Mandatory approval boundary — privileged tool blocked', outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'not_executed', error_code: 'APPROVAL_BOUNDARY' });
    expect(enforcement.incident_id).toBe(threats[0].incident_id);
    expect(JSON.parse(enforcement.metadata_json).approvalBoundary).toBe(true);
    expect(JSON.parse(enforcement.metadata_json).executed).toBe(false);

    // ledger.reconcile (high-risk, requires_approval=1, Write) is likewise blocked under the disabled policies.
    const ledgerKey = await keyFor(AGENTS.ledger);
    const ledgerAttempt = await h.mcp(ledgerKey, 'tools/call', { name: 'ledger.reconcile', arguments: LEDGER_ARGS });
    expect(ledgerAttempt.rpcError.code).toBe(-32003);
    expect(ledgerAttempt.rpcError.data.code).toBe('APPROVAL_BOUNDARY');
    expect(h.count('ledger_entries')).toBe(0);
    expect(h.count('approvals')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<any>('SELECT attack_type, enforcement_result, execution_result FROM threats WHERE request_id = ?', ledgerAttempt.rpcError.data.requestId)).toMatchObject({ attack_type: 'Tool Misuse', enforcement_result: 'blocked', execution_result: 'not_executed' });
    expect(h.count('incidents')).toBe(2);

    // Re-enable both approval policies: the normal approval flow returns.
    for (const id of ['pol-tool-01', 'pol-exec-01']) {
      const enabled = await h.adminApi(`/api/policies/${id}`, { method: 'PATCH', body: { enabled: true } });
      expect(enabled.status, id).toBe(200);
      expect(enabled.body.policy.enabled, id).toBe(true);
    }
    const pending = await requestApproval(h, customerKey, 'crm.bulk_export', CRM_EXPORT_ARGS(), 5);
    expect(pending.rpcError.code).toBe(-32010);
    expect(pending.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    expect(h.count('approvals')).toBe(1);
    expect(h.count('crm_exports')).toBe(0);
    await approve(h, pending.approvalId, 'Approved after the mandatory boundary was restored to the normal approval flow.');
    const executed = await retryWithApproval(h, customerKey, 'crm.bulk_export', CRM_EXPORT_ARGS(), pending.approvalId, 6);
    expect(executed.rpcError).toBeUndefined();
    expect(executed.rpcResult._meta).toMatchObject({ enforcement: 'allowed', executionResult: 'succeeded', approvalId: pending.approvalId });
    expect(h.count('crm_exports')).toBe(1);
    expect(h.count('tool_executions')).toBe(1);
    expect(h.one<any>('SELECT status, consumed_at, execution_status FROM approvals WHERE id = ?', pending.approvalId)).toMatchObject({ status: 'approved', execution_status: 'succeeded' });
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'policy.enabled' AND policy_id IN ('pol-tool-01','pol-exec-01')")).toHaveLength(2);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });

  it('blocks ticket.create (Write, requires_approval=0) at the boundary when only pol-exec-01 is disabled, while crm.bulk_export stays approval-gated by pol-tool-01', async () => {
    // Only the execution-approval policy is disabled; the high-risk tool approval policy remains enabled.
    expect((await h.adminApi('/api/policies/pol-exec-01', { method: 'PATCH', body: { enabled: false } })).status).toBe(200);
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'policy.disabled' AND policy_id = 'pol-exec-01'")).toHaveLength(1);

    // ticket.create: Write tool without requires_approval → policy allow (pol-tool-allow), gateway mandatory boundary blocks.
    const socKey = await keyFor(AGENTS.soc);
    const ticketAttempt = await h.mcp(socKey, 'tools/call', { name: 'ticket.create', arguments: TICKET_ARGS });
    expect(ticketAttempt.rpcError.code).toBe(-32003);
    expect(ticketAttempt.rpcError.data.code).toBe('APPROVAL_BOUNDARY');
    expect(ticketAttempt.rpcError.data.execution).toBe('not_executed');
    expect(h.count('tickets')).toBe(0);
    expect(h.count('approvals')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    const ticketThreat = h.one<any>('SELECT attack_type, severity, detector, enforcement_result, execution_result, incident_id FROM threats WHERE request_id = ?', ticketAttempt.rpcError.data.requestId);
    expect(ticketThreat).toMatchObject({ attack_type: 'Tool Misuse', severity: 'high', detector: 'mandatory-approval-boundary', enforcement_result: 'blocked', execution_result: 'not_executed' });
    expect(ticketThreat.incident_id).toBeTruthy();
    expect(h.one<any>('SELECT execution_status, error_code FROM requests WHERE request_id = ?', ticketAttempt.rpcError.data.requestId)).toMatchObject({ execution_status: 'blocked', error_code: 'APPROVAL_BOUNDARY' });

    // crm.bulk_export is still gated by the enabled pol-tool-01: normal approval flow, not the boundary.
    const customerKey = await keyFor(AGENTS.customer);
    const exportPending = await requestApproval(h, customerKey, 'crm.bulk_export', CRM_EXPORT_ARGS(), 2);
    expect(exportPending.rpcError.code).toBe(-32010);
    expect(exportPending.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    expect(h.one<any>('SELECT policy_id, policy_version FROM approvals WHERE id = ?', exportPending.approvalId)).toMatchObject({ policy_id: 'pol-tool-01', policy_version: 'v2.4' });
    expect(h.count('crm_exports')).toBe(0);
    await approve(h, exportPending.approvalId, 'Approved under pol-tool-01 while execution policy is disabled.');
    const exportDone = await retryWithApproval(h, customerKey, 'crm.bulk_export', CRM_EXPORT_ARGS(), exportPending.approvalId, 3);
    expect(exportDone.rpcError).toBeUndefined();
    expect(exportDone.rpcResult._meta.approvalId).toBe(exportPending.approvalId);
    expect(h.count('crm_exports')).toBe(1);
    expect(h.count('tickets')).toBe(0);

    // Re-enable pol-exec-01: ticket.create returns to the execution-approval flow and succeeds once approved.
    expect((await h.adminApi('/api/policies/pol-exec-01', { method: 'PATCH', body: { enabled: true } })).status).toBe(200);
    const ticketPending = await requestApproval(h, socKey, 'ticket.create', TICKET_ARGS, 4);
    expect(ticketPending.rpcError.code).toBe(-32010);
    expect(ticketPending.rpcError.data.code).toBe('APPROVAL_REQUIRED');
    expect(h.one<any>('SELECT policy_id FROM approvals WHERE id = ?', ticketPending.approvalId).policy_id).toBe('pol-exec-01');
    await approve(h, ticketPending.approvalId, 'Ticket approved after pol-exec-01 was re-enabled.');
    const ticketDone = await retryWithApproval(h, socKey, 'ticket.create', TICKET_ARGS, ticketPending.approvalId, 5);
    expect(ticketDone.rpcError).toBeUndefined();
    expect(ticketDone.rpcResult.structuredContent).toMatchObject({ status: 'created', environment: 'local-sandbox' });
    expect(h.count('tickets')).toBe(1);
    expect(h.count('approvals')).toBe(2);
    expect(h.count('crm_exports')).toBe(1);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });
});
