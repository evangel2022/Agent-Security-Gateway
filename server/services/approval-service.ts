import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import type { AuditService } from './audit-service';
import { PolicyService } from './policy-service';
import { computeParameterDigest, redactForStorage } from '../security/validation';
import { randomId, randomToken } from '../security/crypto';
import { conflict, forbidden, notFound } from '../http/errors';
import { detectCredentials, detectPii } from '../security/detectors';

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired';

export interface ApprovalRow {
  id: string;
  kind: 'tool';
  status: ApprovalStatus;
  title: string;
  requester: string;
  requester_type: string;
  agent_id: string;
  identity_id: string;
  tool_id: string;
  action: string;
  target_resource: string;
  parameter_summary: string;
  params_json: string;
  parameter_digest: string;
  risk_level: 'critical' | 'high' | 'medium' | 'low';
  policy_id: string;
  policy_version: string;
  created_at: string;
  expires_at: string;
  approver: string | null;
  approver_identity_id: string | null;
  decided_at: string | null;
  decision_note: string | null;
  request_id: string;
  trace_id: string;
  decision_id: string;
  binding_nonce: string;
  consumed_at: string | null;
  consumed_request_id: string | null;
  consumed_trace_id: string | null;
  execution_status: string | null;
  execution_id: string | null;
  approval_result: string | null;
  updated_at: string;
}

export interface ApprovalCheck {
  key: string;
  label: string;
  passed: boolean;
  note?: string;
}

export interface BindingPreview {
  approvalId: string;
  checkedAt: string;
  allPassed: boolean;
  headline: string;
  detail: string;
  checks: ApprovalCheck[];
}

export interface CreateApprovalInput {
  agentId: string;
  identityId: string;
  toolId: string;
  toolName: string;
  toolMcpName: string;
  action: string;
  targetResource: string;
  args: Record<string, unknown>;
  riskLevel: 'critical' | 'high' | 'medium' | 'low';
  policyId: string;
  policyVersion: string;
  requestId: string;
  traceId: string;
  decisionId: string;
}

export interface ExecutionBindingInput {
  approvalId: string;
  agentId: string;
  identityId: string;
  toolId: string;
  toolMcpName: string;
  args: Record<string, unknown>;
  requestId: string;
  traceId: string;
}

export interface ConsumedApprovalResult {
  approval: ApprovalRow;
  digest: string;
}

const REQUIRED_CHECKS = [
  'Bound request, trace and decision context still exist and match',
  'Approval status is approved (or pending for preview) and not consumed',
  'Approval window has not expired',
  'Parameter digest matches the bound tool invocation',
  'Matched policy version is still current and enabled',
  'Agent, identity and tool eligibility still hold',
  'Approver identity matches the assigned local approver',
];

export class ApprovalService {
  constructor(
    private readonly db: AppDatabase,
    private readonly config: AppConfig,
    private readonly audit: AuditService,
    private readonly policies: PolicyService,
  ) {}

  private approverAssignment(): { name: string; identityId: string } {
    const admin = this.db.get<{ display_name: string; identity_id: string }>(
      "SELECT display_name, identity_id FROM admin_users WHERE status = 'active' ORDER BY created_at ASC LIMIT 1",
    );
    return { name: admin?.display_name ?? 'Avery Morgan', identityId: admin?.identity_id ?? 'idn-avery-morgan' };
  }

  expireDueApprovals(actor = 'Approval Scheduler'): number {
    const now = new Date().toISOString();
    // Approved-but-unconsumed approvals also expire: an expired approval must never look executable.
    const due = this.db.all<ApprovalRow>("SELECT * FROM approvals WHERE status IN ('pending','approved') AND expires_at <= ?", now);
    if (due.length === 0) return 0;
    this.db.tx(() => {
      for (const row of due) {
        this.db.run("UPDATE approvals SET status = 'expired', approval_result = 'expired', updated_at = ? WHERE id = ? AND status IN ('pending','approved')", now, row.id);
        this.audit.append({
          event_type: 'approval.expired',
          stage: 'system',
          action: 'Approval expired',
          summary: `${row.id} expired before a decision. No tool executed.`,
          outcome: 'failed',
          actor,
          agent_id: row.agent_id,
          identity_id: row.identity_id,
          request_id: row.request_id,
          trace_id: row.trace_id,
          decision_id: row.decision_id,
          tool_id: row.tool_id,
          approval_id: row.id,
          error_code: 'APPROVAL_EXPIRED',
        });
      }
    });
    return due.length;
  }

  listRows(): ApprovalRow[] {
    this.expireDueApprovals();
    return this.db.all<ApprovalRow>('SELECT * FROM approvals ORDER BY expires_at ASC, created_at DESC');
  }

  getRow(id: string): ApprovalRow | undefined {
    return this.db.get<ApprovalRow>('SELECT * FROM approvals WHERE id = ?', id);
  }

  /** Create a bound approval request for a tool call that policy paused. */
  createForTool(input: CreateApprovalInput): ApprovalRow {
    const agent = this.db.get<{ name: string; risk_level: string }>('SELECT name, risk_level FROM agents WHERE id = ?', input.agentId);
    const tool = this.db.get<{ name: string; mcp_name: string }>('SELECT name, mcp_name FROM tools WHERE id = ?', input.toolId);
    if (!agent || !tool) throw notFound('TOOL_OR_AGENT_NOT_FOUND', 'The tool or agent for this approval no longer exists.');
    const now = new Date();
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + this.config.approvalTtlSeconds * 1000).toISOString();
    const assignment = this.approverAssignment();
    const id = randomId('apr');
    const digest = computeParameterDigest(tool.mcp_name, input.args);
    // Raw tool arguments are used transiently to compute the digest and masked for storage.
    // The digest is the binding; redacted arguments are retained only for reviewer display.
    const paramsJson = JSON.stringify(redactForStorage(input.args));
    const summary = this.buildParameterSummary(input.args);
    const row: ApprovalRow = {
      id,
      kind: 'tool',
      status: 'pending',
      title: this.buildTitle(input.action, input.toolName, input.targetResource),
      requester: agent.name,
      requester_type: 'agent',
      agent_id: input.agentId,
      identity_id: input.identityId,
      tool_id: input.toolId,
      action: input.action,
      target_resource: input.targetResource,
      parameter_summary: summary,
      params_json: paramsJson,
      parameter_digest: digest,
      risk_level: input.riskLevel,
      policy_id: input.policyId,
      policy_version: input.policyVersion,
      created_at: createdAt,
      expires_at: expiresAt,
      approver: assignment.name,
      approver_identity_id: assignment.identityId,
      decided_at: null,
      decision_note: null,
      request_id: input.requestId,
      trace_id: input.traceId,
      decision_id: input.decisionId,
      binding_nonce: randomToken(12),
      consumed_at: null,
      consumed_request_id: null,
      consumed_trace_id: null,
      execution_status: null,
      execution_id: null,
      approval_result: null,
      updated_at: createdAt,
    };
    this.db.tx(() => {
      this.db.run(
        `INSERT INTO approvals (id, kind, status, title, requester, requester_type, agent_id, identity_id, tool_id, action, target_resource, parameter_summary, params_json, parameter_digest, risk_level, policy_id, policy_version, created_at, expires_at, approver, approver_identity_id, request_id, trace_id, decision_id, binding_nonce, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        row.id,
        row.kind,
        row.status,
        row.title,
        row.requester,
        row.requester_type,
        row.agent_id,
        row.identity_id,
        row.tool_id,
        row.action,
        row.target_resource,
        row.parameter_summary,
        row.params_json,
        row.parameter_digest,
        row.risk_level,
        row.policy_id,
        row.policy_version,
        row.created_at,
        row.expires_at,
        row.approver,
        row.approver_identity_id,
        row.request_id,
        row.trace_id,
        row.decision_id,
        row.binding_nonce,
        row.updated_at,
      );
      this.audit.append({
        event_type: 'approval.requested',
        stage: 'system',
        action: 'Approval requested',
        summary: `${row.title} is awaiting a decision by ${row.approver}; expires ${row.expires_at}. No tool executed.`,
        outcome: 'pending',
        actor: agent.name,
        agent_id: row.agent_id,
        identity_id: row.identity_id,
        request_id: row.request_id,
        trace_id: row.trace_id,
        decision_id: row.decision_id,
        policy_id: row.policy_id,
        tool_id: row.tool_id,
        approval_id: row.id,
        metadata_json: JSON.stringify({ parameterDigest: row.parameter_digest, expiresAt: row.expires_at, approver: row.approver }),
      });
    });
    return this.getRow(id) as ApprovalRow;
  }

  private buildTitle(action: string, toolName: string, target: string): string {
    const targetShort = target.length > 64 ? `${target.slice(0, 61)}…` : target;
    return `${action} · ${toolName} → ${targetShort}`.slice(0, 200);
  }

  private buildParameterSummary(args: Record<string, unknown>): string {
    const parts: string[] = [];
    for (const [key, value] of Object.entries(args)) {
      if (key === 'targetResource' || key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      if (/password|passwd|secret|token|api[_-]?key|authorization|credential/i.test(key)) {
        parts.push(`${key} = [REDACTED]`);
        continue;
      }
      let rendered: string;
      if (typeof value === 'string') rendered = value.slice(0, 90);
      else rendered = JSON.stringify(value)?.slice(0, 120) ?? String(value);
      // Approval summaries are displayed to human reviewers; PII/credentials are masked.
      rendered = detectPii(detectCredentials(rendered).redactedText).redactedText;
      parts.push(`${key} = ${rendered}`);
    }
    return parts.join(' · ').slice(0, 420) || '(no additional parameters)';
  }

  /** Approve or deny a pending, unexpired request. Approver must match assignment. */
  decide(approvalId: string, decision: 'approved' | 'denied', note: string | undefined, actor: string, actorIdentityId: string): ApprovalRow {
    const row = this.getRow(approvalId);
    if (!row) throw notFound('APPROVAL_NOT_FOUND', `Approval ${approvalId} was not found.`);
    if (row.status !== 'pending') throw conflict('APPROVAL_NOT_PENDING', `Approval ${approvalId} is already ${row.status}.`);
    const now = new Date().toISOString();
    if (row.expires_at <= now) {
      this.expireDueApprovals(actor);
      throw conflict('APPROVAL_EXPIRED', `Approval ${approvalId} has expired and cannot be decided.`);
    }
    if (row.approver_identity_id !== actorIdentityId) throw forbidden('APPROVER_NOT_AUTHORIZED', 'Only the assigned approver identity may decide this request.');
    const decisionNote = note?.trim() || (decision === 'approved' ? 'Approved after reviewing the bound request, policy and parameter digest.' : 'Denied by the local approver.');
    this.db.tx(() => {
      this.db.run(
        'UPDATE approvals SET status = ?, approver = ?, approver_identity_id = ?, decided_at = ?, decision_note = ?, approval_result = ?, updated_at = ? WHERE id = ? AND status = ?',
        decision,
        actor,
        actorIdentityId,
        now,
        decisionNote,
        decision,
        now,
        approvalId,
        'pending',
      );
      this.audit.append({
        event_type: decision === 'approved' ? 'approval.approved' : 'approval.denied',
        stage: 'system',
        action: decision === 'approved' ? 'Approval approved' : 'Approval denied',
        summary: `${approvalId} was ${decision} by ${actor}. Approval result: ${decision}. No tool executed by this decision. Note: ${decisionNote.slice(0, 240)}`,
        outcome: decision === 'approved' ? 'success' : 'blocked',
        actor,
        identity_id: actorIdentityId,
        agent_id: row.agent_id,
        request_id: row.request_id,
        trace_id: row.trace_id,
        decision_id: row.decision_id,
        tool_id: row.tool_id,
        approval_id: approvalId,
        metadata_json: JSON.stringify({ approver: actor, approverIdentityId: actorIdentityId, decisionNote }),
      });
    });
    return this.getRow(approvalId) as ApprovalRow;
  }

  /** Real, explainable pre-execution / pre-decision binding preview. */
  preview(approvalId: string, suppliedParams?: Record<string, unknown>): BindingPreview {
    const row = this.getRow(approvalId);
    if (!row) throw notFound('APPROVAL_NOT_FOUND', `Approval ${approvalId} was not found.`);
    const now = new Date().toISOString();
    const checks: ApprovalCheck[] = [];
    const request = this.db.get<{ request_id: string }>('SELECT request_id FROM requests WHERE request_id = ?', row.request_id);
    const decision = this.db.get<{ decision_id: string }>('SELECT decision_id FROM decisions WHERE decision_id = ?', row.decision_id);
    const contextBound = Boolean(request && decision && row.trace_id === row.trace_id && row.request_id === request.request_id);
    checks.push({
      key: 'context',
      label: REQUIRED_CHECKS[0],
      passed: contextBound,
      note: contextBound ? `Request ${row.request_id}, trace ${row.trace_id}, decision ${row.decision_id} are recorded.` : 'The bound request or decision record was not found.',
    });
    const notConsumed = row.consumed_at === null;
    const stateOk = (row.status === 'approved' || row.status === 'pending') && notConsumed;
    checks.push({
      key: 'state',
      label: REQUIRED_CHECKS[1],
      passed: stateOk,
      note: row.consumed_at
        ? `Already consumed at ${row.consumed_at} by request ${row.consumed_request_id ?? 'unknown'}.`
        : `Current state: ${row.status}${row.status === 'pending' ? ' (approval still required before execution)' : ''}.`,
    });
    const windowOk = row.expires_at > now;
    checks.push({
      key: 'window',
      label: REQUIRED_CHECKS[2],
      passed: windowOk,
      note: windowOk ? `Expires at ${row.expires_at}.` : `Expired at ${row.expires_at}.`,
    });
    const tool = this.db.get<{ id: string; mcp_name: string }>('SELECT id, mcp_name FROM tools WHERE id = ?', row.tool_id);
    let digestOk = Boolean(tool);
    let digestNote = '';
    if (!tool) {
      digestNote = 'Bound tool no longer exists.';
    } else if (suppliedParams) {
      const supplied = computeParameterDigest(tool.mcp_name, suppliedParams);
      digestOk = supplied === row.parameter_digest;
      digestNote = digestOk ? 'Supplied parameters match the bound digest.' : 'Supplied parameters differ from the bound digest; a new approval is required.';
    } else {
      // Raw parameters are not persisted (only a redacted display copy). The stored digest is the
      // binding record; pass params to this endpoint to verify a concrete invocation against it.
      digestOk = /^sha256:[a-f0-9]{64}$/.test(row.parameter_digest);
      digestNote = digestOk
        ? `Bound digest ${row.parameter_digest.slice(0, 26)}… is well-formed; supply params to verify a concrete invocation. Raw arguments are not stored.`
        : 'Stored digest is missing or malformed.';
    }
    checks.push({ key: 'digest', label: REQUIRED_CHECKS[3], passed: digestOk, note: digestNote });
    const policy = this.policies.getRow(row.policy_id);
    const policyOk = Boolean(policy && policy.version === row.policy_version && policy.enabled);
    checks.push({
      key: 'policy',
      label: REQUIRED_CHECKS[4],
      passed: policyOk,
      note: policy
        ? policy.version === row.policy_version
          ? policy.enabled
            ? `Policy ${policy.id} is still enabled at bound version ${row.policy_version}.`
            : `Policy ${policy.id} is now disabled; approval is stale.`
          : `Policy ${policy.id} is now ${policy.version}; bound version was ${row.policy_version}. A new approval is required.`
        : `Policy ${row.policy_id} no longer exists; approval is stale.`,
    });
    const agent = this.db.get<{ id: string; status: string; allowed_tool_ids_json: string; identity_id: string }>('SELECT id, status, allowed_tool_ids_json, identity_id FROM agents WHERE id = ?', row.agent_id);
    const identity = this.db.get<{ id: string; status: string; attestation: string }>('SELECT id, status, attestation FROM identities WHERE id = ?', row.identity_id);
    const allowlisted = Boolean(tool && agent && JSON.parse(agent.allowed_tool_ids_json).includes(row.tool_id));
    const toolRow = this.db.get<{ status: string }>('SELECT status FROM tools WHERE id = ?', row.tool_id);
    const eligibilityOk = Boolean(agent && identity && agent.id === row.agent_id && identity.id === row.identity_id && agent.status === 'active' && identity.status === 'active' && identity.attestation === 'verified' && toolRow?.status === 'approved' && allowlisted);
    checks.push({
      key: 'eligibility',
      label: REQUIRED_CHECKS[5],
      passed: eligibilityOk,
      note: eligibilityOk
        ? `Agent ${row.agent_id}, identity ${row.identity_id} and approved allowlisted tool ${row.tool_id} still hold.`
        : 'Agent, identity or tool eligibility changed; approval cannot authorize this execution.',
    });
    const assignedApprover = this.db.get<{ display_name: string; identity_id: string; status: string }>('SELECT display_name, identity_id, status FROM admin_users WHERE identity_id = ?', row.approver_identity_id ?? '');
    const approverOk = Boolean(assignedApprover && assignedApprover.status === 'active' && row.approver_identity_id === assignedApprover.identity_id);
    checks.push({
      key: 'approver',
      label: REQUIRED_CHECKS[6],
      passed: approverOk,
      note: approverOk ? `Assigned approver ${row.approver} (${row.approver_identity_id}) matches an active local admin identity.` : 'Assigned approver is missing or no longer active.',
    });

    const failed = checks.filter((check) => !check.passed);
    const allPassed = failed.length === 0;
    const headline = allPassed ? `All ${checks.length} checks pass for this binding` : `${failed.length} of ${checks.length} checks would fail · ${failed[0]?.key === 'window' ? 'approval window expired' : 'binding not executable'}`;
    const detail =
      row.status === 'pending'
        ? 'Preview only. Approval is still required; no tool is executed and nothing is consumed.'
        : allPassed
          ? 'The approval is bound to the original request, arguments and policy version. Execution must still re-evaluate policy and consume the approval atomically.'
          : 'Execution with this approval would be rejected. A fresh approval after correcting the binding is required.';
    return {
      approvalId,
      checkedAt: now,
      allPassed,
      headline,
      detail,
      checks: checks.map((check) => ({ ...check })),
    };
  }

  /**
   * Validate and atomically consume an approved binding. MUST be called inside
   * the same DB transaction that performs the tool side effect and writes the
   * execution/audit evidence. Any throw rolls back both consumption and effect.
   */
  consumeForExecution(input: ExecutionBindingInput): ConsumedApprovalResult {
    const row = this.getRow(input.approvalId);
    if (!row) throw new ApprovalBindingError('APPROVAL_NOT_FOUND', 'Approval does not exist.');
    if (row.agent_id !== input.agentId || row.identity_id !== input.identityId) throw new ApprovalBindingError('APPROVAL_IDENTITY_MISMATCH', 'Approval belongs to a different agent or identity.');
    if (row.tool_id !== input.toolId) throw new ApprovalBindingError('APPROVAL_TOOL_MISMATCH', 'Approval belongs to a different tool.');
    if (row.consumed_at) throw new ApprovalBindingError('APPROVAL_REPLAY', 'Approval has already been consumed; replay is rejected.');
    if (row.status === 'pending') throw new ApprovalBindingError('APPROVAL_NOT_APPROVED', 'Approval is still pending.');
    if (row.status === 'denied') throw new ApprovalBindingError('APPROVAL_DENIED', 'Approval was denied.');
    if (row.status === 'expired') throw new ApprovalBindingError('APPROVAL_EXPIRED', 'Approval has expired.');
    if (row.status !== 'approved') throw new ApprovalBindingError('APPROVAL_NOT_APPROVED', `Approval status ${row.status} cannot authorize execution.`);
    const now = new Date().toISOString();
    if (row.expires_at <= now) {
      // The gateway calls expireDueApprovals() before opening the execution transaction so the
      // expired state is persisted outside any rollback. Still fail closed if reached directly.
      throw new ApprovalBindingError('APPROVAL_EXPIRED', 'Approval window has expired.');
    }
    const digest = computeParameterDigest(input.toolMcpName, input.args);
    if (digest !== row.parameter_digest) throw new ApprovalBindingError('PARAMETER_DIGEST_MISMATCH', 'Submitted parameters differ from the approved parameter digest.');
    const policy = this.policies.getRow(row.policy_id);
    if (!policy || policy.version !== row.policy_version) throw new ApprovalBindingError('POLICY_VERSION_CHANGED', 'Approval is stale because the matched policy version changed.');
    if (!policy.enabled) throw new ApprovalBindingError('POLICY_DISABLED', 'Matched policy is no longer enabled.');
    const currentApprover = this.db.get<{ id: string }>('SELECT id FROM admin_users WHERE identity_id = ? AND status = ?', row.approver_identity_id ?? '', 'active');
    if (!currentApprover) throw new ApprovalBindingError('APPROVER_INVALID', 'The approving identity is no longer active.');
    const result = this.db.run(
      "UPDATE approvals SET consumed_at = ?, consumed_request_id = ?, consumed_trace_id = ?, execution_status = 'executing', updated_at = ? WHERE id = ? AND status = 'approved' AND consumed_at IS NULL",
      now,
      input.requestId,
      input.traceId,
      now,
      row.id,
    );
    if (result.changes !== 1) throw new ApprovalBindingError('APPROVAL_REPLAY', 'Approval was consumed concurrently; replay is rejected.');
    return { approval: { ...row, consumed_at: now, consumed_request_id: input.requestId, consumed_trace_id: input.traceId, execution_status: 'executing', updated_at: now }, digest };
  }

  attachExecution(approvalId: string, executionId: string, status: 'succeeded' | 'failed'): void {
    this.db.run(
      'UPDATE approvals SET execution_status = ?, execution_id = ?, updated_at = ? WHERE id = ?',
      status,
      executionId,
      new Date().toISOString(),
      approvalId,
    );
  }

  recordRevalidationFailure(approvalId: string, reasonCode: string, reason: string, actor: string): void {
    const row = this.getRow(approvalId);
    if (!row) return;
    this.audit.append({
      event_type: 'approval.revalidation_failed',
      stage: 'system',
      action: 'Approval revalidation failed',
      summary: `Approval ${approvalId} rejected before execution: ${reason} (${reasonCode}). No side effect was performed.`,
      outcome: 'blocked',
      actor: actor || row.agent_id,
      agent_id: row.agent_id,
      identity_id: row.identity_id,
      request_id: row.request_id,
      trace_id: row.trace_id,
      decision_id: row.decision_id,
      tool_id: row.tool_id,
      approval_id: row.id,
      error_code: reasonCode,
      metadata_json: JSON.stringify({ reasonCode }),
    });
  }

  serialize(row: ApprovalRow): Record<string, unknown> {
    const agent = this.db.get<{ name: string }>('SELECT name FROM agents WHERE id = ?', row.agent_id);
    const identity = this.db.get<{ display_name: string; principal: string }>('SELECT display_name, principal FROM identities WHERE id = ?', row.identity_id);
    const tool = this.db.get<{ name: string; mcp_name: string }>('SELECT name, mcp_name FROM tools WHERE id = ?', row.tool_id);
    const policy = this.db.get<{ name: string }>('SELECT name FROM policies WHERE id = ?', row.policy_id);
    const expired = row.status === 'pending' && row.expires_at <= new Date().toISOString();
    const status = expired ? 'expired' : row.status;
    return {
      id: row.id,
      kind: row.kind,
      title: row.title,
      requester: row.requester,
      requesterType: row.requester_type,
      agentId: row.agent_id,
      agentName: agent?.name ?? row.requester,
      identityId: row.identity_id,
      identityName: identity?.display_name ?? row.identity_id,
      toolId: row.tool_id,
      toolName: tool?.name ?? row.tool_id,
      toolMcpName: tool?.mcp_name ?? row.tool_id,
      action: row.action,
      targetResource: row.target_resource,
      parameterSummary: row.parameter_summary,
      riskLevel: row.risk_level,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      status,
      approver: row.approver ?? 'Unassigned',
      approverIdentityId: row.approver_identity_id,
      decidedAt: row.decided_at ?? undefined,
      decisionNote: row.decision_note ?? undefined,
      policyId: row.policy_id,
      policyName: policy?.name ?? row.policy_id,
      policyVersion: row.policy_version,
      traceId: row.trace_id,
      requestId: row.request_id,
      decisionId: row.decision_id,
      approvalResult: row.approval_result ?? (expired ? 'expired' : null),
      executionStatus: row.execution_status,
      executionId: row.execution_id,
      consumedAt: row.consumed_at,
      consumedRequestId: row.consumed_request_id,
      consumedTraceId: row.consumed_trace_id,
      binding: {
        requestId: row.request_id,
        traceId: row.trace_id,
        decisionId: row.decision_id,
        argsDigest: row.parameter_digest,
        nonce: row.binding_nonce,
        expiresAt: row.expires_at,
        revalidationRequired: true,
        requiredChecks: REQUIRED_CHECKS,
        policyVersion: row.policy_version,
        approverIdentityId: row.approver_identity_id,
      },
    };
  }
}

export class ApprovalBindingError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'ApprovalBindingError';
    this.code = code;
  }
}
