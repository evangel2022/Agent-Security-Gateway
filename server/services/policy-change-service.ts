/**
 * V1.1 Policy maker-checker (change requests).
 *
 * A policy author submits a proposed change snapshot; a *different* administrator
 * whose role grants `policies.approve` decides it. Approval applies the snapshot
 * through the existing PolicyService.publish() versioning path (author = requester,
 * approver recorded on the request and in the audit trail). Nothing changes live
 * until an approval is recorded.
 */
import type { AppDatabase } from '../db/database';
import type { AuditService } from './audit-service';
import type { PolicyDraftShape, PolicyRow, PolicyService } from './policy-service';
import { PolicyEvaluationError, evaluatePolicies, validatePolicyConditions } from '../security/policy-engine';
import { randomId } from '../security/crypto';
import { badRequest, conflict, forbidden, notFound } from '../http/errors';
import type { AdminActorContext } from './identity-service';

const CHANGE_REQUEST_TTL_MS = 24 * 60 * 60 * 1000;

const VALID_ACTIONS = ['allow', 'deny', 'redact', 'approval'];
const VALID_SEVERITIES = ['critical', 'high', 'medium', 'low'];
const ALLOWED_POLICY_FIELDS = ['name', 'description', 'priority', 'action', 'severity', 'owner', 'scope', 'conditions'];
const ALLOWED_CONDITION_FIELDS = new Set([
  'phase', 'protocol', 'agent.present', 'agent.id', 'agent.riskLevel', 'agent.dataClassification', 'agent.dataSensitivity', 'agent.tags',
  'agent.allowedModels', 'agent.allowedTools', 'key.present', 'key.id', 'key.scopes', 'identity.present', 'identity.id', 'identity.type',
  'identity.attestation', 'identity.status', 'model.present', 'model.id', 'model.providerId', 'model.status', 'model.allowedForAgent',
  'model.riskLevel', 'tool.present', 'tool.id', 'tool.mcpName', 'tool.registered', 'tool.allowlisted', 'tool.status', 'tool.type',
  'tool.riskLevel', 'tool.requiresApproval', 'tool.action', 'tool.targetResource', 'tool.paramsValid', 'tool.targetValid', 'tool.riskScore',
  'execution.present', 'execution.requiresApproval', 'execution.impact', 'network.present', 'network.destination', 'network.host',
  'network.scheme', 'network.allowlisted', 'network.privateTarget', 'content.promptInjectionScore', 'content.jailbreakScore',
  'content.unsafeOutputScore', 'content.trust', 'content.direction', 'response.piiCount', 'response.piiTypes', 'response.credentialCount',
  'response.credentialTypes', 'response.unsafeOutputScore', 'response.toolCallCount', 'request.protocol', 'request.streaming',
]);
const ALLOWED_CONDITION_OPERATORS = new Set(['eq', 'neq', 'in', 'not_in', 'gte', 'lte', 'gt', 'lt', 'contains', 'not_contains', 'exists', 'not_exists', 'matches', 'not_matches']);

export type ChangeRequestStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'cancelled';

interface ChangeRequestRow {
  id: string;
  policy_id: string;
  base_version: string;
  proposed_json: string;
  change_note: string;
  requested_by_admin_id: string;
  requested_by_identity_id: string | null;
  requested_by_name: string;
  status: ChangeRequestStatus;
  approver_admin_id: string | null;
  approver_identity_id: string | null;
  approver_name: string | null;
  decision_note: string | null;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  applied_version: string | null;
  updated_at: string;
}

export interface PolicyChangeRequestView {
  id: string;
  policyId: string;
  policyName: string | null;
  currentVersion: string | null;
  baseVersion: string;
  proposedFields: PolicyDraftShape;
  changeNote: string;
  requestedByAdminId: string;
  requestedBy: string;
  requestedByIdentityId: string | null;
  requestedByName: string;
  status: ChangeRequestStatus;
  approverAdminId: string | null;
  approverIdentityId: string | null;
  approverName: string | null;
  decisionNote: string | null;
  createdAt: string;
  expiresAt: string;
  decidedAt: string | null;
  appliedVersion: string | null;
  updatedAt: string;
  isStale: boolean;
  expired: boolean;
}

export interface DecideChangeRequestInput {
  decision?: unknown;
  note?: unknown;
}

/**
 * Mirrors PolicyService.publish() field validation so invalid proposals are
 * rejected at submission time rather than at approval time. Kept in this service
 * because publish()'s validator is private to PolicyService.
 */
function validateProposedFields(fields: PolicyDraftShape): void {
  const fail = (message: string): never => {
    throw badRequest('INVALID_CHANGE_REQUEST', message);
  };
  if (fields.priority !== undefined && (!Number.isInteger(fields.priority) || fields.priority < 0 || fields.priority > 10000)) {
    fail('priority must be an integer between 0 and 10000');
  }
  if (fields.action !== undefined && !VALID_ACTIONS.includes(fields.action)) fail(`action must be one of ${VALID_ACTIONS.join(', ')}`);
  if (fields.severity !== undefined && !VALID_SEVERITIES.includes(fields.severity)) fail(`severity must be one of ${VALID_SEVERITIES.join(', ')}`);
  if (fields.name !== undefined && (typeof fields.name !== 'string' || fields.name.trim().length < 3)) fail('name is too short');
  if (fields.description !== undefined && typeof fields.description !== 'string') fail('description must be a string');
  if (fields.conditions !== undefined) {
    if (!validatePolicyConditions(fields.conditions)) fail('conditions must be an array of { field, op, value? }');
    const conditions = fields.conditions;
    if (conditions.length === 0) fail('conditions must contain at least one condition; disable the policy explicitly instead of publishing an empty rule');
    for (const condition of conditions) {
      if (!ALLOWED_CONDITION_FIELDS.has(condition.field)) fail(`Unknown condition field: ${String(condition.field).slice(0, 80)}.`);
      if (!ALLOWED_CONDITION_OPERATORS.has(condition.op)) fail(`Unsupported condition operator: ${String(condition.op).slice(0, 40)}`);
      if (condition.op === 'matches' || condition.op === 'not_matches') {
        if (typeof condition.value !== 'string' || condition.value.length > 400) fail(`${condition.field}: ${condition.op} requires a regex string (max 400 chars)`);
        try {
          new RegExp(condition.value as string, 'i');
        } catch {
          fail(`${condition.field}: invalid regular expression`);
        }
      }
      if ((condition.op === 'in' || condition.op === 'not_in') && !Array.isArray(condition.value)) fail(`${condition.field}: ${condition.op} requires an array value`);
      if (['gte', 'lte', 'gt', 'lt'].includes(condition.op) && typeof condition.value !== 'number') fail(`${condition.field}: ${condition.op} requires a numeric value`);
      if (['eq', 'neq'].includes(condition.op) && condition.value === undefined) fail(`${condition.field}: ${condition.op} requires a value`);
    }
    try {
      evaluatePolicies(
        [
          {
            id: 'validation',
            name: 'validation',
            category: 'validation',
            priority: 1,
            action: 'deny',
            enabled: true,
            defaultDeny: false,
            severity: 'low',
            version: 'v0.0',
            conditions,
          },
        ],
        {
          phase: 'simulation',
          protocol: 'simulation',
          agent: { present: true },
          key: { present: true },
          identity: { present: true, attestation: 'verified' },
          model: { present: false },
          tool: { present: false },
          execution: { present: false },
          network: { present: false },
          content: { promptInjectionScore: 0, jailbreakScore: 0, unsafeOutputScore: 0 },
          response: { piiCount: 0, credentialCount: 0 },
          request: { protocol: 'simulation', streaming: false },
        },
        { requireGrant: false },
      );
    } catch (error) {
      if (error instanceof PolicyEvaluationError) fail(error.message);
      throw error;
    }
  }
}

export class PolicyChangeService {
  constructor(
    private readonly db: AppDatabase,
    private readonly audit: AuditService,
    private readonly policies: PolicyService,
  ) {}

  private requireRow(id: string): ChangeRequestRow {
    const row = this.db.get<ChangeRequestRow>('SELECT * FROM policy_change_requests WHERE id = ?', id);
    if (!row) throw notFound('CHANGE_REQUEST_NOT_FOUND', `Policy change request ${id} was not found.`);
    return row;
  }

  private serialize(row: ChangeRequestRow): PolicyChangeRequestView {
    const policy = this.policies.getRow(row.policy_id);
    let proposedFields: PolicyDraftShape = {};
    try {
      proposedFields = JSON.parse(row.proposed_json) as PolicyDraftShape;
    } catch {
      proposedFields = {};
    }
    const currentVersion = policy?.version ?? null;
    return {
      id: row.id,
      policyId: row.policy_id,
      policyName: policy?.name ?? null,
      currentVersion,
      baseVersion: row.base_version,
      proposedFields,
      changeNote: row.change_note,
      requestedByAdminId: row.requested_by_admin_id,
      requestedBy: row.requested_by_name,
      requestedByIdentityId: row.requested_by_identity_id,
      requestedByName: row.requested_by_name,
      status: row.status,
      approverAdminId: row.approver_admin_id,
      approverIdentityId: row.approver_identity_id,
      approverName: row.approver_name,
      decisionNote: row.decision_note,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      decidedAt: row.decided_at,
      appliedVersion: row.applied_version,
      updatedAt: row.updated_at,
      isStale: row.status === 'pending' && currentVersion !== null && currentVersion !== row.base_version,
      expired: row.status === 'expired' || (row.status === 'pending' && row.expires_at <= new Date().toISOString()),
    };
  }

  /** Lazily transition overdue pending requests to `expired` and audit each transition. */
  expireDue(): number {
    const now = new Date().toISOString();
    const due = this.db.all<ChangeRequestRow>("SELECT * FROM policy_change_requests WHERE status = 'pending' AND expires_at <= ?", now);
    if (due.length === 0) return 0;
    this.db.tx(() => {
      for (const row of due) {
        const result = this.db.run("UPDATE policy_change_requests SET status = 'expired', updated_at = ? WHERE id = ? AND status = 'pending'", now, row.id);
        if (result.changes === 1) {
          this.audit.append({
            event_type: 'policy.change_request_expired',
            stage: 'system',
            action: 'Policy change request expired',
            summary: `Policy change request ${row.id} for ${row.policy_id} (${row.base_version}) expired after 24 hours without a decision.`,
            outcome: 'blocked',
            actor: 'Policy Change Service',
            policy_id: row.policy_id,
            metadata_json: JSON.stringify({ changeRequestId: row.id, policyId: row.policy_id, baseVersion: row.base_version }),
          });
        }
      }
    });
    return due.length;
  }

  create(policyId: string, input: { changeNote?: unknown; fields?: unknown }, actor: AdminActorContext): PolicyChangeRequestView {
    const policy = this.policies.getRow(policyId);
    if (!policy) throw notFound('POLICY_NOT_FOUND', `Policy ${policyId} was not found.`);
    const changeNote = typeof input.changeNote === 'string' ? input.changeNote.trim() : '';
    if (changeNote.length < 5) throw badRequest('INVALID_CHANGE_NOTE', 'changeNote of at least 5 characters is required.');
    if (changeNote.length > 1000) throw badRequest('INVALID_CHANGE_NOTE', 'changeNote must be at most 1000 characters.');
    let fields: PolicyDraftShape = {};
    if (input.fields !== undefined && input.fields !== null) {
      if (typeof input.fields !== 'object' || Array.isArray(input.fields)) throw badRequest('INVALID_CHANGE_REQUEST', 'fields must be an object.');
      const raw = input.fields as Record<string, unknown>;
      if (raw.conditions !== undefined && !Array.isArray(raw.conditions)) throw badRequest('INVALID_CHANGE_REQUEST', 'fields.conditions must be an array.');
      fields = Object.fromEntries(Object.entries(raw).filter(([key]) => ALLOWED_POLICY_FIELDS.includes(key))) as PolicyDraftShape;
    }
    validateProposedFields(fields);

    const id = randomId('pcr');
    const now = new Date();
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + CHANGE_REQUEST_TTL_MS).toISOString();
    this.db.tx(() => {
      this.db.run(
        `INSERT INTO policy_change_requests (id, policy_id, base_version, proposed_json, change_note, requested_by_admin_id, requested_by_identity_id, requested_by_name, status, created_at, expires_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)`,
        id,
        policyId,
        policy.version,
        JSON.stringify(fields),
        changeNote,
        actor.id,
        actor.identityId,
        actor.displayName,
        createdAt,
        expiresAt,
        createdAt,
      );
      this.audit.append({
        event_type: 'policy.change_requested',
        stage: 'system',
        action: 'Policy change requested (maker-checker)',
        summary: `${actor.displayName} requested a policy change for ${policy.name} (${policy.id}) based on ${policy.version}. The live policy was NOT changed; a different approver must decide. Note: ${changeNote.slice(0, 240)}`,
        outcome: 'pending',
        actor: actor.displayName,
        identity_id: actor.identityId,
        policy_id: policyId,
        metadata_json: JSON.stringify({ changeRequestId: id, policyId, baseVersion: policy.version, changedFields: Object.keys(fields) }),
      });
    });
    return this.serialize(this.requireRow(id));
  }

  list(filters: { status?: string; policyId?: string } = {}): PolicyChangeRequestView[] {
    this.expireDue();
    const clauses: string[] = [];
    const params: string[] = [];
    if (filters.status && ['pending', 'approved', 'denied', 'expired', 'cancelled'].includes(filters.status)) {
      clauses.push('status = ?');
      params.push(filters.status);
    }
    if (filters.policyId) {
      clauses.push('policy_id = ?');
      params.push(filters.policyId);
    }
    const where = clauses.length ? ` WHERE ${clauses.join(' AND ')}` : '';
    return this.db.all<ChangeRequestRow>(`SELECT * FROM policy_change_requests${where} ORDER BY created_at DESC, id DESC`, ...params).map((row) => this.serialize(row));
  }

  get(id: string): PolicyChangeRequestView {
    this.expireDue();
    return this.serialize(this.requireRow(id));
  }

  decide(id: string, input: DecideChangeRequestInput, actor: AdminActorContext): { changeRequest: PolicyChangeRequestView; policy?: Record<string, unknown> } {
    this.expireDue();
    const decision = input.decision;
    if (decision !== 'approved' && decision !== 'denied') throw badRequest('INVALID_DECISION', 'decision must be "approved" or "denied".');
    const row = this.requireRow(id);
    if (row.status === 'expired') throw conflict('CHANGE_REQUEST_EXPIRED', 'This policy change request has expired and cannot be decided.');
    if (row.status !== 'pending') throw conflict('CHANGE_REQUEST_NOT_PENDING', `Policy change request ${id} is already ${row.status}.`);
    if (row.expires_at <= new Date().toISOString()) throw conflict('CHANGE_REQUEST_EXPIRED', 'This policy change request has expired and cannot be decided.');
    if (actor.id === row.requested_by_admin_id || (row.requested_by_identity_id !== null && actor.identityId === row.requested_by_identity_id)) {
      this.audit.append({
        event_type: 'policy.change_self_approval_denied',
        stage: 'system',
        action: 'Policy change self-approval blocked',
        summary: `${actor.displayName} attempted to decide their own policy change request ${id}; maker-checker forbids self-approval even for super_admin.`,
        outcome: 'blocked',
        actor: actor.displayName,
        identity_id: actor.identityId,
        policy_id: row.policy_id,
        error_code: 'SELF_APPROVAL_FORBIDDEN',
        metadata_json: JSON.stringify({ changeRequestId: id, policyId: row.policy_id, requestedByAdminId: row.requested_by_admin_id }),
      });
      throw forbidden('SELF_APPROVAL_FORBIDDEN', 'You cannot decide your own policy change request. A different approver is required.');
    }
    if (actor.role === 'policy_admin') {
      throw forbidden('FORBIDDEN', 'Policy authors (policy_admin) cannot approve or deny policy change requests.');
    }
    const note = typeof input.note === 'string' ? input.note.trim().slice(0, 500) : '';
    const now = new Date().toISOString();
    const decisionNote = note || (decision === 'approved' ? 'Approved via maker-checker policy change request.' : 'Denied via maker-checker policy change request.');

    if (decision === 'denied') {
      this.db.tx(() => {
        const result = this.db.run(
          `UPDATE policy_change_requests SET status = 'denied', approver_admin_id = ?, approver_identity_id = ?, approver_name = ?, decision_note = ?, decided_at = ?, updated_at = ? WHERE id = ? AND status = 'pending'`,
          actor.id,
          actor.identityId,
          actor.displayName,
          decisionNote,
          now,
          now,
          id,
        );
        if (result.changes !== 1) throw conflict('CHANGE_REQUEST_NOT_PENDING', 'Policy change request is no longer pending.');
        this.audit.append({
          event_type: 'policy.change_denied',
          stage: 'system',
          action: 'Policy change request denied',
          summary: `${actor.displayName} denied policy change request ${id} for ${row.policy_id}. No policy version was created. Note: ${decisionNote.slice(0, 240)}`,
          outcome: 'blocked',
          actor: actor.displayName,
          identity_id: actor.identityId,
          policy_id: row.policy_id,
          metadata_json: JSON.stringify({ changeRequestId: id, policyId: row.policy_id, requestedByAdminId: row.requested_by_admin_id, approverAdminId: actor.id, approverIdentityId: actor.identityId }),
        });
      });
      return { changeRequest: this.serialize(this.requireRow(id)) };
    }

    const policy = this.policies.getRow(row.policy_id);
    if (!policy) throw conflict('POLICY_NOT_FOUND', `Policy ${row.policy_id} no longer exists; the change request cannot be applied.`);
    if (policy.version !== row.base_version) {
      this.audit.append({
        event_type: 'policy.change_request_stale',
        stage: 'system',
        action: 'Policy change request rejected — stale base version',
        summary: `Policy change request ${id} for ${row.policy_id} was based on ${row.base_version} but the live policy is now ${policy.version}; approval was rejected to avoid overwriting newer changes.`,
        outcome: 'blocked',
        actor: actor.displayName,
        identity_id: actor.identityId,
        policy_id: row.policy_id,
        error_code: 'POLICY_VERSION_STALE',
        metadata_json: JSON.stringify({ changeRequestId: id, policyId: row.policy_id, baseVersion: row.base_version, currentVersion: policy.version }),
      });
      throw conflict('POLICY_VERSION_STALE', `The policy has changed since this request was created (base ${row.base_version}, current ${policy.version}). Submit a new change request.`);
    }
    const proposed = JSON.parse(row.proposed_json) as PolicyDraftShape;
    const currentConditions = JSON.parse(policy.conditions_json) as unknown[];
    const fullFields: PolicyDraftShape = {
      name: proposed.name ?? policy.name,
      description: proposed.description ?? policy.description,
      priority: proposed.priority ?? policy.priority,
      action: proposed.action ?? policy.action,
      severity: proposed.severity ?? policy.severity,
      owner: proposed.owner ?? policy.owner,
      scope: proposed.scope ?? policy.scope,
      conditions: (proposed.conditions ?? currentConditions) as PolicyDraftShape['conditions'],
    };
    let published: PolicyRow | undefined;
    this.db.tx(() => {
      // Apply through the existing versioned publish path; the requester is the author of record.
      published = this.policies.publish(policy.id, row.change_note, row.requested_by_name, fullFields);
      const result = this.db.run(
        `UPDATE policy_change_requests SET status = 'approved', approver_admin_id = ?, approver_identity_id = ?, approver_name = ?, decision_note = ?, decided_at = ?, applied_version = ?, updated_at = ? WHERE id = ? AND status = 'pending'`,
        actor.id,
        actor.identityId,
        actor.displayName,
        decisionNote,
        now,
        published.version,
        now,
        id,
      );
      if (result.changes !== 1) throw conflict('CHANGE_REQUEST_NOT_PENDING', 'Policy change request is no longer pending.');
      this.audit.append({
        event_type: 'policy.change_approved',
        stage: 'system',
        action: 'Policy change request approved and applied',
        summary: `Policy change request ${id} approved by ${actor.displayName} (requester ${row.requested_by_name}). ${policy.id} published as ${published.version} (previous ${row.base_version}); the requester is recorded as author and the approver is recorded on the request. Note: ${decisionNote.slice(0, 240)}`,
        outcome: 'success',
        actor: actor.displayName,
        identity_id: actor.identityId,
        policy_id: policy.id,
        metadata_json: JSON.stringify({
          changeRequestId: id,
          policyId: policy.id,
          baseVersion: row.base_version,
          appliedVersion: published.version,
          requestedByAdminId: row.requested_by_admin_id,
          requestedBy: row.requested_by_name,
          approverAdminId: actor.id,
          approverIdentityId: actor.identityId,
          approverName: actor.displayName,
        }),
      });
    });
    return { changeRequest: this.serialize(this.requireRow(id)), policy: published ? this.policies.serializePolicy(published) : undefined };
  }
}
