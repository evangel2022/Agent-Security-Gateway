import type { AppDatabase } from '../db/database';
import type { AuditService } from './audit-service';
import type {
  AuthorizationContext,
  EvaluationPhase,
  EvaluablePolicy,
  PolicyAction,
  PolicyCondition,
  PolicyEvaluationResult,
  PolicyMatch,
  PolicySeverity,
} from '../security/types';
import { evaluatePolicies, validatePolicyConditions, PolicyEvaluationError } from '../security/policy-engine';
import { randomId } from '../security/crypto';

export interface PolicyRow {
  id: string;
  name: string;
  description: string;
  category: string;
  priority: number;
  action: PolicyAction;
  enabled: number;
  default_deny: number;
  severity: PolicySeverity;
  owner: string;
  scope: string;
  conditions_json: string;
  draft_json: string | null;
  version: string;
  status: string;
  hit_count: number;
  created_at: string;
  updated_at: string;
  last_published_at: string;
}

interface PolicyVersionRow {
  id: number;
  policy_id: string;
  version: string;
  snapshot_json: string;
  summary: string;
  author: string;
  published_at: string;
  is_current: number;
}

interface PolicyHitRow {
  id: number;
  policy_id: string;
  policy_version: string;
  request_id: string;
  trace_id: string;
  decision_id: string | null;
  agent_id: string | null;
  phase: string;
  outcome: string;
  decisive: number;
  latency_ms: number;
  timestamp: string;
}

interface DecisionRow {
  decision_id: string;
  request_id: string;
  trace_id: string;
  phase: string;
  action: PolicyAction;
  decisive_policy_id: string | null;
  decisive_policy_version: string | null;
  default_deny_applied: number;
  require_approval: number;
  reason: string;
  matched_rules_json: string;
  redactions_json: string;
  latency_ms: number;
  timestamp: string;
}

export interface RecordDecisionInput {
  requestId: string;
  traceId: string;
  phase: EvaluationPhase;
  context: AuthorizationContext;
  requireGrant?: boolean;
  defaultDeny?: boolean;
  redactions?: string[];
  agentId?: string | null;
  /** Optional override for simulation-style previews that should not persist. */
  persist?: boolean;
}

export interface RecordedDecision {
  decisionId: string;
  action: PolicyAction;
  decisivePolicy?: PolicyMatch;
  defaultDenyApplied: boolean;
  allowGranted: boolean;
  matches: PolicyMatch[];
  reason: string;
  latencyMs: number;
  requireApproval: boolean;
  timestamp: string;
}

export interface PolicyDraftShape {
  name?: string;
  description?: string;
  priority?: number;
  action?: PolicyAction;
  severity?: PolicySeverity;
  owner?: string;
  scope?: string;
  conditions?: PolicyCondition[];
}

const VALID_ACTIONS: PolicyAction[] = ['allow', 'deny', 'redact', 'approval'];
const VALID_SEVERITIES: PolicySeverity[] = ['critical', 'high', 'medium', 'low'];
const ALLOWED_CONDITION_FIELDS = new Set([
  'phase',
  'protocol',
  'agent.present',
  'agent.id',
  'agent.riskLevel',
  'agent.dataClassification',
  'agent.dataSensitivity',
  'agent.tags',
  'agent.allowedModels',
  'agent.allowedTools',
  'key.present',
  'key.id',
  'key.scopes',
  'identity.present',
  'identity.id',
  'identity.type',
  'identity.attestation',
  'identity.status',
  'model.present',
  'model.id',
  'model.providerId',
  'model.status',
  'model.allowedForAgent',
  'model.riskLevel',
  'tool.present',
  'tool.id',
  'tool.mcpName',
  'tool.registered',
  'tool.allowlisted',
  'tool.status',
  'tool.type',
  'tool.riskLevel',
  'tool.requiresApproval',
  'tool.action',
  'tool.targetResource',
  'tool.paramsValid',
  'tool.targetValid',
  'tool.riskScore',
  'execution.present',
  'execution.requiresApproval',
  'execution.impact',
  'network.present',
  'network.destination',
  'network.host',
  'network.scheme',
  'network.allowlisted',
  'network.privateTarget',
  'content.promptInjectionScore',
  'content.jailbreakScore',
  'content.unsafeOutputScore',
  'content.trust',
  'content.direction',
  'response.piiCount',
  'response.piiTypes',
  'response.credentialCount',
  'response.credentialTypes',
  'response.unsafeOutputScore',
  'response.toolCallCount',
  'request.protocol',
  'request.streaming',
]);
const ALLOWED_CONDITION_OPERATORS = new Set(['eq', 'neq', 'in', 'not_in', 'gte', 'lte', 'gt', 'lt', 'contains', 'not_contains', 'exists', 'not_exists', 'matches', 'not_matches']);

export function nextVersion(version: string): string {
  const match = /^v(\d+)\.(\d+)$/.exec(version);
  if (!match) return 'v1.1';
  return `v${Number(match[1])}.${Number(match[2]) + 1}`;
}

function actionToOutcome(action: PolicyAction): 'allowed' | 'blocked' | 'redacted' | 'pending_approval' {
  if (action === 'allow') return 'allowed';
  if (action === 'deny') return 'blocked';
  if (action === 'redact') return 'redacted';
  return 'pending_approval';
}

function conditionValue(value: unknown): string {
  if (typeof value === 'string') return `"${value}"`;
  if (Array.isArray(value)) return `[${value.map((item) => JSON.stringify(item)).join(', ')}]`;
  return JSON.stringify(value);
}

export function formatCondition(condition: PolicyCondition): string {
  const symbols: Record<string, string> = {
    eq: '=',
    neq: '≠',
    in: '∈',
    not_in: '∉',
    gte: '≥',
    lte: '≤',
    gt: '>',
    lt: '<',
    contains: 'contains',
    not_contains: 'not contains',
    exists: 'exists',
    not_exists: 'not exists',
    matches: 'matches',
    not_matches: 'not matches',
  };
  if (condition.op === 'exists' || condition.op === 'not_exists') return `${condition.field} ${symbols[condition.op]}`;
  return `${condition.field} ${symbols[condition.op] ?? condition.op} ${conditionValue(condition.value)}`;
}

export class PolicyService {
  constructor(
    private readonly db: AppDatabase,
    private readonly audit: AuditService,
  ) {}

  listRows(): PolicyRow[] {
    return this.db.all<PolicyRow>('SELECT * FROM policies ORDER BY priority ASC, id ASC');
  }

  getRow(policyId: string): PolicyRow | undefined {
    return this.db.get<PolicyRow>('SELECT * FROM policies WHERE id = ?', policyId);
  }

  loadEvaluablePolicies(): EvaluablePolicy[] {
    return this.listRows().map((row) => ({
      id: row.id,
      name: row.name,
      category: row.category,
      priority: row.priority,
      action: row.action,
      enabled: Boolean(row.enabled),
      defaultDeny: Boolean(row.default_deny),
      severity: row.severity,
      version: row.version,
      conditions: JSON.parse(row.conditions_json) as PolicyCondition[],
    }));
  }

  /**
   * Evaluate the deterministic policy chain and persist a decision plus policy
   * hit evidence. Used by gateway inbound/tool/outbound phases and revalidation.
   */
  evaluateAndRecord(input: RecordDecisionInput): RecordedDecision {
    const decisionId = randomId('dec');
    const timestamp = new Date().toISOString();
    let policies: EvaluablePolicy[];
    try {
      policies = this.loadEvaluablePolicies();
    } catch (error) {
      throw new PolicyEvaluationError(`Policy store unavailable: ${(error as Error).message}`);
    }
    // Evaluable policies are parsed inside engine operations; condition shape errors surface below.
    let result: PolicyEvaluationResult;
    try {
      result = evaluatePolicies(policies, input.context, {
        phase: input.phase,
        requireGrant: input.requireGrant,
        defaultDeny: input.defaultDeny,
      });
    } catch (error) {
      throw new PolicyEvaluationError(error instanceof Error ? error.message : 'Policy evaluation failed');
    }

    const requireApproval = result.action === 'approval';
    const recorded: RecordedDecision = {
      decisionId,
      action: result.action,
      decisivePolicy: result.decisivePolicy,
      defaultDenyApplied: result.defaultDenyApplied,
      allowGranted: result.allowGranted,
      matches: result.matches,
      reason: result.reason,
      latencyMs: result.latencyMs,
      requireApproval,
      timestamp,
    };

    if (input.persist !== false) {
      const redactions = input.redactions ?? [];
      this.db.tx(() => {
        this.db.run(
          `INSERT INTO decisions (decision_id, request_id, trace_id, phase, action, decisive_policy_id, decisive_policy_version, default_deny_applied, require_approval, reason, matched_rules_json, redactions_json, latency_ms, timestamp)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          decisionId,
          input.requestId,
          input.traceId,
          input.phase,
          result.action,
          result.decisivePolicy?.policyId ?? null,
          result.decisivePolicy?.policyVersion ?? null,
          result.defaultDenyApplied ? 1 : 0,
          requireApproval ? 1 : 0,
          result.reason,
          JSON.stringify(result.matches),
          JSON.stringify(redactions),
          result.latencyMs,
          timestamp,
        );
        for (const match of result.matches) {
          this.db.run(
            `INSERT INTO policy_hits (policy_id, policy_version, request_id, trace_id, decision_id, agent_id, phase, outcome, decisive, latency_ms, timestamp)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            match.policyId,
            match.policyVersion,
            input.requestId,
            input.traceId,
            decisionId,
            input.agentId ?? input.context.agent.id ?? null,
            input.phase,
            actionToOutcome(match.action),
            match.decisive ? 1 : 0,
            result.latencyMs,
            timestamp,
          );
          this.db.run('UPDATE policies SET hit_count = hit_count + 1 WHERE id = ?', match.policyId);
        }
      });
    }
    return recorded;
  }

  getDecision(decisionId: string): DecisionRow | undefined {
    return this.db.get<DecisionRow>('SELECT * FROM decisions WHERE decision_id = ?', decisionId);
  }

  decisionsForRequest(requestId: string): DecisionRow[] {
    return this.db.all<DecisionRow>('SELECT * FROM decisions WHERE request_id = ? ORDER BY timestamp ASC', requestId);
  }

  private validateDraftFields(draft: PolicyDraftShape): void {
    if (draft.priority !== undefined && (!Number.isInteger(draft.priority) || draft.priority < 0 || draft.priority > 10000)) {
      throw new PolicyEvaluationError('priority must be an integer between 0 and 10000');
    }
    if (draft.action !== undefined && !VALID_ACTIONS.includes(draft.action)) {
      throw new PolicyEvaluationError(`action must be one of ${VALID_ACTIONS.join(', ')}`);
    }
    if (draft.severity !== undefined && !VALID_SEVERITIES.includes(draft.severity)) {
      throw new PolicyEvaluationError(`severity must be one of ${VALID_SEVERITIES.join(', ')}`);
    }
    if (draft.conditions !== undefined) {
      if (!validatePolicyConditions(draft.conditions)) throw new PolicyEvaluationError('conditions must be an array of { field, op, value? }');
      if (draft.conditions.length === 0) throw new PolicyEvaluationError('conditions must contain at least one condition; disable the policy explicitly instead of publishing an empty rule');
      for (const condition of draft.conditions) {
        if (!ALLOWED_CONDITION_FIELDS.has(condition.field)) {
          throw new PolicyEvaluationError(`Unknown condition field: ${String(condition.field).slice(0, 80)}. Allowed fields are the documented gateway authorization-context fields.`);
        }
        if (!ALLOWED_CONDITION_OPERATORS.has(condition.op)) {
          throw new PolicyEvaluationError(`Unsupported condition operator: ${String(condition.op).slice(0, 40)}`);
        }
        if (condition.op === 'matches' || condition.op === 'not_matches') {
          if (typeof condition.value !== 'string' || condition.value.length > 400) throw new PolicyEvaluationError(`${condition.field}: ${condition.op} requires a regex string (max 400 chars)`);
          try {
            new RegExp(condition.value, 'i');
          } catch {
            throw new PolicyEvaluationError(`${condition.field}: invalid regular expression`);
          }
        }
        if ((condition.op === 'in' || condition.op === 'not_in') && !Array.isArray(condition.value)) {
          throw new PolicyEvaluationError(`${condition.field}: ${condition.op} requires an array value`);
        }
        if (['gte', 'lte', 'gt', 'lt'].includes(condition.op) && typeof condition.value !== 'number') {
          throw new PolicyEvaluationError(`${condition.field}: ${condition.op} requires a numeric value`);
        }
        if (['eq', 'neq'].includes(condition.op) && condition.value === undefined) {
          throw new PolicyEvaluationError(`${condition.field}: ${condition.op} requires a value`);
        }
      }
      // Evaluate against a harmless context to validate operators/regexes before persisting.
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
            conditions: draft.conditions,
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
    }
    if (draft.name !== undefined && (typeof draft.name !== 'string' || draft.name.trim().length < 3)) throw new PolicyEvaluationError('name is too short');
    if (draft.description !== undefined && typeof draft.description !== 'string') throw new PolicyEvaluationError('description must be a string');
  }

  setEnabled(policyId: string, enabled: boolean, actor: string): PolicyRow {
    const row = this.getRow(policyId);
    if (!row) throw new PolicyEvaluationError(`Policy not found: ${policyId}`);
    const now = new Date().toISOString();
    this.db.tx(() => {
      this.db.run('UPDATE policies SET enabled = ?, updated_at = ? WHERE id = ?', enabled ? 1 : 0, now, policyId);
      this.audit.append({
        event_type: enabled ? 'policy.enabled' : 'policy.disabled',
        stage: 'system',
        action: enabled ? 'Policy enabled' : 'Policy disabled',
        summary: `${row.name} (${row.id}) was ${enabled ? 'enabled' : 'disabled'} in the live local rule set.`,
        outcome: 'success',
        actor,
        policy_id: policyId,
      });
    });
    return this.getRow(policyId) as PolicyRow;
  }

  saveDraft(policyId: string, draft: PolicyDraftShape, actor: string): { draft: PolicyDraftShape } {
    const row = this.getRow(policyId);
    if (!row) throw new PolicyEvaluationError(`Policy not found: ${policyId}`);
    this.validateDraftFields(draft);
    const currentDraft = row.draft_json ? (JSON.parse(row.draft_json) as PolicyDraftShape) : {};
    const nextDraft = { ...currentDraft, ...draft };
    this.validateDraftFields(nextDraft);
    this.db.tx(() => {
      this.db.run('UPDATE policies SET draft_json = ?, updated_at = ? WHERE id = ?', JSON.stringify(nextDraft), new Date().toISOString(), policyId);
      this.audit.append({
        event_type: 'policy.draft_updated',
        stage: 'system',
        action: 'Policy draft updated',
        summary: `Draft changes saved for ${row.name} (${row.id}); not active until published.`,
        outcome: 'success',
        actor,
        policy_id: policyId,
      });
    });
    return { draft: nextDraft };
  }

  discardDraft(policyId: string, actor: string): PolicyRow {
    const row = this.getRow(policyId);
    if (!row) throw new PolicyEvaluationError(`Policy not found: ${policyId}`);
    this.db.tx(() => {
      this.db.run('UPDATE policies SET draft_json = NULL, updated_at = ? WHERE id = ?', new Date().toISOString(), policyId);
      this.audit.append({
        event_type: 'policy.draft_discarded',
        stage: 'system',
        action: 'Policy draft discarded',
        summary: `Draft changes for ${row.name} (${row.id}) were discarded. Active version remains ${row.version}.`,
        outcome: 'success',
        actor,
        policy_id: policyId,
      });
    });
    return this.getRow(policyId) as PolicyRow;
  }

  publish(policyId: string, changeNote: string, actor: string, fields?: PolicyDraftShape): PolicyRow {
    const row = this.getRow(policyId);
    if (!row) throw new PolicyEvaluationError(`Policy not found: ${policyId}`);
    if (!changeNote || changeNote.trim().length < 5) throw new PolicyEvaluationError('A change note of at least 5 characters is required');
    const existingDraft = row.draft_json ? (JSON.parse(row.draft_json) as PolicyDraftShape) : {};
    const incoming = fields ?? {};
    const draft: PolicyDraftShape = { ...existingDraft, ...incoming };
    if (Object.keys(draft).length > 0) this.validateDraftFields(draft);

    const next = nextVersion(row.version);
    const now = new Date().toISOString();
    const nextFields = {
      name: draft.name ?? row.name,
      description: draft.description ?? row.description,
      priority: draft.priority ?? row.priority,
      action: draft.action ?? row.action,
      severity: draft.severity ?? row.severity,
      owner: draft.owner ?? row.owner,
      scope: draft.scope ?? row.scope,
      conditions: draft.conditions ?? (JSON.parse(row.conditions_json) as PolicyCondition[]),
      enabled: Boolean(row.enabled),
      default_deny: Boolean(row.default_deny),
      version: next,
    };
    const snapshot = { id: row.id, ...nextFields };
    this.db.tx(() => {
      this.db.run(
        `UPDATE policies SET name = ?, description = ?, priority = ?, action = ?, severity = ?, owner = ?, scope = ?, conditions_json = ?, draft_json = NULL, version = ?, updated_at = ?, last_published_at = ? WHERE id = ?`,
        nextFields.name,
        nextFields.description,
        nextFields.priority,
        nextFields.action,
        nextFields.severity,
        nextFields.owner,
        nextFields.scope,
        JSON.stringify(nextFields.conditions),
        next,
        now,
        now,
        policyId,
      );
      this.db.run('UPDATE policy_versions SET is_current = 0 WHERE policy_id = ?', policyId);
      this.db.run(
        'INSERT INTO policy_versions (policy_id, version, snapshot_json, summary, author, published_at, is_current) VALUES (?, ?, ?, ?, ?, ?, 1)',
        policyId,
        next,
        JSON.stringify(snapshot),
        changeNote.trim(),
        actor,
        now,
      );
      this.audit.append({
        event_type: 'policy.published',
        stage: 'system',
        action: 'Policy published',
        summary: `${row.name} published as ${next} (previous ${row.version}) by ${actor}. Note: ${changeNote.trim()}`,
        outcome: 'success',
        actor,
        policy_id: policyId,
      });
    });
    return this.getRow(policyId) as PolicyRow;
  }

  rollback(policyId: string, targetVersion: string, reason: string, actor: string): PolicyRow {
    const row = this.getRow(policyId);
    if (!row) throw new PolicyEvaluationError(`Policy not found: ${policyId}`);
    if (targetVersion === row.version) throw new PolicyEvaluationError('Target version is already current');
    const versionRow = this.db.get<PolicyVersionRow>(
      'SELECT * FROM policy_versions WHERE policy_id = ? AND version = ? ORDER BY id DESC LIMIT 1',
      policyId,
      targetVersion,
    );
    if (!versionRow) throw new PolicyEvaluationError(`Version ${targetVersion} was not found for ${policyId}`);
    const snapshot = JSON.parse(versionRow.snapshot_json) as {
      name: string;
      description: string;
      priority: number;
      action: PolicyAction;
      severity: PolicySeverity;
      owner: string;
      scope: string;
      conditions: PolicyCondition[];
    };
    const next = nextVersion(row.version);
    const now = new Date().toISOString();
    const changeNote = reason?.trim() || `Rollback to ${targetVersion} snapshot`;
    const newSnapshot = {
      ...snapshot,
      id: row.id,
      version: next,
      enabled: Boolean(row.enabled),
      defaultDeny: Boolean(row.default_deny),
    };
    this.db.tx(() => {
      this.db.run(
        `UPDATE policies SET name = ?, description = ?, priority = ?, action = ?, severity = ?, owner = ?, scope = ?, conditions_json = ?, draft_json = NULL, version = ?, updated_at = ?, last_published_at = ? WHERE id = ?`,
        snapshot.name,
        snapshot.description,
        snapshot.priority,
        snapshot.action,
        snapshot.severity,
        snapshot.owner,
        snapshot.scope,
        JSON.stringify(snapshot.conditions),
        next,
        now,
        now,
        policyId,
      );
      this.db.run('UPDATE policy_versions SET is_current = 0 WHERE policy_id = ?', policyId);
      this.db.run(
        'INSERT INTO policy_versions (policy_id, version, snapshot_json, summary, author, published_at, is_current) VALUES (?, ?, ?, ?, ?, ?, 1)',
        policyId,
        next,
        JSON.stringify(newSnapshot),
        `Rollback to ${targetVersion} snapshot. ${changeNote}`.trim(),
        actor,
        now,
      );
      this.audit.append({
        event_type: 'policy.rolled_back',
        stage: 'system',
        action: 'Policy rolled back',
        summary: `${row.name} rolled back to ${targetVersion} snapshot as new version ${next}. Note: ${changeNote}`,
        outcome: 'success',
        actor,
        policy_id: policyId,
      });
    });
    return this.getRow(policyId) as PolicyRow;
  }

  serializePolicy(row: PolicyRow): Record<string, unknown> {
    const versions = this.db.all<PolicyVersionRow>('SELECT * FROM policy_versions WHERE policy_id = ? ORDER BY id DESC', row.id);
    const hits = this.db.all<PolicyHitRow>('SELECT * FROM policy_hits WHERE policy_id = ? ORDER BY id DESC LIMIT 25', row.id);
    const since = new Date(Date.now() - 86_400_000).toISOString();
    const hitCount24h = this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM policy_hits WHERE policy_id = ? AND timestamp >= ?', row.id, since)?.count ?? 0;
    const conditions = JSON.parse(row.conditions_json) as PolicyCondition[];
    const draft = row.draft_json ? (JSON.parse(row.draft_json) as PolicyDraftShape) : null;
    return {
      id: row.id,
      name: row.name,
      description: row.description,
      category: row.category,
      priority: row.priority,
      action: row.action,
      enabled: Boolean(row.enabled),
      defaultDeny: Boolean(row.default_deny),
      version: row.version,
      status: row.status,
      severity: row.severity,
      owner: row.owner,
      scope: row.scope,
      matchConditions: conditions.map(formatCondition),
      conditions,
      draft,
      hitCount24h,
      totalHits: row.hit_count,
      updatedAt: row.updated_at,
      lastPublishedAt: row.last_published_at,
      versions: versions.map((version) => ({
        version: version.version,
        publishedAt: version.published_at,
        author: version.author,
        summary: version.summary,
        status: version.is_current ? 'current' : 'superseded',
      })),
      hitHistory: hits.map((hit) => ({
        id: `hit-${hit.id}`,
        timestamp: hit.timestamp,
        agentId: hit.agent_id ?? 'system',
        requestId: hit.request_id,
        traceId: hit.trace_id,
        decisionId: hit.decision_id ?? '—',
        outcome: hit.outcome,
        latencyMs: hit.latency_ms,
        decisive: Boolean(hit.decisive),
        phase: hit.phase,
      })),
    };
  }
}
