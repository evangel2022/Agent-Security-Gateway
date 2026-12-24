import type {
  AuthorizationContext,
  EvaluationPhase,
  EvaluablePolicy,
  PolicyAction,
  PolicyCondition,
  PolicyEvaluationResult,
  PolicyMatch,
} from './types';

export class PolicyEvaluationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyEvaluationError';
  }
}

function resolveField(context: AuthorizationContext, field: string): { found: boolean; value: unknown } {
  // Only traverse own properties of plain objects; never invoke getters or prototype paths.
  const parts = field.split('.');
  let cursor: unknown = context;
  for (const part of parts) {
    if (part === '__proto__' || part === 'constructor' || part === 'prototype') {
      return { found: false, value: undefined };
    }
    if (cursor === null || cursor === undefined || typeof cursor !== 'object') {
      return { found: false, value: undefined };
    }
    if (!Object.prototype.hasOwnProperty.call(cursor, part)) {
      return { found: false, value: undefined };
    }
    cursor = (cursor as Record<string, unknown>)[part];
  }
  return { found: true, value: cursor };
}

function checkCondition(condition: PolicyCondition, context: AuthorizationContext): boolean {
  const { found, value } = resolveField(context, condition.field);
  const { op } = condition;

  if (op === 'exists') return found && value !== null && value !== undefined;
  if (op === 'not_exists') return !found || value === null || value === undefined;
  if (!found) return false;

  switch (op) {
    case 'eq':
      return value === condition.value;
    case 'neq':
      return value !== condition.value;
    case 'in':
      if (!Array.isArray(condition.value)) throw new PolicyEvaluationError(`Condition ${condition.field}: "in" requires an array`);
      return condition.value.includes(value);
    case 'not_in':
      if (!Array.isArray(condition.value)) throw new PolicyEvaluationError(`Condition ${condition.field}: "not_in" requires an array`);
      return !condition.value.includes(value);
    case 'gte':
      return typeof value === 'number' && typeof condition.value === 'number' && value >= condition.value;
    case 'lte':
      return typeof value === 'number' && typeof condition.value === 'number' && value <= condition.value;
    case 'gt':
      return typeof value === 'number' && typeof condition.value === 'number' && value > condition.value;
    case 'lt':
      return typeof value === 'number' && typeof condition.value === 'number' && value < condition.value;
    case 'contains':
      if (Array.isArray(value)) return value.includes(condition.value);
      if (typeof value === 'string' && typeof condition.value === 'string') return value.includes(condition.value);
      return false;
    case 'not_contains':
      if (Array.isArray(value)) return !value.includes(condition.value);
      if (typeof value === 'string' && typeof condition.value === 'string') return !value.includes(condition.value);
      return true;
    case 'matches':
      if (typeof value !== 'string' || typeof condition.value !== 'string') return false;
      try {
        return new RegExp(condition.value, 'i').test(value);
      } catch {
        throw new PolicyEvaluationError(`Condition ${condition.field}: invalid regular expression`);
      }
    case 'not_matches':
      if (typeof value !== 'string' || typeof condition.value !== 'string') return false;
      try {
        return !new RegExp(condition.value, 'i').test(value);
      } catch {
        throw new PolicyEvaluationError(`Condition ${condition.field}: invalid regular expression`);
      }
    default:
      throw new PolicyEvaluationError(`Unsupported condition operator: ${String(op)}`);
  }
}

export function validatePolicyConditions(conditions: unknown): conditions is PolicyCondition[] {
  if (!Array.isArray(conditions)) return false;
  return conditions.every(
    (item) =>
      Boolean(item) &&
      typeof item === 'object' &&
      typeof (item as PolicyCondition).field === 'string' &&
      typeof (item as PolicyCondition).op === 'string',
  );
}

export interface EvaluateOptions {
  /** Model / tool traffic requires an explicit allow grant; outbound inspection does not. */
  requireGrant?: boolean;
  defaultDeny?: boolean;
  phase?: EvaluationPhase;
}

const ACTION_TO_TEXT: Record<PolicyAction, string> = {
  allow: 'allow',
  deny: 'deny',
  redact: 'redact',
  approval: 'approval required',
};

export function evaluatePolicies(
  policies: EvaluablePolicy[],
  context: AuthorizationContext,
  options: EvaluateOptions = {},
): PolicyEvaluationResult {
  const started = performance.now();
  const ordered = [...policies].sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));
  const matches: PolicyMatch[] = [];
  let allowGranted = false;
  let decisive: PolicyMatch | undefined;

  for (const policy of ordered) {
    if (!policy.enabled) continue;
    let matched = false;
    for (const condition of policy.conditions) {
      if (!checkCondition(condition, context)) {
        matched = false;
        break;
      }
      matched = true;
    }
    if (!matched) continue;

    const isDecisive = policy.action !== 'allow' && decisive === undefined;
    if (policy.action === 'allow') allowGranted = true;
    const match: PolicyMatch = {
      policyId: policy.id,
      policyName: policy.name,
      policyVersion: policy.version,
      category: policy.category,
      priority: policy.priority,
      action: policy.action,
      decisive: isDecisive,
      severity: policy.severity,
    };
    matches.push(match);
    if (isDecisive) decisive = match;
  }

  const phase = options.phase ?? context.phase;
  const requireGrant = options.requireGrant ?? (phase === 'inbound' || phase === 'tool');
  const defaultDeny = options.defaultDeny ?? true;

  let action: PolicyAction;
  let defaultDenyApplied = false;
  let reason: string;

  if (decisive) {
    action = decisive.action;
    reason = `${decisive.policyName} (priority ${decisive.priority}, ${decisive.action}); matched at version ${decisive.policyVersion}.`;
  } else if (requireGrant && !allowGranted && defaultDeny) {
    action = 'deny';
    defaultDenyApplied = true;
    reason = 'Default deny: no allow policy granted this request.';
  } else if (requireGrant && !allowGranted && !defaultDeny) {
    action = 'allow';
    reason = 'No allow grant matched, but default deny is disabled for this evaluation phase.';
  } else {
    action = 'allow';
    reason = allowGranted
      ? 'Allowed by an explicit allow policy; no deny, redact or approval rule matched.'
      : 'No decisive policy matched; allowed for this non-grant phase.';
  }

  // Keep only actually decisive action reflected in reason semantics; ensure an allow grant cannot
  // override a later deny/redact/approval. All matching rules remain visible for explainability.
  if (decisive) {
    for (const match of matches) {
      if (match.policyId !== decisive.policyId) match.decisive = false;
    }
  }

  const latencyMs = Number((performance.now() - started).toFixed(3));
  return {
    action,
    decisivePolicy: decisive,
    defaultDenyApplied,
    allowGranted,
    matches,
    reason: `${reason} Action: ${ACTION_TO_TEXT[action]}.`,
    latencyMs,
  };
}
