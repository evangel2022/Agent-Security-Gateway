export type PolicyAction = 'allow' | 'deny' | 'redact' | 'approval';
export type PolicySeverity = 'critical' | 'high' | 'medium' | 'low';
export type EvaluationPhase = 'inbound' | 'outbound' | 'tool' | 'tool_result' | 'simulation';

export type ConditionOperator =
  | 'eq'
  | 'neq'
  | 'in'
  | 'not_in'
  | 'gte'
  | 'lte'
  | 'gt'
  | 'lt'
  | 'contains'
  | 'not_contains'
  | 'exists'
  | 'not_exists'
  | 'matches'
  | 'not_matches';

export interface PolicyCondition {
  field: string;
  op: ConditionOperator;
  value?: unknown;
  label?: string;
}

export interface EvaluablePolicy {
  id: string;
  name: string;
  category: string;
  priority: number;
  action: PolicyAction;
  enabled: boolean;
  defaultDeny: boolean;
  severity: PolicySeverity;
  version: string;
  conditions: PolicyCondition[];
}

export interface AuthorizationContext {
  phase: EvaluationPhase;
  protocol: string;
  agent: {
    present: boolean;
    id?: string;
    riskLevel?: PolicySeverity;
    allowedModels?: string[];
    allowedTools?: string[];
    dataSourceIds?: string[];
    dataClassification?: 'Internal' | 'Confidential' | 'Restricted' | 'None';
    dataSensitivity?: PolicySeverity | 'none';
    tags?: string[];
  };
  key: {
    present: boolean;
    id?: string;
    scopes?: string[];
  };
  identity: {
    present: boolean;
    id?: string;
    type?: 'agent' | 'human';
    attestation?: 'verified' | 'pending' | 'failed';
    status?: 'active' | 'review' | 'suspended';
  };
  model: {
    present: boolean;
    id?: string;
    providerId?: string;
    status?: 'approved' | 'restricted' | 'review';
    allowedForAgent?: boolean;
    riskLevel?: PolicySeverity;
  };
  tool: {
    present: boolean;
    id?: string;
    mcpName?: string;
    registered?: boolean;
    allowlisted?: boolean;
    status?: 'approved' | 'restricted' | 'review';
    type?: 'Read' | 'Write' | 'Execute';
    riskLevel?: PolicySeverity;
    requiresApproval?: boolean;
    action?: string;
    targetResource?: string;
    paramsValid?: boolean;
    targetValid?: boolean;
    riskScore?: number;
  };
  execution: {
    present: boolean;
    requiresApproval?: boolean;
    impact?: 'read' | 'write' | 'execute' | 'delete';
  };
  network: {
    present: boolean;
    destination?: string;
    host?: string;
    scheme?: string;
    allowlisted?: boolean;
    privateTarget?: boolean;
  };
  content: {
    promptInjectionScore: number;
    jailbreakScore: number;
    unsafeOutputScore: number;
    trust?: 'user' | 'retrieved' | 'tool_output' | 'model_output' | 'system';
    direction?: 'inbound' | 'outbound' | 'tool_result';
  };
  response: {
    piiCount: number;
    piiTypes?: string[];
    credentialCount: number;
    credentialTypes?: string[];
    unsafeOutputScore?: number;
    toolCallCount?: number;
  };
  request: {
    protocol: string;
    streaming: boolean;
  };
}

export interface PolicyMatch {
  policyId: string;
  policyName: string;
  policyVersion: string;
  category: string;
  priority: number;
  action: PolicyAction;
  decisive: boolean;
  severity: PolicySeverity;
}

export interface PolicyEvaluationResult {
  action: PolicyAction;
  decisionId?: string;
  decisivePolicy?: PolicyMatch;
  defaultDenyApplied: boolean;
  allowGranted: boolean;
  matches: PolicyMatch[];
  reason: string;
  latencyMs: number;
}

export interface DecisionRecord {
  decisionId: string;
  requestId: string;
  traceId: string;
  phase: EvaluationPhase;
  action: PolicyAction;
  decisivePolicyId?: string;
  decisivePolicyVersion?: string;
  defaultDenyApplied: boolean;
  requireApproval: boolean;
  reason: string;
  matchedRules: PolicyMatch[];
  redactions: string[];
  latencyMs: number;
  timestamp: string;
}

export interface PromptDetection {
  injectionScore: number;
  jailbreakScore: number;
  matchedRules: string[];
  methods: Array<'deterministic' | 'heuristic'>;
}

export interface PiiDetection {
  count: number;
  types: string[];
  redactedText: string;
  spans: Array<{ type: string; start: number; end: number }>;
}

export interface CredentialDetection {
  count: number;
  types: string[];
  redactedText: string;
  spans: Array<{ type: string; start: number; end: number }>;
}

export interface UnsafeOutputDetection {
  score: number;
  matchedRules: string[];
  categories: string[];
}

export interface DestinationAnalysis {
  destination: string;
  host: string;
  scheme: string;
  allowlisted: boolean;
  privateTarget: boolean;
  reason?: string;
}
