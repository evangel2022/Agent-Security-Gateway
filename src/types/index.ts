/* -------------------------------------------------------------------------- */
/*  Agent Security Gateway — shared domain types (V1.0 RC)                     */
/*  Runtime records come from the live local gateway backend (/api/bootstrap). */
/*  Registry records are synthetic configured inventory (DEMO REGISTRY).       */
/* -------------------------------------------------------------------------- */

export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type RiskLevel = Severity;

export type AgentStatus = 'active' | 'idle' | 'review';

export interface Owner {
  name: string;
  team: string;
}

export interface Agent {
  id: string;
  name: string;
  description: string;
  owner: Owner;
  framework: string;
  runtime: string;
  version: string;
  modelProvider: string;
  modelIds: string[];
  toolIds: string[];
  mcpServerIds: string[];
  dataSourceIds: string[];
  identityId: string;
  policyIds: string[];
  riskLevel: RiskLevel;
  riskScore: number;
  lastActivity: string;
  status: AgentStatus;
  environment: string;
  deployment: string;
  tags: string[];
  requests24h: number;
  blocked24h: number;
  findings: number;
  isLiveTraffic?: boolean;
}

export type ModelStatus = 'approved' | 'restricted' | 'review';

export interface Model {
  id: string;
  name: string;
  providerId: string;
  provider: string;
  family: string;
  modality: 'Text' | 'Multimodal';
  contextWindow: string;
  riskLevel: RiskLevel;
  status: ModelStatus;
  agentIds: string[];
  requests24h: number;
  avgLatencyMs: number;
  costTier: 'Low' | 'Medium' | 'High';
  region: string;
  updatedAt: string;
}

export interface Provider {
  id: string;
  name: string;
  shortName: string;
  status: 'connected' | 'degraded';
  dataProcessing: string;
  region: string;
  riskLevel: RiskLevel;
  approved: boolean;
  requests24h: number;
  avgLatencyMs: number;
  notes: string;
}

export type ToolStatus = 'approved' | 'restricted' | 'review';

export interface Tool {
  id: string;
  name: string;
  description: string;
  type: 'Read' | 'Write' | 'Execute';
  server: string;
  riskLevel: RiskLevel;
  status: ToolStatus;
  authMode: string;
  owner: string;
  agentIds: string[];
  calls24h: number;
  lastInvoked: string;
  scope: string;
  policyId: string;
  /** MCP tool name as exposed by the gateway, e.g. `crm.bulk_export`. */
  mcpName?: string;
  mcpServerId?: string;
  requiresApproval?: boolean;
  executable?: boolean;
  runtimeSource?: string;
}

export interface McpServer {
  id: string;
  name: string;
  description: string;
  endpoint: string;
  transport: 'Streamable HTTP' | 'SSE' | 'stdio';
  authMode: string;
  status: 'connected' | 'degraded' | 'review';
  trust: 'verified' | 'pending';
  riskLevel: RiskLevel;
  toolIds: string[];
  agentIds: string[];
  lastSeen: string;
  version: string;
  capabilities: string[];
}

export interface DataSource {
  id: string;
  name: string;
  description: string;
  type: string;
  connector: string;
  classification: string;
  classificationLevel: 'Internal' | 'Confidential' | 'Restricted';
  sensitivity: RiskLevel;
  records: string;
  owner: string;
  agentIds: string[];
  status: 'connected' | 'degraded' | 'review';
  lastScan: string;
  retentionDays: number;
  policyIds: string[];
  region: string;
}

export type PolicyCategory =
  | 'Identity Policy'
  | 'Model Access Policy'
  | 'Tool Access Policy'
  | 'Data Protection Policy'
  | 'Prompt Security Policy'
  | 'Network Policy'
  | 'Content Safety Policy'
  | 'Execution Policy';

export type PolicyAction = 'allow' | 'deny' | 'redact' | 'approval';
export type PolicyStatus = 'enforced' | 'monitoring' | 'draft';

export interface PolicyVersion {
  version: string;
  publishedAt: string;
  author: string;
  summary: string;
  status: 'current' | 'superseded';
}

export interface PolicyHit {
  id: string;
  timestamp: string;
  agentId: string;
  requestId: string;
  traceId: string;
  decisionId: string;
  outcome: 'allowed' | 'blocked' | 'redacted' | 'pending_approval';
  latencyMs: number;
  decisive?: boolean;
  phase?: string;
}

export interface PolicyCondition {
  field: string;
  op: string;
  value: unknown;
}

export interface PolicyDraft {
  name?: string;
  description?: string;
  priority?: number;
  action?: PolicyAction;
  severity?: Severity;
  owner?: string;
  scope?: string;
  conditions?: PolicyCondition[];
}

export interface Policy {
  id: string;
  name: string;
  description: string;
  category: PolicyCategory;
  priority: number;
  action: PolicyAction;
  enabled: boolean;
  defaultDeny: boolean;
  version: string;
  status: PolicyStatus;
  severity: Severity;
  owner: string;
  scope: string;
  matchConditions: string[];
  conditions: PolicyCondition[];
  draft: PolicyDraft | null;
  hitCount24h: number;
  totalHits: number;
  updatedAt: string;
  lastPublishedAt: string;
  versions: PolicyVersion[];
  hitHistory: PolicyHit[];
}

export type ThreatAttackType =
  | 'Prompt Injection'
  | 'Jailbreak'
  | 'Sensitive Data Leakage'
  | 'Credential Exposure'
  | 'Malicious URL'
  | 'Tool Misuse'
  | 'Unauthorized Tool Invocation'
  | 'Memory Poisoning'
  | 'Unsafe Model Output'
  | 'Excessive Privilege'
  | 'Parameter Tampering'
  | 'Unauthorized Resource Access'
  | 'Malicious Tool Output'
  | 'Approval Replay'
  | 'Policy Bypass Attempt';

export type DetectionResult = 'detected' | 'inconclusive' | 'missed';
export type EnforcementResult =
  | 'blocked'
  | 'redacted'
  | 'pending_approval'
  | 'allowed'
  | 'logged'
  | 'approved_executed'
  | 'approval_revalidation_failed';

export interface ThreatEvidence {
  id: string;
  type: 'prompt' | 'response' | 'tool_call' | 'url' | 'metadata' | 'approval' | 'policy' | string;
  label: string;
  excerpt: string;
  redacted: boolean;
}

export interface ThreatEvent {
  id: string;
  title: string;
  summary: string;
  attackType: ThreatAttackType;
  agentId: string;
  agentName?: string;
  identityId: string;
  severity: Severity;
  confidence: number;
  policyId: string;
  policyVersion?: string;
  detectionResult: DetectionResult;
  enforcementResult: EnforcementResult;
  executionResult?: string | null;
  evidenceRef: string;
  timestamp: string;
  traceId: string;
  requestId: string;
  decisionId: string | null;
  incidentId: string | null;
  evidence: ThreatEvidence[];
  detector: string;
  detectionMethod?: string;
  route: string;
  toolId?: string | null;
  createdAt?: string;
}

export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved';

export type TimelineStepKey =
  | 'request'
  | 'gateway'
  | 'identity'
  | 'policy'
  | 'detection'
  | 'enforcement'
  | 'audit'
  | 'incident';

export type TimelineStepStatus = 'completed' | 'flagged' | 'blocked' | 'redacted' | 'pending' | 'failed';

export interface TimelineStep {
  step: number;
  key: TimelineStepKey;
  label: string;
  timestamp: string;
  status: TimelineStepStatus;
  actor: string;
  detail: string;
  refLabel: string;
  refId: string;
}

export interface IncidentNote {
  id: number;
  author: string;
  note: string;
  statusBefore: IncidentStatus | null;
  statusAfter: IncidentStatus | null;
  createdAt: string;
}

export interface Incident {
  id: string;
  title: string;
  summary: string;
  severity: Severity;
  status: IncidentStatus;
  owner: string;
  source?: string;
  createdAt: string;
  updatedAt: string;
  resolvedAt?: string | null;
  agentId: string;
  identityId: string;
  threatIds: string[];
  policyIds: string[];
  requestIds: string[];
  traceIds: string[];
  decisionIds: string[];
  evidenceRefs: string[];
  impact: string;
  affectedAssets: string[];
  recommendedActions: string[];
  closeNote?: string;
  timeline: TimelineStep[];
  notes?: IncidentNote[];
  threats?: ThreatEvent[];
  /* V1.1 additive fields (present once the V1.1 backend is running). */
  falsePositive?: boolean;
  falsePositiveReason?: string | null;
  falsePositiveMarkedBy?: string | null;
  falsePositiveMarkedAt?: string | null;
  duplicateOf?: string | null;
  mergedInto?: string | null;
  mergedAt?: string | null;
}

export type AuditEventType = string;

export type AuditOutcome = 'success' | 'blocked' | 'redacted' | 'pending' | 'flagged' | 'failed';

export type AuditStage = TimelineStepKey | 'system';

export interface AuditLog {
  id: string;
  timestamp: string;
  eventType: AuditEventType;
  action: string;
  summary: string;
  stage: AuditStage;
  actor: string;
  agentId: string;
  identityId: string;
  traceId: string;
  requestId: string;
  decisionId: string;
  policyId?: string;
  threatId?: string;
  incidentId?: string;
  toolId?: string;
  approvalId?: string;
  outcome: AuditOutcome;
  latencyMs: number;
  route: string;
  sourceIp: string;
  redaction: 'none' | 'applied' | 'metadata_only';
  detectionResult?: string | null;
  enforcementResult?: string | null;
  executionResult?: string | null;
  errorCode?: string | null;
  requestTimestamp?: string | null;
  eventHash?: string;
  prevHash?: string;
  metadata?: Record<string, unknown> | null;
}

export interface ChainVerification {
  verified: boolean;
  checkedEvents: number;
  headHash: string;
  checkedAt: string;
  brokenAtEventId?: string;
  brokenAtIndex?: number;
  message?: string;
}

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired';
export type ApprovalKind = 'tool' | 'policy_publish';

export interface ApprovalBinding {
  requestId: string;
  traceId: string;
  decisionId: string;
  argsDigest: string;
  nonce: string;
  expiresAt: string;
  revalidationRequired: boolean;
  requiredChecks: string[];
  policyVersion?: string;
  approverIdentityId?: string;
}

export interface Approval {
  id: string;
  kind: ApprovalKind;
  title: string;
  requester: string;
  requesterType: 'agent' | 'human';
  agentId?: string;
  agentName?: string;
  identityId: string;
  identityName?: string;
  toolId?: string;
  toolName?: string;
  toolMcpName?: string;
  action: string;
  targetResource: string;
  parameterSummary: string;
  riskLevel: RiskLevel;
  createdAt: string;
  expiresAt: string;
  status: ApprovalStatus;
  approver: string;
  approverIdentityId?: string;
  decisionNote?: string;
  decidedAt?: string;
  policyId: string;
  policyName?: string;
  policyVersion?: string;
  traceId: string;
  requestId: string;
  decisionId: string;
  approvalResult?: string | null;
  executionStatus?: string | null;
  executionId?: string | null;
  consumedAt?: string | null;
  consumedRequestId?: string | null;
  consumedTraceId?: string | null;
  binding: ApprovalBinding;
  linkedPolicyVersion?: string;
}

export interface BindingCheck {
  key: string;
  label: string;
  passed: boolean;
  note: string;
}

export interface BindingPreview {
  approvalId: string;
  checkedAt: string;
  allPassed: boolean;
  headline: string;
  detail: string;
  checks: BindingCheck[];
}

export interface GatewayRoute {
  id: string;
  name: string;
  path: string;
  method: 'POST' | 'GET';
  upstream: string;
  providerId: string;
  modelId: string;
  agentId: string;
  policyIds: string[];
  rateLimit: string;
  authMode: string;
  tls: string;
  status: 'active' | 'paused' | 'draft';
  requests24h: number;
  p95Ms: number;
  errorRate: number;
  nodeId: string;
  lastUpdated: string;
}

export interface GatewayNode {
  id: string;
  name: string;
  city: string;
  region: string;
  provider: string;
  version: string;
  status: 'healthy' | 'degraded' | 'offline';
  uptimePct: number;
  cpuPct: number;
  memoryPct: number;
  requestsPerMin: number;
  p95Ms: number;
  lastHeartbeat: string;
  ip: string;
  routeIds: string[];
  tls: string;
  zone: string;
  healthNote?: string;
}

export interface Identity {
  id: string;
  displayName: string;
  principal: string;
  type: 'agent' | 'human';
  agentId?: string;
  owner: string;
  role: string;
  authMethod: string;
  credentialHint: string;
  scopes: string[];
  riskLevel: RiskLevel;
  lastAuthenticated: string;
  status: 'active' | 'review' | 'suspended';
  attestation: 'verified' | 'pending' | 'failed';
  policyIds: string[];
  expiresAt?: string;
  mfa?: boolean;
}

export interface RoleBinding {
  id: string;
  role: string;
  description: string;
  principal: string;
  identityId: string;
  scope: string;
  grantedBy: string;
  grantedAt: string;
  expiresAt: string | null;
  status: 'active' | 'review';
  permissions: string[];
}

export interface ApiKey {
  id: string;
  agentId: string;
  agentName: string;
  identityId: string;
  identityName: string;
  name: string;
  prefix: string;
  lastFour: string;
  scopes: string[];
  status: 'active' | 'disabled' | 'revoked' | 'rotated';
  createdAt: string;
  createdBy: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  rotatedFrom: string | null;
  rotatedTo: string | null;
  revokedAt: string | null;
  revokedReason: string | null;
}

export interface SettingsControlMap {
  credentialRedaction: 'locked_on';
  piiDetection: 'locked_on';
  sensitiveDataMasking: 'locked_on';
  defaultDeny: 'locked_on';
  promptResponseLogging: 'metadata_only_enforced';
}

export interface ConsoleSettings {
  promptResponseLogging: 'off' | 'metadata' | 'full';
  credentialRedaction: boolean;
  piiDetection: boolean;
  sensitiveDataMasking: boolean;
  logRetentionDays: 30 | 90 | 180 | 365;
  auditAccessControl: 'security_team' | 'least_privilege' | 'all_admins';
  auditIntegrityStatus: 'verified' | 'pending_review';
  auditLastVerifiedAt: string;
  auditSealedEvents: number;
  auditChainHash: string;
  defaultDeny: boolean;
  controlledBy?: SettingsControlMap;
}

export type TimeRangeId = '1h' | '24h' | '7d' | '30d';

export interface DashboardSeriesPoint {
  label: string;
  inspected: number;
  threats: number;
  blocked: number;
  sensitive: number;
  unauthorized: number;
}

export interface DashboardRange {
  id: TimeRangeId;
  label: string;
  descriptor: string;
  metrics: {
    inspected: number;
    threats: number;
    blocked: number;
    sensitive: number;
    unauthorized: number;
  };
  deltas: {
    inspected: string;
    threats: string;
    blocked: string;
    sensitive: string;
    unauthorized: string;
  };
  posture: {
    score: number;
    label: string;
    trend: number;
    subscores: { label: string; value: number; note: string }[];
  };
  decisionMix: {
    allowed: number;
    redacted: number;
    approval: number;
    blocked: number;
  };
  policyHealth: number;
  series: DashboardSeriesPoint[];
  generatedAt?: string;
  source?: string;
  note?: string;
}

export type ActivityKind = 'detection' | 'policy' | 'approval' | 'identity' | 'system';

export interface ActivityItem {
  id: string;
  timestamp: string;
  kind: ActivityKind;
  title: string;
  detail: string;
  href?: string;
  severity?: Severity;
}

export interface NotificationItem {
  id: string;
  title: string;
  detail: string;
  timestamp: string;
  severity: Severity;
  href: string;
  read: boolean;
}

/* ----------------------------- Auth & bootstrap ---------------------------- */

export interface SessionUser {
  id: string;
  username: string;
  displayName: string;
  name: string;
  role: string;
  identityId: string;
  /* V1.1 additive identity fields. `permissions` is authoritative on the backend;
     the console uses it only to hide/disable actions. */
  roleName?: string;
  email?: string | null;
  mfaEnabled?: boolean;
  permissions?: string[];
}

export interface AuthSession {
  authenticated: boolean;
  user?: SessionUser;
  csrfToken?: string;
  expiresAt?: string;
  mfaRequired?: boolean;
  challengeToken?: string;
}

export interface MetaProvenance {
  registry: string;
  runtime: string;
  registryNote: string;
  runtimeNote: string;
  mockUpstream: boolean;
  externalAiServices: boolean;
  productionData: boolean;
}

export interface Meta {
  schemaVersion: string;
  generatedAt: string;
  env: string;
  mode: string;
  provenance: MetaProvenance;
  runtime: {
    gatewayLive: boolean;
    singleNode: boolean;
    defaultDeny: boolean;
    failClosed: boolean;
    nodeId: string;
    upstreamMode: string;
    auditIntegrity: string;
    algorithm: string;
    dataPath?: string;
  };
  counts: Record<string, number>;
  labels: {
    liveRuntime: string;
    registry: string;
    runtimeSource: string;
    registrySource: string;
  };
}

export interface BootstrapData {
  meta: Meta;
  user: SessionUser;
  agents: Agent[];
  models: Model[];
  providers: Provider[];
  tools: Tool[];
  mcpServers: McpServer[];
  dataSources: DataSource[];
  identities: Identity[];
  roleBindings: RoleBinding[];
  policies: Policy[];
  approvals: Approval[];
  threats: ThreatEvent[];
  incidents: Incident[];
  auditLogs: AuditLog[];
  traceTimelines: Record<string, TimelineStep[]>;
  gatewayRoutes: GatewayRoute[];
  gatewayNodes: GatewayNode[];
  settings: ConsoleSettings;
  apiKeys: ApiKey[];
  dashboard: DashboardRange;
  securityActivity: ActivityItem[];
  notifications: NotificationItem[];
  dashboardRangeOrder: TimeRangeId[];
}

/* ------------------------------ API payloads ------------------------------- */

export interface SimulationMatch {
  policyId: string;
  policyName: string;
  version: string;
  action: PolicyAction;
  priority: number;
  decisive: boolean;
}

export interface SimulationResult {
  simulation: true;
  persisted: false;
  scenario: 'chat' | 'tool' | 'outbound';
  decisionId: string;
  action: PolicyAction;
  decisivePolicy: { id: string; name: string; version: string; action: PolicyAction } | null;
  defaultDenyApplied: boolean;
  allowGranted: boolean;
  reason: string;
  matches: SimulationMatch[];
  detection: Record<string, unknown>;
  selectedPolicy?: { id: string; matched: boolean; decisive: boolean; action: PolicyAction | null };
  note: string;
}

/* V1.1 Enterprise RC API types (admin users/RBAC, MFA/SSO, policy changes and
   the Enterprise operations modules). */
export * from './v11';
