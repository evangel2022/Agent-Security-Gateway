/* -------------------------------------------------------------------------- */
/*  Agent Security Gateway — V1.1 Enterprise RC API types                      */
/*  Shared by the Enterprise Admin pages (this workstream) and the Enterprise  */
/*  operations pages (Providers, MCP Servers, Audit Archive, Operations,       */
/*  Detection Engine, IncidentDetail enhancements).                            */
/*  Backend contract: docs/API.md                                              */
/* -------------------------------------------------------------------------- */

/* ---------------------------- Identity & RBAC ----------------------------- */

export type MfaPolicy = 'optional' | 'required_privileged' | 'required_all';

export type AdminRoleKey =
  | 'super_admin'
  | 'security_admin'
  | 'policy_admin'
  | 'approver'
  | 'security_analyst'
  | 'auditor'
  | 'read_only'
  | (string & {});

export interface AdminUser {
  id: string;
  username: string;
  displayName: string;
  email?: string | null;
  role: AdminRoleKey;
  roleName?: string;
  identityId: string;
  status: 'active' | 'disabled';
  mfaEnabled: boolean;
  lockedUntil?: string | null;
  lastLoginAt?: string | null;
  createdAt?: string;
  updatedAt?: string;
  mustChangePassword?: boolean;
}

export interface RbacRole {
  key: AdminRoleKey;
  name: string;
  description: string;
  permissions: string[];
  system: boolean;
  updatedAt?: string;
}

export interface RbacRolesResponse {
  roles: RbacRole[];
  permissions: string[];
}

export interface AdminUsersResponse {
  users: AdminUser[];
}

export interface AdminUserMutationResponse {
  user: AdminUser;
  temporaryPassword?: string;
}

export interface CreateAdminUserInput {
  username: string;
  displayName: string;
  email?: string;
  role: string;
  password?: string;
  generatePassword?: boolean;
  identityId?: string;
}

export interface UpdateAdminUserInput {
  displayName?: string;
  email?: string;
  role?: string;
  status?: 'active' | 'disabled';
}

export interface ResetAdminPasswordInput {
  password?: string;
  generatePassword?: boolean;
  requireChange?: boolean;
}

export interface ResetAdminPasswordResponse {
  temporaryPassword?: string;
  user?: AdminUser;
}

export interface RoleUpdateInput {
  permissions?: string[];
  name?: string;
  description?: string;
}

export interface RoleUpdateResponse {
  role?: RbacRole;
  roles?: RbacRole[];
}

/* ---------------------------------- MFA ----------------------------------- */

export interface AccountMfaStatus {
  mfaEnabled: boolean;
  pendingEnrollment: boolean;
  recoveryCodesRemaining: number;
  policy: MfaPolicy;
}

export interface MfaSetupResponse {
  secret: string;
  otpauthUrl: string;
  expiresAt: string;
}

export interface MfaEnableResponse {
  recoveryCodes: string[];
  mfaEnabled?: boolean;
  recoveryCodesRemaining?: number;
}

export interface MfaLoginChallenge {
  mfaRequired: true;
  challengeToken: string;
  expiresAt?: string;
}

export interface LoginSessionResponse {
  authenticated: true;
  user: import('./index').SessionUser;
  csrfToken: string;
  expiresAt?: string;
}

export type LoginResponse = LoginSessionResponse | MfaLoginChallenge;

export interface MfaVerifyInput {
  challengeToken: string;
  code?: string;
  recoveryCode?: string;
}

/* ---------------------------------- OIDC ---------------------------------- */

export interface SsoProvider {
  id: string;
  name: string;
  issuer: string;
  clientId: string;
  redirectUri: string;
  scopes: string[];
  enabled: boolean;
  autoProvisionRole: string | null;
  allowedEmailDomains: string[];
  hasClientSecret: boolean;
  clientSecretHint?: string | null;
  createdBy?: string | null;
  createdAt?: string | null;
  updatedAt?: string | null;
}

export interface SsoProviderInput {
  name: string;
  issuer: string;
  clientId: string;
  /** Write-only. Omit on PATCH to keep the stored secret. */
  clientSecret?: string;
  redirectUri: string;
  scopes?: string[];
  enabled: boolean;
  autoProvisionRole: string | null;
  allowedEmailDomains: string[];
}

export interface SsoProviderListResponse {
  providers: SsoProvider[];
}

export interface SsoProviderMutationResponse {
  provider?: SsoProvider;
  providers?: SsoProvider[];
}

/** Discovery/test result — backend shape may vary; display defensively. */
export interface SsoDiscoveryResult {
  ok?: boolean;
  healthy?: boolean;
  success?: boolean;
  message?: string;
  error?: string;
  errorCode?: string;
  issuer?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  jwksUri?: string;
  userinfoEndpoint?: string;
  latencyMs?: number;
  checkedAt?: string;
  discovery?: {
    issuer?: string;
    authorizationEndpoint?: string;
    tokenEndpoint?: string;
    jwksUri?: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface PublicSsoProvider {
  id: string;
  name: string;
}

export interface PublicSsoProvidersResponse {
  providers: PublicSsoProvider[];
}

/* --------------------------- Policy change requests ----------------------- */

export type PolicyChangeStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'cancelled';

export interface PolicyChangeRequest {
  id: string;
  policyId: string;
  policyName?: string;
  baseVersion: string;
  basedOnVersion?: string;
  proposed: Record<string, unknown> | null;
  proposedFields?: Record<string, unknown> | null;
  changeNote: string;
  requestedByAdminId: string;
  requestedBy?: string;
  requestedByIdentityId: string;
  requestedByName: string;
  status: PolicyChangeStatus;
  approverAdminId?: string | null;
  approverIdentityId?: string | null;
  approverName?: string | null;
  decisionNote?: string | null;
  createdAt: string;
  expiresAt: string;
  decidedAt?: string | null;
  appliedVersion?: string | null;
  updatedAt?: string;
  /** Optional server-computed helpers (not guaranteed by the contract). */
  currentVersion?: string;
  stale?: boolean;
  isStale?: boolean;
  expired?: boolean;
}

export interface PolicyChangeRequestListResponse {
  requests?: PolicyChangeRequest[];
  changeRequests?: PolicyChangeRequest[];
}

export interface CreatePolicyChangeRequestInput {
  changeNote: string;
  fields?: Record<string, unknown>;
}

export interface PolicyChangeRequestMutationResponse {
  request?: PolicyChangeRequest;
  changeRequest?: PolicyChangeRequest;
  policy?: import('./index').Policy;
}

export interface PolicyChangeDecisionInput {
  decision: 'approved' | 'denied';
  note: string;
}

/* --------------------------- Shared API envelope -------------------------- */

export interface AccountPasswordInput {
  currentPassword: string;
  newPassword: string;
}

/* -------------------------------------------------------------------------- */
/*  V1.1 Enterprise operations types — used by the Providers, MCP, Audit,      */
/*  Operations and Detection pages. Included here so the shared foundation is  */
/*  complete; the Enterprise operations pages own their UI.                    */
/* -------------------------------------------------------------------------- */

/* ------------------------------- Providers -------------------------------- */

export type ProviderHealthStatus = 'healthy' | 'degraded' | 'unknown' | 'error';

export interface ProviderConnection {
  providerId: string;
  baseUrl: string;
  apiKeyHint?: string | null;
  keyConfigured: boolean;
  timeoutMs: number;
  connectTimeoutMs?: number;
  enabled: boolean;
  healthStatus: ProviderHealthStatus;
  lastHealthAt?: string | null;
  lastError?: string | null;
  lastLatencyMs?: number | null;
  updatedAt?: string | null;
}

export interface ProviderModelMapping {
  modelId: string;
  providerId: string;
  upstreamModel?: string;
}

export interface ManagedProvider {
  id: string;
  name: string;
  shortName?: string;
  region?: string;
  status?: string;
  connection?: ProviderConnection | null;
  models?: ProviderModelMapping[];
  [key: string]: unknown;
}

export interface ProviderManagementResponse {
  providers: ManagedProvider[];
  models?: ProviderModelMapping[];
}

export interface ProviderConnectionInput {
  baseUrl: string;
  apiKey?: string;
  timeoutMs?: number;
  connectTimeoutMs?: number;
  enabled?: boolean;
}

export interface ProviderTestResult {
  healthy: boolean;
  httpStatus?: number | null;
  latencyMs?: number | null;
  errorCode?: string | null;
  checkedAt?: string;
  [key: string]: unknown;
}

export type ProviderCallStatus = 'succeeded' | 'error' | 'timeout' | 'cancelled';

export interface ProviderCall {
  requestId: string;
  providerId: string;
  modelId: string;
  upstreamModel?: string;
  status: ProviderCallStatus;
  httpStatus?: number | null;
  latencyMs?: number | null;
  errorCode?: string | null;
  timestamp: string;
}

export interface ProviderCallsResponse {
  calls?: ProviderCall[];
  providerCalls?: ProviderCall[];
  [key: string]: unknown;
}

/* ------------------------------ MCP servers ------------------------------- */

export type McpServerKind = 'local' | 'remote' | 'catalog';

export interface McpDiscoveredTool {
  id: string;
  name: string;
  description?: string;
  mcpName?: string;
  type?: string;
  riskLevel?: string;
  status?: string;
  requiresApproval?: boolean;
  [key: string]: unknown;
}

export interface ManagedMcpServer {
  id: string;
  name: string;
  endpoint?: string | null;
  transport?: string;
  status?: string;
  trust?: string;
  enabled: boolean;
  kind?: McpServerKind;
  authConfigured?: boolean;
  toolCount?: number;
  lastDiscoveredAt?: string | null;
  lastError?: string | null;
  timeoutMs?: number;
  capabilities?: string[];
  tools?: McpDiscoveredTool[];
  [key: string]: unknown;
}

export interface McpServerListResponse {
  servers: ManagedMcpServer[];
}

export interface McpServerInput {
  id?: string;
  name: string;
  endpoint: string;
  transport?: 'streamable-http';
  authToken?: string;
  enabled?: boolean;
  timeoutMs?: number;
  trust?: string;
}

export interface McpServerMutationResponse {
  server?: ManagedMcpServer;
  servers?: ManagedMcpServer[];
  tools?: McpDiscoveredTool[];
  [key: string]: unknown;
}

/* ------------------------- Audit archive & retention ---------------------- */

export interface AuditVerifyExtended {
  verified: boolean;
  checkedEvents: number;
  headHash: string;
  checkedAt: string;
  brokenAtEventId?: string;
  brokenAtIndex?: number;
  firstBrokenReason?: string;
  message?: string;
  sourceCounts?: Record<string, number>;
  subjects?: Record<string, number>;
  [key: string]: unknown;
}

export type AuditAnchorStatus = 'local_only' | 'anchored' | 'anchor_failed';

export interface AuditArchiveManifest {
  batchId: string;
  batchNo: number;
  createdAt: string;
  createdBy?: string;
  fromId: number;
  toId: number;
  eventCount: number;
  firstPrevHash: string;
  firstEventHash: string;
  lastEventHash: string;
  prevBatchHash: string;
  sha256Events: string;
  manifestSha256: string;
  hmacSignature: string;
  anchorStatus: AuditAnchorStatus;
  [key: string]: unknown;
}

export interface AuditArchive {
  id: string;
  batchId?: string;
  batchNo?: number;
  label?: string | null;
  status?: string;
  createdAt: string;
  createdBy?: string;
  fromId?: number;
  toId?: number;
  eventCount?: number;
  manifest?: AuditArchiveManifest;
  manifestSha256?: string;
  anchorStatus?: AuditAnchorStatus;
  verified?: boolean;
  [key: string]: unknown;
}

export interface AuditArchiveListResponse {
  archives: AuditArchive[];
  [key: string]: unknown;
}

export interface AuditArchiveVerifyResult {
  verified: boolean;
  archiveId?: string;
  batchId?: string;
  checkedAt?: string;
  reasons?: string[];
  checks?: Array<{ key?: string; label?: string; passed?: boolean; detail?: string; [key: string]: unknown }>;
  [key: string]: unknown;
}

export interface RetentionPreview {
  cutoff?: string;
  retentionDays?: number;
  policy?: string;
  previewToken?: string;
  counts: Record<string, number>;
  [key: string]: unknown;
}

export interface RetentionPurgeInput {
  confirm: true;
  previewToken?: string;
  targets: Array<'threats' | 'incidents' | 'incident_notes'>;
}

export interface RetentionPurgeResult {
  ok?: boolean;
  deleted?: Record<string, number>;
  runId?: string;
  cutoff?: string;
  [key: string]: unknown;
}

/* -------------------------------- Operations ------------------------------ */

export interface OpsStatus {
  service?: string;
  version?: string;
  environment?: string;
  time?: string;
  uptimeSeconds?: number;
  process?: Record<string, unknown>;
  memory?: Record<string, unknown>;
  cpu?: Record<string, unknown>;
  database?: Record<string, unknown>;
  disk?: Record<string, unknown>;
  backups?: { directory?: string; count?: number; latest?: Record<string, unknown> | null; totalBytes?: number; [key: string]: unknown };
  concurrency?: { max?: number; inFlight?: number; [key: string]: unknown };
  rateLimit?: {
    gatewayPerMin?: number;
    adminPerMin?: number;
    windowSeconds?: number;
    gatewayEnabled?: boolean;
    adminEnabled?: boolean;
    [key: string]: unknown;
  };
  audit?: Record<string, unknown>;
  counts?: Record<string, number>;
  providers?: Record<string, unknown>;
  mcp?: Record<string, unknown>;
  config?: { ok?: boolean; warnings?: string[]; errors?: string[]; [key: string]: unknown };
  [key: string]: unknown;
}

export type OpsCheckStatus = 'ok' | 'warn' | 'error' | 'info';

export interface OpsConfigCheck {
  ok: boolean;
  warnings: string[];
  errors: string[];
  checks: Array<{ id: string; label: string; status: OpsCheckStatus; detail: string }>;
  generatedAt?: string;
  env?: string;
}

export interface BackupFile {
  file: string;
  sizeBytes: number;
  sha256?: string;
  mtime?: string;
  createdAt?: string;
}

export interface BackupsListResponse {
  backups: BackupFile[];
  directory: string;
  count?: number;
  latest?: BackupFile | null;
}

export interface BackupVerifyResult {
  verified: boolean;
  file: string;
  sha256?: string;
  sizeBytes?: number;
  mtime?: string;
  integrity?: { ok?: boolean; results?: unknown; [key: string]: unknown };
  audit?: Record<string, unknown>;
  checkedAt?: string;
  reason?: string;
  auditRecorded?: boolean;
  [key: string]: unknown;
}

/* ------------------------------- Detection -------------------------------- */

export type DetectionLayerKind = 'deterministic' | 'heuristic' | 'model_assisted' | (string & {});

export interface DetectionLayerSummary {
  id?: string;
  key?: string;
  name?: string;
  type?: DetectionLayerKind;
  enabled?: boolean;
  status?: string;
  description?: string;
  [key: string]: unknown;
}

export interface DetectionConfig {
  enabled?: boolean;
  endpoint?: string | null;
  timeoutMs?: number;
  threshold?: number;
  failMode?: 'fail_closed' | 'fail_open' | (string & {});
  [key: string]: unknown;
}

export interface DetectionOverview {
  version?: string;
  layers?: DetectionLayerSummary[];
  catalog?: Array<Record<string, unknown>>;
  detectors?: Array<Record<string, unknown>>;
  modelAssisted?: {
    config?: DetectionConfig;
    health?: Record<string, unknown>;
    lastResult?: Record<string, unknown> | null;
    [key: string]: unknown;
  };
  config?: DetectionConfig;
  corpus?: Record<string, unknown>;
  corpusSummary?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface DetectionTestInput {
  text: string;
  direction: 'inbound' | 'outbound' | 'tool_output';
}

export interface DetectionTestResult {
  detections?: Array<Record<string, unknown>>;
  aggregate?: Record<string, unknown>;
  recommendedAction?: string;
  latencies?: Record<string, unknown>;
  modelAssisted?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface DetectionCorpusResult {
  benignCount?: number;
  attackCount?: number;
  tp?: number;
  fp?: number;
  fn?: number;
  tn?: number;
  precision?: number;
  recall?: number;
  f1?: number;
  perDetector?: Array<Record<string, unknown>>;
  cases?: Array<Record<string, unknown>>;
  notes?: string[];
  [key: string]: unknown;
}

/* ------------------------- Incident V1.1 enhancements --------------------- */
/* The additive Incident fields (falsePositive, duplicateOf, mergedInto, ...)   */
/* live on the base `Incident` interface in ./index so V1.0 consumers keep      */
/* compiling unchanged.                                                         */
