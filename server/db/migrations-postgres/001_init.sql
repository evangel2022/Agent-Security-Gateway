-- Agent Security Gateway V1.0 RC — initial schema (SQLite, single-node)
-- All timestamps are ISO-8601 UTC or +08:00 strings; the gateway stores UTC internally.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS identities (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  principal TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('agent', 'human')),
  agent_id TEXT,
  owner TEXT NOT NULL,
  role TEXT NOT NULL,
  auth_method TEXT NOT NULL,
  credential_hint TEXT NOT NULL,
  scopes_json TEXT NOT NULL DEFAULT '[]',
  risk_level TEXT NOT NULL CHECK (risk_level IN ('critical', 'high', 'medium', 'low')),
  last_authenticated TEXT,
  status TEXT NOT NULL CHECK (status IN ('active', 'review', 'suspended')),
  attestation TEXT NOT NULL CHECK (attestation IN ('verified', 'pending', 'failed')),
  policy_ids_json TEXT NOT NULL DEFAULT '[]',
  expires_at TEXT,
  mfa INTEGER NOT NULL DEFAULT 0,
  tenant_id TEXT NOT NULL DEFAULT 'tenant-demo',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  owner_name TEXT NOT NULL,
  owner_team TEXT NOT NULL,
  framework TEXT NOT NULL,
  runtime TEXT NOT NULL,
  version TEXT NOT NULL,
  model_provider TEXT NOT NULL,
  allowed_model_ids_json TEXT NOT NULL DEFAULT '[]',
  allowed_tool_ids_json TEXT NOT NULL DEFAULT '[]',
  mcp_server_ids_json TEXT NOT NULL DEFAULT '[]',
  data_source_ids_json TEXT NOT NULL DEFAULT '[]',
  identity_id TEXT NOT NULL REFERENCES identities(id),
  risk_level TEXT NOT NULL CHECK (risk_level IN ('critical', 'high', 'medium', 'low')),
  risk_score INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL CHECK (status IN ('active', 'idle', 'review', 'suspended')),
  environment TEXT NOT NULL DEFAULT 'Production',
  deployment TEXT NOT NULL DEFAULT 'Local gateway',
  tags_json TEXT NOT NULL DEFAULT '[]',
  tenant_id TEXT NOT NULL DEFAULT 'tenant-demo',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  short_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'connected',
  data_processing TEXT NOT NULL,
  region TEXT NOT NULL,
  risk_level TEXT NOT NULL CHECK (risk_level IN ('critical', 'high', 'medium', 'low')),
  approved INTEGER NOT NULL DEFAULT 1,
  avg_latency_ms INTEGER NOT NULL DEFAULT 0,
  notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS models (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  provider_id TEXT NOT NULL REFERENCES providers(id),
  provider TEXT NOT NULL,
  family TEXT NOT NULL,
  modality TEXT NOT NULL,
  context_window TEXT NOT NULL,
  risk_level TEXT NOT NULL CHECK (risk_level IN ('critical', 'high', 'medium', 'low')),
  status TEXT NOT NULL CHECK (status IN ('approved', 'restricted', 'review')),
  avg_latency_ms INTEGER NOT NULL DEFAULT 0,
  cost_tier TEXT NOT NULL DEFAULT 'Medium',
  region TEXT NOT NULL,
  upstream_model TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_servers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  transport TEXT NOT NULL,
  auth_mode TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'connected',
  trust TEXT NOT NULL DEFAULT 'verified',
  risk_level TEXT NOT NULL CHECK (risk_level IN ('critical', 'high', 'medium', 'low')),
  version TEXT NOT NULL,
  capabilities_json TEXT NOT NULL DEFAULT '[]',
  last_seen TEXT
);

CREATE TABLE IF NOT EXISTS tools (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  mcp_name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('Read', 'Write', 'Execute')),
  server TEXT NOT NULL,
  mcp_server_id TEXT,
  risk_level TEXT NOT NULL CHECK (risk_level IN ('critical', 'high', 'medium', 'low')),
  status TEXT NOT NULL CHECK (status IN ('approved', 'restricted', 'review')),
  auth_mode TEXT NOT NULL,
  owner TEXT NOT NULL,
  scope TEXT NOT NULL,
  policy_id TEXT,
  executor TEXT NOT NULL,
  requires_approval INTEGER NOT NULL DEFAULT 0,
  input_schema_json TEXT NOT NULL,
  target_pattern TEXT NOT NULL DEFAULT '^[a-z0-9]+://[a-zA-Z0-9._~:/?#\\[\\]@!$&''()*+,;=-]+$',
  version TEXT NOT NULL DEFAULT 'v1.0.0',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS data_sources (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  type TEXT NOT NULL,
  connector TEXT NOT NULL,
  classification TEXT NOT NULL,
  classification_level TEXT NOT NULL CHECK (classification_level IN ('Internal', 'Confidential', 'Restricted')),
  sensitivity TEXT NOT NULL CHECK (sensitivity IN ('critical', 'high', 'medium', 'low')),
  records TEXT NOT NULL,
  owner TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'connected',
  last_scan TEXT,
  retention_days INTEGER NOT NULL DEFAULT 90,
  region TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS role_bindings (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  description TEXT NOT NULL,
  principal TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  granted_by TEXT NOT NULL,
  granted_at TEXT NOT NULL,
  expires_at TEXT,
  status TEXT NOT NULL,
  permissions_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gateway_nodes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  city TEXT NOT NULL,
  region TEXT NOT NULL,
  provider TEXT NOT NULL,
  version TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('healthy', 'degraded', 'offline')),
  uptime_pct DOUBLE PRECISION NOT NULL DEFAULT 100,
  cpu_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
  memory_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
  requests_per_min INTEGER NOT NULL DEFAULT 0,
  p95_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
  last_heartbeat TEXT NOT NULL,
  ip TEXT NOT NULL,
  tls TEXT NOT NULL,
  zone TEXT NOT NULL,
  health_note TEXT,
  started_at TEXT NOT NULL,
  is_local INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS gateway_routes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  path TEXT NOT NULL UNIQUE,
  method TEXT NOT NULL DEFAULT 'POST',
  upstream TEXT NOT NULL,
  provider_id TEXT NOT NULL REFERENCES providers(id),
  model_id TEXT NOT NULL REFERENCES models(id),
  agent_id TEXT NOT NULL REFERENCES agents(id),
  policy_ids_json TEXT NOT NULL DEFAULT '[]',
  rate_limit TEXT NOT NULL DEFAULT '600 req/min',
  auth_mode TEXT NOT NULL DEFAULT 'Agent API key',
  tls TEXT NOT NULL DEFAULT 'Local HTTP · loopback only',
  status TEXT NOT NULL CHECK (status IN ('active', 'paused', 'draft')),
  p95_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
  error_rate DOUBLE PRECISION NOT NULL DEFAULT 0,
  node_id TEXT NOT NULL REFERENCES gateway_nodes(id),
  last_updated TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  identity_id TEXT NOT NULL REFERENCES identities(id),
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admin_users(id),
  csrf_token TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT
);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id),
  identity_id TEXT NOT NULL REFERENCES identities(id),
  name TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL,
  last_four TEXT NOT NULL,
  scopes_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'revoked', 'rotated')),
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at TEXT,
  last_used_at TEXT,
  rotated_from TEXT,
  revoked_at TEXT,
  revoked_reason TEXT,
  rotated_to TEXT
);

CREATE TABLE IF NOT EXISTS policies (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  category TEXT NOT NULL,
  priority INTEGER NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('allow', 'deny', 'redact', 'approval')),
  enabled INTEGER NOT NULL DEFAULT 1,
  default_deny INTEGER NOT NULL DEFAULT 0,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
  owner TEXT NOT NULL,
  scope TEXT NOT NULL,
  conditions_json TEXT NOT NULL,
  draft_json TEXT,
  version TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'enforced',
  hit_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_published_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_versions (
  id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  policy_id TEXT NOT NULL REFERENCES policies(id),
  version TEXT NOT NULL,
  snapshot_json TEXT NOT NULL,
  summary TEXT NOT NULL,
  author TEXT NOT NULL,
  published_at TEXT NOT NULL,
  is_current INTEGER NOT NULL DEFAULT 0,
  UNIQUE (policy_id, version)
);

CREATE TABLE IF NOT EXISTS requests (
  request_id TEXT PRIMARY KEY,
  trace_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL DEFAULT 'tenant-demo',
  protocol TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  method TEXT NOT NULL DEFAULT 'POST',
  route_id TEXT,
  agent_id TEXT,
  identity_id TEXT,
  model_id TEXT,
  tool_id TEXT,
  requested_tool_name TEXT,
  timestamp TEXT NOT NULL,
  decision_id TEXT,
  outbound_decision_id TEXT,
  execution_status TEXT NOT NULL,
  http_status INTEGER,
  error_code TEXT,
  latency_ms DOUBLE PRECISION,
  streaming INTEGER NOT NULL DEFAULT 0,
  request_bytes INTEGER NOT NULL DEFAULT 0,
  response_bytes INTEGER NOT NULL DEFAULT 0,
  source_ip TEXT,
  user_agent TEXT,
  approval_id TEXT,
  upstream_status INTEGER,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS decisions (
  decision_id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('allow', 'deny', 'redact', 'approval')),
  decisive_policy_id TEXT,
  decisive_policy_version TEXT,
  default_deny_applied INTEGER NOT NULL DEFAULT 0,
  require_approval INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL,
  matched_rules_json TEXT NOT NULL,
  redactions_json TEXT NOT NULL DEFAULT '[]',
  latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
  timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'tool',
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
  title TEXT NOT NULL,
  requester TEXT NOT NULL,
  requester_type TEXT NOT NULL DEFAULT 'agent',
  agent_id TEXT NOT NULL REFERENCES agents(id),
  identity_id TEXT NOT NULL REFERENCES identities(id),
  tool_id TEXT NOT NULL REFERENCES tools(id),
  action TEXT NOT NULL,
  target_resource TEXT NOT NULL,
  parameter_summary TEXT NOT NULL,
  params_json TEXT NOT NULL,
  parameter_digest TEXT NOT NULL,
  risk_level TEXT NOT NULL CHECK (risk_level IN ('critical', 'high', 'medium', 'low')),
  policy_id TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  approver TEXT,
  approver_identity_id TEXT,
  decided_at TEXT,
  decision_note TEXT,
  request_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  decision_id TEXT NOT NULL,
  binding_nonce TEXT NOT NULL,
  consumed_at TEXT,
  consumed_request_id TEXT,
  consumed_trace_id TEXT,
  execution_status TEXT,
  execution_id TEXT,
  approval_result TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  event_id TEXT NOT NULL UNIQUE,
  timestamp TEXT NOT NULL,
  request_timestamp TEXT,
  event_type TEXT NOT NULL,
  stage TEXT NOT NULL,
  action TEXT NOT NULL,
  summary TEXT NOT NULL,
  outcome TEXT NOT NULL,
  actor TEXT NOT NULL,
  agent_id TEXT,
  identity_id TEXT,
  request_id TEXT,
  trace_id TEXT,
  decision_id TEXT,
  policy_id TEXT,
  threat_id TEXT,
  incident_id TEXT,
  tool_id TEXT,
  approval_id TEXT,
  detection_result TEXT,
  enforcement_result TEXT,
  execution_result TEXT,
  error_code TEXT,
  latency_ms INTEGER,
  route TEXT,
  source_ip TEXT,
  redaction TEXT NOT NULL DEFAULT 'metadata_only',
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS threats (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  request_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  decision_id TEXT,
  agent_id TEXT NOT NULL REFERENCES agents(id),
  identity_id TEXT NOT NULL,
  attack_type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
  confidence DOUBLE PRECISION NOT NULL,
  detector TEXT NOT NULL,
  detection_method TEXT NOT NULL,
  detection_result TEXT NOT NULL,
  enforcement_result TEXT NOT NULL,
  execution_result TEXT,
  policy_id TEXT,
  policy_version TEXT,
  evidence_ref TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  route TEXT,
  tool_id TEXT,
  incident_id TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
  status TEXT NOT NULL CHECK (status IN ('open', 'investigating', 'contained', 'resolved')),
  owner TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'auto',
  impact TEXT NOT NULL DEFAULT '',
  close_note TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS incident_notes (
  id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id),
  author TEXT NOT NULL,
  note TEXT NOT NULL,
  status_before TEXT,
  status_after TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_hits (
  id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
  policy_id TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  request_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  decision_id TEXT,
  agent_id TEXT,
  phase TEXT NOT NULL,
  outcome TEXT NOT NULL,
  decisive INTEGER NOT NULL DEFAULT 0,
  latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
  timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_executions (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  decision_id TEXT,
  approval_id TEXT,
  agent_id TEXT NOT NULL,
  tool_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  action TEXT NOT NULL,
  target_resource TEXT NOT NULL,
  parameter_digest TEXT NOT NULL,
  params_redacted_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('succeeded', 'failed', 'blocked')),
  result_summary TEXT,
  error_code TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
  idempotency_key TEXT UNIQUE
);

-- Local, sandboxed business records used by the built-in tool executors.
CREATE TABLE IF NOT EXISTS crm_contacts (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  phone TEXT NOT NULL,
  region TEXT NOT NULL,
  account_tier TEXT NOT NULL,
  contract_value INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS employees (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  ssn TEXT NOT NULL,
  department TEXT NOT NULL,
  benefits_plan TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_docs (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  classification TEXT NOT NULL,
  content TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS support_tickets (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  body TEXT NOT NULL,
  customer_email TEXT NOT NULL,
  region TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tickets (
  id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  priority TEXT NOT NULL,
  description TEXT,
  created_by_agent TEXT NOT NULL,
  request_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_entries (
  id TEXT PRIMARY KEY,
  journal_id TEXT NOT NULL,
  amount DOUBLE PRECISION NOT NULL,
  cost_center TEXT NOT NULL,
  reason TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS crm_exports (
  id TEXT PRIMARY KEY,
  region TEXT NOT NULL,
  record_count INTEGER NOT NULL,
  fields_json TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS content_entries (
  id TEXT PRIMARY KEY,
  entry_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  status TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT
);
