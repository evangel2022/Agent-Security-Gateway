-- V1.1 provider connections & call log (provider-v11, contract section 2).
-- A provider without a provider_connections row keeps the V1.0 config fallback.
-- A provider WITH a row uses only that row (disabled => fail-closed PROVIDER_DISABLED).
-- API keys are stored only as AES-256-GCM ciphertext (`api_key_enc`, v1:...);
-- the plaintext key is never persisted, returned, listed, logged or audited.

CREATE TABLE IF NOT EXISTS provider_connections (
  provider_id TEXT PRIMARY KEY REFERENCES providers(id) ON DELETE CASCADE,
  base_url TEXT NOT NULL,
  api_key_enc TEXT,
  api_key_hint TEXT,
  timeout_ms INTEGER NOT NULL DEFAULT 15000,
  connect_timeout_ms INTEGER NOT NULL DEFAULT 5000,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  health_status TEXT NOT NULL DEFAULT 'unknown' CHECK (health_status IN ('healthy', 'degraded', 'unknown', 'error')),
  last_health_at TEXT,
  last_error TEXT,
  last_latency_ms INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  created_by TEXT,
  updated_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_provider_connections_health ON provider_connections (health_status, enabled);

-- One row per attempted upstream call (model gateway only; no prompt, response,
-- headers or credentials are ever stored here).
CREATE TABLE IF NOT EXISTS provider_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  provider_id TEXT,
  model_id TEXT,
  upstream_model TEXT,
  status TEXT NOT NULL CHECK (status IN ('succeeded', 'error', 'timeout', 'cancelled')),
  http_status INTEGER,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  error_code TEXT,
  timestamp TEXT NOT NULL,
  streaming INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_provider_calls_timestamp ON provider_calls (timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_provider_calls_provider ON provider_calls (provider_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_provider_calls_request ON provider_calls (request_id);
