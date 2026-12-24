-- V1.1 external MCP registry, discovery and runtime columns.
-- Additive only: existing V1.0 tools/mcp_servers columns and rows are untouched.
-- Existing rows keep source='catalog' and kind='catalog'; the seeded local notes
-- server (mcp-local-notes) is classified as kind='local' by the registry and on discovery.

ALTER TABLE tools ADD COLUMN source TEXT NOT NULL DEFAULT 'catalog';
ALTER TABLE tools ADD COLUMN remote_tool_name TEXT;
ALTER TABLE tools ADD COLUMN mcp_discovered_at TEXT;
ALTER TABLE tools ADD COLUMN mcp_schema_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_tools_mcp_server_id ON tools (mcp_server_id);
CREATE INDEX IF NOT EXISTS idx_tools_source ON tools (source);

ALTER TABLE mcp_servers ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE mcp_servers ADD COLUMN kind TEXT NOT NULL DEFAULT 'catalog';
ALTER TABLE mcp_servers ADD COLUMN auth_enc TEXT;
ALTER TABLE mcp_servers ADD COLUMN auth_hint TEXT;
ALTER TABLE mcp_servers ADD COLUMN timeout_ms INTEGER NOT NULL DEFAULT 5000;
ALTER TABLE mcp_servers ADD COLUMN last_discovered_at TEXT;
ALTER TABLE mcp_servers ADD COLUMN last_error TEXT;
ALTER TABLE mcp_servers ADD COLUMN tool_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE mcp_servers ADD COLUMN updated_at TEXT;
ALTER TABLE mcp_servers ADD COLUMN last_latency_ms INTEGER;
ALTER TABLE mcp_servers ADD COLUMN protocol_version TEXT;

CREATE INDEX IF NOT EXISTS idx_mcp_servers_kind ON mcp_servers (kind);
CREATE INDEX IF NOT EXISTS idx_mcp_servers_enabled ON mcp_servers (enabled);

-- Append-only record of admin-triggered discovery attempts (metadata only; never auth tokens).
CREATE TABLE IF NOT EXISTS mcp_discovery_runs (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  trigger TEXT NOT NULL DEFAULT 'admin_discover',
  status TEXT NOT NULL CHECK (status IN ('succeeded', 'failed')),
  tools_found INTEGER NOT NULL DEFAULT 0,
  added_tools INTEGER NOT NULL DEFAULT 0,
  updated_tools INTEGER NOT NULL DEFAULT 0,
  removed_tools INTEGER NOT NULL DEFAULT 0,
  protocol_version TEXT,
  server_info_json TEXT,
  latency_ms INTEGER,
  error_code TEXT,
  error_message TEXT,
  actor TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mcp_discovery_runs_server ON mcp_discovery_runs (server_id, created_at);
