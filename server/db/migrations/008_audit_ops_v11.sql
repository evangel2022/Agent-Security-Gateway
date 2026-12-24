-- V1.1 audit operations: archive manifests, retention runs, incident enrichment.
-- Additive only: V1.0 audit hashing fields, triggers and incident rows are untouched.
-- Note: audit_events keeps its append-only triggers. There is no audit purge path.

CREATE TABLE IF NOT EXISTS audit_archives (
  id TEXT PRIMARY KEY,
  batch_id TEXT NOT NULL UNIQUE,
  batch_no INTEGER NOT NULL UNIQUE,
  label TEXT,
  from_id INTEGER NOT NULL,
  to_id INTEGER NOT NULL,
  event_count INTEGER NOT NULL,
  first_prev_hash TEXT NOT NULL,
  first_event_hash TEXT NOT NULL,
  last_event_hash TEXT NOT NULL,
  prev_batch_hash TEXT NOT NULL,
  sha256_events TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  hmac_signature TEXT NOT NULL,
  anchor_status TEXT NOT NULL CHECK (anchor_status IN ('local_only', 'anchored', 'anchor_failed')),
  anchor_url TEXT,
  anchor_digest TEXT,
  anchor_attempted_at TEXT,
  anchor_receipt_json TEXT,
  anchor_error TEXT,
  directory TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  verified_at TEXT,
  verify_result_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_archives_batch_no ON audit_archives(batch_no);
CREATE INDEX IF NOT EXISTS idx_audit_archives_created_at ON audit_archives(created_at);

-- One row per retention preview/purge execution (the run log is metadata, never evidence).
CREATE TABLE IF NOT EXISTS retention_runs (
  id TEXT PRIMARY KEY,
  cutoff TEXT NOT NULL,
  retention_days INTEGER NOT NULL,
  targets_json TEXT NOT NULL,
  preview_token TEXT,
  counts_json TEXT NOT NULL,
  deleted_json TEXT NOT NULL,
  audit_event_id TEXT,
  actor TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_retention_runs_created_at ON retention_runs(created_at);

-- Incident triage enrichment (all additive; NULL/0 means "not set" for legacy rows).
ALTER TABLE incidents ADD COLUMN false_positive INTEGER NOT NULL DEFAULT 0;
ALTER TABLE incidents ADD COLUMN false_positive_reason TEXT;
ALTER TABLE incidents ADD COLUMN false_positive_marked_by TEXT;
ALTER TABLE incidents ADD COLUMN false_positive_marked_at TEXT;
ALTER TABLE incidents ADD COLUMN duplicate_of TEXT;
ALTER TABLE incidents ADD COLUMN merged_into TEXT;
ALTER TABLE incidents ADD COLUMN merged_at TEXT;

CREATE INDEX IF NOT EXISTS idx_incidents_merged_into ON incidents(merged_into);
