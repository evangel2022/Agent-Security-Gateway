-- V1.1 detection framework: optional model-assisted detector configuration and
-- persisted corpus-evaluation summaries. Additive only; V1.0 detection tables
-- (threats, decisions, ...) and their semantics are untouched.

CREATE TABLE IF NOT EXISTS detector_configs (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  model_assisted_enabled INTEGER NOT NULL DEFAULT 0 CHECK (model_assisted_enabled IN (0, 1)),
  endpoint TEXT,
  timeout_ms INTEGER NOT NULL DEFAULT 800 CHECK (timeout_ms BETWEEN 50 AND 10000),
  threshold REAL NOT NULL DEFAULT 0.7 CHECK (threshold >= 0 AND threshold <= 1),
  fail_mode TEXT NOT NULL DEFAULT 'fail_closed' CHECK (fail_mode IN ('fail_closed')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  last_check_at TEXT,
  last_check_status TEXT CHECK (last_check_status IS NULL OR last_check_status IN ('ok', 'failed')),
  last_check_latency_ms INTEGER,
  last_check_error_code TEXT,
  last_check_detail TEXT
);

-- Single configuration row. The model-assisted layer is disabled by default so
-- all V1.0 deterministic/heuristic behavior remains the default.
INSERT OR IGNORE INTO detector_configs (
  id, model_assisted_enabled, endpoint, timeout_ms, threshold, fail_mode,
  created_at, updated_at, updated_by
) VALUES (
  1, 0, NULL, 800, 0.7, 'fail_closed',
  strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'system'
);

-- Corpus evaluation history. Stores only aggregate metrics and per-case IDs
-- (no raw corpus prompt/response text, no secrets). The full evaluation JSON is
-- written to docs/v1.1/test-results/detection-eval.json by scripts/eval-detectors.ts.
CREATE TABLE IF NOT EXISTS detector_evaluations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evaluated_at TEXT NOT NULL,
  evaluated_by TEXT NOT NULL,
  corpus_version TEXT NOT NULL,
  corpus_hash TEXT NOT NULL,
  model_assisted_enabled INTEGER NOT NULL DEFAULT 0,
  model_assisted_used INTEGER NOT NULL DEFAULT 0,
  total_cases INTEGER NOT NULL,
  benign_cases INTEGER NOT NULL,
  attack_cases INTEGER NOT NULL,
  tp INTEGER NOT NULL,
  fp INTEGER NOT NULL,
  fn INTEGER NOT NULL,
  tn INTEGER NOT NULL,
  precision REAL,
  recall REAL,
  f1 REAL,
  action_accuracy REAL,
  result_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_detector_evaluations_evaluated_at ON detector_evaluations (evaluated_at DESC, id DESC);
