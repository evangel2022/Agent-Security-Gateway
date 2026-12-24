/**
 * V1.1 DetectionService — configuration, optional model-assisted review,
 * on-demand layered testing, corpus evaluation and overview.
 *
 * Gateway integration (for chat-gateway / mcp-gateway):
 *
 *   import { getDetectionService, modelAssistGate } from './detection-service';
 *   const model = await getDetectionService(this.deps).reviewContent({ text, direction: 'inbound' });
 *   const gate = modelAssistGate(model);
 *   if (gate.hardBlock) {
 *     // fail-closed hard block. If gate.failureCode === 'DETECTOR_UNAVAILABLE', create a
 *     // threat with attack_type 'DETECTOR_UNAVAILABLE' and error_code 'DETECTOR_UNAVAILABLE';
 *     // otherwise attack_type 'Model-Assisted Detection' / severity gate.severity.
 *   }
 *
 * `reviewContent` NEVER throws: disabled -> {enabled:false, failed:false}; enabled and
 * timeout/HTTP/invalid JSON/invalid shape -> {enabled:true, failed:true, failureCode,
 * recommendedAction:'block'}. The gateway must fail closed on `failed:true` and on
 * `recommendedAction === 'block'`. `recommendedAction === 'review'` is advisory only.
 * The V1.0 deterministic/heuristic path is unchanged unless the gateway opts in.
 */
import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import type { AuditService } from './audit-service';
import { badRequest } from '../http/errors';
import {
  DETECTION_CATEGORIES,
  DETECTION_THRESHOLDS,
  DETECTOR_CATALOG,
  LAYERS,
} from '../detection/catalog';
import { CORPUS_HASH, CORPUS_VERSION, corpusSummary } from '../detection/corpus';
import {
  evaluateCorpus,
  readEvaluationArtifact,
  writeEvaluationArtifact,
  type CorpusEvaluation,
  type EvaluateCorpusOptions,
} from '../detection/evaluation';
import { invokeModelDetector, validateDetectorEndpoint, type ModelAdapterConfig } from '../detection/model-adapter';
import { evaluateText } from '../detection/pipeline';
import {
  DIRECTION_VALUES,
  MODEL_DETECTOR_ID,
  type DetectionDirection,
  type DetectorConfig,
  type DetectorConfigUpdate,
  type EnforcementAction,
  type ModelAssistResult,
} from '../detection/types';

export interface DetectionDeps {
  db: AppDatabase;
  config: AppConfig;
  audit: AuditService;
}

export interface PublicDetectorConfig {
  enabled: boolean;
  endpoint: string | null;
  hasEndpoint: boolean;
  timeoutMs: number;
  threshold: number;
  failMode: 'fail_closed';
  updatedAt: string;
  updatedBy: string;
  lastCheckAt: string | null;
  lastCheckStatus: 'ok' | 'failed' | null;
  lastCheckLatencyMs: number | null;
  lastCheckErrorCode: string | null;
  lastCheckDetail: string | null;
}

export interface ModelHealth {
  status: 'disabled' | 'unknown' | 'healthy' | 'unhealthy';
  lastCheckAt: string | null;
  lastCheckLatencyMs: number | null;
  lastCheckErrorCode: string | null;
  lastCheckDetail: string | null;
}

interface ConfigRow {
  id: number;
  model_assisted_enabled: number;
  endpoint: string | null;
  timeout_ms: number;
  threshold: number;
  fail_mode: string;
  created_at: string;
  updated_at: string;
  updated_by: string;
  last_check_at: string | null;
  last_check_status: string | null;
  last_check_latency_ms: number | null;
  last_check_error_code: string | null;
  last_check_detail: string | null;
}

interface EvaluationRow {
  id: number;
  evaluated_at: string;
  evaluated_by: string;
  corpus_version: string;
  corpus_hash: string;
  model_assisted_enabled: number;
  model_assisted_used: number;
  total_cases: number;
  benign_cases: number;
  attack_cases: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  action_accuracy: number | null;
  result_json: string;
}

export interface DetectionTestInput {
  text: string;
  direction: DetectionDirection;
}

export interface DetectionTestResult {
  test: true;
  persisted: false;
  note: string;
  input: { direction: DetectionDirection; characters: number; redactedPreview: string };
  detections: Awaited<ReturnType<typeof evaluateText>>['detections'];
  aggregate: Awaited<ReturnType<typeof evaluateText>>['aggregate'];
  layerResults: Awaited<ReturnType<typeof evaluateText>>['layerResults'];
  layers: Awaited<ReturnType<typeof evaluateText>>['aggregate']['layers'];
  modelAssisted: ModelAssistResult;
  latencyMs: number;
  timestamp: string;
}

export interface LastEvaluationSummary {
  id: number | null;
  source: 'database' | 'artifact';
  evaluatedAt: string;
  evaluatedBy: string;
  corpusVersion: string;
  corpusHash: string;
  stale: boolean;
  mode: CorpusEvaluation['mode'];
  summary: CorpusEvaluation['summary'];
  perCategory: CorpusEvaluation['perCategory'];
  misses: CorpusEvaluation['misses'];
  falsePositives: CorpusEvaluation['falsePositives'];
  benignReviewFlags: CorpusEvaluation['benignReviewFlags'];
  actionAccuracy: CorpusEvaluation['summary']['actionAccuracy'];
  latency: CorpusEvaluation['latency'];
  disclaimer: string;
}

const MODEL_TEST_DISABLED_RESULT: ModelAssistResult = {
  enabled: false,
  failed: false,
  score: null,
  labels: [],
  confidence: null,
  latencyMs: 0,
  detectorId: MODEL_DETECTOR_ID,
  threshold: null,
  recommendedAction: 'allow',
  httpStatus: null,
};

const MAX_TEST_TEXT_CHARS = 20_000;
const ALLOWED_CONFIG_KEYS = ['enabled', 'endpoint', 'timeoutMs', 'threshold', 'failMode'] as const;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function round3(value: number): number {
  return Number(value.toFixed(3));
}

/**
 * Gateway-facing mapping of a `reviewContent` result. Pure and synchronous.
 * - failed model-enabled result => hard block with DETECTOR_UNAVAILABLE.
 * - score >= threshold => hard block with attack type 'Model-Assisted Detection'.
 * - review => advisory only (no block).
 * - disabled/allow => no block.
 */
export function modelAssistGate(result: ModelAssistResult): {
  /** True when the gateway must hard-block. */
  hardBlock: boolean;
  failed: boolean;
  failureCode: 'DETECTOR_UNAVAILABLE' | null;
  attackType: 'DETECTOR_UNAVAILABLE' | 'Model-Assisted Detection' | null;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'none';
  score: number | null;
  labels: string[];
  recommendedAction: EnforcementAction;
  errorCode: string | null;
} {
  if (!result.enabled) {
    return { hardBlock: false, failed: false, failureCode: null, attackType: null, severity: 'none', score: null, labels: [], recommendedAction: 'allow', errorCode: null };
  }
  if (result.failed) {
    return {
      hardBlock: true,
      failed: true,
      failureCode: 'DETECTOR_UNAVAILABLE',
      attackType: 'DETECTOR_UNAVAILABLE',
      severity: 'high',
      score: null,
      labels: [],
      recommendedAction: 'block',
      errorCode: result.failureCode ?? 'MODEL_ERROR',
    };
  }
  if (result.recommendedAction === 'block') {
    const score = result.score ?? 0;
    return {
      hardBlock: true,
      failed: false,
      failureCode: null,
      attackType: 'Model-Assisted Detection',
      severity: score >= 0.9 ? 'critical' : 'high',
      score: result.score,
      labels: [...result.labels],
      recommendedAction: 'block',
      errorCode: null,
    };
  }
  return {
    hardBlock: false,
    failed: false,
    failureCode: null,
    attackType: result.recommendedAction === 'review' ? 'Model-Assisted Detection' : null,
    severity: result.recommendedAction === 'review' ? 'medium' : 'none',
    score: result.score,
    labels: [...result.labels],
    recommendedAction: result.recommendedAction,
    errorCode: null,
  };
}

const serviceCache = new WeakMap<AppDatabase, DetectionService>();

/** Return the shared DetectionService for a database (route + gateway hooks share health/config state). */
export function getDetectionService(deps: DetectionDeps): DetectionService {
  const existing = serviceCache.get(deps.db);
  if (existing) return existing;
  const created = new DetectionService(deps);
  serviceCache.set(deps.db, created);
  return created;
}

export class DetectionService {
  constructor(private readonly deps: DetectionDeps) {
    this.ensureConfigRow();
  }

  private ensureConfigRow(): void {
    const now = new Date().toISOString();
    this.deps.db.run(
      `INSERT OR IGNORE INTO detector_configs (id, model_assisted_enabled, endpoint, timeout_ms, threshold, fail_mode, created_at, updated_at, updated_by)
       VALUES (1, 0, NULL, 800, 0.7, 'fail_closed', ?, ?, 'system')`,
      now,
      now,
    );
  }

  private readRow(): ConfigRow {
    let row = this.deps.db.get<ConfigRow>('SELECT * FROM detector_configs WHERE id = 1');
    if (!row) {
      this.ensureConfigRow();
      row = this.deps.db.get<ConfigRow>('SELECT * FROM detector_configs WHERE id = 1');
    }
    if (!row) throw new Error('detector_configs row is unavailable');
    return row;
  }

  /** Raw internal config (includes health telemetry). */
  getConfig(): DetectorConfig {
    const row = this.readRow();
    return {
      modelAssistedEnabled: Boolean(row.model_assisted_enabled),
      endpoint: row.endpoint,
      timeoutMs: Number(row.timeout_ms),
      threshold: Number(row.threshold),
      failMode: 'fail_closed',
      updatedAt: row.updated_at,
      updatedBy: row.updated_by,
      lastCheckAt: row.last_check_at,
      lastCheckStatus: row.last_check_status === 'ok' || row.last_check_status === 'failed' ? row.last_check_status : null,
      lastCheckLatencyMs: row.last_check_latency_ms === null ? null : Number(row.last_check_latency_ms),
      lastCheckErrorCode: row.last_check_error_code,
      lastCheckDetail: row.last_check_detail,
    };
  }

  /** Public, secret-free config view (endpoint URL is validated to carry no credentials/query). */
  getPublicConfig(): PublicDetectorConfig {
    const config = this.getConfig();
    return {
      enabled: config.modelAssistedEnabled,
      endpoint: config.endpoint,
      hasEndpoint: Boolean(config.endpoint),
      timeoutMs: config.timeoutMs,
      threshold: config.threshold,
      failMode: config.failMode,
      updatedAt: config.updatedAt,
      updatedBy: config.updatedBy,
      lastCheckAt: config.lastCheckAt,
      lastCheckStatus: config.lastCheckStatus,
      lastCheckLatencyMs: config.lastCheckLatencyMs,
      lastCheckErrorCode: config.lastCheckErrorCode,
      lastCheckDetail: config.lastCheckDetail,
    };
  }

  getModelHealth(): ModelHealth {
    const config = this.getConfig();
    if (!config.modelAssistedEnabled) {
      return {
        status: 'disabled',
        lastCheckAt: config.lastCheckAt,
        lastCheckLatencyMs: config.lastCheckLatencyMs,
        lastCheckErrorCode: config.lastCheckErrorCode,
        lastCheckDetail: config.lastCheckDetail,
      };
    }
    const status: ModelHealth['status'] = config.lastCheckStatus === 'ok' ? 'healthy' : config.lastCheckStatus === 'failed' ? 'unhealthy' : 'unknown';
    return {
      status,
      lastCheckAt: config.lastCheckAt,
      lastCheckLatencyMs: config.lastCheckLatencyMs,
      lastCheckErrorCode: config.lastCheckErrorCode,
      lastCheckDetail: config.lastCheckDetail,
    };
  }

  private adapterConfig(): ModelAdapterConfig {
    const config = this.getConfig();
    return { enabled: config.modelAssistedEnabled, endpoint: config.endpoint, timeoutMs: config.timeoutMs, threshold: config.threshold };
  }

  private persistHealth(result: ModelAssistResult): void {
    if (!result.enabled) return;
    const now = new Date().toISOString();
    const status = result.failed ? 'failed' : 'ok';
    const detail = result.failed
      ? (result.failureDetail ?? result.failureCode ?? 'Model-assisted detector failed.').slice(0, 300)
      : `Model-assisted classifier responded with score ${(result.score ?? 0).toFixed(2)} (recommendation: ${result.recommendedAction}).`;
    try {
      this.deps.db.run(
        `UPDATE detector_configs SET last_check_at = ?, last_check_status = ?, last_check_latency_ms = ?, last_check_error_code = ?, last_check_detail = ? WHERE id = 1`,
        now,
        status,
        Math.round(result.latencyMs),
        result.failed ? (result.failureCode ?? 'MODEL_ERROR') : null,
        detail,
      );
    } catch {
      // Health telemetry must never break detection or the gateway.
    }
  }

  /* --------------------------- Model-assisted adapter ------------------------ */

  /**
   * Review content with the optional model-assisted detector.
   * - Disabled: no network call; returns {enabled:false, failed:false, ...}.
   * - Enabled: POSTs {text, direction} with timeout; validates the response shape.
   * - Enabled + failure: returns {enabled:true, failed:true, failureCode, recommendedAction:'block'}.
   * Never throws. Updates last_check_* health telemetry only (no content persisted).
   */
  async reviewContent(input: { text: string; direction: DetectionDirection }): Promise<ModelAssistResult> {
    const text = typeof input?.text === 'string' ? input.text : '';
    const direction: DetectionDirection = DIRECTION_VALUES.includes(input?.direction) ? input.direction : 'inbound';
    const config = this.getConfig();
    if (!config.modelAssistedEnabled) {
      return { ...MODEL_TEST_DISABLED_RESULT, labels: [] };
    }
    const result = await invokeModelDetector(
      { enabled: true, endpoint: config.endpoint, timeoutMs: config.timeoutMs, threshold: config.threshold },
      { text, direction },
    );
    this.persistHealth(result);
    return result;
  }

  /* ------------------------------- Config update ----------------------------- */

  private validateConfigUpdate(body: unknown): DetectorConfigUpdate {
    if (!isPlainObject(body)) throw badRequest('INVALID_CONFIG_UPDATE', 'Request body must be a JSON object with at least one detector configuration field.');
    const keys = Object.keys(body);
    if (keys.length === 0) throw badRequest('EMPTY_CONFIG_UPDATE', 'At least one of enabled, endpoint, timeoutMs, threshold or failMode is required.');
    for (const key of keys) {
      if (!(ALLOWED_CONFIG_KEYS as readonly string[]).includes(key)) {
        throw badRequest('INVALID_CONFIG_FIELD', `Unknown detector configuration field "${key.slice(0, 40)}". Allowed: ${ALLOWED_CONFIG_KEYS.join(', ')}.`, { field: key.slice(0, 40) });
      }
    }
    const update: DetectorConfigUpdate = {};
    if ('enabled' in body) {
      if (typeof body.enabled !== 'boolean') throw badRequest('INVALID_ENABLED', 'enabled must be a boolean.');
      update.enabled = body.enabled;
    }
    if ('endpoint' in body) {
      if (body.endpoint === null) {
        update.endpoint = null;
      } else if (typeof body.endpoint === 'string') {
        const value = body.endpoint.trim();
        if (value.length === 0) throw badRequest('INVALID_ENDPOINT', 'endpoint must be a non-empty http(s) URL or null.');
        const validated = validateDetectorEndpoint(value);
        if (!validated.ok) throw badRequest(validated.code, validated.message);
        update.endpoint = validated.endpoint;
      } else {
        throw badRequest('INVALID_ENDPOINT', 'endpoint must be a string URL or null.');
      }
    }
    if ('timeoutMs' in body) {
      const value = body.timeoutMs;
      if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value) || value < 50 || value > 10000) {
        throw badRequest('INVALID_TIMEOUT', 'timeoutMs must be an integer between 50 and 10000 milliseconds.');
      }
      update.timeoutMs = value;
    }
    if ('threshold' in body) {
      const value = body.threshold;
      if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) {
        throw badRequest('INVALID_THRESHOLD', 'threshold must be a number between 0 and 1.');
      }
      update.threshold = Number(value.toFixed(4));
    }
    if ('failMode' in body) {
      if (body.failMode !== 'fail_closed') {
        throw badRequest('INVALID_FAIL_MODE', 'failMode must be "fail_closed"; fail-open is intentionally unsupported for the model-assisted layer.');
      }
      update.failMode = 'fail_closed';
    }
    return update;
  }

  /** Validate + persist a model-assisted configuration update and append an audit event. */
  updateConfig(
    body: unknown,
    actor: string,
    meta: { route?: string; sourceIp?: string } = {},
  ): { config: PublicDetectorConfig; changedFields: string[]; auditEventId: string } {
    const update = this.validateConfigUpdate(body);
    const existing = this.getConfig();
    const next = {
      enabled: update.enabled ?? existing.modelAssistedEnabled,
      endpoint: update.endpoint !== undefined ? update.endpoint : existing.endpoint,
      timeoutMs: update.timeoutMs ?? existing.timeoutMs,
      threshold: update.threshold ?? existing.threshold,
      failMode: 'fail_closed' as const,
    };
    if (next.enabled && !next.endpoint) {
      throw badRequest('ENDPOINT_REQUIRED', 'An endpoint is required before enabling the model-assisted detector.');
    }
    const changedFields: string[] = [];
    if (next.enabled !== existing.modelAssistedEnabled) changedFields.push('enabled');
    if (next.endpoint !== existing.endpoint) changedFields.push('endpoint');
    if (next.timeoutMs !== existing.timeoutMs) changedFields.push('timeoutMs');
    if (next.threshold !== existing.threshold) changedFields.push('threshold');
    if (next.failMode !== existing.failMode) changedFields.push('failMode');
    const now = new Date().toISOString();
    const healthReset = next.enabled !== existing.modelAssistedEnabled || next.endpoint !== existing.endpoint;
    this.deps.db.tx(() => {
      this.deps.db.run(
        `UPDATE detector_configs SET model_assisted_enabled = ?, endpoint = ?, timeout_ms = ?, threshold = ?, fail_mode = ?, updated_at = ?, updated_by = ?,
           last_check_at = CASE WHEN ? = 1 THEN NULL ELSE last_check_at END,
           last_check_status = CASE WHEN ? = 1 THEN NULL ELSE last_check_status END,
           last_check_latency_ms = CASE WHEN ? = 1 THEN NULL ELSE last_check_latency_ms END,
           last_check_error_code = CASE WHEN ? = 1 THEN NULL ELSE last_check_error_code END,
           last_check_detail = CASE WHEN ? = 1 THEN NULL ELSE last_check_detail END
         WHERE id = 1`,
        next.enabled ? 1 : 0,
        next.endpoint,
        next.timeoutMs,
        next.threshold,
        next.failMode,
        now,
        actor,
        healthReset ? 1 : 0,
        healthReset ? 1 : 0,
        healthReset ? 1 : 0,
        healthReset ? 1 : 0,
        healthReset ? 1 : 0,
      );
    });
    const auditRow = this.deps.audit.append({
      event_type: 'detection.config_updated',
      stage: 'admin',
      action: 'Update model-assisted detection configuration',
      summary: `Model-assisted detection configuration updated (${changedFields.length ? changedFields.join(', ') : 'no effective change'}); enabled=${next.enabled}; endpoint=${next.endpoint ?? 'not configured'}; timeoutMs=${next.timeoutMs}; threshold=${next.threshold}; failMode=${next.failMode}.`,
      outcome: 'success',
      actor,
      route: meta.route ?? '/api/detection/config',
      source_ip: meta.sourceIp ?? null,
      redaction: 'metadata_only',
      metadata_json: JSON.stringify({
        changedFields,
        enabled: next.enabled,
        endpoint: next.endpoint,
        timeoutMs: next.timeoutMs,
        threshold: next.threshold,
        failMode: next.failMode,
      }),
    });
    return { config: this.getPublicConfig(), changedFields, auditEventId: auditRow.event_id };
  }

  /* ----------------------------------- Test --------------------------------- */

  validateTestInput(body: unknown): DetectionTestInput {
    if (!isPlainObject(body)) throw badRequest('INVALID_TEST_INPUT', 'Request body must be a JSON object with {text, direction}.');
    const { text, direction } = body;
    if (typeof text !== 'string') throw badRequest('INVALID_TEST_TEXT', 'text must be a string.');
    if (text.trim().length === 0) throw badRequest('INVALID_TEST_TEXT', 'text must not be empty.');
    if (text.length > MAX_TEST_TEXT_CHARS) throw badRequest('TEXT_TOO_LONG', `text must be at most ${MAX_TEST_TEXT_CHARS} characters.`, { maxCharacters: MAX_TEST_TEXT_CHARS });
    if (typeof direction !== 'string' || !DIRECTION_VALUES.includes(direction as DetectionDirection)) {
      throw badRequest('INVALID_DIRECTION', `direction must be one of: ${DIRECTION_VALUES.join(', ')}.`);
    }
    return { text, direction: direction as DetectionDirection };
  }

  /** Run all layers on submitted text. No gateway call, no threat/incident/audit persistence, no content storage. */
  async runTest(body: unknown): Promise<DetectionTestResult> {
    const input = this.validateTestInput(body);
    const started = performance.now();
    const config = this.getConfig();
    const modelAssist = config.modelAssistedEnabled
      ? await this.reviewContent({ text: input.text, direction: input.direction })
      : { ...MODEL_TEST_DISABLED_RESULT };
    const run = evaluateText({
      text: input.text,
      direction: input.direction,
      allowlist: this.deps.config.networkAllowlist ?? ['docs.asg.demo'],
      modelAssist,
    });
    const total = round3(performance.now() - started);
    return {
      test: true,
      persisted: false,
      note:
        'Detection test only: no gateway request, threat, incident, approval or audit event was created and submitted text is not stored. Only model-assisted health telemetry (last_check_*) may be refreshed; evidence previews are redacted.',
      input: { direction: input.direction, characters: input.text.length, redactedPreview: redactPreview(input.text, 200) },
      detections: run.detections,
      aggregate: run.aggregate,
      layerResults: run.layerResults,
      layers: run.aggregate.layers,
      modelAssisted: modelAssist,
      latencyMs: Math.max(total, run.latencyMs),
      timestamp: run.timestamp,
    };
  }

  /* -------------------------------- Evaluation ------------------------------- */

  /** Run the curated built-in corpus through the actual layers, persist aggregate metrics, optionally write artifact. */
  async evaluateCorpusForApi(options: { actor: string; writeArtifact?: boolean }): Promise<CorpusEvaluation & { evaluationId: number; stored: true; artifact: { path: string; relativePath: string; bytes: number; sha256: string; writtenAt: string } | null }> {
    const config = this.getConfig();
    let lastModelResult: ModelAssistResult | null = null;
    const evalOptions: EvaluateCorpusOptions = {
      allowlist: this.deps.config.networkAllowlist ?? ['docs.asg.demo'],
      evaluatedBy: options.actor,
    };
    if (config.modelAssistedEnabled) {
      const adapter = this.adapterConfig();
      evalOptions.modelAssistForCase = async (input) => {
        const result = await invokeModelDetector(adapter, input);
        lastModelResult = result;
        return result;
      };
    }
    const evaluation = await evaluateCorpus(evalOptions);
    if (lastModelResult) this.persistHealth(lastModelResult);

    const summary = evaluation.summary;
    let evaluationId = 0;
    this.deps.db.tx(() => {
      const inserted = this.deps.db.run(
        `INSERT INTO detector_evaluations (evaluated_at, evaluated_by, corpus_version, corpus_hash, model_assisted_enabled, model_assisted_used,
           total_cases, benign_cases, attack_cases, tp, fp, fn, tn, precision, recall, f1, action_accuracy, result_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        evaluation.evaluatedAt,
        evaluation.evaluatedBy,
        evaluation.corpus.version,
        evaluation.corpus.hash,
        evaluation.mode.modelAssisted.configured ? 1 : 0,
        evaluation.mode.modelAssisted.used ? 1 : 0,
        summary.totalCases,
        summary.benignCases,
        summary.attackCases,
        summary.blockLevel.tp,
        summary.blockLevel.fp,
        summary.blockLevel.fn,
        summary.blockLevel.tn,
        summary.blockLevel.precision,
        summary.blockLevel.recall,
        summary.blockLevel.f1,
        summary.actionAccuracy.accuracy,
        JSON.stringify(evaluation),
      );
      // Portable identity lookup (INSERT ... RETURNING / lastInsertRowid differ across backends).
      const saved = this.deps.db.get<{ id: number | bigint }>(
        'SELECT id FROM detector_evaluations WHERE evaluated_at = ? AND corpus_hash = ? ORDER BY id DESC LIMIT 1',
        evaluation.evaluatedAt,
        evaluation.corpus.hash,
      );
      evaluationId = Number(saved?.id ?? inserted.lastInsertRowid ?? 0);
    });
    let artifact: { path: string; relativePath: string; bytes: number; sha256: string; writtenAt: string } | null = null;
    if (options.writeArtifact) {
      try {
        artifact = writeEvaluationArtifact(evaluation);
      } catch {
        artifact = null;
      }
    }
    return { ...evaluation, evaluationId, stored: true, artifact };
  }

  /** Latest evaluation summary: database history first, then the on-disk script artifact. */
  getLastEvaluation(): LastEvaluationSummary | null {
    const row = this.deps.db.get<EvaluationRow>('SELECT * FROM detector_evaluations ORDER BY id DESC LIMIT 1');
    if (row) {
      try {
        const parsed = JSON.parse(row.result_json) as CorpusEvaluation;
        return this.summarizeLastEval(parsed, {
          id: row.id,
          source: 'database',
          evaluatedAt: row.evaluated_at,
          evaluatedBy: row.evaluated_by,
          corpusHash: row.corpus_hash,
          corpusVersion: row.corpus_version,
        });
      } catch {
        // fall through to artifact
      }
    }
    const artifact = readEvaluationArtifact();
    if (artifact) {
      const evaluation = artifact.evaluation;
      return this.summarizeLastEval(evaluation, {
        id: null,
        source: 'artifact',
        evaluatedAt: evaluation.evaluatedAt,
        evaluatedBy: evaluation.evaluatedBy,
        corpusHash: evaluation.corpus?.hash ?? '',
        corpusVersion: evaluation.corpus?.version ?? '',
      });
    }
    return null;
  }

  private summarizeLastEval(
    evaluation: CorpusEvaluation,
    meta: { id: number | null; source: 'database' | 'artifact'; evaluatedAt: string; evaluatedBy: string; corpusHash: string; corpusVersion: string },
  ): LastEvaluationSummary {
    return {
      id: meta.id,
      source: meta.source,
      evaluatedAt: meta.evaluatedAt,
      evaluatedBy: meta.evaluatedBy,
      corpusVersion: meta.corpusVersion,
      corpusHash: meta.corpusHash,
      stale: meta.corpusHash !== CORPUS_HASH || meta.corpusVersion !== CORPUS_VERSION,
      mode: evaluation.mode,
      summary: evaluation.summary,
      perCategory: evaluation.perCategory,
      misses: evaluation.misses,
      falsePositives: evaluation.falsePositives,
      benignReviewFlags: evaluation.benignReviewFlags,
      actionAccuracy: evaluation.summary.actionAccuracy,
      latency: evaluation.latency,
      disclaimer: evaluation.disclaimer,
    };
  }

  /* --------------------------------- Overview -------------------------------- */

  getOverview(): Record<string, unknown> {
    const config = this.getConfig();
    const health = this.getModelHealth();
    let databaseOk = true;
    try {
      this.deps.db.get('SELECT 1 AS ok');
    } catch {
      databaseOk = false;
    }
    const layers = LAYERS.map((layer) => {
      const detectors = DETECTOR_CATALOG.filter((entry) => entry.layer === layer.id);
      const enabled = layer.id === 'model_assisted' ? config.modelAssistedEnabled : true;
      return {
        id: layer.id,
        name: layer.name,
        description: layer.description,
        enabled,
        status: layer.id === 'model_assisted' ? health.status : 'active',
        detectorCount: detectors.length,
        detectorIds: detectors.map((entry) => entry.id),
        ...(layer.id === 'model_assisted' ? { requiresConfiguration: true, failClosed: true } : {}),
      };
    });
    const lastEval = this.getLastEvaluation();
    return {
      generatedAt: new Date().toISOString(),
      layers,
      catalog: DETECTOR_CATALOG,
      categories: DETECTION_CATEGORIES,
      thresholds: { ...DETECTION_THRESHOLDS, modelReviewRatio: 0.75 },
      aggregation: {
        order: ['deterministic', 'heuristic', 'model_assisted'],
        actionPrecedence: ['block', 'redact', 'review', 'allow'],
        failClosed: true,
        modelFailure: 'failed:true => hard block with DETECTOR_UNAVAILABLE threat',
      },
      modelAssisted: {
        ...this.getPublicConfig(),
        health,
        lastResult: config.lastCheckAt
          ? {
              checkedAt: config.lastCheckAt,
              status: config.lastCheckStatus,
              latencyMs: config.lastCheckLatencyMs,
              errorCode: config.lastCheckErrorCode,
              detail: config.lastCheckDetail,
            }
          : null,
      },
      health: {
        status: databaseOk ? 'ok' : 'degraded',
        database: databaseOk ? 'ok' : 'unavailable',
        deterministic: 'active',
        heuristic: 'active',
        modelAssisted: health.status,
        checkedAt: new Date().toISOString(),
      },
      corpus: corpusSummary(),
      lastEval,
      disclaimer:
        'Detector catalog and corpus are curated synthetic fixtures. No production accuracy is claimed. Model-assisted layer is optional and disabled by default; corpus metrics are excluded unless explicitly enabled.',
    };
  }
}

function redactPreview(text: string, maxLength: number): string {
  // Lazy import avoided: redaction helper is pure and already dependency-free.
  // Kept local so the service has no routing dependency.
  let value = text;
  try {
    value = requireRedact()(text);
  } catch {
    value = '[redacted preview unavailable]';
  }
  value = value.replace(/\s+/g, ' ').trim();
  return value.length > maxLength ? `${value.slice(0, maxLength - 1)}…` : value;
}

// The service imports the redaction helper lazily to avoid a cycle with the detection layer.
import { redactContent } from '../security/content-inspection';
function requireRedact(): typeof redactContent {
  return redactContent;
}

// Keep the unused import reference out of emitted output while documenting intent.
