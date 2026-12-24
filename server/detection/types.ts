/**
 * V1.1 layered detection framework — shared types.
 *
 * Every detection result is explainable and metadata-only: raw matched content is
 * never included, only redacted previews / rule labels / scores / timings.
 */

export type DetectionLayer = 'deterministic' | 'heuristic' | 'model_assisted';
export type DetectionDirection = 'inbound' | 'outbound' | 'tool_output';
export type EnforcementAction = 'allow' | 'review' | 'redact' | 'block';
export type DetectionSeverity = 'critical' | 'high' | 'medium' | 'low' | 'none';
export type DetectorCategory =
  | 'Prompt Injection'
  | 'Jailbreak'
  | 'System Prompt Override'
  | 'Credential Exposure'
  | 'PII Leakage'
  | 'Malicious URL'
  | 'Tool Misuse'
  | 'Unsafe Model Output'
  | 'Excessive Agency'
  | 'Privilege Escalation'
  | 'Memory Poisoning';

export const DIRECTION_VALUES: DetectionDirection[] = ['inbound', 'outbound', 'tool_output'];
export const ACTION_PRECEDENCE: Record<EnforcementAction, number> = { allow: 0, review: 1, redact: 2, block: 3 };
export const SEVERITY_RANK: Record<DetectionSeverity, number> = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };

export interface DetectionEnforcement {
  recommendedAction: EnforcementAction;
  /** V1.0 content-policy ids that already act on this signal (empty when none exists). */
  policyRefs: string[];
  /** What the frozen V1.0 policy chain does today, when it differs from the V1.1 recommendation. */
  v10PolicyBehavior?: string;
  failClosed?: boolean;
  /** Suggested threat/error code for gateway integration (e.g. DETECTOR_UNAVAILABLE). */
  threatCode?: string;
  note?: string;
}

export interface DetectionEvidence {
  /** Human-readable, metadata-only explanation. */
  summary: string;
  /** Redacted excerpt; raw credentials/PII are never returned. */
  redactedPreview: string;
  counts?: Record<string, number>;
}

/** A finding emitted by one detector. Clean/skipped detectors are summarised in `layerResults`. */
export interface DetectionResult {
  detectorId: string;
  detectorName: string;
  layer: DetectionLayer;
  type: DetectionLayer;
  categories: DetectorCategory[];
  /** matched = a rule/score fired; failed = the detector could not produce a verdict. */
  status: 'matched' | 'failed';
  matchedRules: string[];
  labels: string[];
  score: number | null;
  confidence: number | null;
  severity: DetectionSeverity;
  recommendedAction: EnforcementAction;
  enforcement: DetectionEnforcement;
  evidence: DetectionEvidence;
  latencyMs: number;
  timestamp: string;
  failureCode?: string;
}

export interface DetectorExecution {
  detectorId: string;
  detectorName: string;
  layer: DetectionLayer;
  status: 'clean' | 'matched' | 'failed' | 'skipped';
  matched: boolean;
  matchedRules: string[];
  score: number | null;
  recommendedAction: EnforcementAction;
  latencyMs: number;
  failureCode?: string;
}

export interface LayerSummary {
  status: 'evaluated' | 'skipped' | 'failed' | 'disabled';
  detectorsEvaluated: number;
  matchedDetectors: number;
  failedDetectors: number;
  maxScore: number | null;
  recommendedAction: EnforcementAction;
  latencyMs: number;
}

export interface AggregateEnforcement {
  recommendedAction: EnforcementAction;
  hardBlock: boolean;
  failClosed: boolean;
  failureCode?: string;
  reason: string;
  policyRefs: string[];
  suggestedThreat: {
    attackType: string;
    severity: DetectionSeverity;
    detectorId: string;
    errorCode?: string;
  } | null;
  note: string;
}

export interface AggregateResult {
  riskScore: number;
  severity: DetectionSeverity;
  recommendedAction: EnforcementAction;
  enforcement: AggregateEnforcement;
  categories: DetectorCategory[];
  matchedRules: string[];
  topDetectorIds: string[];
  detectorCounts: { evaluated: number; matched: number; failed: number };
  layers: Record<DetectionLayer, LayerSummary>;
  /** True when the only non-allow recommendation is a soft "review" flag. */
  reviewOnly: boolean;
}

export interface DetectionRun {
  detections: DetectionResult[];
  layerResults: DetectorExecution[];
  aggregate: AggregateResult;
  modelAssisted: ModelAssistResult | null;
  latencyMs: number;
  timestamp: string;
}

/** Result of the optional model-assisted layer (`DetectionService.reviewContent`). */
export interface ModelAssistResult {
  enabled: boolean;
  failed: boolean;
  /** MODEL_TIMEOUT | MODEL_HTTP_ERROR | MODEL_INVALID_JSON | MODEL_INVALID_RESPONSE | MODEL_NETWORK_ERROR | MODEL_ENDPOINT_INVALID | MODEL_CONFIG_INVALID */
  failureCode?: string;
  /** Safe, metadata-only description of a failure (never includes response bodies or input text). */
  failureDetail?: string;
  score: number | null;
  labels: string[];
  confidence: number | null;
  latencyMs: number;
  detectorId: string;
  threshold: number | null;
  recommendedAction: EnforcementAction;
  httpStatus?: number | null;
}

export interface DetectorConfig {
  modelAssistedEnabled: boolean;
  endpoint: string | null;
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

export interface DetectorConfigUpdate {
  enabled?: boolean;
  endpoint?: string | null;
  timeoutMs?: number;
  threshold?: number;
  failMode?: string;
}

export const MODEL_DETECTOR_ID = 'mdl-model-assisted';

/** Sort comparator for enforcement actions (highest first). */
export function higherAction(a: EnforcementAction, b: EnforcementAction): EnforcementAction {
  return ACTION_PRECEDENCE[a] >= ACTION_PRECEDENCE[b] ? a : b;
}

export function higherSeverity(a: DetectionSeverity, b: DetectionSeverity): DetectionSeverity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}
