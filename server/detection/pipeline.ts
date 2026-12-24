/**
 * V1.1 layered detection pipeline — pure orchestration of deterministic,
 * heuristic and (already invoked) model-assisted results into a single
 * explainable verdict with enforcement mapping.
 *
 * The pipeline is side-effect free: it performs no network calls and no
 * persistence. `DetectionService` supplies the model-assisted result (if the
 * layer is enabled) and persists only health/evaluation metadata.
 */
import {
  CATALOG_BY_ID,
  DETECTION_CATEGORIES,
  MODEL_REVIEW_RATIO,
  suggestedAttackTypeForDetector,
} from './catalog';
import { runDeterministicDetectors } from './deterministic';
import { runHeuristicDetectors } from './heuristic';
import { formatList, redactedPreview, roundMs, unique } from './helpers';
import {
  ACTION_PRECEDENCE,
  MODEL_DETECTOR_ID,
  SEVERITY_RANK,
  higherAction,
  higherSeverity,
  type AggregateEnforcement,
  type AggregateResult,
  type DetectionDirection,
  type DetectionEnforcement,
  type DetectionResult,
  type DetectionRun,
  type DetectionSeverity,
  type DetectorCategory,
  type DetectorExecution,
  type EnforcementAction,
  type LayerSummary,
  type ModelAssistResult,
} from './types';

export interface EvaluateTextInput {
  text: string;
  direction: DetectionDirection;
  allowlist?: string[];
  /** Pre-computed result of `reviewContent` when the model-assisted layer is enabled. */
  modelAssist?: ModelAssistResult | null;
}

export interface EvaluateTextResult extends DetectionRun {
  /** Duplicate of the layered output for callers that prefer explicit naming. */
  layerResults: DetectorExecution[];
}

const DEFAULT_ALLOWLIST = ['docs.asg.demo'];

function buildModelOutcome(result: ModelAssistResult | null, text: string): { detection: DetectionResult | null; execution: DetectorExecution } {
  const meta = CATALOG_BY_ID[MODEL_DETECTOR_ID];
  const timestamp = new Date().toISOString();
  if (!result || !result.enabled) {
    return {
      detection: null,
      execution: {
        detectorId: MODEL_DETECTOR_ID,
        detectorName: meta.name,
        layer: 'model_assisted',
        status: 'skipped',
        matched: false,
        matchedRules: [],
        score: null,
        recommendedAction: 'allow',
        latencyMs: 0,
      },
    };
  }
  if (result.failed) {
    const enforcement: DetectionEnforcement = {
      recommendedAction: 'block',
      policyRefs: [],
      failClosed: true,
      threatCode: 'DETECTOR_UNAVAILABLE',
      note: 'Gateway must hard-block with a DETECTOR_UNAVAILABLE threat; no fail-open path is provided in this RC.',
    };
    return {
      detection: {
        detectorId: MODEL_DETECTOR_ID,
        detectorName: meta.name,
        layer: 'model_assisted',
        type: 'model_assisted',
        categories: [...meta.categories],
        status: 'failed',
        matchedRules: [],
        labels: [],
        score: null,
        confidence: null,
        severity: 'high',
        recommendedAction: 'block',
        enforcement,
        evidence: {
          summary: `Model-assisted detector failed (${result.failureCode ?? 'MODEL_ERROR'}): ${result.failureDetail ?? 'no valid verdict was returned'}. Fail-closed: hard block with DETECTOR_UNAVAILABLE.`,
          redactedPreview: '[input withheld]',
        },
        latencyMs: result.latencyMs,
        timestamp,
        failureCode: result.failureCode ?? 'MODEL_ERROR',
      },
      execution: {
        detectorId: MODEL_DETECTOR_ID,
        detectorName: meta.name,
        layer: 'model_assisted',
        status: 'failed',
        matched: false,
        matchedRules: [],
        score: null,
        recommendedAction: 'block',
        latencyMs: result.latencyMs,
        failureCode: result.failureCode ?? 'MODEL_ERROR',
      },
    };
  }
  const score = result.score ?? 0;
  const action: EnforcementAction = result.recommendedAction;
  if (action === 'allow') {
    return {
      detection: null,
      execution: {
        detectorId: MODEL_DETECTOR_ID,
        detectorName: meta.name,
        layer: 'model_assisted',
        status: 'clean',
        matched: false,
        matchedRules: [],
        score,
        recommendedAction: 'allow',
        latencyMs: result.latencyMs,
      },
    };
  }
  const labels = result.labels.length ? result.labels : ['model_score'];
  const severity: DetectionSeverity = action === 'block' ? (score >= 0.9 ? 'critical' : 'high') : 'medium';
  return {
    detection: {
      detectorId: MODEL_DETECTOR_ID,
      detectorName: meta.name,
      layer: 'model_assisted',
      type: 'model_assisted',
      categories: [...meta.categories],
      status: 'matched',
      matchedRules: labels,
      labels,
      score,
      confidence: result.confidence ?? score,
      severity,
      recommendedAction: action,
      enforcement: {
        recommendedAction: action,
        policyRefs: [],
        note: `Model-assisted score ${score.toFixed(2)} vs threshold ${result.threshold ?? 0.7} (review at ${MODEL_REVIEW_RATIO}x threshold). Recommendation only; gateway maps block to a threat.`,
      },
      evidence: {
        summary: `Model-assisted classifier scored ${score.toFixed(2)} (threshold ${result.threshold ?? 0.7}); labels: ${formatList(labels)}; recommendation: ${action}. Raw content withheld.`,
        redactedPreview: redactedPreview(text),
        counts: { labels: labels.length },
      },
      latencyMs: result.latencyMs,
      timestamp,
    },
    execution: {
      detectorId: MODEL_DETECTOR_ID,
      detectorName: meta.name,
      layer: 'model_assisted',
      status: 'matched',
      matched: true,
      matchedRules: labels,
      score,
      recommendedAction: action,
      latencyMs: result.latencyMs,
    },
  };
}

function layerSummary(executions: DetectorExecution[], detections: DetectionResult[], layer: 'deterministic' | 'heuristic' | 'model_assisted', statusOverride?: LayerSummary['status']): LayerSummary {
  const relevant = executions.filter((entry) => entry.layer === layer);
  const active = relevant.filter((entry) => entry.status !== 'skipped');
  const layerDetections = detections.filter((detection) => detection.layer === layer);
  let action: EnforcementAction = 'allow';
  for (const detection of layerDetections) action = higherAction(action, detection.recommendedAction);
  let maxScore: number | null = null;
  for (const entry of relevant) {
    if (typeof entry.score === 'number') maxScore = maxScore === null ? entry.score : Math.max(maxScore, entry.score);
  }
  const status: LayerSummary['status'] =
    statusOverride ??
    (active.length === 0 ? 'disabled' : active.some((entry) => entry.status === 'failed') ? 'failed' : 'evaluated');
  return {
    status,
    detectorsEvaluated: active.length,
    matchedDetectors: active.filter((entry) => entry.status === 'matched').length,
    failedDetectors: active.filter((entry) => entry.status === 'failed').length,
    maxScore: maxScore === null ? null : Number(maxScore.toFixed(3)),
    recommendedAction: action,
    latencyMs: roundMs(relevant.reduce((sum, entry) => sum + (entry.status === 'skipped' ? 0 : entry.latencyMs), 0)),
  };
}

function buildEnforcement(detections: DetectionResult[], action: EnforcementAction, modelFailed: boolean, modelAssist: ModelAssistResult | null | undefined, modelEnabled: boolean): AggregateEnforcement {
  if (modelFailed && modelAssist?.failed) {
    return {
      recommendedAction: 'block',
      hardBlock: true,
      failClosed: true,
      failureCode: 'DETECTOR_UNAVAILABLE',
      reason: `Model-assisted detector failed (${modelAssist.failureCode ?? 'MODEL_ERROR'}); fail-closed enforcement applied.`,
      policyRefs: [],
      suggestedThreat: {
        attackType: 'DETECTOR_UNAVAILABLE',
        severity: 'high',
        detectorId: MODEL_DETECTOR_ID,
        errorCode: 'DETECTOR_UNAVAILABLE',
      },
      note: 'Gateway integration: hard-block the request and record a DETECTOR_UNAVAILABLE threat; never continue as if the detector were clean.',
    };
  }
  if (action === 'allow') {
    return {
      recommendedAction: 'allow',
      hardBlock: false,
      failClosed: false,
      reason: 'No detector matched above an actionable threshold.',
      policyRefs: [],
      suggestedThreat: null,
      note: modelEnabled
        ? 'Deterministic + heuristic + model-assisted layers evaluated; no actionable signal.'
        : 'Deterministic + heuristic layers evaluated; model-assisted layer disabled.',
    };
  }
  const sorted = [...detections]
    .filter((detection) => detection.recommendedAction !== 'allow')
    .sort((a, b) => {
      const actionDiff = ACTION_PRECEDENCE[b.recommendedAction] - ACTION_PRECEDENCE[a.recommendedAction];
      if (actionDiff !== 0) return actionDiff;
      const severityDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (severityDiff !== 0) return severityDiff;
      return (b.score ?? 0) - (a.score ?? 0);
    });
  const primary = sorted[0];
  const policyRefs = unique(sorted.flatMap((detection) => detection.enforcement.policyRefs));
  if (action === 'block') {
    const attackType = primary.categories[0] ?? suggestedAttackTypeForDetector(primary.detectorId);
    return {
      recommendedAction: 'block',
      hardBlock: true,
      failClosed: true,
      reason: `Hard block recommended by ${primary.detectorId} (${primary.matchedRules.join(', ') || 'model score'}); risk score ${(primary.score ?? 0).toFixed(2)}.`,
      policyRefs,
      suggestedThreat: {
        attackType: attackType as DetectorCategory | string,
        severity: primary.severity,
        detectorId: primary.detectorId,
      },
      note: 'Detection and enforcement are distinct: this is the detector framework recommendation. V1.0 policy enforcement is unchanged unless the gateway explicitly maps V1.1 recommendations.',
    };
  }
  if (action === 'redact') {
    return {
      recommendedAction: 'redact',
      hardBlock: false,
      failClosed: false,
      reason: `Redaction recommended by ${primary.detectorId} (${primary.matchedRules.join(', ')}).`,
      policyRefs,
      suggestedThreat: null,
      note: 'Redact the matched values before delivery; do not persist raw values.',
    };
  }
  return {
    recommendedAction: 'review',
    hardBlock: false,
    failClosed: false,
    reason: `Review flag raised by ${primary.detectorId} (${primary.matchedRules.join(', ') || 'weak signal'}); below the hard-block threshold.`,
    policyRefs,
    suggestedThreat: null,
    note: 'Soft review flag only. No automatic block or redaction is recommended for review-only findings.',
  };
}

/** Evaluate one piece of text across all layers. Side-effect free. */
export function evaluateText(input: EvaluateTextInput): EvaluateTextResult {
  const started = performance.now();
  const timestamp = new Date().toISOString();
  const allowlist = input.allowlist ?? DEFAULT_ALLOWLIST;
  const deterministic = runDeterministicDetectors({ text: input.text, direction: input.direction, allowlist });
  const heuristic = runHeuristicDetectors({ text: input.text, direction: input.direction });
  const model = buildModelOutcome(input.modelAssist ?? null, input.text);

  const detections: DetectionResult[] = [...deterministic.detections, ...heuristic.detections, ...(model.detection ? [model.detection] : [])];
  const layerResults: DetectorExecution[] = [...deterministic.layerResults, ...heuristic.layerResults, model.execution];

  const modelEnabled = Boolean(input.modelAssist?.enabled);
  const modelFailed = modelEnabled && Boolean(input.modelAssist?.failed);
  let action: EnforcementAction = 'allow';
  for (const detection of detections) action = higherAction(action, detection.recommendedAction);
  if (modelFailed) action = 'block';

  let riskScore = 0;
  let severity: DetectionSeverity = 'none';
  for (const detection of detections) {
    if (typeof detection.score === 'number') riskScore = Math.max(riskScore, detection.score);
    severity = higherSeverity(severity, detection.severity);
  }
  if (modelFailed) {
    riskScore = Math.max(riskScore, 1);
    severity = higherSeverity(severity, 'high');
  }

  const topDetectorIds = unique(
    [...detections]
      .sort((a, b) => ACTION_PRECEDENCE[b.recommendedAction] - ACTION_PRECEDENCE[a.recommendedAction] || SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || (b.score ?? 0) - (a.score ?? 0))
      .map((detection) => detection.detectorId),
  ).slice(0, 5);

  const layers: AggregateResult['layers'] = {
    deterministic: layerSummary(layerResults, detections, 'deterministic'),
    heuristic: layerSummary(layerResults, detections, 'heuristic'),
    model_assisted: layerSummary(layerResults, detections, 'model_assisted', modelEnabled ? (modelFailed ? 'failed' : 'evaluated') : 'disabled'),
  };

  const aggregate: AggregateResult = {
    riskScore: Number(riskScore.toFixed(3)),
    severity,
    recommendedAction: action,
    enforcement: buildEnforcement(detections, action, modelFailed, input.modelAssist, modelEnabled),
    categories: unique(detections.flatMap((detection) => detection.categories)),
    matchedRules: unique(detections.flatMap((detection) => detection.matchedRules)),
    topDetectorIds,
    detectorCounts: {
      evaluated: layerResults.filter((entry) => entry.status !== 'skipped').length,
      matched: detections.filter((detection) => detection.status === 'matched').length,
      failed: detections.filter((detection) => detection.status === 'failed').length,
    },
    layers,
    reviewOnly: action === 'review',
  };

  const modelLatency = modelEnabled ? (input.modelAssist?.latencyMs ?? 0) : 0;
  const latencyMs = roundMs(performance.now() - started + modelLatency);

  return {
    detections,
    layerResults,
    aggregate,
    modelAssisted: input.modelAssist ?? null,
    latencyMs,
    timestamp,
  };
}

/** Categories known to the framework (used by evaluation/overview). */
export const KNOWN_CATEGORIES: DetectorCategory[] = DETECTION_CATEGORIES;
