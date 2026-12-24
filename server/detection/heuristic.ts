/**
 * V1.1 heuristic layer — weighted prompt-injection and jailbreak scores.
 *
 * Scores are produced exclusively by the frozen V1.0 `detectPrompt` scoring
 * logic; no weights or patterns are changed here. Thresholds mirror the V1.0
 * policies (injection >= 0.65, jailbreak >= 0.7). A lower review threshold
 * (>= 0.35) surfaces weak signals without enforcing them.
 */
import { detectPrompt, detectPromptRuleMatches } from '../security/detectors';
import { CATALOG_BY_ID, DETECTION_THRESHOLDS } from './catalog';
import { formatList, redactedPreview, roundMs, unique } from './helpers';
import type {
  DetectionDirection,
  DetectionResult,
  DetectionSeverity,
  DetectorExecution,
  EnforcementAction,
} from './types';
import type { LayerOutcome } from './deterministic';

export interface HeuristicInput {
  text: string;
  direction: DetectionDirection;
}

export function runHeuristicDetectors(input: HeuristicInput): LayerOutcome {
  const { text } = input;
  const prompt = detectPrompt(text);
  const matches = detectPromptRuleMatches(text);
  const detections: DetectionResult[] = [];
  const layerResults: DetectorExecution[] = [];

  const add = (
    detectorId: 'heur-prompt-injection' | 'heur-jailbreak',
    score: number,
    labels: string[],
    thresholdBlock: number,
    summaryPrefix: string,
  ): void => {
    const meta = CATALOG_BY_ID[detectorId];
    const started = performance.now();
    const action: EnforcementAction = score >= thresholdBlock ? 'block' : score >= DETECTION_THRESHOLDS.injectionReview ? 'review' : 'allow';
    const latencyMs = roundMs(performance.now() - started);
    if (action === 'allow') {
      layerResults.push({
        detectorId,
        detectorName: meta.name,
        layer: 'heuristic',
        status: 'clean',
        matched: false,
        matchedRules: [],
        score,
        recommendedAction: 'allow',
        latencyMs,
      });
      return;
    }
    const severity: DetectionSeverity = action === 'block' ? 'high' : 'medium';
    const timestamp = new Date().toISOString();
    detections.push({
      detectorId,
      detectorName: meta.name,
      layer: 'heuristic',
      type: 'heuristic',
      categories: meta.categories,
      status: 'matched',
      matchedRules: labels,
      labels,
      score,
      confidence: score,
      severity,
      recommendedAction: action,
      enforcement: {
        recommendedAction: action,
        policyRefs: [...meta.enforcement.policyRefs],
        ...(meta.enforcement.v10PolicyBehavior ? { v10PolicyBehavior: meta.enforcement.v10PolicyBehavior } : {}),
      },
      evidence: {
        summary: `${summaryPrefix}: score ${score.toFixed(2)} (${action === 'block' ? `>= block threshold ${thresholdBlock}` : '>= review threshold 0.35'}); matched signals: ${formatList(labels)}. Raw content withheld.`,
        redactedPreview: redactedPreview(text),
        counts: { rules: labels.length },
      },
      latencyMs,
      timestamp,
    });
    layerResults.push({
      detectorId,
      detectorName: meta.name,
      layer: 'heuristic',
      status: 'matched',
      matched: true,
      matchedRules: labels,
      score,
      recommendedAction: action,
      latencyMs,
    });
  };

  const injectionLabels = unique(matches.filter((match) => match.family === 'injection').map((match) => match.label));
  add('heur-prompt-injection', prompt.injectionScore, injectionLabels, DETECTION_THRESHOLDS.injectionBlock, 'Weighted prompt-injection heuristic');

  const jailbreakLabels = unique(matches.filter((match) => match.family === 'jailbreak').map((match) => match.label));
  add('heur-jailbreak', prompt.jailbreakScore, jailbreakLabels, DETECTION_THRESHOLDS.jailbreakBlock, 'Weighted jailbreak/persona heuristic');

  return { detections, layerResults };
}
