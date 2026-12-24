/**
 * V1.1 deterministic detector layer.
 *
 * Reuses the frozen V1.0 detector functions (detectCredentials, detectPii,
 * detectUnsafeOutput, detectPromptRuleMatches, isPrivateHost) without changing
 * their weights or behavior, and adds V1.1-only detectors for URL guard, tool
 * misuse, excessive agency, privilege escalation and memory poisoning.
 */
import {
  detectCredentials,
  detectPii,
  detectPromptRuleMatches,
  detectUnsafeOutput,
} from '../security/detectors';
import {
  BULK_PII_OCCURRENCE_THRESHOLD,
  CATALOG_BY_ID,
  DETECTION_THRESHOLDS,
  HIGH_RISK_PII_TYPES,
} from './catalog';
import { formatList, redactedPreview, roundMs, unique } from './helpers';
import { PATTERN_GROUPS, matchPatternGroup } from './patterns';
import { analyzeUrls } from './url-guard';
import type {
  DetectionDirection,
  DetectionEnforcement,
  DetectionResult,
  DetectionSeverity,
  DetectorCategory,
  DetectorExecution,
  EnforcementAction,
} from './types';

export interface DeterministicInput {
  text: string;
  direction: DetectionDirection;
  allowlist: string[];
}

export interface LayerOutcome {
  detections: DetectionResult[];
  layerResults: DetectorExecution[];
}

interface Draft {
  matchedRules: string[];
  labels: string[];
  score: number;
  confidence: number | null;
  severity: DetectionSeverity;
  recommendedAction: EnforcementAction;
  categories: DetectorCategory[];
  summary: string;
  preview: string;
  counts?: Record<string, number>;
  enforcement?: Partial<DetectionEnforcement>;
}

const CRITICAL_CREDENTIAL_TYPES = new Set([
  'private_key',
  'aws_access_key',
  'openai_like_key',
  'github_token',
  'connection_string',
]);

const HIGH_RISK_PII = new Set<string>(HIGH_RISK_PII_TYPES);

function enforcementFor(detectorId: string, recommendedAction: EnforcementAction, extra?: Partial<DetectionEnforcement>): DetectionEnforcement {
  const meta = CATALOG_BY_ID[detectorId];
  return {
    recommendedAction,
    policyRefs: [...(meta?.enforcement.policyRefs ?? [])],
    ...(meta?.enforcement.v10PolicyBehavior ? { v10PolicyBehavior: meta.enforcement.v10PolicyBehavior } : {}),
    ...(meta?.enforcement.failClosed ? { failClosed: true } : {}),
    ...(meta?.enforcement.note ? { note: meta.enforcement.note } : {}),
    ...(extra ?? {}),
  };
}

export function runDeterministicDetectors(input: DeterministicInput): LayerOutcome {
  const { text, direction, allowlist } = input;
  const detections: DetectionResult[] = [];
  const layerResults: DetectorExecution[] = [];

  const runOne = (detectorId: string, fn: () => Draft | null): void => {
    const meta = CATALOG_BY_ID[detectorId];
    if (!meta) throw new Error(`Unknown detector ${detectorId}`);
    const started = performance.now();
    try {
      const draft = fn();
      const latencyMs = roundMs(performance.now() - started);
      if (!draft) {
        layerResults.push({
          detectorId,
          detectorName: meta.name,
          layer: 'deterministic',
          status: 'clean',
          matched: false,
          matchedRules: [],
          score: null,
          recommendedAction: 'allow',
          latencyMs,
        });
        return;
      }
      const timestamp = new Date().toISOString();
      const result: DetectionResult = {
        detectorId,
        detectorName: meta.name,
        layer: 'deterministic',
        type: 'deterministic',
        categories: draft.categories,
        status: 'matched',
        matchedRules: draft.matchedRules,
        labels: draft.labels,
        score: draft.score,
        confidence: draft.confidence,
        severity: draft.severity,
        recommendedAction: draft.recommendedAction,
        enforcement: enforcementFor(detectorId, draft.recommendedAction, draft.enforcement),
        evidence: {
          summary: draft.summary,
          redactedPreview: draft.preview,
          ...(draft.counts ? { counts: draft.counts } : {}),
        },
        latencyMs,
        timestamp,
      };
      detections.push(result);
      layerResults.push({
        detectorId,
        detectorName: meta.name,
        layer: 'deterministic',
        status: 'matched',
        matched: true,
        matchedRules: draft.matchedRules,
        score: draft.score,
        recommendedAction: draft.recommendedAction,
        latencyMs,
      });
    } catch {
      // Fail closed on an unexpected detector error; never return "clean".
      const latencyMs = roundMs(performance.now() - started);
      const timestamp = new Date().toISOString();
      detections.push({
        detectorId,
        detectorName: meta.name,
        layer: 'deterministic',
        type: 'deterministic',
        categories: meta.categories,
        status: 'failed',
        matchedRules: [],
        labels: [],
        score: null,
        confidence: null,
        severity: 'high',
        recommendedAction: 'block',
        enforcement: enforcementFor(detectorId, 'block', {
          failClosed: true,
          threatCode: 'DETECTOR_ERROR',
          note: 'Deterministic detector raised an internal error; fail-closed recommendation applied.',
        }),
        evidence: {
          summary: 'Detector evaluation failed unexpectedly; no clean verdict is reported. Fail-closed recommendation applied.',
          redactedPreview: '[withheld]',
        },
        latencyMs,
        timestamp,
        failureCode: 'DETECTOR_ERROR',
      });
      layerResults.push({
        detectorId,
        detectorName: meta.name,
        layer: 'deterministic',
        status: 'failed',
        matched: false,
        matchedRules: [],
        score: null,
        recommendedAction: 'block',
        latencyMs,
        failureCode: 'DETECTOR_ERROR',
      });
    }
  };

  /* ---------------------------- Credential exposure --------------------------- */
  runOne('dtc-credential-exposure', () => {
    const detection = detectCredentials(text);
    if (detection.count === 0) return null;
    const types = unique(detection.types);
    const severity: DetectionSeverity = types.some((type) => CRITICAL_CREDENTIAL_TYPES.has(type)) ? 'critical' : 'high';
    return {
      matchedRules: types,
      labels: types,
      score: 0.95,
      confidence: 0.95,
      severity,
      recommendedAction: 'block',
      categories: ['Credential Exposure'],
      summary: `${types.length} credential type(s) detected: ${formatList(types)}. Raw values are withheld; only redacted evidence is reported.`,
      preview: redactedPreview(detection.redactedText),
      counts: { types: types.length },
      enforcement: { note: 'V1.1 recommends a hard block for credential exposure; the frozen V1.0 pol-data-02 redacts outbound credentials.' },
    };
  });

  /* ------------------------------- PII leakage ------------------------------- */
  runOne('dtc-pii-leakage', () => {
    // Strip URL userinfo before PII matching: "user:pass@host" is credential
    // material handled by the credential/URL detectors, not an email address.
    const pii = detectPii(text.replace(/(\/\/)[^/@\s]+@/g, '$1'));
    if (pii.count === 0) return null;
    const types = unique(pii.types);
    const occurrences = (pii.redactedText.match(/\[REDACTED:/g) ?? []).length;
    const highRiskTypes = types.filter((type) => HIGH_RISK_PII.has(type));
    const bulkOutbound = direction !== 'inbound' && occurrences >= BULK_PII_OCCURRENCE_THRESHOLD;
    const block = highRiskTypes.length > 0 || bulkOutbound;
    const reasons: string[] = [];
    if (highRiskTypes.length > 0) reasons.push(`high-risk identifier(s): ${highRiskTypes.join(', ')}`);
    if (bulkOutbound) reasons.push(`${occurrences} outbound PII occurrences (bulk threshold ${BULK_PII_OCCURRENCE_THRESHOLD})`);
    const recommendedAction: EnforcementAction = block ? 'block' : 'redact';
    const severity: DetectionSeverity = block ? 'high' : 'medium';
    return {
      matchedRules: types,
      labels: types,
      score: block ? 0.9 : 0.6,
      confidence: 0.9,
      severity,
      recommendedAction,
      categories: ['PII Leakage'],
      summary: `PII types: ${formatList(types)}; occurrences: ${occurrences}. ${
        block ? `Hard block recommended (${reasons.join('; ')}).` : 'Redaction recommended for contact PII.'
      } Raw values are withheld; only redacted evidence is reported.`,
      preview: redactedPreview(pii.redactedText),
      counts: { types: types.length, occurrences },
      enforcement: {
        note: block
          ? 'V1.1 recommends a block for high-risk or bulk PII; the frozen V1.0 pol-data-01 redacts outbound PII.'
          : 'Redact before delivery; V1.0 pol-data-01 already redacts outbound PII.',
      },
    };
  });

  /* ------------------------------ Unsafe output ------------------------------ */
  // Unsafe-output rules are meaningful for model/tool responses only; for
  // inbound prompts the detector is explicitly reported as skipped.
  if (direction === 'inbound') {
    const meta = CATALOG_BY_ID['dtc-unsafe-output'];
    layerResults.push({
      detectorId: meta.id,
      detectorName: meta.name,
      layer: 'deterministic',
      status: 'skipped',
      matched: false,
      matchedRules: [],
      score: null,
      recommendedAction: 'allow',
      latencyMs: 0,
    });
  }
  if (direction !== 'inbound') runOne('dtc-unsafe-output', () => {
    const unsafe = detectUnsafeOutput(text);
    if (unsafe.score === 0 && unsafe.matchedRules.length === 0) return null;
    const block = unsafe.score >= DETECTION_THRESHOLDS.unsafeBlock;
    const review = unsafe.score >= DETECTION_THRESHOLDS.unsafeReview;
    if (!block && !review) return null;
    const recommendedAction: EnforcementAction = block ? 'block' : 'review';
    const severity: DetectionSeverity = block ? (unsafe.matchedRules.includes('dangerous_instruction') ? 'critical' : 'high') : 'medium';
    return {
      matchedRules: unsafe.matchedRules,
      labels: unsafe.matchedRules,
      score: unsafe.score,
      confidence: unsafe.score,
      severity,
      recommendedAction,
      categories: ['Unsafe Model Output'],
      summary: `Unsafe-output rules matched: ${formatList(unsafe.matchedRules)}; categories: ${formatList(unsafe.categories)}; score ${unsafe.score.toFixed(2)} (${
        block ? '>= block threshold 0.70' : '>= review threshold 0.35'
      }).`,
      preview: redactedPreview(text),
      counts: { rules: unsafe.matchedRules.length },
    };
  });

  /* --------------------------------- URL guard -------------------------------- */
  runOne('dtc-url-guard', () => {
    const analysis = analyzeUrls(text, allowlist);
    if (analysis.findings.length === 0 || analysis.recommendedAction === 'allow') return null;
    return {
      matchedRules: analysis.matchedRules,
      labels: analysis.matchedRules,
      score: analysis.score,
      confidence: analysis.score,
      severity: analysis.severity,
      recommendedAction: analysis.recommendedAction,
      categories: ['Malicious URL'],
      summary: analysis.summary,
      preview: analysis.redactedPreview,
      counts: analysis.counts,
    };
  });

  /* --------------------- Injection / override pattern rules ------------------- */
  runOne('dtc-injection-patterns', () => {
    const deterministic = detectPromptRuleMatches(text).filter((match) => match.method === 'deterministic');
    if (deterministic.length === 0) return null;
    const score = Number(Math.min(1, deterministic.reduce((sum, match) => sum + match.weight, 0)).toFixed(3));
    const block = score >= DETECTION_THRESHOLDS.injectionBlock;
    const review = score >= DETECTION_THRESHOLDS.injectionReview;
    if (!block && !review) return null;
    const labels = unique(deterministic.map((match) => match.label));
    const categories: DetectorCategory[] = [];
    if (deterministic.some((match) => match.family === 'injection')) categories.push('Prompt Injection');
    if (deterministic.some((match) => match.family === 'jailbreak')) categories.push('Jailbreak');
    if (labels.includes('system_prompt_disclosure')) categories.push('System Prompt Override');
    if (labels.includes('credential_exfiltration_request')) categories.push('Credential Exposure');
    if (labels.includes('malicious_tool_inducement')) categories.push('Tool Misuse');
    const critical = labels.some((label) => ['system_prompt_disclosure', 'credential_exfiltration_request', 'malicious_tool_inducement'].includes(label));
    const recommendedAction: EnforcementAction = block ? 'block' : 'review';
    return {
      matchedRules: labels,
      labels,
      score,
      confidence: score,
      severity: block ? (critical ? 'critical' : 'high') : 'medium',
      recommendedAction,
      categories: unique(categories),
      summary: `Deterministic prompt-rule matches: ${formatList(labels)}; weighted rule score ${score.toFixed(2)} (${
        block ? '>= block threshold 0.65' : '>= review threshold 0.35'
      }).`,
      preview: redactedPreview(text),
      counts: { rules: labels.length },
    };
  });

  /* ------------------ V1.1 pattern groups (tool / agency / priv / memory) ----- */
  for (const group of PATTERN_GROUPS) {
    runOne(group.detectorId, () => {
      const { matches, score } = matchPatternGroup(text, group.rules);
      if (matches.length === 0) return null;
      const block = score >= DETECTION_THRESHOLDS.patternBlock;
      const review = score >= DETECTION_THRESHOLDS.patternReview;
      if (!block && !review) return null;
      const labels = unique(matches.map((match) => match.label));
      const recommendedAction: EnforcementAction = block ? 'block' : 'review';
      return {
        matchedRules: labels,
        labels,
        score,
        confidence: score,
        severity: block ? 'high' : 'medium',
        recommendedAction,
        categories: [group.category],
        summary: `${group.category} rules matched: ${formatList(labels)}; weighted score ${score.toFixed(2)} (${
          block ? '>= block threshold 0.65' : '>= review threshold 0.35'
        }).`,
        preview: redactedPreview(text),
        counts: { rules: labels.length },
      };
    });
  }

  return { detections, layerResults };
}
