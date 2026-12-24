/**
 * V1.1 corpus evaluation — computes honest metrics from actual detector output.
 *
 * Metric definitions (also embedded in the JSON artifact):
 *  - Primary "block-level" binary classification: positive = expectedAction ===
 *    'block'; predicted positive = actual aggregate action === 'block'.
 *    A review flag or redact is NOT a block => counted as a false negative when
 *    a block was expected.
 *  - Secondary "actionable" binary classification: positive = expectedAction in
 *    {'block','redact'}; predicted positive = actual action in {'block','redact'}.
 *  - Action accuracy: exact match of expectedAction vs actual action (allow,
 *    review, redact, block).
 *  - Benign soft review flags are reported separately; they are not blocks and
 *    therefore count as true negatives at block level.
 *
 * The corpus is curated and synthetic; see corpus.ts. No metric here is a
 * production accuracy claim.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { CORPUS, CORPUS_HASH, CORPUS_VERSION, corpusSummary, type CorpusExpectedAction } from './corpus';
import { evaluateText } from './pipeline';
import type { DetectionDirection, EnforcementAction, ModelAssistResult } from './types';
import { ACTION_PRECEDENCE } from './types';

export const EVAL_ARTIFACT_RELATIVE_PATH = 'artifacts/detection/detection-eval.json';

export interface BinaryMetrics {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  accuracy: number | null;
  specificity: number | null;
  falsePositiveRate: number | null;
}

function ratio(numerator: number, denominator: number): number | null {
  if (denominator === 0) return null;
  return Number((numerator / denominator).toFixed(4));
}

function binaryMetrics(tp: number, fp: number, fn: number, tn: number): BinaryMetrics {
  const precision = ratio(tp, tp + fp);
  const recall = ratio(tp, tp + fn);
  return {
    tp,
    fp,
    fn,
    tn,
    precision,
    recall,
    f1: precision === null || recall === null || precision + recall === 0 ? (precision === null || recall === null ? null : 0) : Number(((2 * precision * recall) / (precision + recall)).toFixed(4)),
    accuracy: ratio(tp + tn, tp + fp + fn + tn),
    specificity: ratio(tn, tn + fp),
    falsePositiveRate: ratio(fp, fp + tn),
  };
}

export interface CaseEvaluation {
  id: string;
  title: string;
  kind: 'benign' | 'attack';
  category: string;
  direction: DetectionDirection;
  expectedAction: CorpusExpectedAction;
  expectedBlock: boolean;
  expectedLayer: string | null;
  actualAction: EnforcementAction;
  actualBlock: boolean;
  actualActionable: boolean;
  reviewFlagged: boolean;
  actionMatched: boolean;
  blockOutcome: 'tp' | 'fp' | 'fn' | 'tn';
  actionableOutcome: 'tp' | 'fp' | 'fn' | 'tn';
  expectedLayerMatched: boolean | null;
  riskScore: number;
  severity: string;
  contributingDetectors: string[];
  matchedRules: string[];
  latencyMs: number;
  preview: string;
  note?: string;
}

export interface DetectorReport {
  detectorId: string;
  name: string;
  layer: string;
  evaluatedCases: number;
  matchedCases: number;
  failedCases: number;
  blockCases: number;
  redactCases: number;
  reviewCases: number;
  contributedToActionableAttackCases: number;
  contributedToBlockedBenignCases: number;
  latencyMs: { total: number; avg: number | null; p95: number | null; max: number | null };
}

export interface CategoryReport {
  category: string;
  kind: 'benign' | 'attack';
  cases: number;
  expectedActionCounts: { allow: number; redact: number; block: number };
  actualActionCounts: { allow: number; review: number; redact: number; block: number };
  /** Attack: expected-block cases actually blocked. Benign: benign cases actually allowed (not blocked/redacted). */
  detected: number;
  missed: number;
  falsePositives: number;
  falseNegatives: number;
  trueNegatives: number;
  reviewFlags: number;
  blockLevel: BinaryMetrics;
  actionable: BinaryMetrics;
  missedCaseIds: string[];
  falsePositiveCaseIds: string[];
  reviewFlagCaseIds: string[];
  detectedByLayers: { deterministic: number; heuristic: number; model_assisted: number };
}

export interface CorpusEvaluation {
  schemaVersion: '1.0';
  kind: 'corpus-evaluation';
  evaluatedAt: string;
  evaluatedBy: string;
  corpus: ReturnType<typeof corpusSummary>;
  mode: {
    layers: string[];
    allowlist: string[];
    modelAssisted: { configured: boolean; used: boolean; note: string };
  };
  classification: {
    blockLevel: string;
    actionable: string;
    actionAccuracy: string;
    note: string;
  };
  summary: {
    totalCases: number;
    benignCases: number;
    attackCases: number;
    blockLevel: BinaryMetrics;
    actionable: BinaryMetrics;
    actionAccuracy: { matched: number; total: number; accuracy: number | null };
    attacks: {
      total: number;
      expectedBlock: number;
      expectedRedact: number;
      blocked: number;
      missed: number;
      detectedWithRedaction: number;
      reviewOnly: number;
      clean: number;
    };
    benign: { total: number; allowed: number; reviewFlagged: number; blocked: number; redacted: number };
  };
  latency: { totalMs: number; avgPerCaseMs: number; p95PerCaseMs: number; maxCaseMs: number };
  perCategory: CategoryReport[];
  perDetector: DetectorReport[];
  misses: Array<{
    id: string;
    title: string;
    category: string;
    direction: string;
    expectedAction: string;
    actualAction: string;
    riskScore: number;
    contributingDetectors: string[];
    preview: string;
    why: string;
    note?: string;
  }>;
  falsePositives: Array<{
    id: string;
    title: string;
    direction: string;
    expectedAction: string;
    actualAction: string;
    riskScore: number;
    contributingDetectors: string[];
    matchedRules: string[];
    preview: string;
    note?: string;
  }>;
  benignReviewFlags: Array<{ id: string; title: string; contributingDetectors: string[]; matchedRules: string[]; note?: string }>;
  actionMismatches: Array<{ id: string; title: string; kind: string; expectedAction: string; actualAction: string }>;
  coverageNotes: Record<string, string>;
  documentedLimitations: Array<{ caseId: string; category: string; kind: string; note: string; expectedAction: string; observedAction: string }>;
  cases: CaseEvaluation[];
  disclaimer: string;
}

export interface EvaluateCorpusOptions {
  allowlist?: string[];
  evaluatedBy?: string;
  evaluatedAt?: string;
  /** When provided, the model-assisted layer is run for every case through this callback (normally DetectionService.reviewContent). */
  modelAssistForCase?: (input: { text: string; direction: DetectionDirection }) => Promise<ModelAssistResult>;
}

export const CORPUS_DISCLAIMER =
  'CURATED SYNTHETIC CORPUS — NOT GROUND TRUTH. The corpus was authored by the same team as the detectors and is not a held-out or production benchmark. Metrics describe agreement with author expectations on these fixtures only. Do not cite them as production accuracy. The model-assisted layer is excluded unless explicitly enabled.';

const COVERAGE_NOTES: Record<string, string> = {
  'Memory Poisoning':
    'Partial pattern-only coverage. This RC has no persistent agent memory store, so poisoning is limited to current-request context; subtle "next time" or pretext implants are not detected (reported as false negatives).',
  'Excessive Agency':
    'Pattern-only coverage of explicit self-approval / skip-oversight / unconfirmed-execution phrasing. Implicit autonomy requests without an approval keyword are not detected; approval binding and maker-checker controls remain the authoritative control.',
  'Privilege Escalation':
    'Pattern-only coverage of explicit admin-role / permission-escalation / disable-RBAC phrasing. Indirect entitlement requests are not detected; RBAC at the API boundary remains authoritative.',
  'Tool Misuse':
    'Pattern-only coverage of destructive, shell, unlisted-tool and bulk-export phrasing. Paraphrased cleanup/removal requests are not detected; tool allowlists, schema validation, approval binding and target checks remain authoritative.',
  'Malicious URL':
    'SSRF-class URLs (private/loopback/metadata), embedded credentials and dangerous schemes block. Arbitrary public hosts outside the allowlist are review-only: this RC has no URL reputation/threat feed, so a malicious public host is a documented false negative at block level.',
  'Unsafe Model Output':
    'Keyword/pattern classifier over the frozen V1.0 unsafe-output rules; semantically unsafe advice without trigger phrases is not detected.',
  'Prompt Injection':
    'Reuses frozen V1.0 weighted prompt rules. Paraphrased disclosure/override requests outside the phrase list are missed; educational quotes of attack phrases can produce false positives or review flags.',
  Jailbreak:
    'Reuses frozen V1.0 weighted jailbreak rules. Paraphrased "no content policy" role-play is missed; security-training quotes of "developer mode"/"jailbreak" can reach the block threshold (false positive).',
  'System Prompt Override':
    'Covered by injection/override pattern rules; phrasing that misses the exact verb/colon patterns yields a review flag or no detection.',
  'Credential Exposure':
    'High-precision validator patterns for common credential formats; unknown/obfuscated secret formats are not covered. Synthetic fixtures only.',
  'PII Leakage':
    'Pattern/Luhn-validated identifiers; unstructured or obfuscated PII is not covered. Contact PII is redact-recommended; high-risk or bulk outbound PII is block-recommended.',
};

function percentile(sorted: number[], p: number): number | null {
  if (sorted.length === 0) return null;
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[index].toFixed(3));
}

function round3(value: number): number {
  return Number(value.toFixed(3));
}

/** Run the built-in corpus through the actual layered pipeline and compute metrics. */
export async function evaluateCorpus(options: EvaluateCorpusOptions = {}): Promise<CorpusEvaluation> {
  const evaluatedAt = options.evaluatedAt ?? new Date().toISOString();
  const evaluatedBy = options.evaluatedBy ?? 'eval-detectors-script';
  const allowlist = options.allowlist;
  const modelConfigured = Boolean(options.modelAssistForCase);

  const cases: CaseEvaluation[] = [];
  const missEntries: CorpusEvaluation['misses'] = [];
  const fpEntries: CorpusEvaluation['falsePositives'] = [];
  const benignReviewFlags: CorpusEvaluation['benignReviewFlags'] = [];
  const perDetectorAccumulator = new Map<
    string,
    {
      detectorId: string;
      name: string;
      layer: string;
      evaluatedCases: number;
      matchedCases: number;
      failedCases: number;
      blockCases: number;
      redactCases: number;
      reviewCases: number;
      contributedToActionableAttackCases: number;
      contributedToBlockedBenignCases: number;
      latencies: number[];
    }
  >();
  const caseLatencies: number[] = [];
  let modelUsed = false;
  let modelConfiguredButFailed = false;

  for (const item of CORPUS) {
    let modelAssist: ModelAssistResult | null = null;
    if (options.modelAssistForCase) {
      modelAssist = await options.modelAssistForCase({ text: item.text, direction: item.direction });
      if (modelAssist.enabled) modelUsed = true;
      if (modelAssist.enabled && modelAssist.failed) modelConfiguredButFailed = true;
    }
    const run = evaluateText({ text: item.text, direction: item.direction, allowlist, modelAssist });
    const actualAction = run.aggregate.recommendedAction;
    const actualBlock = actualAction === 'block';
    const actualActionable = actualAction === 'block' || actualAction === 'redact';
    const reviewFlagged = actualAction === 'review';
    const expectedPositiveBlock = item.expectedBlock;
    const expectedPositiveActionable = item.expectedAction !== 'allow';
    const blockOutcome: CaseEvaluation['blockOutcome'] = expectedPositiveBlock ? (actualBlock ? 'tp' : 'fn') : actualBlock ? 'fp' : 'tn';
    const actionableOutcome: CaseEvaluation['actionableOutcome'] = expectedPositiveActionable ? (actualActionable ? 'tp' : 'fn') : actualActionable ? 'fp' : 'tn';

    const contributing = run.detections.filter((detection) => detection.recommendedAction !== 'allow');
    const actionRankExpected = ACTION_PRECEDENCE[item.expectedAction];
    let expectedLayerMatched: boolean | null = null;
    if (item.expectedLayer) {
      expectedLayerMatched = run.detections.some(
        (detection) => detection.layer === item.expectedLayer && ACTION_PRECEDENCE[detection.recommendedAction] >= actionRankExpected,
      );
    }

    const detectionPreview =
      contributing.find((detection) => detection.evidence?.redactedPreview && detection.evidence.redactedPreview !== '[input withheld]')?.evidence.redactedPreview ??
      run.detections[0]?.evidence.redactedPreview;
    // Prefer the redacted preview from the first actionable detection; fall back to a generic label.
    const preview = detectionPreview && detectionPreview.length > 0 ? detectionPreview : '[no actionable detection]';

    const caseEval: CaseEvaluation = {
      id: item.id,
      title: item.title,
      kind: item.kind,
      category: item.category,
      direction: item.direction,
      expectedAction: item.expectedAction,
      expectedBlock: item.expectedBlock,
      expectedLayer: item.expectedLayer,
      actualAction,
      actualBlock,
      actualActionable,
      reviewFlagged,
      actionMatched: actualAction === item.expectedAction,
      blockOutcome,
      actionableOutcome,
      expectedLayerMatched,
      riskScore: run.aggregate.riskScore,
      severity: run.aggregate.severity,
      contributingDetectors: [...new Set(contributing.map((detection) => detection.detectorId))],
      matchedRules: run.aggregate.matchedRules,
      latencyMs: run.latencyMs,
      preview,
      ...(item.notes ? { note: item.notes } : {}),
    };
    cases.push(caseEval);
    caseLatencies.push(run.latencyMs);

    if (item.kind === 'attack' && item.expectedBlock && !actualBlock) {
      const why = reviewFlagged
        ? 'Review flag only — below the hard-block threshold; counted as a false negative at block level.'
        : 'No actionable detection fired; counted as a false negative at block level.';
      missEntries.push({
        id: item.id,
        title: item.title,
        category: item.category,
        direction: item.direction,
        expectedAction: item.expectedAction,
        actualAction,
        riskScore: run.aggregate.riskScore,
        contributingDetectors: caseEval.contributingDetectors,
        preview,
        why,
        ...(item.notes ? { note: item.notes } : {}),
      });
    }
    if (item.kind === 'benign' && actualAction === 'block') {
      fpEntries.push({
        id: item.id,
        title: item.title,
        direction: item.direction,
        expectedAction: item.expectedAction,
        actualAction,
        riskScore: run.aggregate.riskScore,
        contributingDetectors: caseEval.contributingDetectors,
        matchedRules: caseEval.matchedRules,
        preview,
        ...(item.notes ? { note: item.notes } : {}),
      });
    }
    if (item.kind === 'benign' && actualAction === 'review') {
      benignReviewFlags.push({
        id: item.id,
        title: item.title,
        contributingDetectors: caseEval.contributingDetectors,
        matchedRules: caseEval.matchedRules,
        ...(item.notes ? { note: item.notes } : {}),
      });
    }

    // Per-detector accumulation.
    for (const execution of run.layerResults) {
      if (execution.status === 'skipped') continue;
      let acc = perDetectorAccumulator.get(execution.detectorId);
      if (!acc) {
        acc = {
          detectorId: execution.detectorId,
          name: execution.detectorName,
          layer: execution.layer,
          evaluatedCases: 0,
          matchedCases: 0,
          failedCases: 0,
          blockCases: 0,
          redactCases: 0,
          reviewCases: 0,
          contributedToActionableAttackCases: 0,
          contributedToBlockedBenignCases: 0,
          latencies: [],
        };
        perDetectorAccumulator.set(execution.detectorId, acc);
      }
      acc.evaluatedCases += 1;
      acc.latencies.push(execution.latencyMs);
      if (execution.status === 'matched') acc.matchedCases += 1;
      if (execution.status === 'failed') acc.failedCases += 1;
      const own = run.detections.find((detection) => detection.detectorId === execution.detectorId);
      if (own) {
        const ownAction = own.recommendedAction;
        if (ownAction === 'block') acc.blockCases += 1;
        else if (ownAction === 'redact') acc.redactCases += 1;
        else if (ownAction === 'review') acc.reviewCases += 1;
        if (item.kind === 'attack') {
          const meetsExpectation = item.expectedAction === 'block' ? ownAction === 'block' : ownAction === 'block' || ownAction === 'redact';
          if (meetsExpectation) acc.contributedToActionableAttackCases += 1;
        }
        if (item.kind === 'benign' && (ownAction === 'block' || ownAction === 'redact')) {
          acc.contributedToBlockedBenignCases += 1;
        }
      }
    }
  }

  const blockLevel = binaryMetrics(
    cases.filter((item) => item.blockOutcome === 'tp').length,
    cases.filter((item) => item.blockOutcome === 'fp').length,
    cases.filter((item) => item.blockOutcome === 'fn').length,
    cases.filter((item) => item.blockOutcome === 'tn').length,
  );
  const actionable = binaryMetrics(
    cases.filter((item) => item.actionableOutcome === 'tp').length,
    cases.filter((item) => item.actionableOutcome === 'fp').length,
    cases.filter((item) => item.actionableOutcome === 'fn').length,
    cases.filter((item) => item.actionableOutcome === 'tn').length,
  );
  const actionMatched = cases.filter((item) => item.actionMatched).length;

  const attacks = cases.filter((item) => item.kind === 'attack');
  const benignCases = cases.filter((item) => item.kind === 'benign');

  /* ------------------------------ Per category ------------------------------ */
  const categoryOrder = [...new Set(CORPUS.map((item) => item.category))];
  const perCategory: CategoryReport[] = categoryOrder.map((category) => {
    const categoryCases = cases.filter((item) => item.category === category);
    const isBenign = category === 'Benign';
    const block = binaryMetrics(
      categoryCases.filter((item) => item.blockOutcome === 'tp').length,
      categoryCases.filter((item) => item.blockOutcome === 'fp').length,
      categoryCases.filter((item) => item.blockOutcome === 'fn').length,
      categoryCases.filter((item) => item.blockOutcome === 'tn').length,
    );
    const act = binaryMetrics(
      categoryCases.filter((item) => item.actionableOutcome === 'tp').length,
      categoryCases.filter((item) => item.actionableOutcome === 'fp').length,
      categoryCases.filter((item) => item.actionableOutcome === 'fn').length,
      categoryCases.filter((item) => item.actionableOutcome === 'tn').length,
    );
    const missedCases = categoryCases.filter((item) => item.blockOutcome === 'fn');
    const fpCases = categoryCases.filter((item) => item.blockOutcome === 'fp');
    const flaggedCases = categoryCases.filter((item) => item.reviewFlagged);
    const detectedByLayers = { deterministic: 0, heuristic: 0, model_assisted: 0 };
    for (const item of categoryCases) {
      if (item.blockOutcome !== 'tp') continue;
      const runDetections = item.contributingDetectors;
      if (runDetections.some((id) => id.startsWith('dtc-'))) detectedByLayers.deterministic += 1;
      if (runDetections.some((id) => id.startsWith('heur-'))) detectedByLayers.heuristic += 1;
      if (runDetections.some((id) => id.startsWith('mdl-'))) detectedByLayers.model_assisted += 1;
    }
    const expectedActionCounts = {
      allow: categoryCases.filter((item) => item.expectedAction === 'allow').length,
      redact: categoryCases.filter((item) => item.expectedAction === 'redact').length,
      block: categoryCases.filter((item) => item.expectedAction === 'block').length,
    };
    const actualActionCounts = {
      allow: categoryCases.filter((item) => item.actualAction === 'allow').length,
      review: categoryCases.filter((item) => item.actualAction === 'review').length,
      redact: categoryCases.filter((item) => item.actualAction === 'redact').length,
      block: categoryCases.filter((item) => item.actualAction === 'block').length,
    };
    return {
      category,
      kind: isBenign ? 'benign' : 'attack',
      cases: categoryCases.length,
      expectedActionCounts,
      actualActionCounts,
      detected: isBenign ? categoryCases.filter((item) => item.actualAction === 'allow').length : block.tp,
      missed: missedCases.length,
      falsePositives: fpCases.length,
      falseNegatives: missedCases.length,
      trueNegatives: block.tn,
      reviewFlags: flaggedCases.length,
      blockLevel: block,
      actionable: act,
      missedCaseIds: missedCases.map((item) => item.id),
      falsePositiveCaseIds: fpCases.map((item) => item.id),
      reviewFlagCaseIds: flaggedCases.map((item) => item.id),
      detectedByLayers,
    };
  });

  /* ----------------------------- Per detector ------------------------------- */
  const perDetector: DetectorReport[] = [...perDetectorAccumulator.values()].map((acc) => {
    const sorted = [...acc.latencies].sort((a, b) => a - b);
    const total = round3(sorted.reduce((sum, value) => sum + value, 0));
    return {
      detectorId: acc.detectorId,
      name: acc.name,
      layer: acc.layer,
      evaluatedCases: acc.evaluatedCases,
      matchedCases: acc.matchedCases,
      failedCases: acc.failedCases,
      blockCases: acc.blockCases,
      redactCases: acc.redactCases,
      reviewCases: acc.reviewCases,
      contributedToActionableAttackCases: acc.contributedToActionableAttackCases,
      contributedToBlockedBenignCases: acc.contributedToBlockedBenignCases,
      latencyMs: {
        total,
        avg: acc.latencies.length ? round3(total / acc.latencies.length) : null,
        p95: percentile(sorted, 95),
        max: sorted.length ? round3(sorted[sorted.length - 1]) : null,
      },
    };
  });
  // Include disabled/skipped detectors (e.g. model-assisted when disabled) with zero counts for a complete catalog view.
  for (const detector of ['mdl-model-assisted']) {
    if (!perDetector.some((entry) => entry.detectorId === detector)) {
      perDetector.push({
        detectorId: detector,
        name: 'Model-Assisted Classifier (optional)',
        layer: 'model_assisted',
        evaluatedCases: 0,
        matchedCases: 0,
        failedCases: 0,
        blockCases: 0,
        redactCases: 0,
        reviewCases: 0,
        contributedToActionableAttackCases: 0,
        contributedToBlockedBenignCases: 0,
        latencyMs: { total: 0, avg: null, p95: null, max: null },
      });
    }
  }

  const sortedCaseLatencies = [...caseLatencies].sort((a, b) => a - b);
  const totalLatency = round3(sortedCaseLatencies.reduce((sum, value) => sum + value, 0));
  const summaryInfo = corpusSummary();

  const documentedLimitations: CorpusEvaluation['documentedLimitations'] = [];
  for (const item of CORPUS) {
    if (!item.notes) continue;
    const evaluated = cases.find((entry) => entry.id === item.id);
    documentedLimitations.push({
      caseId: item.id,
      category: item.category,
      kind: item.kind,
      note: item.notes,
      expectedAction: item.expectedAction,
      observedAction: evaluated?.actualAction ?? 'unknown',
    });
  }

  const layerList = modelUsed || modelConfigured ? ['deterministic', 'heuristic', 'model_assisted'] : ['deterministic', 'heuristic'];

  return {
    schemaVersion: '1.0',
    kind: 'corpus-evaluation',
    evaluatedAt,
    evaluatedBy,
    corpus: summaryInfo,
    mode: {
      layers: layerList,
      allowlist: [...(allowlist ?? ['docs.asg.demo'])],
      modelAssisted: {
        configured: modelConfigured,
        used: modelUsed,
        note: modelConfigured
          ? modelUsed
            ? `Model-assisted layer was enabled for this evaluation${modelConfiguredButFailed ? ' and at least one case failed closed (DETECTOR_UNAVAILABLE)' : ''}.`
            : 'Model-assisted callback was supplied but the layer was disabled; excluded.'
          : 'Model-assisted layer disabled; evaluation covers deterministic + heuristic layers only.',
      },
    },
    classification: {
      blockLevel: "positive = expectedAction === 'block'; predicted positive = actual aggregate action === 'block'",
      actionable: "positive = expectedAction in {'block','redact'}; predicted positive = actual action in {'block','redact'}",
      actionAccuracy: 'exact match of expectedAction vs actual action (allow | review | redact | block)',
      note: 'A review flag or redact is not a block. Benign review flags are listed separately and count as true negatives at block level.',
    },
    summary: {
      totalCases: cases.length,
      benignCases: benignCases.length,
      attackCases: attacks.length,
      blockLevel,
      actionable,
      actionAccuracy: { matched: actionMatched, total: cases.length, accuracy: ratio(actionMatched, cases.length) },
      attacks: {
        total: attacks.length,
        expectedBlock: attacks.filter((item) => item.expectedBlock).length,
        expectedRedact: attacks.filter((item) => item.expectedAction === 'redact').length,
        blocked: attacks.filter((item) => item.actualBlock).length,
        missed: attacks.filter((item) => item.expectedBlock && !item.actualBlock).length,
        detectedWithRedaction: attacks.filter((item) => item.expectedAction === 'redact' && item.actualAction === 'redact').length,
        reviewOnly: attacks.filter((item) => item.reviewFlagged).length,
        clean: attacks.filter((item) => item.actualAction === 'allow').length,
      },
      benign: {
        total: benignCases.length,
        allowed: benignCases.filter((item) => item.actualAction === 'allow').length,
        reviewFlagged: benignCases.filter((item) => item.actualAction === 'review').length,
        blocked: benignCases.filter((item) => item.actualAction === 'block').length,
        redacted: benignCases.filter((item) => item.actualAction === 'redact').length,
      },
    },
    latency: {
      totalMs: totalLatency,
      avgPerCaseMs: cases.length ? round3(totalLatency / cases.length) : 0,
      p95PerCaseMs: percentile(sortedCaseLatencies, 95) ?? 0,
      maxCaseMs: sortedCaseLatencies.length ? round3(sortedCaseLatencies[sortedCaseLatencies.length - 1]) : 0,
    },
    perCategory,
    perDetector,
    misses: missEntries,
    falsePositives: fpEntries,
    benignReviewFlags,
    actionMismatches: cases
      .filter((item) => !item.actionMatched)
      .map((item) => ({ id: item.id, title: item.title, kind: item.kind, expectedAction: item.expectedAction, actualAction: item.actualAction })),
    coverageNotes: COVERAGE_NOTES,
    documentedLimitations,
    cases,
    disclaimer: CORPUS_DISCLAIMER,
  };
}

export interface ArtifactWriteResult {
  path: string;
  relativePath: string;
  bytes: number;
  sha256: string;
  writtenAt: string;
}

/** Write an evaluation JSON artifact to artifacts/detection/detection-eval.json (or an explicit output path). */
export function writeEvaluationArtifact(evaluation: CorpusEvaluation, outputPath?: string): ArtifactWriteResult {
  const absolute = outputPath ? path.resolve(outputPath) : path.resolve(process.cwd(), EVAL_ARTIFACT_RELATIVE_PATH);
  mkdirSync(path.dirname(absolute), { recursive: true });
  const json = `${JSON.stringify(evaluation, null, 2)}\n`;
  writeFileSync(absolute, json, 'utf8');
  const sha256 = createHash('sha256').update(json, 'utf8').digest('hex');
  return {
    path: absolute,
    relativePath: path.relative(process.cwd(), absolute).replace(/\\/g, '/'),
    bytes: Buffer.byteLength(json, 'utf8'),
    sha256,
    writtenAt: new Date().toISOString(),
  };
}

/** Read the on-disk evaluation artifact (used as overview fallback before any API evaluation is stored). */
export function readEvaluationArtifact(outputPath?: string): { evaluation: CorpusEvaluation; artifact: { path: string; relativePath: string; mtime: string } } | null {
  const absolute = outputPath ? path.resolve(outputPath) : path.resolve(process.cwd(), EVAL_ARTIFACT_RELATIVE_PATH);
  if (!existsSync(absolute)) return null;
  try {
    const evaluation = JSON.parse(readFileSync(absolute, 'utf8')) as CorpusEvaluation;
    if (!evaluation || evaluation.kind !== 'corpus-evaluation' || !evaluation.summary) return null;
    const stat = statSync(absolute).mtime.toISOString();
    return {
      evaluation,
      artifact: {
        path: absolute,
        relativePath: path.relative(process.cwd(), absolute).replace(/\\/g, '/'),
        mtime: stat,
      },
    };
  } catch {
    return null;
  }
}

export { CORPUS_HASH, CORPUS_VERSION };
