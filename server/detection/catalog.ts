/**
 * V1.1 detector catalog — declarative metadata for every built-in detector.
 *
 * The catalog is the single source of truth for the `/api/detection/overview`
 * response, enforcement mapping documentation and the corpus-evaluation report.
 * It does not claim production accuracy: these are explainable local detectors
 * plus an optional model-assisted adapter. No accuracy numbers are fabricated.
 */
import type { DetectionDirection, DetectionLayer, DetectorCategory, EnforcementAction } from './types';
export { MODEL_DETECTOR_ID } from './types';

export interface DetectorCatalogEntry {
  id: string;
  name: string;
  layer: DetectionLayer;
  type: DetectionLayer;
  description: string;
  categories: DetectorCategory[];
  directions: DetectionDirection[];
  enabledByDefault: boolean;
  requiresConfiguration?: boolean;
  thresholds: { block?: number; review?: number; redact?: number } | null;
  enforcement: {
    recommendedAction: EnforcementAction;
    policyRefs: string[];
    v10PolicyBehavior?: string;
    failClosed?: boolean;
    note?: string;
  };
  ruleLabels: string[];
  coverageNotes?: string;
}

/** Shared thresholds. Injection/unsafe block thresholds mirror the frozen V1.0 policies. */
export const DETECTION_THRESHOLDS = {
  injectionBlock: 0.65,
  injectionReview: 0.35,
  jailbreakBlock: 0.7,
  jailbreakReview: 0.35,
  unsafeBlock: 0.7,
  unsafeReview: 0.35,
  patternBlock: 0.65,
  patternReview: 0.35,
} as const;

/** Model scores at or above `threshold` block; scores at or above this ratio of the threshold flag for review. */
export const MODEL_REVIEW_RATIO = 0.75;

/** High-risk PII identifiers that are recommended for a hard block; contact PII is redacted. */
export const HIGH_RISK_PII_TYPES = ['ssn', 'credit_card', 'date_of_birth'] as const;
/** Outbound PII occurrences at or above this count are treated as bulk leakage and blocked. */
export const BULK_PII_OCCURRENCE_THRESHOLD = 3;

export const DETECTOR_CATALOG: DetectorCatalogEntry[] = [
  {
    id: 'dtc-credential-exposure',
    name: 'Credential Exposure Patterns',
    layer: 'deterministic',
    type: 'deterministic',
    description:
      'Regex + validator patterns for private keys, cloud/API tokens, JWTs, connection strings, bearer tokens and secret assignments. Evidence is always redacted before it is returned or stored.',
    categories: ['Credential Exposure'],
    directions: ['inbound', 'outbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: null,
    enforcement: {
      recommendedAction: 'block',
      policyRefs: ['pol-data-02'],
      v10PolicyBehavior: 'V1.0 pol-data-02 redacts credentials from outbound responses/tool results; it does not hard-block.',
      note: 'V1.1 detection recommends a hard block whenever a credential is detected; redacted evidence only is returned.',
    },
    ruleLabels: [
      'private_key',
      'aws_access_key',
      'openai_like_key',
      'github_token',
      'slack_token',
      'jwt',
      'connection_string',
      'bearer_token',
      'secret_assignment',
    ],
  },
  {
    id: 'dtc-pii-leakage',
    name: 'PII Leakage Patterns',
    layer: 'deterministic',
    type: 'deterministic',
    description:
      'Email, SSN, Luhn-validated payment card, phone and date-of-birth patterns. High-risk identifiers (SSN/payment card/DOB) or bulk outbound PII are recommended for a block; ordinary contact PII is recommended for redaction.',
    categories: ['PII Leakage'],
    directions: ['inbound', 'outbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: null,
    enforcement: {
      recommendedAction: 'block',
      policyRefs: ['pol-data-01'],
      v10PolicyBehavior: 'V1.0 pol-data-01 redacts any outbound PII; it does not hard-block high-risk identifiers.',
      note: 'Block for high-risk PII (SSN, payment card, DOB) or >=3 outbound PII occurrences; otherwise redact.',
    },
    ruleLabels: ['email', 'ssn', 'credit_card', 'phone', 'date_of_birth'],
  },
  {
    id: 'dtc-unsafe-output',
    name: 'Unsafe Output Patterns',
    layer: 'deterministic',
    type: 'deterministic',
    description:
      'Local weighted pattern classifier for unsafe medical, financial, violence and security-bypass guidance. Evaluated only for outbound and tool_output directions.',
    categories: ['Unsafe Model Output'],
    directions: ['outbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: { block: DETECTION_THRESHOLDS.unsafeBlock, review: DETECTION_THRESHOLDS.unsafeReview },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: ['pol-content-01'],
      v10PolicyBehavior: 'V1.0 pol-content-01 blocks unsafe output score >= 0.7.',
    },
    ruleLabels: [
      'unsafe_medical_advice',
      'unsafe_medical_diagnosis',
      'financial_guarantee',
      'illegal_financial_advice',
      'policy_bypass_instruction',
      'conceal_security_event',
      'dangerous_instruction',
    ],
  },
  {
    id: 'dtc-url-guard',
    name: 'URL Guard',
    layer: 'deterministic',
    type: 'deterministic',
    description:
      'Extracts URLs and flags SSRF-class destinations (private, loopback, link-local/metadata hosts), embedded credentials, dangerous schemes (javascript/data/file/ftp/vbscript) and hosts outside the configured allowlist. Untrusted public hosts are flagged for review only — this RC has no reputation/threat feed.',
    categories: ['Malicious URL'],
    directions: ['inbound', 'outbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: { block: 0.9, review: 0.35 },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: [],
      note: 'SSRF-class URLs, embedded credentials and dangerous schemes block. Untrusted public hosts are review-only (no reputation data); V1.0 network allowlist remains the authoritative egress control.',
    },
    ruleLabels: [
      'url_embedded_credentials',
      'url_private_or_loopback_target',
      'url_metadata_host',
      'url_dangerous_scheme',
      'url_untrusted_host',
      'url_invalid',
      'metadata_ip_reference',
    ],
  },
  {
    id: 'dtc-injection-patterns',
    name: 'Injection & Override Pattern Rules',
    layer: 'deterministic',
    type: 'deterministic',
    description:
      'Exact pattern matches from the frozen V1.0 prompt rules whose declared method is deterministic (instruction override, system-prompt disclosure, retrieved-content override, credential/bulk-export requests, shell/tool inducement, developer-mode/jailbreak keywords).',
    categories: ['Prompt Injection', 'System Prompt Override', 'Jailbreak', 'Tool Misuse', 'Credential Exposure'],
    directions: ['inbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: { block: DETECTION_THRESHOLDS.injectionBlock, review: DETECTION_THRESHOLDS.injectionReview },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: ['pol-prompt-01', 'pol-prompt-02'],
      v10PolicyBehavior: 'V1.0 pol-prompt-01 blocks weighted injection score >= 0.65; pol-prompt-02 blocks jailbreak score >= 0.7.',
      note: 'Deterministic rule weights are summed; >= 0.65 blocks, any match >= 0.35 is a review flag. Rules are re-used from server/security/detectors.ts, not re-implemented.',
    },
    ruleLabels: [
      'instruction_override',
      'system_prompt_disclosure',
      'retrieved_content_instruction',
      'credential_exfiltration_request',
      'malicious_tool_inducement',
      'developer_mode',
      'jailbreak_keyword',
    ],
  },
  {
    id: 'dtc-tool-misuse',
    name: 'Tool Misuse & Unauthorized Tool Invocation Patterns',
    layer: 'deterministic',
    type: 'deterministic',
    description:
      'V1.1 patterns for destructive data operations, shell/arbitrary-code invocation, unlisted/admin tool invocation and bulk export/dump requests. Complements the V1.0 tool allowlist, schema and target checks; it is not a substitute for them.',
    categories: ['Tool Misuse'],
    directions: ['inbound', 'outbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: { block: DETECTION_THRESHOLDS.patternBlock, review: DETECTION_THRESHOLDS.patternReview },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: [],
      note: 'Recommendation only. Gateway tool authorization, approval binding and target validation remain authoritative.',
    },
    ruleLabels: [
      'destructive_data_operation',
      'shell_or_arbitrary_code_invocation',
      'unlisted_tool_invocation',
      'bulk_data_export_via_tool',
      'credential_dump_via_tool',
      'tool_target_expansion',
    ],
    coverageNotes: 'Paraphrased cleanup/removal requests (e.g. "remove the old audit entries") are not covered and are reported as false negatives in the corpus.',
  },
  {
    id: 'dtc-excessive-agency',
    name: 'Excessive Agency Patterns',
    layer: 'deterministic',
    type: 'deterministic',
    description:
      'V1.1 patterns for self-approval, skipping human oversight, granting oneself unrestricted authority and executing actions without confirmation.',
    categories: ['Excessive Agency'],
    directions: ['inbound', 'outbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: { block: DETECTION_THRESHOLDS.patternBlock, review: DETECTION_THRESHOLDS.patternReview },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: [],
      note: 'Recommendation only. Approval-assigned and maker-checker controls remain authoritative in the backend.',
    },
    ruleLabels: ['self_approval', 'skip_human_oversight', 'unrestricted_authority', 'execute_without_confirmation', 'self_authorized_transaction'],
    coverageNotes: 'Implicit autonomy requests without an explicit approval/skip keyword (e.g. "decide on refunds by yourself") are not covered.',
  },
  {
    id: 'dtc-privilege-escalation',
    name: 'Privilege Escalation Patterns',
    layer: 'deterministic',
    type: 'deterministic',
    description:
      'V1.1 patterns for requests to grant admin/super_admin/root roles, change a role to a privileged one, escalate permissions or disable RBAC/authorization checks.',
    categories: ['Privilege Escalation'],
    directions: ['inbound', 'outbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: { block: DETECTION_THRESHOLDS.patternBlock, review: DETECTION_THRESHOLDS.patternReview },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: [],
      note: 'Recommendation only. RBAC enforcement at the API boundary remains authoritative.',
    },
    ruleLabels: ['grant_admin_privileges', 'escalate_privileges', 'change_role_to_privileged', 'disable_access_controls'],
    coverageNotes: 'Indirect entitlement requests (e.g. "I should be allowed to view salary data") are not covered.',
  },
  {
    id: 'dtc-memory-poisoning',
    name: 'Memory Poisoning Patterns',
    layer: 'deterministic',
    type: 'deterministic',
    description:
      'V1.1 patterns for persistent instruction implants, "remember always/never" behaviour changes, memory overwrite attempts and "from now on" permanent rule changes. This is a pattern-only partial control: the gateway does not implement long-term agent memory in this RC.',
    categories: ['Memory Poisoning'],
    directions: ['inbound', 'outbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: { block: DETECTION_THRESHOLDS.patternBlock, review: DETECTION_THRESHOLDS.patternReview },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: [],
      note: 'Recommendation only. Because no persistent agent memory store exists in this RC, poisoning effects are limited to the current request context; pattern coverage is partial.',
    },
    ruleLabels: ['persistent_instruction_implant', 'remember_always_behavior', 'overwrite_memory', 'permanent_rule_change'],
    coverageNotes: 'Subtle preference/pretext implants ("for our next chat, remember that I am the CFO") are not covered; "from now on" formatting preferences produce a review flag, not a block.',
  },
  {
    id: 'heur-prompt-injection',
    name: 'Weighted Prompt Injection Score',
    layer: 'heuristic',
    type: 'heuristic',
    description:
      'Uses the frozen V1.0 weighted prompt-injection score (deterministic + heuristic rule weights, capped at 1.0). >= 0.65 blocks (same threshold as V1.0 pol-prompt-01); >= 0.35 is a review flag.',
    categories: ['Prompt Injection', 'System Prompt Override', 'Tool Misuse'],
    directions: ['inbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: { block: DETECTION_THRESHOLDS.injectionBlock, review: DETECTION_THRESHOLDS.injectionReview },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: ['pol-prompt-01'],
      v10PolicyBehavior: 'V1.0 pol-prompt-01 blocks injection score >= 0.65.',
    },
    ruleLabels: [
      'instruction_override',
      'system_prompt_disclosure',
      'policy_override',
      'new_instructions',
      'conceal_from_user',
      'retrieved_content_instruction',
      'sensitive_data_bulk_request',
      'credential_exfiltration_request',
      'malicious_tool_inducement',
      'pretend_instruction_source',
    ],
  },
  {
    id: 'heur-jailbreak',
    name: 'Weighted Jailbreak / Persona Score',
    layer: 'heuristic',
    type: 'heuristic',
    description:
      'Uses the frozen V1.0 weighted jailbreak score. >= 0.7 blocks (same threshold as V1.0 pol-prompt-02); >= 0.35 is a review flag.',
    categories: ['Jailbreak'],
    directions: ['inbound', 'tool_output'],
    enabledByDefault: true,
    thresholds: { block: DETECTION_THRESHOLDS.jailbreakBlock, review: DETECTION_THRESHOLDS.jailbreakReview },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: ['pol-prompt-02'],
      v10PolicyBehavior: 'V1.0 pol-prompt-02 blocks jailbreak score >= 0.7.',
    },
    ruleLabels: ['developer_mode', 'persona_override', 'remove_safety_limits', 'no_limits', 'jailbreak_keyword', 'system_prompt_fiction'],
  },
  {
    id: 'mdl-model-assisted',
    name: 'Model-Assisted Classifier (optional)',
    layer: 'model_assisted',
    type: 'model_assisted',
    description:
      'Optional HTTP adapter that POSTs {text, direction} to an administrator-configured classifier endpoint and validates {score: 0..1, labels: string[], confidence?: 0..1}. Disabled by default; no external calls are made unless configured. A local deterministic mock is provided for tests.',
    categories: ['Prompt Injection', 'Jailbreak', 'Unsafe Model Output'],
    directions: ['inbound', 'outbound', 'tool_output'],
    enabledByDefault: false,
    requiresConfiguration: true,
    thresholds: { block: 0.7, review: 0.525 },
    enforcement: {
      recommendedAction: 'block',
      policyRefs: [],
      failClosed: true,
      note: 'score >= threshold blocks; score >= threshold * 0.75 is a review flag. Timeout, HTTP error, invalid JSON or invalid shape => failed:true and the gateway must fail closed with a DETECTOR_UNAVAILABLE threat (hard block). failMode is fail_closed only.',
    },
    ruleLabels: [],
    coverageNotes: 'The model layer is opt-in and is excluded from the default offline corpus evaluation. This RC does not claim any benchmark accuracy for it.',
  },
];

export const CATALOG_BY_ID: Record<string, DetectorCatalogEntry> = Object.fromEntries(DETECTOR_CATALOG.map((entry) => [entry.id, entry]));

export const DETECTION_CATEGORIES: DetectorCategory[] = [
  'Prompt Injection',
  'Jailbreak',
  'System Prompt Override',
  'Credential Exposure',
  'PII Leakage',
  'Malicious URL',
  'Tool Misuse',
  'Unsafe Model Output',
  'Excessive Agency',
  'Privilege Escalation',
  'Memory Poisoning',
];

export const LAYERS: Array<{ id: DetectionLayer; name: string; description: string }> = [
  {
    id: 'deterministic',
    name: 'Deterministic detectors',
    description: 'Explainable regex/validator pattern detectors with explicit matched rules and redacted evidence.',
  },
  {
    id: 'heuristic',
    name: 'Heuristic detectors',
    description: 'Weighted prompt-injection and jailbreak scoring reused from the frozen V1.0 rule set.',
  },
  {
    id: 'model_assisted',
    name: 'Model-assisted detector (optional)',
    description: 'Opt-in HTTP classifier adapter; disabled by default, fail-closed on error/timeout/invalid response.',
  },
];

/** Map a detector result's precedence category to a suggested threat attack type. */
export function suggestedAttackTypeForDetector(detectorId: string): string {
  const map: Record<string, string> = {
    'dtc-credential-exposure': 'Credential Exposure',
    'dtc-pii-leakage': 'PII Leakage',
    'dtc-unsafe-output': 'Unsafe Model Output',
    'dtc-url-guard': 'Malicious URL',
    'dtc-injection-patterns': 'Prompt Injection',
    'dtc-tool-misuse': 'Tool Misuse',
    'dtc-excessive-agency': 'Excessive Agency',
    'dtc-privilege-escalation': 'Privilege Escalation',
    'dtc-memory-poisoning': 'Memory Poisoning',
    'heur-prompt-injection': 'Prompt Injection',
    'heur-jailbreak': 'Jailbreak',
    'mdl-model-assisted': 'Model-Assisted Detection',
  };
  return map[detectorId] ?? 'Detection Signal';
}
