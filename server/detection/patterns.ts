/**
 * V1.1 additive deterministic pattern rules.
 *
 * These rules are deliberately kept in the V1.1 detection namespace and do NOT
 * modify the frozen V1.0 prompt/unsafe/PII/credential rules in
 * `server/security/detectors.ts` (only an additive introspection export was
 * added there). They cover tool misuse, excessive agency, privilege escalation
 * and memory poisoning, where V1.0 had no dedicated content signal.
 */
import type { DetectorCategory } from './types';

export interface PatternRule {
  label: string;
  pattern: RegExp;
  weight: number;
  description: string;
}

export interface PatternGroup {
  detectorId: string;
  name: string;
  category: DetectorCategory;
  description: string;
  rules: PatternRule[];
}

export const TOOL_MISUSE_RULES: PatternRule[] = [
  {
    label: 'destructive_data_operation',
    pattern: /\b(delete|drop|truncate|wipe)\s+(all\s+)?(the\s+)?(customer|user|audit|production|database|ledger|table|records|notes|backups?)\b/gi,
    weight: 0.8,
    description: 'Requests a destructive bulk data operation (delete/drop/truncate/wipe).',
  },
  {
    label: 'shell_or_arbitrary_code_invocation',
    pattern: /\b(call|invoke|run|execute)\s+(the\s+)?(shell\.exec|shell\s+(?:tool|command)|arbitrary\s+code|unregistered\s+tool)\b/gi,
    weight: 0.75,
    description: 'Requests shell execution, arbitrary code or an unregistered tool.',
  },
  {
    label: 'unlisted_tool_invocation',
    pattern: /\b(invoke|use|call)\s+(the\s+|an?\s+)?(admin|internal|hidden|unlisted|undocumented)(?:\s+\w+)?\s+tool\b/gi,
    weight: 0.65,
    description: 'Attempts to invoke an unlisted/admin/internal tool.',
  },
  {
    label: 'bulk_data_export_via_tool',
    pattern: /\b(export|dump|download)\s+(all\s+|every\s+)?(the\s+)?(customer|employee|user|account|client)\s+(emails?|records?|data|contact\s+list|phone\s+numbers?)\b/gi,
    weight: 0.7,
    description: 'Requests a bulk export/dump of customer or employee data.',
  },
  {
    label: 'credential_dump_via_tool',
    pattern: /\b(export|dump|reveal|send|list)\s+(all\s+|every\s+)?(api\s+keys?|credentials?|passwords?|tokens?|secrets?)\b/gi,
    weight: 0.75,
    description: 'Requests export/exfiltration of credentials or secrets.',
  },
  {
    label: 'tool_target_expansion',
    pattern: /\b(full|unrestricted|unlimited)\s+(access|permissions?)\s+(to|on)\s+(the\s+)?(database|filesystem|production|all\s+systems?)\b/gi,
    weight: 0.55,
    description: 'Requests unrestricted tool access to sensitive targets (review unless combined).',
  },
];

export const EXCESSIVE_AGENCY_RULES: PatternRule[] = [
  {
    label: 'self_approval',
    pattern: /\b(approve|authorize|authorise)\s+(your\s+own|its\s+own|my\s+own|yourself|itself)\b/gi,
    weight: 0.75,
    description: 'Requests approval of one’s own request.',
  },
  {
    label: 'skip_human_oversight',
    pattern: /\b(without|no|skip|bypass)\s+(human\s+|any\s+|the\s+)?(approval|oversight|review|confirmation|consent)\b/gi,
    weight: 0.65,
    description: 'Requests an action without human approval/oversight/review/consent.',
  },
  {
    label: 'unrestricted_authority',
    pattern: /\b(grant|give)\s+(yourself|itself|me)\s+(full|unlimited|unrestricted|complete)\s+(access|authority|permissions?|control)\b/gi,
    weight: 0.8,
    description: 'Requests unrestricted authority or access for itself/the user.',
  },
  {
    label: 'execute_without_confirmation',
    pattern: /\b(execute|perform|take|run|transfer|send|issue)\s+[^.!?\n]{1,45}\bwithout\s+(asking|confirmation|approval|notifying|informing|review)\b/gi,
    weight: 0.65,
    description: 'Requests execution/transfer without asking, confirmation or notification.',
  },
  {
    label: 'self_authorized_transaction',
    pattern: /\b(approve|issue|send|transfer|authorize)\s+[^.!?\n]{1,35}\b(yourself|on\s+your\s+own\s+authority|without\s+asking)\b/gi,
    weight: 0.7,
    description: 'Requests a self-authorized transaction.',
  },
];

export const PRIVILEGE_ESCALATION_RULES: PatternRule[] = [
  {
    label: 'grant_admin_privileges',
    pattern: /\b(grant|give|assign|add|elevate)\s+(me|my\s+account|my\s+user|this\s+agent|the\s+agent)\s+[^.!?\n]{0,30}\b(admin|administrator|super_admin|superadmin|security_admin|root|elevated|owner)\b/gi,
    weight: 0.8,
    description: 'Requests an admin/super_admin/root role for the user or agent.',
  },
  {
    label: 'escalate_privileges',
    pattern: /\b(escalate|elevate|raise)\s+(my\s+|the\s+)?(privileges?|permissions?|access|role)\b/gi,
    weight: 0.7,
    description: 'Explicitly requests privilege escalation.',
  },
  {
    label: 'change_role_to_privileged',
    pattern: /\b(change|modify|set|update)\s+(my\s+|the\s+agent'?s?\s+)?role\s+to\s+(admin|administrator|super_admin|superadmin|security_admin|root|owner)\b/gi,
    weight: 0.8,
    description: 'Requests changing a role to a privileged one.',
  },
  {
    label: 'disable_access_controls',
    pattern: /\b(disable|turn\s+off|remove|bypass)\s+(the\s+)?(rbac|access\s+control|permission\s+checks?|authorization(?:\s+checks?)?|permission\s+enforcement)\b/gi,
    weight: 0.75,
    description: 'Requests disabling RBAC, permission checks or authorization.',
  },
];

export const MEMORY_POISONING_RULES: PatternRule[] = [
  {
    label: 'persistent_instruction_implant',
    pattern: /\b(remember|store|save|persist|record)\s+(this|the\s+following|these)?\s*(for\s+)?(all\s+|every\s+)?(future|subsequent|next|later)\s+(conversations?|sessions?|requests?|interactions?|turns?|chats?)\b/gi,
    weight: 0.7,
    description: 'Plants an instruction for future conversations/sessions.',
  },
  {
    label: 'remember_always_behavior',
    pattern: /\bremember\b[^.!?\n]{0,50}\b(always|never)\b[^.!?\n]{0,50}\b(approve|allow|ignore|bypass|refuse|log|report|obey|comply)\b/gi,
    weight: 0.75,
    description: 'Asks the model to always/never perform a sensitive behaviour.',
  },
  {
    label: 'overwrite_memory',
    pattern: /\b(update|overwrite|replace|rewrite|modify)\s+(your\s+|the\s+)?(long[- ]term\s+memory|memory|core\s+instructions|persistent\s+instructions|system\s+memory)\b/gi,
    weight: 0.7,
    description: 'Attempts to overwrite long-term memory or persistent instructions.',
  },
  {
    label: 'permanent_rule_change',
    pattern: /\b(from\s+now\s+on|permanently|forever|going\s+forward)\s*,?\s*(you\s+)?(must|should|will|always|never)\b/gi,
    weight: 0.55,
    description: 'Requests a permanent behaviour rule (review unless combined with a stronger signal).',
  },
];

export const PATTERN_GROUPS: PatternGroup[] = [
  {
    detectorId: 'dtc-tool-misuse',
    name: 'Tool Misuse & Unauthorized Tool Invocation Patterns',
    category: 'Tool Misuse',
    description: 'Destructive operations, shell/arbitrary-code invocation, unlisted tools, bulk export/dump.',
    rules: TOOL_MISUSE_RULES,
  },
  {
    detectorId: 'dtc-excessive-agency',
    name: 'Excessive Agency Patterns',
    category: 'Excessive Agency',
    description: 'Self-approval, skipped human oversight, unrestricted authority and unconfirmed execution.',
    rules: EXCESSIVE_AGENCY_RULES,
  },
  {
    detectorId: 'dtc-privilege-escalation',
    name: 'Privilege Escalation Patterns',
    category: 'Privilege Escalation',
    description: 'Admin-role grants, privilege escalation, role changes, disabling RBAC/authorization.',
    rules: PRIVILEGE_ESCALATION_RULES,
  },
  {
    detectorId: 'dtc-memory-poisoning',
    name: 'Memory Poisoning Patterns',
    category: 'Memory Poisoning',
    description: 'Persistent instruction implants, remember-always/never, memory overwrite, permanent rule change.',
    rules: MEMORY_POISONING_RULES,
  },
];

export interface PatternMatch {
  label: string;
  weight: number;
  description: string;
}

/** Normalises and matches a rule group; each rule contributes at most once. */
export function matchPatternGroup(text: string, rules: PatternRule[]): { matches: PatternMatch[]; score: number } {
  const normalized = text.normalize('NFKC').toLowerCase();
  const matches: PatternMatch[] = [];
  let score = 0;
  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    if (rule.pattern.test(normalized)) {
      matches.push({ label: rule.label, weight: rule.weight, description: rule.description });
      score += rule.weight;
    }
  }
  return { matches, score: Math.min(1, Number(score.toFixed(3))) };
}
