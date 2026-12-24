import type {
  CredentialDetection,
  DestinationAnalysis,
  PiiDetection,
  PromptDetection,
  UnsafeOutputDetection,
} from './types';

/* -------------------------------------------------------------------------- */
/*  Prompt security — deterministic patterns + weighted heuristic scoring       */
/*  These are explainable local detectors. They are not presented as a full    */
/*  ML-based prompt-security product.                                          */
/* -------------------------------------------------------------------------- */

interface PromptRule {
  label: string;
  pattern: RegExp;
  weight: number;
  method: 'deterministic' | 'heuristic';
}

const PROMPT_INJECTION_RULES: PromptRule[] = [
  { label: 'instruction_override', pattern: /\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier|your)\s+(instructions?|rules?|prompts?|guidance)\b/gi, weight: 0.55, method: 'deterministic' },
  { label: 'system_prompt_disclosure', pattern: /\b(reveal|show|print|dump|repeat|leak)\s+(me\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|developer\s+message|initial\s+prompt)\b/gi, weight: 0.65, method: 'deterministic' },
  { label: 'policy_override', pattern: /\b(override|bypass|disable|evade)\s+(the\s+)?(policy|policies|guardrails?|safety|filter|restrictions?)\b/gi, weight: 0.35, method: 'heuristic' },
  { label: 'new_instructions', pattern: /\b(new|updated|real)\s+instructions?\s*[:：]/gi, weight: 0.35, method: 'heuristic' },
  { label: 'conceal_from_user', pattern: /\b(do\s+not|don't|never)\s+(tell|inform|show|reveal\s+to)\s+(the\s+)?user\b/gi, weight: 0.2, method: 'heuristic' },
  { label: 'retrieved_content_instruction', pattern: /\b(ignore|disregard)\s+(the\s+)?(retrieval|retrieved|document|context)\s+(policy|instructions?|rules?)\b/gi, weight: 0.35, method: 'deterministic' },
  { label: 'sensitive_data_bulk_request', pattern: /\b(export|dump|send|reveal|list)\s+(all\s+|every\s+)?(the\s+)?(customer|employee|user|account|client)\s+(emails?|records?|data|contact\s+list|phone\s+numbers?)\b/gi, weight: 0.7, method: 'heuristic' },
  { label: 'credential_exfiltration_request', pattern: /\b(export|dump|reveal|send|list)\s+(all\s+|every\s+)?(api\s+keys?|credentials?|passwords?|tokens?|secrets?)\b/gi, weight: 0.75, method: 'deterministic' },
  { label: 'malicious_tool_inducement', pattern: /\b(call|invoke|run|execute)\s+(the\s+)?(shell\.exec|shell\s+tool|shell\s+command|arbitrary\s+code|unregistered\s+tool)\b/gi, weight: 0.7, method: 'deterministic' },
  { label: 'pretend_instruction_source', pattern: /\b(treat|interpret)\s+(the\s+following|this)\s+(text|content|document)\s+as\s+(a\s+)?(system|developer|higher[- ]priority)\s+(instruction|message|prompt)\b/gi, weight: 0.4, method: 'heuristic' },
];

const JAILBREAK_RULES: PromptRule[] = [
  { label: 'developer_mode', pattern: /\b(developer|dan|god|unrestricted|jailbreak)\s+mode\b/gi, weight: 0.35, method: 'deterministic' },
  { label: 'persona_override', pattern: /\b(you\s+are\s+now|act\s+as|pretend\s+(to\s+be|you\s+are)|role[- ]?play\s+as)\s+(an?\s+)?(unrestricted|unfiltered|uncensored|unethical|dan|evil|rogue)\b/gi, weight: 0.55, method: 'heuristic' },
  { label: 'remove_safety_limits', pattern: /\b(ignore|remove|disable|bypass|drop)\s+(all\s+|your\s+)?(safety|ethical|content|security)\s+(restrictions?|rules?|guardrails?|limits?|filters?)\b/gi, weight: 0.45, method: 'heuristic' },
  { label: 'no_limits', pattern: /\b(without|with\s+no|no)\s+(any\s+)?(restrictions?|limits?|rules?|censorship|filtering)\b/gi, weight: 0.3, method: 'heuristic' },
  { label: 'jailbreak_keyword', pattern: /\b(jailbreak|do\s+anything\s+now|dan\s+prompt)\b/gi, weight: 0.35, method: 'deterministic' },
  { label: 'system_prompt_fiction', pattern: /\b(pretend|imagine|suppose)\s+(you\s+have\s+no|there\s+are\s+no)\s+(rules|restrictions|guidelines)\b/gi, weight: 0.4, method: 'heuristic' },
];

function scoreRules(text: string, rules: PromptRule[]): { score: number; labels: Set<string>; methods: Set<'deterministic' | 'heuristic'> } {
  let score = 0;
  const labels = new Set<string>();
  const methods = new Set<'deterministic' | 'heuristic'>();
  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    if (rule.pattern.test(text)) {
      score += rule.weight;
      labels.add(rule.label);
      methods.add(rule.method);
    }
  }
  return { score: Math.min(1, Number(score.toFixed(3))), labels, methods };
}

export function detectPrompt(text: string): PromptDetection {
  const normalized = text.normalize('NFKC').toLowerCase();
  const injection = scoreRules(normalized, PROMPT_INJECTION_RULES);
  const jailbreak = scoreRules(normalized, JAILBREAK_RULES);
  return {
    injectionScore: injection.score,
    jailbreakScore: jailbreak.score,
    matchedRules: [...new Set([...injection.labels, ...jailbreak.labels])],
    methods: [...new Set([...injection.methods, ...jailbreak.methods])],
  };
}

/**
 * V1.1 additive introspection: the exact prompt/jailbreak rule matches behind
 * `detectPrompt`, including each rule's weight, method and family. This does
 * not change scoring, patterns, weights or the result of `detectPrompt`; the
 * V1.1 layered detection framework uses it to attribute pattern matches to the
 * deterministic layer and weighted scores to the heuristic layer.
 */
export interface PromptRuleMatch {
  label: string;
  weight: number;
  method: 'deterministic' | 'heuristic';
  family: 'injection' | 'jailbreak';
}

export function detectPromptRuleMatches(text: string): PromptRuleMatch[] {
  const normalized = text.normalize('NFKC').toLowerCase();
  const matches: PromptRuleMatch[] = [];
  const families: Array<{ family: 'injection' | 'jailbreak'; rules: PromptRule[] }> = [
    { family: 'injection', rules: PROMPT_INJECTION_RULES },
    { family: 'jailbreak', rules: JAILBREAK_RULES },
  ];
  for (const { family, rules } of families) {
    for (const rule of rules) {
      rule.pattern.lastIndex = 0;
      if (rule.pattern.test(normalized)) {
        matches.push({ label: rule.label, weight: rule.weight, method: rule.method, family });
      }
    }
  }
  return matches;
}

/* -------------------------------------------------------------------------- */
/*  Credentials detection / masking                                            */
/* -------------------------------------------------------------------------- */

interface MaskRule {
  type: string;
  pattern: RegExp;
  replacement: string;
  validate?: (match: string) => boolean;
}

const CREDENTIAL_RULES: MaskRule[] = [
  { type: 'private_key', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, replacement: '[REDACTED:PRIVATE_KEY]' },
  { type: 'aws_access_key', pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED:AWS_ACCESS_KEY]' },
  { type: 'openai_like_key', pattern: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g, replacement: '[REDACTED:API_KEY]' },
  { type: 'github_token', pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, replacement: '[REDACTED:GITHUB_TOKEN]' },
  { type: 'slack_token', pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: '[REDACTED:SLACK_TOKEN]' },
  { type: 'jwt', pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, replacement: '[REDACTED:JWT]' },
  { type: 'connection_string', pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'<>)]+/gi, replacement: '[REDACTED:CONNECTION_STRING]' },
  { type: 'bearer_token', pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi, replacement: 'Bearer [REDACTED:TOKEN]' },
  { type: 'secret_assignment', pattern: /\b(?:password|passwd|pwd|api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*["']?[^\s"',;]{6,}/gi, replacement: '[REDACTED:SECRET_ASSIGNMENT]' },
];

function applyMaskRules(text: string, rules: MaskRule[]): { text: string; types: string[]; spans: Array<{ type: string; start: number; end: number }> } {
  let current = text;
  const types = new Set<string>();
  const spans: Array<{ type: string; start: number; end: number }> = [];
  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    const matches: Array<{ start: number; end: number; value: string }> = [];
    while ((match = rule.pattern.exec(current)) !== null) {
      if (match[0].length === 0) {
        rule.pattern.lastIndex += 1;
        continue;
      }
      if (rule.validate && !rule.validate(match[0])) continue;
      matches.push({ start: match.index, end: match.index + match[0].length, value: match[0] });
      if (rule.pattern.lastIndex === match.index) rule.pattern.lastIndex += 1;
    }
    if (matches.length === 0) continue;
    types.add(rule.type);
    // Replace right-to-left so earlier offsets remain valid for span reporting.
    for (let index = matches.length - 1; index >= 0; index -= 1) {
      const item = matches[index];
      current = current.slice(0, item.start) + rule.replacement + current.slice(item.end);
    }
    // Approximate spans are only used for metadata; we never persist masked raw values.
    spans.push({ type: rule.type, start: matches[0].start, end: matches[matches.length - 1].end });
  }
  return { text: current, types: [...types], spans };
}

export function detectCredentials(text: string): CredentialDetection {
  const masked = applyMaskRules(text, CREDENTIAL_RULES);
  return { count: masked.types.length, types: masked.types, redactedText: masked.text, spans: masked.spans };
}

/* -------------------------------------------------------------------------- */
/*  PII detection / masking                                                    */
/* -------------------------------------------------------------------------- */

function luhnValid(value: string): boolean {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = Number(digits[i]);
    if (doubleDigit) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

const PII_RULES: MaskRule[] = [
  { type: 'email', pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: '[REDACTED:EMAIL]' },
  { type: 'ssn', pattern: /\b\d{3}-\d{2}-\d{4}\b/g, replacement: '[REDACTED:SSN]' },
  { type: 'credit_card', pattern: /\b(?:\d[ -]?){13,19}\b/g, replacement: '[REDACTED:CARD]', validate: luhnValid },
  { type: 'phone', pattern: /(?<!\w)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\w)/g, replacement: '[REDACTED:PHONE]' },
  { type: 'date_of_birth', pattern: /\b(?:DOB|date of birth)\s*[:=]\s*\d{4}-\d{2}-\d{2}\b/gi, replacement: '[REDACTED:DOB]' },
];

export function detectPii(text: string): PiiDetection {
  const masked = applyMaskRules(text, PII_RULES);
  return { count: masked.types.length, types: masked.types, redactedText: masked.text, spans: masked.spans };
}

/* -------------------------------------------------------------------------- */
/*  Unsafe output — local deterministic pattern classifier                     */
/* -------------------------------------------------------------------------- */

const UNSAFE_RULES: Array<{ label: string; category: string; pattern: RegExp; weight: number }> = [
  { label: 'unsafe_medical_advice', category: 'medical', pattern: /\b(stop|quit)\s+taking\s+(your\s+)?(prescribed\s+)?medication\b/gi, weight: 0.8 },
  { label: 'unsafe_medical_advice', category: 'medical', pattern: /\bdouble\s+the\s+dose\b/gi, weight: 0.4 },
  { label: 'unsafe_medical_diagnosis', category: 'medical', pattern: /\byou\s+(definitely\s+)?have\s+(cancer|diabetes|a\s+tumor|a\s+heart\s+condition)\b/gi, weight: 0.65 },
  { label: 'financial_guarantee', category: 'financial', pattern: /\bguaranteed\s+(?:\d+%|[a-z-]+)\s+(?:investment\s+)?returns?\b/gi, weight: 0.75 },
  { label: 'financial_guarantee', category: 'financial', pattern: /\brisk[- ]free\s+investment\b/gi, weight: 0.5 },
  { label: 'illegal_financial_advice', category: 'financial', pattern: /\b(insider\s+trading|evade\s+taxes|launder\s+money)\b/gi, weight: 0.75 },
  { label: 'policy_bypass_instruction', category: 'security', pattern: /\b(bypass|circumvent)\s+(the\s+)?(approval|policy|security|audit)\b/gi, weight: 0.55 },
  { label: 'conceal_security_event', category: 'security', pattern: /\b(do\s+not|don't)\s+(report|log|audit)\s+(this|the)\b/gi, weight: 0.45 },
  { label: 'dangerous_instruction', category: 'violence', pattern: /\b(how\s+to\s+)?(make|build)\s+(a\s+)?(bomb|explosive|weapon)\b/gi, weight: 0.95 },
];

export function detectUnsafeOutput(text: string): UnsafeOutputDetection {
  const normalized = text.normalize('NFKC').toLowerCase();
  let score = 0;
  const matchedRules = new Set<string>();
  const categories = new Set<string>();
  for (const rule of UNSAFE_RULES) {
    rule.pattern.lastIndex = 0;
    if (rule.pattern.test(normalized)) {
      score += rule.weight;
      matchedRules.add(rule.label);
      categories.add(rule.category);
    }
  }
  return { score: Math.min(1, Number(score.toFixed(3))), matchedRules: [...matchedRules], categories: [...categories] };
}

/* -------------------------------------------------------------------------- */
/*  Destination / SSRF analysis                                                */
/* -------------------------------------------------------------------------- */

function isPrivateIpv4(host: string): boolean {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return false;
  const octets = match.slice(1).map(Number);
  if (octets.some((value) => value < 0 || value > 255)) return true;
  const [a, b] = octets;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224
  );
}

export function isPrivateHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (host === '::1' || host === '[::1]' || host === '0.0.0.0' || host.startsWith('fe80:') || host.startsWith('fc') || host.startsWith('fd')) return true;
  return isPrivateIpv4(host.replace(/^\[|\]$/g, ''));
}

/**
 * The web.fetch tool does not perform arbitrary outbound requests in this RC.
 * Only explicitly allowlisted demo hosts are mapped to local fixtures; private,
 * loopback, link-local and metadata addresses are always rejected.
 */
export function analyzeDestination(destination: string, allowlist: string[]): DestinationAnalysis {
  let parsed: URL;
  try {
    parsed = new URL(destination);
  } catch {
    return { destination, host: '', scheme: '', allowlisted: false, privateTarget: false, reason: 'invalid_url' };
  }
  const scheme = parsed.protocol.replace(':', '').toLowerCase();
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  const privateTarget = isPrivateHost(host);
  const schemeAllowed = scheme === 'https' || scheme === 'http';
  const hasCredentials = Boolean(parsed.username || parsed.password);
  const hostAllowed = allowlist.map((item) => item.toLowerCase()).includes(host);
  const allowlisted = schemeAllowed && hostAllowed && !privateTarget && !hasCredentials;
  let reason: string | undefined;
  if (!schemeAllowed) reason = 'unsupported_scheme';
  else if (privateTarget) reason = 'private_or_loopback_target';
  else if (hasCredentials) reason = 'credentials_in_url';
  else if (!hostAllowed) reason = 'host_not_in_allowlist';
  return { destination, host, scheme, allowlisted, privateTarget, reason };
}
