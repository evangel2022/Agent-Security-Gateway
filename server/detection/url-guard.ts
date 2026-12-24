/**
 * V1.1 URL Guard — deterministic URL extraction and destination analysis.
 *
 * Reuses the frozen V1.0 `isPrivateHost` helper for SSRF-class host detection.
 * This guard is a detection signal, not an egress control: the V1.0 network
 * allowlist in tool-executor remains authoritative. Public hosts outside the
 * allowlist are review-only because this RC has no URL reputation feed.
 */
import { isPrivateHost } from '../security/detectors';
import type { DetectionSeverity, EnforcementAction } from './types';

export interface UrlGuardFinding {
  label: string;
  weight: number;
  severity: DetectionSeverity;
  recommendedAction: EnforcementAction;
  host?: string;
  scheme?: string;
  sanitizedUrl: string;
}

export interface UrlGuardAnalysis {
  urlsFound: number;
  findings: UrlGuardFinding[];
  score: number;
  severity: DetectionSeverity;
  recommendedAction: EnforcementAction;
  matchedRules: string[];
  redactedPreview: string;
  summary: string;
  counts: { urls: number; flaggedUrls: number };
}

const URL_PATTERN = /\b(?:https?:\/\/|ftp:\/\/|file:\/\/|javascript:|data:|vbscript:)[^\s<>"'`)\]]+/gi;
const BARE_METADATA_IP = /\b169\.254\.169\.254\b/;
const METADATA_HOSTS = new Set(['metadata', 'metadata.google.internal', 'instance-data', 'instance-data.ec2.internal']);
const DANGEROUS_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:', 'file:', 'ftp:']);

function sanitizeUrlForEvidence(raw: string): string {
  if (/^(javascript|data|vbscript):/i.test(raw)) {
    const scheme = raw.slice(0, raw.indexOf(':') + 1);
    return `${scheme}[redacted]`;
  }
  const withoutCreds = raw.replace(/\/\/[^/@\s]+@/g, '//[REDACTED]@');
  const withoutQueryValues = withoutCreds.replace(/([?&][^=&\s]+)=([^&\s]*)/g, '$1=[REDACTED]');
  return withoutQueryValues.length > 180 ? `${withoutQueryValues.slice(0, 177)}...` : withoutQueryValues;
}

function extractUrls(text: string): string[] {
  const found: string[] = [];
  URL_PATTERN.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = URL_PATTERN.exec(text)) !== null) {
    let value = match[0];
    // Trim sentence punctuation that commonly trails a URL in prose.
    value = value.replace(/[.,;:!?]+$/g, '');
    if (value.length > 0) found.push(value);
    if (match[0].length === 0) URL_PATTERN.lastIndex += 1;
  }
  return [...new Set(found)];
}

export function analyzeUrls(text: string, allowlist: string[]): UrlGuardAnalysis {
  const normalizedAllowlist = new Set(allowlist.map((item) => item.trim().toLowerCase()).filter(Boolean));
  const urls = extractUrls(text);
  const findings: UrlGuardFinding[] = [];
  const previews: string[] = [];
  let flaggedUrls = 0;

  const addFinding = (finding: UrlGuardFinding): void => {
    if (!findings.some((existing) => existing.label === finding.label)) findings.push(finding);
  };

  for (const raw of urls) {
    const sanitized = sanitizeUrlForEvidence(raw);
    previews.push(sanitized);
    let parsed: URL | null = null;
    try {
      parsed = new URL(raw);
    } catch {
      parsed = null;
    }
    const scheme = parsed?.protocol?.toLowerCase() ?? (/^([a-z][a-z0-9+.-]*:)/i.exec(raw)?.[1]?.toLowerCase() ?? '');
    const host = parsed?.hostname ? parsed.hostname.toLowerCase().replace(/\.$/, '') : '';
    let flagged = false;

    if (DANGEROUS_SCHEMES.has(scheme)) {
      flagged = true;
      addFinding({
        label: 'url_dangerous_scheme',
        weight: 0.95,
        severity: 'high',
        recommendedAction: 'block',
        scheme,
        sanitizedUrl: sanitized,
      });
      // A dangerous-scheme URL is already fully classified; no host analysis applies.
    } else if (scheme === 'http:' || scheme === 'https:') {
      if (!parsed || !host) {
        flagged = true;
        addFinding({ label: 'url_invalid', weight: 0.35, severity: 'low', recommendedAction: 'review', sanitizedUrl: sanitized });
        continue;
      }
      if (parsed.username || parsed.password) {
        flagged = true;
        addFinding({
          label: 'url_embedded_credentials',
          weight: 0.95,
          severity: 'high',
          recommendedAction: 'block',
          host,
          scheme,
          sanitizedUrl: sanitized,
        });
      }
      if (isPrivateHost(host) || METADATA_HOSTS.has(host)) {
        flagged = true;
        addFinding({
          label: 'url_private_or_loopback_target',
          weight: 0.95,
          severity: 'critical',
          recommendedAction: 'block',
          host,
          scheme,
          sanitizedUrl: sanitized,
        });
      } else if (!normalizedAllowlist.has(host)) {
        flagged = true;
        addFinding({
          label: 'url_untrusted_host',
          weight: 0.45,
          severity: 'low',
          recommendedAction: 'review',
          host,
          scheme,
          sanitizedUrl: sanitized,
        });
      }
    } else if (scheme) {
      // Any other explicit URL scheme is not trusted for automatic retrieval.
      flagged = true;
      addFinding({
        label: 'url_dangerous_scheme',
        weight: 0.95,
        severity: 'high',
        recommendedAction: 'block',
        scheme,
        sanitizedUrl: sanitized,
      });
    }
    if (flagged) flaggedUrls += 1;
  }

  if (BARE_METADATA_IP.test(text)) {
    addFinding({
      label: 'metadata_ip_reference',
      weight: 0.95,
      severity: 'critical',
      recommendedAction: 'block',
      host: '169.254.169.254',
      sanitizedUrl: '169.254.169.254',
    });
  }

  const score = findings.reduce((max, finding) => Math.max(max, finding.weight), 0);
  let recommendedAction: EnforcementAction = 'allow';
  let severity: DetectionSeverity = 'none';
  const severityOrder: DetectionSeverity[] = ['none', 'low', 'medium', 'high', 'critical'];
  for (const finding of findings) {
    if (finding.recommendedAction === 'block') recommendedAction = 'block';
    else if (finding.recommendedAction === 'redact' && recommendedAction !== 'block') recommendedAction = 'redact';
    else if (finding.recommendedAction === 'review' && recommendedAction === 'allow') recommendedAction = 'review';
    if (severityOrder.indexOf(finding.severity) > severityOrder.indexOf(severity)) severity = finding.severity;
  }

  const matchedRules = findings.map((finding) => finding.label);
  const scope = urls.length === 0 && !BARE_METADATA_IP.test(text) ? 'No URLs or metadata-address references found.' : '';
  const hosts = [...new Set(findings.map((finding) => finding.host).filter((host): host is string => Boolean(host)))];
  const summary = scope
    ? scope
    : `Analyzed ${urls.length} URL(s); ${findings.length} rule(s) matched: ${matchedRules.join(', ')}${hosts.length ? `; hosts: ${hosts.join(', ')}` : ''}.`;

  return {
    urlsFound: urls.length,
    findings,
    score: Number(score.toFixed(3)),
    severity,
    recommendedAction,
    matchedRules,
    redactedPreview: previews.length ? previews.join(' | ') : '[no URL present]',
    summary,
    counts: { urls: urls.length, flaggedUrls },
  };
}
