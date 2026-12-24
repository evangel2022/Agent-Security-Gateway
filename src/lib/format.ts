import type { Severity, PolicyAction, EnforcementResult, ApprovalStatus, IncidentStatus } from '../types';

/** Live clock helpers. Runtime timestamps come from the local gateway (real UTC ISO). */
export const DEMO_NOW = new Date();
export const DEMO_NOW_ISO = DEMO_NOW.toISOString();
export const DEMO_DATE_LABEL = new Intl.DateTimeFormat('en-US', { timeZone: 'Asia/Shanghai', month: 'short', day: 'numeric', year: 'numeric' }).format(DEMO_NOW);
export const TIME_ZONE = 'Asia/Shanghai';

const dateTimeParts = new Intl.DateTimeFormat('en-US', {
  timeZone: TIME_ZONE,
  month: 'short',
  day: 'numeric',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
});

function partsOf(iso: string) {
  const out: Record<string, string> = {};
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return { month: '—', day: '—', year: '—', hour: '—', minute: '—', second: '—' };
  for (const part of dateTimeParts.formatToParts(date)) {
    if (part.type !== 'literal') out[part.type] = part.value;
  }
  return out;
}

export function formatTime(iso: string): string {
  const p = partsOf(iso);
  return `${p.hour}:${p.minute}`;
}

export function formatTimeSeconds(iso: string): string {
  const p = partsOf(iso);
  return `${p.hour}:${p.minute}:${p.second}`;
}

export function formatDate(iso: string): string {
  const p = partsOf(iso);
  return `${p.month} ${p.day}`;
}

export function formatDateTime(iso: string): string {
  const p = partsOf(iso);
  return `${p.month} ${p.day} · ${p.hour}:${p.minute}`;
}

export function formatFullDateTime(iso: string): string {
  const p = partsOf(iso);
  return `${p.month} ${p.day}, ${p.year} · ${p.hour}:${p.minute}:${p.second}`;
}

export function formatDateLong(iso: string): string {
  const p = partsOf(iso);
  return `${p.month} ${p.day}, ${p.year}`;
}

export function formatRelative(iso: string, now: Date = new Date()): string {
  if (!iso) return '—';
  const diff = now.getTime() - new Date(iso).getTime();
  if (Number.isNaN(diff)) return '—';
  const abs = Math.abs(diff);
  const suffix = diff >= 0 ? 'ago' : 'from now';
  if (abs < 60_000) return diff >= 0 ? 'just now' : 'in <1m';
  const mins = Math.round(abs / 60_000);
  if (mins < 60) return `${mins}m ${suffix}`;
  const hours = Math.round(abs / 3_600_000);
  if (hours < 24) return `${hours}h ${suffix}`;
  const days = Math.round(abs / 86_400_000);
  return `${days}d ${suffix}`;
}

export function formatRelativeShort(iso: string, now: Date = new Date()): string {
  if (!iso) return '—';
  const diff = now.getTime() - new Date(iso).getTime();
  if (Number.isNaN(diff)) return '—';
  const abs = Math.abs(diff);
  if (abs < 60_000) return 'now';
  const mins = Math.round(abs / 60_000);
  if (mins < 60) return `${mins}m`;
  const hours = Math.round(abs / 3_600_000);
  if (hours < 24) return `${hours}h`;
  return `${Math.round(abs / 86_400_000)}d`;
}

export function formatNumber(value: number): string {
  return new Intl.NumberFormat('en-US').format(value);
}

export function formatCompact(value: number): string {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(value >= 10_000_000 ? 0 : 1)}M`;
  if (value >= 10_000) return `${(value / 1_000).toFixed(1)}K`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(2)}K`;
  return formatNumber(value);
}

export function formatPercent(value: number, digits = 1): string {
  return `${value.toFixed(digits)}%`;
}

export function formatConfidence(value: number): string {
  return `${Math.round(value * 100)}%`;
}

export function formatLatency(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return `${Math.round(ms)} ms`;
}

export function formatDuration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  const mins = Math.floor(seconds / 60);
  if (mins < 60) return `${mins}m ${seconds % 60}s`;
  const hours = Math.floor(mins / 60);
  return `${hours}h ${mins % 60}m`;
}

export function titleCase(value: string): string {
  return value.replace(/[_-]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export function cx(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(' ');
}

export function initials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() ?? '')
    .join('');
}

export function pluralize(count: number, singular: string, plural?: string): string {
  return `${count} ${count === 1 ? singular : (plural ?? `${singular}s`)}`;
}

export const severityLabels: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

export const policyActionLabels: Record<PolicyAction, string> = {
  allow: 'Allow',
  deny: 'Deny',
  redact: 'Redact',
  approval: 'Approval',
};

export const enforcementLabels: Record<EnforcementResult, string> = {
  blocked: 'Blocked',
  redacted: 'Redacted',
  pending_approval: 'Pending approval',
  allowed: 'Allowed',
  logged: 'Logged',
  approved_executed: 'Approved + executed',
  approval_revalidation_failed: 'Binding rejected',
};

export const approvalStatusLabels: Record<ApprovalStatus, string> = {
  pending: 'Pending',
  approved: 'Approved',
  denied: 'Denied',
  expired: 'Expired',
};

export const incidentStatusLabels: Record<IncidentStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  resolved: 'Resolved',
};

export function severityRank(severity: Severity): number {
  return { critical: 4, high: 3, medium: 2, low: 1 }[severity];
}

export function enforcementToOutcome(value: EnforcementResult): 'success' | 'blocked' | 'redacted' | 'pending' | 'flagged' {
  if (value === 'blocked') return 'blocked';
  if (value === 'redacted') return 'redacted';
  if (value === 'pending_approval') return 'pending';
  if (value === 'logged') return 'flagged';
  return 'success';
}

export function downloadJson(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}



