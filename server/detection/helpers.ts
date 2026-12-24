import { redactContent } from '../security/content-inspection';

/** Redacted, single-line evidence preview. Raw values are never returned. */
export function redactedPreview(text: string, maxLength = 160): string {
  const redacted = redactContent(text).replace(/\s+/g, ' ').trim();
  if (redacted.length === 0) return '[empty]';
  return redacted.length > maxLength ? `${redacted.slice(0, maxLength - 1)}…` : redacted;
}

export function roundMs(value: number): number {
  return Number(value.toFixed(3));
}

/** Deduplicate while preserving insertion order. */
export function unique<T>(items: T[]): T[] {
  return [...new Set(items)];
}

export function formatList(items: string[], max = 8): string {
  if (items.length === 0) return 'none';
  const shown = items.slice(0, max).join(', ');
  return items.length > max ? `${shown}, +${items.length - max} more` : shown;
}
