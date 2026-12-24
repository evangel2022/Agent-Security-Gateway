import { policyById } from '../../data';
import type { Policy } from '../../types';

/** Resolve policy ids and return them in evaluation order (lowest priority first). */
export function orderedPolicies(ids: string[]): Policy[] {
  return ids
    .map((id) => policyById.get(id))
    .filter((policy): policy is Policy => Boolean(policy))
    .sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));
}

/** Chronological sort value for ISO timestamps. */
export function byIso(iso: string): number {
  return new Date(iso).getTime();
}

/** Case-insensitive haystack check shared by the asset search boxes. */
export function matchesQuery(query: string, parts: Array<string | number | undefined | null>): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return parts
    .filter((part) => part !== undefined && part !== null)
    .join(' ')
    .toLowerCase()
    .includes(needle);
}
