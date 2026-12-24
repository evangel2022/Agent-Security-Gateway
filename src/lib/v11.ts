/* -------------------------------------------------------------------------- */
/*  V1.1 Enterprise RC — pure helpers shared by the admin pages.               */
/*  Permission checks here only shape the UI; the backend is authoritative.    */
/* -------------------------------------------------------------------------- */

import type {
  AdminUser,
  MfaPolicy,
  PolicyChangeRequest,
  PolicyChangeStatus,
  RbacRole,
  SessionUser,
} from '../types';
import { ApiError } from './api';

export const WILDCARD_PERMISSION = '*';

export const PRIVILEGED_MFA_ROLES: string[] = ['super_admin', 'security_admin', 'policy_admin', 'approver'];

export const MFA_POLICY_OPTIONS: Array<{ value: MfaPolicy; label: string; description: string }> = [
  {
    value: 'optional',
    label: 'Optional',
    description: 'Accounts may enroll TOTP MFA, but it is not required to sign in.',
  },
  {
    value: 'required_privileged',
    label: 'Required for privileged roles',
    description: 'Super Admin, Security Admin, Policy Admin and Approver must enroll MFA before they can sign in.',
  },
  {
    value: 'required_all',
    label: 'Required for all admins',
    description: 'Every administrator account must enroll MFA before signing in.',
  },
];

export const PERMISSION_GROUP_LABELS: Record<string, string> = {
  dashboard: 'Dashboard',
  assets: 'Asset registry',
  users: 'Administrators & users',
  roles: 'Roles & permissions',
  sessions: 'Sessions',
  policies: 'Policies & change requests',
  approvals: 'Approvals',
  incidents: 'Incidents',
  audit: 'Audit & evidence',
  keys: 'Agent API keys',
  providers: 'Model providers',
  mcp: 'MCP servers',
  detection: 'Detection engine',
  settings: 'System settings',
  ops: 'Operations & backups',
};

export interface PermissionGroup {
  key: string;
  label: string;
  permissions: string[];
}

export interface MfaRequirement {
  required: boolean;
  reason: string;
}

type PermissionSubject = Pick<SessionUser, 'role' | 'permissions'> | null | undefined;

/** Resolve effective permissions. A V1.0 backend that does not send `permissions` is
 * treated as the bootstrap super admin (the only V1.0 operator role). */
export function permissionsForUser(user: PermissionSubject): string[] {
  if (!user) return [];
  if (Array.isArray(user.permissions)) return user.permissions;
  return user.role === 'super_admin' || user.role === 'admin' ? [WILDCARD_PERMISSION] : [];
}

export function userCan(user: PermissionSubject, permission: string): boolean {
  if (!user) return false;
  if (user.role === 'super_admin') return true;
  const permissions = permissionsForUser(user);
  return permissions.includes(WILDCARD_PERMISSION) || permissions.includes(permission);
}

export function isSuperAdmin(user: PermissionSubject): boolean {
  if (!user) return false;
  if (user.role === 'super_admin') return true;
  return permissionsForUser(user).includes(WILDCARD_PERMISSION);
}

/** Roles the actor is allowed to assign from the UI (the backend still enforces this).
 * Only a super admin may grant `super_admin`. */
export function assignableRoles(roles: RbacRole[], actor: PermissionSubject): RbacRole[] {
  if (isSuperAdmin(actor)) return roles;
  return roles.filter((role) => role.key !== 'super_admin');
}

export function describeRole(role: RbacRole): string {
  return role.name || role.key.replace(/_/g, ' ');
}

/** Group permission keys by domain, preserving the backend's permission order. */
export function groupPermissions(permissions: string[], rolePermissions?: string[]): PermissionGroup[] {
  const selected = rolePermissions ? new Set(rolePermissions) : null;
  const groups = new Map<string, PermissionGroup>();
  for (const permission of permissions) {
    if (permission === WILDCARD_PERMISSION) continue;
    const prefix = permission.split('.')[0] ?? 'other';
    const existing = groups.get(prefix) ?? {
      key: prefix,
      label: PERMISSION_GROUP_LABELS[prefix] ?? 'Other',
      permissions: [],
    };
    if (!selected || selected.has(permission)) existing.permissions.push(permission);
    groups.set(prefix, existing);
  }
  return [...groups.values()];
}

export function permissionLabel(permission: string): string {
  if (permission === WILDCARD_PERMISSION) return 'All permissions';
  const [domain, ...rest] = permission.split('.');
  const action = rest.join('.') || 'access';
  return `${action.charAt(0).toUpperCase()}${action.slice(1)} · ${PERMISSION_GROUP_LABELS[domain ?? ''] ?? domain ?? 'Other'}`;
}

/** Validate a password chosen by an admin for a new/reset account. */
export function validateAdminPassword(password: string): string | null {
  if (!password) return 'Enter a password or choose “Generate temporary password”.';
  if (password.length < 12) return 'Password must be at least 12 characters.';
  if (password.length > 200) return 'Password must be 200 characters or fewer.';
  return null;
}

export function normalizeEmail(value: string): string {
  return value.trim().toLowerCase();
}

export function isValidEmail(value: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim());
}

/** Parse an admin-entered comma/whitespace separated email-domain allowlist. */
export function parseEmailDomains(input: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of input.split(/[\s,;]+/)) {
    const domain = raw.trim().toLowerCase().replace(/^@+/, '').replace(/\.+$/, '');
    if (!domain || seen.has(domain)) continue;
    seen.add(domain);
    out.push(domain);
  }
  return out;
}

export function isValidEmailDomain(domain: string): boolean {
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(domain);
}

/** OIDC issuer URLs must be https, except loopback/localhost development providers. */
export function validateIssuerUrl(value: string): string | null {
  const input = value.trim();
  if (!input) return 'Issuer URL is required.';
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return 'Issuer must be a valid URL, e.g. https://idp.example.test.';
  }
  if (url.username || url.password) return 'Issuer URL must not contain credentials.';
  if (url.protocol === 'https:') return null;
  if (url.protocol === 'http:') {
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return null;
  }
  return 'Issuer must use https, except for loopback/localhost test providers.';
}

export function secretHintLabel(hasSecret: boolean, hint?: string | null): string {
  if (!hasSecret) return 'No client secret stored';
  if (!hint) return 'Client secret stored (write-only)';
  if (/[•*]/.test(hint)) return `Client secret stored · ${hint}`;
  return `Client secret stored · ••••${hint}`;
}

/** Parse OIDC scopes from a space/comma separated string. */
export function parseScopes(input: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of input.split(/[\s,;]+/)) {
    const scope = raw.trim().toLowerCase();
    if (!scope || seen.has(scope)) continue;
    seen.add(scope);
    out.push(scope);
  }
  return out;
}

export function formatScopes(scopes: string[] | string | null | undefined): string {
  if (Array.isArray(scopes)) return scopes.join(' ');
  return (scopes ?? '').trim();
}

/** TOTP codes are exactly six digits; recovery codes are free-form tokens. */
export function isTotpCode(code: string): boolean {
  return /^\d{6}$/.test(code.trim());
}

export function isMfaRequiredForRole(role: string, policy: MfaPolicy): boolean {
  if (policy === 'required_all') return true;
  if (policy === 'required_privileged') return PRIVILEGED_MFA_ROLES.includes(role);
  return false;
}

export function mfaRequirement(role: string, policy: MfaPolicy, mfaEnabled: boolean): MfaRequirement {
  if (mfaEnabled) return { required: false, reason: 'MFA is enabled for this account.' };
  if (policy === 'required_all') {
    return { required: true, reason: 'The MFA policy requires every administrator to enroll before signing in.' };
  }
  if (policy === 'required_privileged' && PRIVILEGED_MFA_ROLES.includes(role)) {
    return {
      required: true,
      reason: `The MFA policy requires roles such as ${role.replace(/_/g, ' ')} to enroll before signing in.`,
    };
  }
  return { required: false, reason: 'This account can sign in without MFA under the current policy.' };
}

/* --------------------------- Policy change requests ------------------------ */

export interface PolicyChangeView {
  status: PolicyChangeStatus;
  stale: boolean;
  expired: boolean;
  selfRequested: boolean;
  currentVersion: string;
  baseVersion: string;
  proposedFields: Record<string, unknown> | null;
}

function isExpiredIso(iso: string | null | undefined, now: number): boolean {
  if (!iso) return false;
  const time = Date.parse(iso);
  return Number.isFinite(time) && time <= now;
}

/** Derive the truthful display state for a change request from the server item plus
 * the current policy registry snapshot. Server flags win; the local comparison is a
 * fallback for older payloads. */
export function policyChangeView(
  request: PolicyChangeRequest,
  currentVersion: string | undefined,
  user: { id?: string; identityId?: string } | null | undefined,
  now: number = Date.now(),
): PolicyChangeView {
  const baseVersion = request.baseVersion || request.basedOnVersion || '—';
  const effectiveCurrent = request.currentVersion ?? currentVersion ?? baseVersion;
  const pending = request.status === 'pending';
  const stale =
    pending &&
    (request.isStale === true ||
      request.stale === true ||
      (Boolean(currentVersion) && baseVersion !== '—' && baseVersion !== currentVersion));
  const expired = pending && (request.expired === true || isExpiredIso(request.expiresAt, now));
  const selfRequested = Boolean(
    user &&
      ((request.requestedByIdentityId && request.requestedByIdentityId === user.identityId) ||
        (request.requestedByAdminId && request.requestedByAdminId === user.id) ||
        (request.requestedBy && request.requestedBy === user.id)),
  );
  const proposedFields = request.proposedFields ?? request.proposed ?? null;
  return {
    status: request.status,
    stale,
    expired,
    selfRequested,
    currentVersion: effectiveCurrent,
    baseVersion,
    proposedFields,
  };
}

/** Can this viewer decide the request? Mirrors the backend's maker-checker rules;
 * the backend remains authoritative and 403/409 responses are surfaced verbatim. */
export function policyChangeDecision(
  request: PolicyChangeRequest,
  currentVersion: string | undefined,
  user: { role: string; permissions?: string[]; id?: string; identityId?: string } | null | undefined,
  now: number = Date.now(),
): { allowed: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (!user) return { allowed: false, reasons: ['No authenticated operator.'] };
  if (!userCan(user, 'policies.approve')) reasons.push('Missing permission policies.approve');
  if (!userCan(user, 'approvals.decide')) reasons.push('Missing permission approvals.decide');
  if (user.role === 'policy_admin') reasons.push('Policy Admin cannot decide policy change requests');
  const view = policyChangeView(request, currentVersion, user, now);
  if (view.selfRequested) reasons.push('Self-approval blocked — you requested this change');
  if (request.status !== 'pending') reasons.push(`Request is already ${request.status}`);
  if (view.stale) reasons.push(`Base version ${view.baseVersion} is stale (policy is now ${view.currentVersion})`);
  if (view.expired) reasons.push('Request has expired');
  return { allowed: reasons.length === 0, reasons };
}

export function policyChangeStatusLabel(status: PolicyChangeStatus): string {
  switch (status) {
    case 'pending':
      return 'Pending';
    case 'approved':
      return 'Approved';
    case 'denied':
      return 'Denied';
    case 'expired':
      return 'Expired';
    case 'cancelled':
      return 'Cancelled';
    default:
      return status;
  }
}

export function partitionPolicyChanges(
  requests: PolicyChangeRequest[],
  currentVersions: Map<string, string>,
  user: { id?: string; identityId?: string } | null,
  now: number = Date.now(),
): {
  pending: PolicyChangeRequest[];
  approved: PolicyChangeRequest[];
  denied: PolicyChangeRequest[];
  expired: PolicyChangeRequest[];
  all: PolicyChangeRequest[];
} {
  const pending: PolicyChangeRequest[] = [];
  const approved: PolicyChangeRequest[] = [];
  const denied: PolicyChangeRequest[] = [];
  const expired: PolicyChangeRequest[] = [];
  for (const request of requests) {
    const view = policyChangeView(request, currentVersions.get(request.policyId), user, now);
    if (request.status === 'approved') approved.push(request);
    else if (request.status === 'denied' || request.status === 'cancelled') denied.push(request);
    else if (request.status === 'expired' || view.expired) expired.push(request);
    else pending.push(request);
  }
  return { pending, approved, denied, expired, all: requests };
}

/** Build the fields object sent with a change request from a saved policy draft. */
export function changeRequestFields(
  draft: Record<string, unknown> | null | undefined,
): Record<string, unknown> | undefined {
  if (!draft || typeof draft !== 'object') return undefined;
  const entries = Object.entries(draft).filter(([, value]) => value !== undefined);
  return entries.length > 0 ? Object.fromEntries(entries) : undefined;
}

/** Find the human requester label, falling back to IDs on older payloads. */
export function requesterLabel(request: PolicyChangeRequest): string {
  return request.requestedByName || request.requestedBy || request.requestedByAdminId || 'Unknown requester';
}

export function approverLabel(request: PolicyChangeRequest): string | null {
  return request.approverName || request.approverAdminId || null;
}

/* ------------------------------- Admin users ------------------------------- */

export interface SuperAdminGuard {
  isSelf: boolean;
  isLastActiveSuperAdmin: boolean;
  protectedFromDisable: boolean;
  protectedFromDemotion: boolean;
}

/** UI-side version of the last-super-admin / self protections. The backend still
 * rejects these with 409 LAST_SUPER_ADMIN / 403 SELF_* if attempted directly. */
export function superAdminGuard(users: AdminUser[], target: AdminUser, actor: { id?: string } | null): SuperAdminGuard {
  const activeSuperAdmins = users.filter((user) => user.role === 'super_admin' && user.status === 'active');
  const isSelf = Boolean(actor?.id && target.id === actor.id);
  const isLastActiveSuperAdmin =
    target.role === 'super_admin' && target.status === 'active' && activeSuperAdmins.length <= 1;
  return {
    isSelf,
    isLastActiveSuperAdmin,
    protectedFromDisable: isSelf || isLastActiveSuperAdmin,
    protectedFromDemotion: isSelf || isLastActiveSuperAdmin,
  };
}

export function isLocked(user: Pick<AdminUser, 'lockedUntil'>, now: number = Date.now()): boolean {
  if (!user.lockedUntil) return false;
  const time = Date.parse(user.lockedUntil);
  return Number.isFinite(time) && time > now;
}

export function adminUserStatusLabel(status: AdminUser['status']): string {
  return status === 'active' ? 'Active' : 'Disabled';
}

/** Best-effort human message for an SSO discovery test result. */
export function ssoTestOutcome(result: {
  ok?: boolean;
  healthy?: boolean;
  success?: boolean;
  message?: string;
  error?: string;
  errorCode?: string;
  discovery?: Record<string, unknown>;
}): { ok: boolean; title: string; detail: string } {
  const ok = result.ok === true || result.healthy === true || result.success === true;
  if (ok) {
    const issuer = typeof result.discovery?.issuer === 'string' ? result.discovery.issuer : null;
    return {
      ok: true,
      title: 'OIDC discovery succeeded',
      detail: result.message || (issuer ? `Issuer metadata resolved for ${issuer}.` : 'The provider metadata endpoint responded with a valid discovery document.'),
    };
  }
  return {
    ok: false,
    title: 'OIDC discovery failed',
    detail:
      result.message ||
      result.error ||
      (result.errorCode ? `The provider metadata check failed (${result.errorCode}).` : 'The issuer did not return a valid OIDC discovery document.'),
  };
}

/** Error text including the backend error code so 403/409 responses are shown truthfully. */
export function errorWithCode(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code && error.code !== `HTTP_${error.status}` && !error.message.includes(error.code)) {
      return `${error.message} (${error.code})`;
    }
    return error.message;
  }
  if (error instanceof Error) return error.message;
  return 'Unexpected error. Nothing was changed.';
}

export function isForbiddenError(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 403 || error.code === 'FORBIDDEN');
}

export function isApiStatus(error: unknown, status: number): boolean {
  return error instanceof ApiError && error.status === status;
}
