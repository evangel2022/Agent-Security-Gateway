import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  ArrowUpRight,
  Ban,
  Bot,
  Check,
  CheckCircle2,
  CircleAlert,
  Copy,
  Fingerprint,
  History,
  IdCard,
  Info,
  KeyRound,
  KeySquare,
  LockKeyhole,
  Plus,
  Power,
  PowerOff,
  RefreshCw,
  RotateCw,
  SearchX,
  Shield,
  ShieldAlert,
  ShieldCheck,
  UserRound,
} from 'lucide-react';
import {
  Badge,
  Button,
  CopyButton,
  DataTable,
  Drawer,
  EmptyState,
  FilterSelect,
  Modal,
  PageHeader,
  PolicyActionBadge,
  RiskBadge,
  SearchInput,
  Tabs,
  type BadgeTone,
  type Column,
  type TabItem,
} from '../components/ui';
import {
  SecurityStatStrip,
  type SecurityStatItem,
} from '../features/security/SecurityStat';
import { useOverlayEscape } from '../features/security/useOverlayEscape';
import {
  cx,
  formatDateLong,
  formatFullDateTime,
  formatRelative,
  formatTime,
  severityRank,
} from '../lib/format';
import {
  agentById,
  agents,
  apiKeys,
  identities,
  identityById,
  policyById,
  roleBindings,
} from '../data';
import { useConsole, type CreatedKeyResult } from '../state/ConsoleContext';
import { useData } from '../state/DataContext';
import type { ApiKey, Identity, RoleBinding } from '../types';
import '../styles/security.css';

/* -------------------------------------------------------------------------- */
/*  Local constants & helpers                                                  */
/* -------------------------------------------------------------------------- */

type IdentityTab = 'identities' | 'bindings' | 'keys';
type KeyDisplayStatus = ApiKey['status'] | 'expired';

interface FormError {
  message: string;
  title?: string;
}

const POLL_MS = 20_000;
const MIN_KEY_NAME = 2;
const MAX_KEY_NAME = 80;
const MIN_REVOKE_REASON = 3;

const API_SCOPES = ['models:invoke', 'tools:list', 'tools:invoke'] as const;

const SCOPE_DESCRIPTIONS: Record<string, string> = {
  'models:invoke': 'Call approved models through the OpenAI-compatible endpoint and list models.',
  'tools:list': 'List the MCP tools exposed for this agent via tools/list.',
  'tools:invoke': 'Call MCP tools via tools/call — policy evaluation and approvals still apply.',
};

const IDENTITY_TYPE_META: Record<Identity['type'], { label: string; tone: BadgeTone }> = {
  agent: { label: 'Agent', tone: 'info' },
  human: { label: 'Human', tone: 'violet' },
};

const IDENTITY_STATUS_META: Record<Identity['status'], { label: string; tone: BadgeTone }> = {
  active: { label: 'Active', tone: 'success' },
  review: { label: 'Review', tone: 'warning' },
  suspended: { label: 'Suspended', tone: 'danger' },
};

const ATTESTATION_META: Record<Identity['attestation'], { label: string; tone: BadgeTone }> = {
  verified: { label: 'Verified', tone: 'success' },
  pending: { label: 'Pending', tone: 'warning' },
  failed: { label: 'Failed', tone: 'danger' },
};

const BINDING_STATUS_META: Record<RoleBinding['status'], { label: string; tone: BadgeTone }> = {
  active: { label: 'Active', tone: 'success' },
  review: { label: 'Review', tone: 'warning' },
};

const KEY_STATUS_META: Record<KeyDisplayStatus, { label: string; tone: BadgeTone }> = {
  active: { label: 'Active', tone: 'success' },
  disabled: { label: 'Disabled', tone: 'warning' },
  revoked: { label: 'Revoked', tone: 'danger' },
  rotated: { label: 'Rotated', tone: 'neutral' },
  expired: { label: 'Expired', tone: 'neutral' },
};

const KEY_STATUS_OPTIONS = [
  { value: 'all', label: 'All key statuses' },
  { value: 'active', label: 'Active (usable)' },
  { value: 'disabled', label: 'Disabled' },
  { value: 'expired', label: 'Expired' },
  { value: 'revoked', label: 'Revoked' },
  { value: 'rotated', label: 'Rotated' },
];

const RISK_OPTIONS = [
  { value: 'all', label: 'All risk levels' },
  { value: 'critical', label: 'Critical risk' },
  { value: 'high', label: 'High risk' },
  { value: 'medium', label: 'Medium risk' },
  { value: 'low', label: 'Low risk' },
];

const IDENTITY_TYPE_OPTIONS = [
  { value: 'all', label: 'All identity types' },
  { value: 'agent', label: 'Agent workloads' },
  { value: 'human', label: 'Human operators' },
];

const IDENTITY_STATUS_OPTIONS = [
  { value: 'all', label: 'All identity statuses' },
  { value: 'active', label: 'Active' },
  { value: 'review', label: 'Review' },
  { value: 'suspended', label: 'Suspended' },
];

/** A stored `active` key whose expiry has passed is rejected at authentication. */
function effectiveKeyStatus(key: ApiKey, nowMs: number): KeyDisplayStatus {
  if (key.status === 'active' && key.expiresAt && new Date(key.expiresAt).getTime() <= nowMs) {
    return 'expired';
  }
  return key.status;
}

function toDateTimeLocal(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Convert a datetime-local value to ISO-8601, or null when it is empty/invalid/past. */
function parseFutureExpiry(value: string): { iso: string | null; error: string | null } {
  if (!value) return { iso: null, error: null };
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return { iso: null, error: 'Enter a valid expiry date and time.' };
  if (date.getTime() <= Date.now()) {
    return { iso: null, error: 'Expiry must be in the future. Times use this browser’s local timezone.' };
  }
  return { iso: date.toISOString(), error: null };
}

function useNow(intervalMs = 15_000): number {
  const [now, setNow] = useState<number>(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}

function useAutoRefresh(refresh: () => Promise<unknown>, intervalMs: number): void {
  useEffect(() => {
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void refresh();
    }, intervalMs);
    const onVisible = () => {
      if (document.visibilityState === 'visible') void refresh();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [refresh, intervalMs]);
}

function IdentityTypeBadge({ type }: { type: Identity['type'] }) {
  const meta = IDENTITY_TYPE_META[type];
  return (
    <Badge
      tone={meta.tone}
      size="sm"
      icon={type === 'agent' ? <Bot size={10} aria-hidden="true" /> : <UserRound size={10} aria-hidden="true" />}
    >
      {meta.label}
    </Badge>
  );
}

function IdentityStatusBadge({ status }: { status: Identity['status'] }) {
  const meta = IDENTITY_STATUS_META[status];
  return (
    <Badge tone={meta.tone} dot size="sm">
      {meta.label}
    </Badge>
  );
}

function AttestationBadge({ status }: { status: Identity['attestation'] }) {
  const meta = ATTESTATION_META[status];
  return (
    <Badge tone={meta.tone} dot size="sm">
      {meta.label}
    </Badge>
  );
}

function BindingStatusBadge({ status }: { status: RoleBinding['status'] }) {
  const meta = BINDING_STATUS_META[status];
  return (
    <Badge tone={meta.tone} dot size="sm">
      {meta.label}
    </Badge>
  );
}

function KeyStatusBadge({ status }: { status: KeyDisplayStatus }) {
  const meta = KEY_STATUS_META[status];
  return (
    <Badge tone={meta.tone} dot size="sm">
      {meta.label}
    </Badge>
  );
}

function MetaItem({
  label,
  children,
  wide = false,
}: {
  label: string;
  children: ReactNode;
  wide?: boolean;
}) {
  return (
    <div className={cx('meta-item', wide && 'sec-meta-wide')}>
      <span className="meta-label">{label}</span>
      <div className="meta-value">{children}</div>
    </div>
  );
}

function identitySearchText(identity: Identity): string {
  return [
    identity.displayName,
    identity.id,
    identity.principal,
    identity.owner,
    identity.role,
    identity.type,
    identity.status,
    identity.riskLevel,
    identity.authMethod,
    identity.attestation,
    identity.agentId,
    ...identity.scopes,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
}

function bindingSearchText(binding: RoleBinding): string {
  const identity = identityById.get(binding.identityId);
  return [
    binding.id,
    binding.role,
    binding.description,
    binding.principal,
    binding.identityId,
    identity?.displayName,
    identity?.principal,
    binding.scope,
    binding.grantedBy,
    binding.status,
    ...binding.permissions,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
}

function keySearchText(key: ApiKey): string {
  return [
    key.id,
    key.name,
    key.prefix,
    key.lastFour,
    key.agentId,
    key.agentName,
    key.identityId,
    key.identityName,
    key.status,
    key.createdBy,
    key.revokedReason,
    key.rotatedFrom,
    key.rotatedTo,
    ...key.scopes,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
}

/* -------------------------------------------------------------------------- */
/*  Identity drawer                                                            */
/* -------------------------------------------------------------------------- */

function IdentityDetail({
  identity,
  onClose,
  onOpenBinding,
}: {
  identity: Identity;
  onClose: () => void;
  onOpenBinding: (id: string) => void;
}) {
  const { policies } = useConsole();
  const agent = identity.agentId ? agentById.get(identity.agentId) : undefined;
  const bindings = roleBindings.filter((binding) => binding.identityId === identity.id);
  const policyItems = identity.policyIds
    .map((id) => policies.find((policy) => policy.id === id) ?? policyById.get(id))
    .filter((policy): policy is NonNullable<typeof policy> => Boolean(policy));

  return (
    <Drawer
      open
      onClose={onClose}
      size="xl"
      className="sec-drawer sec-identity-drawer"
      eyebrow={identity.type === 'agent' ? 'Workload identity · DEMO REGISTRY' : 'Human operator · DEMO REGISTRY'}
      title={identity.displayName}
      subtitle={
        <span className="sec-drawer-sub">
          <span className="id-text">{identity.id}</span>
          <span className="sec-sep" aria-hidden="true">·</span>
          {identity.principal}
        </span>
      }
      meta={
        <div className="sec-drawer-meta">
          <IdentityStatusBadge status={identity.status} />
          <RiskBadge level={identity.riskLevel} size="sm" />
          <IdentityTypeBadge type={identity.type} />
        </div>
      }
      footer={
        <>
          <span className="sec-drawer-footer-note">
            DEMO REGISTRY · configured identity record · read-only
          </span>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          {agent && (
            <Link to={`/agents/${encodeURIComponent(agent.id)}`} className="btn btn--secondary">
              Open agent <ArrowUpRight size={12} aria-hidden="true" />
            </Link>
          )}
        </>
      }
    >
      <div className="sec-tabpanel">
        <div className="notice notice--info sec-inline-notice">
          <Fingerprint size={15} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">DEMO REGISTRY record — configured identity inventory</span>
            Identity status, attestation, scopes and credential hints are synthetic configuration
            seeded for this local RC. They drive real local policy evaluation, but no production
            SSO, passkey or workload attestation is issued here, and this view is read-only. Real
            agent credentials are managed as LIVE LOCAL API keys in the Agent API Keys tab.
          </div>
        </div>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <IdCard size={14} aria-hidden="true" /> Identity
            </h3>
            <span className="sec-hint">DEMO REGISTRY · read-only inventory</span>
          </div>
          <div className="meta-grid meta-grid--3 sec-meta-grid">
            <MetaItem label="Identity ID">
              <span className="sec-id-copy">
                <span className="id-text">{identity.id}</span>
                <CopyButton value={identity.id} label="identity ID" />
              </span>
            </MetaItem>
            <MetaItem label="Type">
              <IdentityTypeBadge type={identity.type} />
            </MetaItem>
            <MetaItem label="Owner">{identity.owner}</MetaItem>
            <MetaItem label="Role">{identity.role}</MetaItem>
            <MetaItem label="Auth method">{identity.authMethod}</MetaItem>
            <MetaItem label="Attestation">
              <AttestationBadge status={identity.attestation} />
            </MetaItem>
            <MetaItem label="Risk level">
              <RiskBadge level={identity.riskLevel} size="sm" />
            </MetaItem>
            <MetaItem label="Status">
              <IdentityStatusBadge status={identity.status} />
            </MetaItem>
            <MetaItem label="Last authenticated">
              {formatFullDateTime(identity.lastAuthenticated)}
            </MetaItem>
            <MetaItem label="Principal" wide>
              <span className="sec-id-copy">
                <span className="id-text sec-principal-full">{identity.principal}</span>
                <CopyButton value={identity.principal} label="principal" />
              </span>
            </MetaItem>
            <MetaItem label="Expiry">
              {identity.expiresAt ? (
                <>
                  <span>{formatFullDateTime(identity.expiresAt)}</span>
                  <div className="sec-sub">
                    {identity.type === 'agent'
                      ? 'Configured credential window in the DEMO REGISTRY · local gateway credentials are API keys'
                      : 'Configured session window in the DEMO REGISTRY · not a live SSO session'}
                  </div>
                </>
              ) : (
                '—'
              )}
            </MetaItem>
            <MetaItem label="MFA">
              {identity.type === 'human'
                ? identity.mfa
                  ? 'Configured passkey flag in the DEMO REGISTRY (not a live WebAuthn session)'
                  : 'Not recorded in the DEMO REGISTRY'
                : '— · not applicable to workloads'}
            </MetaItem>
            <MetaItem label="Linked agent">
              {agent ? (
                <Link to={`/agents/${encodeURIComponent(agent.id)}`} className="link">
                  {agent.name} <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
              ) : (
                <span className="sec-sub">— · human operator (no agent workload)</span>
              )}
            </MetaItem>
            <MetaItem label="Credential hint" wide>
              <span>{identity.credentialHint}</span>
              <div className="sec-cred-note">
                <LockKeyhole size={11} aria-hidden="true" /> Non-secret descriptor from the
                configured inventory only — no credential, token, key or password material is stored
                or shown for identities. Agent API keys are managed separately and shown once.
              </div>
            </MetaItem>
          </div>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <KeyRound size={14} aria-hidden="true" /> Scopes
            </h3>
            <span className="sec-hint">
              {identity.scopes.length} declared · configured in the DEMO REGISTRY
            </span>
          </div>
          <div className="chip-row sec-chip-row">
            {identity.scopes.map((scope) => (
              <span key={scope} className="chip sec-scope-chip">
                {scope}
              </span>
            ))}
          </div>
          <p className="sec-scope-note">
            {identity.type === 'agent'
              ? 'Scopes shown are declared on the configured DEMO REGISTRY workload identity and evaluated by the local gateway. They are not a production entitlement; real call-level access is also constrained by API key scopes, policy and approvals.'
              : 'Scopes shown are configured console capability flags in the DEMO REGISTRY. No live SSO session, passkey or consent grant exists for this local RC.'}
          </p>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <ShieldCheck size={14} aria-hidden="true" /> Policies applied
            </h3>
            <span className="sec-hint">
              {policyItems.length > 0
                ? `${policyItems.length} linked gateway ${policyItems.length === 1 ? 'policy' : 'policies'}`
                : 'No direct gateway policy links'}
            </span>
          </div>
          {policyItems.length > 0 ? (
            <div className="sec-policy-links">
              {policyItems.map((policy) => (
                <Link
                  key={policy.id}
                  to={`/policies?focus=${encodeURIComponent(policy.id)}`}
                  className="sec-policy-link"
                >
                  <span className="sec-policy-link__name">{policy.name}</span>
                  <span className="sec-policy-link__meta">
                    <PolicyActionBadge action={policy.action} size="sm" />
                    <span className="sec-sub">#{policy.priority}</span>
                    <ArrowUpRight size={11} aria-hidden="true" />
                  </span>
                </Link>
              ))}
            </div>
          ) : (
            <p className="sec-empty-line">
              No gateway policies are directly bound to this identity in the configured inventory.
              Console access is represented by the role binding{identity.type === 'human' ? 's' : ''}{' '}
              below; agent calls are still evaluated against the live policy chain.
            </p>
          )}
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <IdCard size={14} aria-hidden="true" /> Role bindings
            </h3>
            <span className="sec-hint">
              {bindings.length > 0
                ? `${bindings.length} binding${bindings.length === 1 ? '' : 's'} for this identity`
                : 'No bindings recorded'}
            </span>
          </div>
          {bindings.length > 0 ? (
            <div className="sec-identity-bindings">
              {bindings.map((binding) => (
                <article key={binding.id} className="sec-identity-binding">
                  <div className="sec-identity-binding__top">
                    <div className="sec-identity-binding__title">
                      <span className="sec-identity-binding__role">{binding.role}</span>
                      <span className="id-text">{binding.id}</span>
                    </div>
                    <BindingStatusBadge status={binding.status} />
                  </div>
                  <p className="sec-identity-binding__desc">{binding.description}</p>
                  <div className="sec-identity-binding__row">
                    <span className="sec-sub">Scope</span>
                    <span>{binding.scope}</span>
                  </div>
                  <div className="sec-identity-binding__row">
                    <span className="sec-sub">Permissions</span>
                    <span className="chip-row">
                      {binding.permissions.slice(0, 4).map((permission) => (
                        <span key={permission} className="chip sec-scope-chip">
                          {permission}
                        </span>
                      ))}
                      {binding.permissions.length > 4 && (
                        <span className="sec-perm-more">+{binding.permissions.length - 4} more</span>
                      )}
                    </span>
                  </div>
                  <div className="sec-identity-binding__foot">
                    <span className="sec-sub">
                      Granted {formatDateLong(binding.grantedAt)} by {binding.grantedBy} ·{' '}
                      {binding.expiresAt
                        ? `expires ${formatDateLong(binding.expiresAt)}`
                        : 'no expiry'}
                    </span>
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<ArrowUpRight size={11} aria-hidden="true" />}
                      onClick={() => onOpenBinding(binding.id)}
                    >
                      Inspect binding
                    </Button>
                  </div>
                </article>
              ))}
            </div>
          ) : (
            <p className="sec-empty-line">
              No role bindings are recorded for {identity.displayName} in the configured DEMO
              REGISTRY inventory.{' '}
              <Link to="/identity?tab=bindings" className="link" onClick={onClose}>
                View all role bindings
              </Link>
            </p>
          )}
        </section>
      </div>
    </Drawer>
  );
}

/* -------------------------------------------------------------------------- */
/*  Role binding drawer                                                        */
/* -------------------------------------------------------------------------- */

function BindingDetail({
  binding,
  onClose,
  onOpenIdentity,
}: {
  binding: RoleBinding;
  onClose: () => void;
  onOpenIdentity: (id: string) => void;
}) {
  const { policies } = useConsole();
  const identity = identityById.get(binding.identityId);
  const agent = identity?.agentId ? agentById.get(identity.agentId) : undefined;
  const policyItems = (identity?.policyIds ?? [])
    .map((id) => policies.find((policy) => policy.id === id) ?? policyById.get(id))
    .filter((policy): policy is NonNullable<typeof policy> => Boolean(policy));
  const isReview = binding.status === 'review';
  const hasWildcard = binding.permissions.some((permission) => permission.includes('*'));

  return (
    <Drawer
      open
      onClose={onClose}
      size="lg"
      className="sec-drawer sec-binding-drawer"
      eyebrow="Role binding · DEMO REGISTRY access inventory"
      title={binding.role}
      subtitle={
        <span className="sec-drawer-sub">
          <span className="id-text">{binding.id}</span>
          <span className="sec-sep" aria-hidden="true">·</span>
          {identity?.displayName ?? binding.principal}
        </span>
      }
      meta={
        <div className="sec-drawer-meta">
          <BindingStatusBadge status={binding.status} />
          <Badge tone="neutral" size="sm" icon={<LockKeyhole size={10} aria-hidden="true" />}>
            Read-only inventory
          </Badge>
        </div>
      }
      footer={
        <>
          <span className="sec-drawer-footer-note">
            DEMO REGISTRY · configured role binding · read-only
          </span>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          {identity && (
            <Button
              variant="secondary"
              icon={<IdCard size={13} aria-hidden="true" />}
              onClick={() => onOpenIdentity(binding.identityId)}
            >
              Open identity
            </Button>
          )}
          {agent && (
            <Link to={`/agents/${encodeURIComponent(agent.id)}`} className="btn btn--secondary">
              Open agent <ArrowUpRight size={12} aria-hidden="true" />
            </Link>
          )}
        </>
      }
    >
      <div className="sec-tabpanel">
        {isReview ? (
          <div className="notice notice--warning sec-inline-notice">
            <ShieldAlert size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">
                Access review flag — DEMO REGISTRY synthetic inventory signal
              </span>
              This binding is in review and expires{' '}
              {binding.expiresAt ? formatDateLong(binding.expiresAt) : 'soon'}. It is scoped to{' '}
              {binding.scope}. The review flag is read-only configuration data — no access is
              granted, changed or revoked here. Real agent credentials are managed in the Agent API
              Keys tab.
            </div>
          </div>
        ) : (
          <div className="sec-binding-state is-active">
            <LockKeyhole size={13} aria-hidden="true" />
            <span>
              Read-only DEMO REGISTRY inventory. No live authorization decision, token issuance or
              grant change is performed by this console. Agent API keys are managed separately in
              the Agent API Keys tab.
            </span>
          </div>
        )}

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <KeyRound size={14} aria-hidden="true" /> Role purpose
            </h3>
            <span className="sec-hint">Granted by {binding.grantedBy}</span>
          </div>
          <p className="sec-desc">{binding.description}</p>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">Binding details</h3>
            <span className="sec-hint">Read-only · DEMO REGISTRY configured inventory</span>
          </div>
          <div className="meta-grid meta-grid--3 sec-meta-grid">
            <MetaItem label="Role">{binding.role}</MetaItem>
            <MetaItem label="Binding ID">
              <span className="sec-id-copy">
                <span className="id-text">{binding.id}</span>
                <CopyButton value={binding.id} label="binding ID" />
              </span>
            </MetaItem>
            <MetaItem label="Status">
              <BindingStatusBadge status={binding.status} />
            </MetaItem>
            <MetaItem label="Principal">{binding.principal}</MetaItem>
            <MetaItem label="Identity">
              <button
                type="button"
                className="link sec-inline-link"
                onClick={() => onOpenIdentity(binding.identityId)}
              >
                {identity?.displayName ?? binding.identityId}
                <ArrowUpRight size={11} aria-hidden="true" />
              </button>
            </MetaItem>
            <MetaItem label="Scope">{binding.scope}</MetaItem>
            <MetaItem label="Granted by">{binding.grantedBy}</MetaItem>
            <MetaItem label="Granted at">{formatFullDateTime(binding.grantedAt)}</MetaItem>
            <MetaItem label="Expires">
              {binding.expiresAt ? (
                <>
                  <span>{formatFullDateTime(binding.expiresAt)}</span>
                  <div className="sec-sub">{formatRelative(binding.expiresAt)}</div>
                </>
              ) : (
                <>
                  <span>No expiry</span>
                  <div className="sec-sub">Standing grant in the configured DEMO REGISTRY inventory</div>
                </>
              )}
            </MetaItem>
            <MetaItem label="Permissions">{binding.permissions.length} explicit permissions</MetaItem>
            <MetaItem label="Identity attestation">
              {identity ? <AttestationBadge status={identity.attestation} /> : '—'}
            </MetaItem>
            <MetaItem label="Linked agent">
              {agent ? (
                <Link to={`/agents/${encodeURIComponent(agent.id)}`} className="link">
                  {agent.name} <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
              ) : (
                <span className="sec-sub">— · human operator (no agent workload)</span>
              )}
            </MetaItem>
          </div>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <KeyRound size={14} aria-hidden="true" /> Permissions
            </h3>
            <span className="sec-hint">
              {binding.permissions.length} explicit configured permissions ·{' '}
              {hasWildcard ? 'wildcard permission present' : 'no wildcard grants'}
            </span>
          </div>
          <div className="chip-row sec-chip-row">
            {binding.permissions.map((permission) => (
              <span key={permission} className="chip sec-scope-chip">
                {permission}
              </span>
            ))}
          </div>
          <p className="sec-scope-note">
            Permissions are declared in the DEMO REGISTRY configured inventory. They inform local
            policy evaluation; no live authorization decision, token or grant is issued by viewing
            this binding, and this console does not edit role bindings.
          </p>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <ShieldCheck size={14} aria-hidden="true" /> Least-privilege observations
            </h3>
            <span className="sec-hint">Design notes only — read-only review</span>
          </div>
          <ul className="sec-lp-checks">
            <li>
              {hasWildcard ? (
                <ShieldAlert size={13} aria-hidden="true" className="is-warn" />
              ) : (
                <CheckCircle2 size={13} aria-hidden="true" />
              )}
              <span>
                <strong>No wildcard grants.</strong>{' '}
                {hasWildcard
                  ? 'A wildcard permission is present — this binding would need manual review.'
                  : 'Every declared permission is explicit; nothing grants global * access.'}
              </span>
            </li>
            <li>
              <CheckCircle2 size={13} aria-hidden="true" />
              <span>
                <strong>Scope-limited.</strong> Access is scoped to “{binding.scope}”, not a global
                role.
              </span>
            </li>
            <li>
              {binding.expiresAt ? (
                <CheckCircle2 size={13} aria-hidden="true" />
              ) : (
                <ShieldAlert size={13} aria-hidden="true" className="is-warn" />
              )}
              <span>
                <strong>Time-bound.</strong>{' '}
                {binding.expiresAt
                  ? `This grant expires ${formatDateLong(binding.expiresAt)} (${formatRelative(binding.expiresAt)}).`
                  : 'No expiry is set — a standing grant in the configured DEMO REGISTRY inventory; confirm it is still required.'}
              </span>
            </li>
            <li>
              {isReview ? (
                <ShieldAlert size={13} aria-hidden="true" className="is-warn" />
              ) : (
                <CheckCircle2 size={13} aria-hidden="true" />
              )}
              <span>
                <strong>Review flag.</strong>{' '}
                {isReview
                  ? 'Flagged for access review in the DEMO REGISTRY inventory. No access change or revocation is performed by this console.'
                  : 'No review flag is set on this binding.'}
              </span>
            </li>
          </ul>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <ShieldCheck size={14} aria-hidden="true" /> Policies applied to this identity
            </h3>
            <span className="sec-hint">
              {policyItems.length > 0 ? `${policyItems.length} linked` : 'No direct policy links'}
            </span>
          </div>
          {policyItems.length > 0 ? (
            <div className="sec-policy-links">
              {policyItems.map((policy) => (
                <Link
                  key={policy.id}
                  to={`/policies?focus=${encodeURIComponent(policy.id)}`}
                  className="sec-policy-link"
                >
                  <span className="sec-policy-link__name">{policy.name}</span>
                  <span className="sec-policy-link__meta">
                    <PolicyActionBadge action={policy.action} size="sm" />
                    <span className="sec-sub">#{policy.priority}</span>
                    <ArrowUpRight size={11} aria-hidden="true" />
                  </span>
                </Link>
              ))}
            </div>
          ) : (
            <p className="sec-empty-line">
              No gateway policies are directly bound to this identity in the configured DEMO
              REGISTRY inventory.
            </p>
          )}
        </section>
      </div>
    </Drawer>
  );
}

/* -------------------------------------------------------------------------- */
/*  Agent API key drawer                                                       */
/* -------------------------------------------------------------------------- */

function KeyDetail({
  apiKey,
  nowMs,
  statusBusy,
  actionError,
  onClose,
  onOpenKey,
  onRequestRotate,
  onRequestRevoke,
  onToggleStatus,
}: {
  apiKey: ApiKey;
  nowMs: number;
  statusBusy: boolean;
  actionError: string | null;
  onClose: () => void;
  onOpenKey: (id: string) => void;
  onRequestRotate: (key: ApiKey) => void;
  onRequestRevoke: (key: ApiKey) => void;
  onToggleStatus: (key: ApiKey) => void;
}) {
  const displayStatus = effectiveKeyStatus(apiKey, nowMs);
  const isTerminal = apiKey.status === 'revoked' || apiKey.status === 'rotated';
  const isExpired = displayStatus === 'expired';
  const rotatedFromKey = apiKey.rotatedFrom
    ? apiKeys.find((key) => key.id === apiKey.rotatedFrom)
    : undefined;
  const rotatedToKey = apiKey.rotatedTo
    ? apiKeys.find((key) => key.id === apiKey.rotatedTo)
    : undefined;

  return (
    <Drawer
      open
      onClose={onClose}
      size="xl"
      className="sec-drawer sec-key-drawer"
      eyebrow="Agent API key · LIVE LOCAL"
      title={apiKey.name}
      subtitle={
        <span className="sec-drawer-sub">
          <span className="id-text">{apiKey.prefix}…{apiKey.lastFour}</span>
          <span className="sec-sep" aria-hidden="true">·</span>
          <span className="id-text">{apiKey.id}</span>
        </span>
      }
      meta={
        <div className="sec-drawer-meta">
          <KeyStatusBadge status={displayStatus} />
          <Badge tone="accent" size="sm" dot>
            LIVE LOCAL
          </Badge>
          <Badge tone="neutral" size="sm" icon={<LockKeyhole size={10} aria-hidden="true" />}>
            Hash-only storage
          </Badge>
        </div>
      }
      footer={
        <>
          <span className="sec-drawer-footer-note">
            {isTerminal
              ? 'Terminal key · no further actions are possible'
              : 'Actions take effect immediately and are recorded in the audit trail'}
          </span>
          <Button variant="ghost" onClick={onClose}>
            Close
          </Button>
          {!isTerminal && (
            <>
              <Button
                variant="secondary"
                icon={<RotateCw size={13} aria-hidden="true" />}
                onClick={() => onRequestRotate(apiKey)}
              >
                Rotate key
              </Button>
              {apiKey.status === 'active' ? (
                <Button
                  variant="secondary"
                  icon={<PowerOff size={13} aria-hidden="true" />}
                  loading={statusBusy}
                  onClick={() => onToggleStatus(apiKey)}
                >
                  Disable key
                </Button>
              ) : (
                <Button
                  variant="secondary"
                  icon={<Power size={13} aria-hidden="true" />}
                  loading={statusBusy}
                  onClick={() => onToggleStatus(apiKey)}
                >
                  Enable key
                </Button>
              )}
              <Button
                variant="danger"
                icon={<Ban size={13} aria-hidden="true" />}
                onClick={() => onRequestRevoke(apiKey)}
              >
                Revoke key
              </Button>
            </>
          )}
        </>
      }
    >
      <div className="sec-tabpanel sec-key-body">
        <div className="notice notice--info sec-inline-notice">
          <LockKeyhole size={15} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">
              LIVE LOCAL credential metadata — plaintext is never stored or shown again
            </span>
            This is a real credential for the local gateway. The plaintext secret was returned once
            at creation or rotation and cannot be retrieved again: only its prefix, last four
            characters and a keyed hash are persisted. Disable, enable, rotate and revoke take effect
            immediately and are audited.
            {isTerminal ? ' This key is terminal and cannot be used, re-enabled or rotated.' : ''}
          </div>
        </div>

        {actionError && (
          <p className="sec-field-error" role="alert">
            <CircleAlert size={13} aria-hidden="true" /> {actionError}
          </p>
        )}

        {apiKey.status === 'revoked' && (
          <div className="notice notice--danger sec-inline-notice" role="status">
            <Ban size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Key revoked — permanently unusable</span>
              Revoked {apiKey.revokedAt ? formatFullDateTime(apiKey.revokedAt) : 'by an operator'}
              {apiKey.revokedReason ? ` · reason: ${apiKey.revokedReason}` : ''}. Requests using this
              key are rejected at authentication. A revoked key cannot be re-enabled or rotated; a
              new key must be created instead.
            </div>
          </div>
        )}

        {apiKey.status === 'rotated' && (
          <div className="notice notice--info sec-inline-notice" role="status">
            <History size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Key rotated — this secret is spent</span>
              Rotated {apiKey.revokedAt ? formatFullDateTime(apiKey.revokedAt) : 'by an operator'}.
              The old key is unusable and cannot be re-enabled or rotated again.
              {rotatedToKey ? (
                <>
                  {' '}The replacement key is{' '}
                  <button
                    type="button"
                    className="link sec-inline-link"
                    onClick={() => onOpenKey(rotatedToKey.id)}
                  >
                    {rotatedToKey.prefix}…{rotatedToKey.lastFour}
                    <ArrowUpRight size={10} aria-hidden="true" />
                  </button>
                  .
                </>
              ) : (
                ' The replacement key is recorded in rotatedTo.'
              )}
            </div>
          </div>
        )}

        {isExpired && (
          <div className="notice notice--warning sec-inline-notice" role="status">
            <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Expiry passed — key is rejected at authentication</span>
              The expiry window closed{' '}
              {apiKey.expiresAt ? formatFullDateTime(apiKey.expiresAt) : 'earlier'}. The stored status
              is still “{apiKey.status}”, but the live gateway refuses this key. Rotate it with a
              future expiry to restore access, or revoke it.
            </div>
          </div>
        )}

        {apiKey.status === 'disabled' && (
          <div className="notice notice--warning sec-inline-notice" role="status">
            <PowerOff size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Key disabled — requests are rejected</span>
              An operator disabled this key. It can be re-enabled or rotated; disabling does not
              invalidate the stored hash and the key becomes usable again if enabled before expiry.
            </div>
          </div>
        )}

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <KeySquare size={14} aria-hidden="true" /> Key identity
            </h3>
            <span className="sec-hint">LIVE LOCAL · real credential metadata</span>
          </div>
          <div className="meta-grid meta-grid--3 sec-meta-grid">
            <MetaItem label="Key ID">
              <span className="sec-id-copy">
                <span className="id-text">{apiKey.id}</span>
                <CopyButton value={apiKey.id} label="key ID" />
              </span>
            </MetaItem>
            <MetaItem label="Key name">{apiKey.name}</MetaItem>
            <MetaItem label="Status">
              <KeyStatusBadge status={displayStatus} />
              {isExpired && (
                <div className="sec-sub">
                  stored status: {apiKey.status} · effective: expired
                </div>
              )}
            </MetaItem>
            <MetaItem label="Prefix">
              <span className="sec-id-copy">
                <span className="id-text">{apiKey.prefix}</span>
                <CopyButton value={apiKey.prefix} label="key prefix" />
              </span>
            </MetaItem>
            <MetaItem label="Last four">
              <span className="id-text">…{apiKey.lastFour}</span>
            </MetaItem>
            <MetaItem label="Display hint">
              <span className="id-text">
                {apiKey.prefix}…{apiKey.lastFour}
              </span>
            </MetaItem>
            <MetaItem label="Agent">
              <Link to={`/agents/${encodeURIComponent(apiKey.agentId)}`} className="link">
                {apiKey.agentName} <ArrowUpRight size={11} aria-hidden="true" />
              </Link>
              <div className="sec-sub sec-apr-idline">
                <span className="id-text">{apiKey.agentId}</span>
              </div>
            </MetaItem>
            <MetaItem label="Identity">
              <span>{apiKey.identityName}</span>
              <div className="sec-sub sec-apr-idline">
                <span className="id-text">{apiKey.identityId}</span>
              </div>
            </MetaItem>
            <MetaItem label="Scopes">
              {apiKey.scopes.length} granted ·{' '}
              {apiKey.scopes.map((scope) => (
                <span key={scope} className="mono">
                  {scope}{' '}
                </span>
              ))}
            </MetaItem>
            <MetaItem label="Created at">{formatFullDateTime(apiKey.createdAt)}</MetaItem>
            <MetaItem label="Created by">{apiKey.createdBy}</MetaItem>
            <MetaItem label="Last used at">
              {apiKey.lastUsedAt ? (
                <>
                  <span>{formatFullDateTime(apiKey.lastUsedAt)}</span>
                  <div className="sec-sub">{formatRelative(apiKey.lastUsedAt)}</div>
                </>
              ) : (
                <>
                  <span>Never used</span>
                  <div className="sec-sub">No authenticated request has used this key yet.</div>
                </>
              )}
            </MetaItem>
            <MetaItem label="Expires at">
              {apiKey.expiresAt ? (
                <>
                  <span>{formatFullDateTime(apiKey.expiresAt)}</span>
                  <div className="sec-sub">
                    {isExpired ? 'Expired — rejected at authentication' : formatRelative(apiKey.expiresAt)}
                  </div>
                </>
              ) : (
                <>
                  <span>No expiry</span>
                  <div className="sec-sub">Usable until disabled, revoked or rotated.</div>
                </>
              )}
            </MetaItem>
          </div>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <KeyRound size={14} aria-hidden="true" /> Scopes granted
            </h3>
            <span className="sec-hint">
              {apiKey.scopes.length} scope{apiKey.scopes.length === 1 ? '' : 's'} · enforced by the
              local gateway
            </span>
          </div>
          <div className="chip-row sec-chip-row">
            {apiKey.scopes.map((scope) => (
              <span key={scope} className="chip sec-scope-chip">
                {scope}
              </span>
            ))}
          </div>
          <ul className="key-scope-notes">
            {apiKey.scopes.map((scope) => (
              <li key={scope}>
                <code>{scope}</code>
                <span>{SCOPE_DESCRIPTIONS[scope] ?? 'Scope enforced by the local gateway.'}</span>
              </li>
            ))}
          </ul>
          <p className="sec-scope-note">
            Scopes limit what this key can call. Policy evaluation, tool approval binding and audit
            logging still apply to every request regardless of scope — a scope never bypasses a
            policy decision.
          </p>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <History size={14} aria-hidden="true" /> Lifecycle &amp; lineage
            </h3>
            <span className="sec-hint">Rotation, expiry and revocation evidence</span>
          </div>
          <div className="meta-grid meta-grid--3 sec-meta-grid">
            <MetaItem label="Rotated from">
              {apiKey.rotatedFrom ? (
                rotatedFromKey ? (
                  <button
                    type="button"
                    className="link sec-inline-link"
                    onClick={() => onOpenKey(rotatedFromKey.id)}
                  >
                    {apiKey.rotatedFrom} <ArrowUpRight size={11} aria-hidden="true" />
                  </button>
                ) : (
                  <span className="id-text">{apiKey.rotatedFrom}</span>
                )
              ) : (
                '— · not rotated from another key'
              )}
            </MetaItem>
            <MetaItem label="Rotated to">
              {apiKey.rotatedTo ? (
                rotatedToKey ? (
                  <button
                    type="button"
                    className="link sec-inline-link"
                    onClick={() => onOpenKey(rotatedToKey.id)}
                  >
                    {apiKey.rotatedTo} <ArrowUpRight size={11} aria-hidden="true" />
                  </button>
                ) : (
                  <span className="id-text">{apiKey.rotatedTo}</span>
                )
              ) : (
                '— · no replacement issued'
              )}
            </MetaItem>
            <MetaItem label="Revoked at">
              {apiKey.revokedAt ? formatFullDateTime(apiKey.revokedAt) : '— · not revoked'}
            </MetaItem>
            <MetaItem label="Revoked reason">
              {apiKey.revokedReason ?? '— · none recorded'}
            </MetaItem>
            <MetaItem label="Rotation effect">
              {apiKey.status === 'rotated'
                ? 'The old secret is spent; any runtime still using it is rejected.'
                : 'Rotating immediately replaces this secret; the old secret becomes unusable.'}
            </MetaItem>
            <MetaItem label="Replay / storage posture">
              Plaintext is shown once and never persisted. Only prefix, last four characters and a
              keyed hash are stored; a lost secret cannot be recovered — rotate instead.
            </MetaItem>
          </div>
        </section>
      </div>
    </Drawer>
  );
}

/* -------------------------------------------------------------------------- */
/*  Plaintext-once secret modal                                                */
/* -------------------------------------------------------------------------- */

function SecretModal({
  secret,
  onClose,
}: {
  secret: { result: CreatedKeyResult; action: 'created' | 'rotated' };
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  const { result, action } = secret;
  const { key, plaintext } = result;

  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current);
    },
    [],
  );

  async function copySecret() {
    try {
      await navigator.clipboard.writeText(plaintext);
      setCopied(true);
      if (timer.current) window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 2200);
    } catch {
      setCopied(false);
    }
  }

  return (
    <Modal
      open
      onClose={onClose}
      size="md"
      tone="warning"
      eyebrow="LIVE LOCAL · secret shown once"
      title="Copy your new API key"
      description="This is the only time the plaintext secret is returned. The gateway stores only a keyed hash — once this dialog closes the secret cannot be shown again."
      footer={
        <Button
          variant="primary"
          icon={<CheckCircle2 size={14} aria-hidden="true" />}
          onClick={onClose}
          data-autofocus
        >
          Done — I have copied it
        </Button>
      }
    >
      <div className="key-secret">
        <div className="notice notice--warning key-secret__warning" role="note">
          <ShieldAlert size={16} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">Shown once — not stored</span>
            Copy this secret now and keep it in a secure secret manager. It will not be shown again
            in this console, is never written to browser storage or logs, and cannot be recovered
            from the gateway. If you lose it, rotate the key to issue a new secret.
          </div>
        </div>

        <dl className="key-secret__meta">
          <div>
            <dt>Key name</dt>
            <dd>{key.name}</dd>
          </div>
          <div>
            <dt>Key hint</dt>
            <dd className="id-text">
              {key.prefix}…{key.lastFour}
            </dd>
          </div>
          <div>
            <dt>Agent</dt>
            <dd>{key.agentName}</dd>
          </div>
          <div>
            <dt>Identity</dt>
            <dd>{key.identityName}</dd>
          </div>
          <div>
            <dt>Scopes</dt>
            <dd className="key-secret__scopes">
              {key.scopes.map((scope) => (
                <code key={scope}>{scope}</code>
              ))}
            </dd>
          </div>
          <div>
            <dt>Expiry</dt>
            <dd>{key.expiresAt ? formatFullDateTime(key.expiresAt) : 'No expiry'}</dd>
          </div>
          {action === 'rotated' && result.rotatedFrom && (
            <div>
              <dt>Rotated from</dt>
              <dd className="id-text">{result.rotatedFrom}</dd>
            </div>
          )}
        </dl>

        <div className="key-secret__value">
          <span className="meta-label">PLAINTEXT SECRET — COPY NOW</span>
          <div className="key-secret__row">
            <code className="key-secret__plaintext" data-testid="api-key-plaintext" aria-label="New API key plaintext secret">
              {plaintext}
            </code>
            <Button
              variant={copied ? 'success' : 'primary'}
              icon={copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
              onClick={() => void copySecret()}
              aria-label={copied ? 'Secret copied to clipboard' : 'Copy API secret to clipboard'}
            >
              {copied ? 'Copied' : 'Copy secret'}
            </Button>
          </div>
          <p className="field-hint">
            Treat this value like a password. It authenticates as the selected agent with the scopes
            shown above.
          </p>
        </div>

        {result.notice && (
          <p className="key-secret__notice">
            <Info size={12} aria-hidden="true" /> {result.notice}
          </p>
        )}
        {action === 'rotated' && result.rotatedFrom && (
          <p className="key-secret__notice">
            <Info size={12} aria-hidden="true" /> The previous key{' '}
            <span className="id-text">{result.rotatedFrom}</span> is now unusable. Any runtime still
            using it must be updated with this new secret.
          </p>
        )}
      </div>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  Page                                                                       */
/* -------------------------------------------------------------------------- */

export default function IdentityAccess() {
  const [searchParams, setSearchParams] = useSearchParams();
  const { createApiKey, rotateApiKey, setApiKeyStatus, toasts } = useConsole();
  const { refresh, error: dataError } = useData();
  const nowMs = useNow();
  useAutoRefresh(refresh, POLL_MS);

  /* identity & binding filters */
  const [identityQuery, setIdentityQuery] = useState('');
  const [identityType, setIdentityType] = useState('all');
  const [identityStatus, setIdentityStatus] = useState('all');
  const [identityRisk, setIdentityRisk] = useState('all');
  const [bindingQuery, setBindingQuery] = useState('');
  const [bindingStatus, setBindingStatus] = useState('all');

  /* key filters */
  const [keyQuery, setKeyQuery] = useState('');
  const [keyStatus, setKeyStatus] = useState('all');
  const [keyAgent, setKeyAgent] = useState('all');

  /* create key modal */
  const [createOpen, setCreateOpen] = useState(false);
  const [createAgentId, setCreateAgentId] = useState('');
  const [createName, setCreateName] = useState('');
  const [createScopes, setCreateScopes] = useState<string[]>([...API_SCOPES]);
  const [createExpiry, setCreateExpiry] = useState('');
  const [createError, setCreateError] = useState<FormError | null>(null);
  const [createSubmitting, setCreateSubmitting] = useState(false);

  /* plaintext-once secret (kept only in local React state, cleared on close) */
  const [secret, setSecret] = useState<{
    result: CreatedKeyResult;
    action: 'created' | 'rotated';
  } | null>(null);

  /* rotate modal */
  const [rotateTarget, setRotateTarget] = useState<ApiKey | null>(null);
  const [rotateExpiry, setRotateExpiry] = useState('');
  const [rotateError, setRotateError] = useState<FormError | null>(null);
  const [rotateSubmitting, setRotateSubmitting] = useState(false);

  /* revoke modal */
  const [revokeTarget, setRevokeTarget] = useState<ApiKey | null>(null);
  const [revokeReason, setRevokeReason] = useState('');
  const [revokeError, setRevokeError] = useState<FormError | null>(null);
  const [revokeSubmitting, setRevokeSubmitting] = useState(false);

  /* inline disable / enable */
  const [statusBusyId, setStatusBusyId] = useState<string | null>(null);
  const [keyActionError, setKeyActionError] = useState<FormError | null>(null);
  const [manualRefreshing, setManualRefreshing] = useState(false);

  /* ---------------- URL focus & tab state ---------------- */

  const focusId = searchParams.get('focus');
  const rawTab = searchParams.get('tab');
  const tabFromParam: IdentityTab =
    rawTab === 'bindings' || rawTab === 'roles' || rawTab === 'role-bindings'
      ? 'bindings'
      : rawTab === 'keys' || rawTab === 'api-keys' || rawTab === 'apikeys'
        ? 'keys'
        : 'identities';
  const activeKey = focusId ? (apiKeys.find((key) => key.id === focusId) ?? null) : null;
  const activeIdentity =
    focusId && !activeKey ? (identities.find((identity) => identity.id === focusId) ?? null) : null;
  const activeBinding =
    focusId && !activeKey && !activeIdentity
      ? (roleBindings.find((binding) => binding.id === focusId) ?? null)
      : null;
  const tab: IdentityTab = activeKey
    ? 'keys'
    : activeBinding
      ? 'bindings'
      : activeIdentity
        ? 'identities'
        : tabFromParam;
  const invalidFocusId = focusId && !activeKey && !activeIdentity && !activeBinding ? focusId : null;

  function applyParams(mutate: (next: URLSearchParams) => void) {
    const next = new URLSearchParams(searchParams);
    mutate(next);
    setSearchParams(next, { replace: true });
  }

  function openIdentity(id: string) {
    applyParams((next) => {
      next.set('focus', id);
      next.set('tab', 'identities');
    });
  }

  function openBinding(id: string) {
    applyParams((next) => {
      next.set('focus', id);
      next.set('tab', 'bindings');
    });
  }

  function openKey(id: string) {
    setKeyActionError(null);
    applyParams((next) => {
      next.set('focus', id);
      next.set('tab', 'keys');
    });
  }

  function changeTab(nextTab: IdentityTab) {
    applyParams((next) => {
      next.delete('focus');
      if (nextTab === 'bindings') next.set('tab', 'bindings');
      else if (nextTab === 'keys') next.set('tab', 'keys');
      else next.delete('tab');
    });
  }

  function closeFocus() {
    applyParams((next) => {
      next.delete('focus');
      if (activeKey) next.set('tab', 'keys');
      else if (activeBinding) next.set('tab', 'bindings');
    });
  }

  function clearFocus() {
    applyParams((next) => next.delete('focus'));
  }

  function clearIdentityFilters() {
    setIdentityQuery('');
    setIdentityType('all');
    setIdentityStatus('all');
    setIdentityRisk('all');
  }

  function clearBindingFilters() {
    setBindingQuery('');
    setBindingStatus('all');
  }

  function clearKeyFilters() {
    setKeyQuery('');
    setKeyStatus('all');
    setKeyAgent('all');
  }

  /* ---------------- error messages from shared toasts ---------------- */

  const keyDanger = useMemo(
    () =>
      [...toasts]
        .reverse()
        .find(
          (toast) =>
            toast.tone === 'danger' &&
            (toast.title === 'Key creation failed' ||
              toast.title === 'Key rotation failed' ||
              toast.title === 'Key update failed'),
        ),
    [toasts],
  );

  function errorText(error: FormError | null): string | null {
    if (!error) return null;
    if (error.title && keyDanger?.title === error.title) return keyDanger.message;
    return error.message;
  }

  /* ---------------- create / rotate / revoke / toggle handlers ---------------- */

  function resetCreateForm() {
    setCreateAgentId('');
    setCreateName('');
    setCreateScopes([...API_SCOPES]);
    setCreateExpiry('');
    setCreateError(null);
  }

  function openCreate() {
    setCreateError(null);
    setCreateOpen(true);
  }

  function closeCreate() {
    if (createSubmitting) return;
    setCreateOpen(false);
    resetCreateForm();
  }

  function toggleCreateScope(scope: string) {
    setCreateError(null);
    setCreateScopes((current) =>
      current.includes(scope) ? current.filter((item) => item !== scope) : [...current, scope],
    );
  }

  async function submitCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (createSubmitting) return;

    const name = createName.trim();
    const agent = agents.find((item) => item.id === createAgentId);
    if (!agent) {
      setCreateError({ message: 'Select an agent for this key.' });
      return;
    }
    // The backend can mark an agent suspended even though the UI AgentStatus union does not model it.
    const agentStatus: string = agent.status;
    if (agentStatus === 'suspended') {
      setCreateError({ message: 'This agent is suspended. API keys cannot be created for a suspended agent.' });
      return;
    }
    if (name.length < MIN_KEY_NAME || name.length > MAX_KEY_NAME) {
      setCreateError({ message: `Key name must be ${MIN_KEY_NAME}–${MAX_KEY_NAME} characters.` });
      return;
    }
    if (createScopes.length === 0) {
      setCreateError({ message: 'Select at least one scope for this key.' });
      return;
    }
    const parsedExpiry = parseFutureExpiry(createExpiry);
    if (parsedExpiry.error) {
      setCreateError({ message: parsedExpiry.error });
      return;
    }

    setCreateError(null);
    setCreateSubmitting(true);
    try {
      const result = await createApiKey(agent.id, {
        name,
        scopes: createScopes,
        expiresAt: parsedExpiry.iso,
      });
      if (result) {
        setCreateOpen(false);
        resetCreateForm();
        setSecret({ result, action: 'created' });
      } else {
        setCreateError({
          message:
            'The gateway rejected key creation. Review the error notification for the exact server message, then retry.',
          title: 'Key creation failed',
        });
      }
    } finally {
      setCreateSubmitting(false);
    }
  }

  function openRotate(key: ApiKey) {
    setRotateError(null);
    setRotateTarget(key);
    setRotateExpiry(
      key.expiresAt && new Date(key.expiresAt).getTime() > nowMs ? toDateTimeLocal(key.expiresAt) : '',
    );
  }

  function closeRotate() {
    if (rotateSubmitting) return;
    setRotateTarget(null);
    setRotateExpiry('');
    setRotateError(null);
  }

  async function submitRotate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!rotateTarget || rotateSubmitting) return;

    const target = rotateTarget;
    const parsedExpiry = parseFutureExpiry(rotateExpiry);
    if (parsedExpiry.error) {
      setRotateError({ message: parsedExpiry.error });
      return;
    }
    if (!parsedExpiry.iso && effectiveKeyStatus(target, nowMs) === 'expired') {
      setRotateError({
        message:
          'This key has already expired. Set a future expiry so the replacement key is usable — inheriting the expired window would leave it immediately rejected.',
      });
      return;
    }

    setRotateError(null);
    setRotateSubmitting(true);
    try {
      const result = await rotateApiKey(
        target.id,
        parsedExpiry.iso ? { expiresAt: parsedExpiry.iso } : {},
      );
      if (result) {
        setRotateTarget(null);
        setRotateExpiry('');
        setSecret({ result, action: 'rotated' });
      } else {
        setRotateError({
          message:
            'The gateway rejected key rotation. Review the error notification for the exact server message, then retry.',
          title: 'Key rotation failed',
        });
      }
    } finally {
      setRotateSubmitting(false);
    }
  }

  function openRevoke(key: ApiKey) {
    setRevokeError(null);
    setRevokeReason('');
    setRevokeTarget(key);
  }

  function closeRevoke() {
    if (revokeSubmitting) return;
    setRevokeTarget(null);
    setRevokeReason('');
    setRevokeError(null);
  }

  async function submitRevoke(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!revokeTarget || revokeSubmitting) return;

    const reason = revokeReason.trim();
    if (reason.length < MIN_REVOKE_REASON) {
      setRevokeError({
        message: `Enter a revocation reason of at least ${MIN_REVOKE_REASON} characters.`,
      });
      return;
    }

    setRevokeError(null);
    setRevokeSubmitting(true);
    try {
      const updated = await setApiKeyStatus(revokeTarget.id, 'revoke', reason);
      if (updated) {
        setRevokeTarget(null);
        setRevokeReason('');
        setRevokeError(null);
      } else {
        setRevokeError({
          message:
            'The gateway rejected the revocation. Review the error notification for the exact server message.',
          title: 'Key update failed',
        });
      }
    } finally {
      setRevokeSubmitting(false);
    }
  }

  async function toggleKeyStatus(key: ApiKey) {
    if (statusBusyId || (key.status !== 'active' && key.status !== 'disabled')) return;
    const action = key.status === 'active' ? 'disable' : 'enable';
    setKeyActionError(null);
    setStatusBusyId(key.id);
    try {
      const updated = await setApiKeyStatus(key.id, action);
      if (!updated) {
        setKeyActionError({
          message: `The gateway rejected the ${action} request. Review the error notification for the exact server message.`,
          title: 'Key update failed',
        });
      }
    } finally {
      setStatusBusyId(null);
    }
  }

  async function handleRefresh() {
    if (manualRefreshing) return;
    setManualRefreshing(true);
    try {
      await refresh();
    } finally {
      setManualRefreshing(false);
    }
  }

  /* Clear plaintext from React state the moment the secret dialog closes, then focus the new key. */
  function closeSecret() {
    const createdId = secret?.result.key.id ?? null;
    setSecret(null);
    if (createdId) openKey(createdId);
  }

  /*
   * The secret / rotate / revoke / create modals can sit above a key drawer or the page. Close only
   * the topmost overlay on Escape so the drawer beneath is not dismissed at the same time.
   */
  const anyKeyModalOpen = createOpen || secret !== null || rotateTarget !== null || revokeTarget !== null;
  useOverlayEscape(anyKeyModalOpen, () => {
    if (secret) {
      closeSecret();
      return;
    }
    if (rotateTarget) {
      closeRotate();
      return;
    }
    if (revokeTarget) {
      closeRevoke();
      return;
    }
    if (createOpen) closeCreate();
  });

  /* ---------------- derived data ---------------- */

  // Derived on every render: the imported arrays are ES module live bindings replaced by the
  // DataProvider on each refresh, so no memoisation is used here.
  const identityNeedle = identityQuery.trim().toLowerCase();
  const filteredIdentities = identities.filter((identity) => {
    if (identityNeedle && !identitySearchText(identity).includes(identityNeedle)) return false;
    if (identityType !== 'all' && identity.type !== identityType) return false;
    if (identityStatus !== 'all' && identity.status !== identityStatus) return false;
    if (identityRisk !== 'all' && identity.riskLevel !== identityRisk) return false;
    return true;
  });

  const bindingNeedle = bindingQuery.trim().toLowerCase();
  const filteredBindings = roleBindings.filter((binding) => {
    if (bindingNeedle && !bindingSearchText(binding).includes(bindingNeedle)) return false;
    if (bindingStatus !== 'all' && binding.status !== bindingStatus) return false;
    return true;
  });

  const keyNeedle = keyQuery.trim().toLowerCase();
  const filteredKeys = apiKeys
    .filter((key) => {
      if (keyNeedle && !keySearchText(key).includes(keyNeedle)) return false;
      if (keyStatus !== 'all' && effectiveKeyStatus(key, nowMs) !== keyStatus) return false;
      if (keyAgent !== 'all' && key.agentId !== keyAgent) return false;
      return true;
    })
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

  const hasIdentityFilters =
    identityQuery.trim().length > 0 ||
    identityType !== 'all' ||
    identityStatus !== 'all' ||
    identityRisk !== 'all';
  const hasBindingFilters = bindingQuery.trim().length > 0 || bindingStatus !== 'all';
  const hasKeyFilters = keyQuery.trim().length > 0 || keyStatus !== 'all' || keyAgent !== 'all';

  const agentIdentityCount = identities.filter((identity) => identity.type === 'agent').length;
  const humanIdentityCount = identities.filter((identity) => identity.type === 'human').length;
  const verifiedCount = identities.filter((identity) => identity.attestation === 'verified').length;
  const pendingAttestations = identities.filter((identity) => identity.attestation === 'pending').length;
  const failedAttestations = identities.filter((identity) => identity.attestation === 'failed').length;
  const reviewOrSuspended = identities.filter(
    (identity) => identity.status === 'review' || identity.status === 'suspended',
  ).length;
  const activeBindings = roleBindings.filter((binding) => binding.status === 'active').length;
  const reviewBindings = roleBindings.filter((binding) => binding.status === 'review').length;
  const standingBindings = roleBindings.filter((binding) => !binding.expiresAt).length;
  const wildcardBindings = roleBindings.filter((binding) =>
    binding.permissions.some((permission) => permission.includes('*')),
  ).length;
  const mfaHumans = identities.filter((identity) => identity.type === 'human' && identity.mfa).length;

  const usableKeys = apiKeys.filter((key) => effectiveKeyStatus(key, nowMs) === 'active').length;
  const expiredKeys = apiKeys.filter((key) => effectiveKeyStatus(key, nowMs) === 'expired').length;
  const disabledKeys = apiKeys.filter((key) => key.status === 'disabled').length;
  const terminalKeys = apiKeys.filter(
    (key) => key.status === 'revoked' || key.status === 'rotated',
  ).length;

  const reviewIdentity =
    identities.find((identity) => identity.status === 'review' || identity.status === 'suspended') ??
    null;
  const reviewBinding = reviewIdentity
    ? (roleBindings.find(
        (binding) => binding.identityId === reviewIdentity.id && binding.status === 'review',
      ) ??
      roleBindings.find((binding) => binding.identityId === reviewIdentity.id) ??
      null)
    : null;
  const reviewAgent =
    reviewIdentity?.agentId ? agentById.get(reviewIdentity.agentId) : undefined;

  const keyAgentOptions = [
    { value: 'all', label: 'All agents' },
    ...agents.map((agent) => ({ value: agent.id, label: agent.name })),
  ];

  const stats: SecurityStatItem[] = [
    {
      key: 'agents',
      label: 'Agent identities',
      value: agentIdentityCount,
      hint: 'Configured workloads behind live local policy evaluation',
      icon: <Bot size={15} aria-hidden="true" />,
      tone: 'info',
    },
    {
      key: 'humans',
      label: 'Human operators',
      value: humanIdentityCount,
      hint: 'Configured operators in the synthetic DEMO REGISTRY',
      icon: <UserRound size={15} aria-hidden="true" />,
      tone: 'violet',
    },
    {
      key: 'attestation',
      label: 'Attestation verified',
      value: verifiedCount,
      hint: `of ${identities.length} identities · ${pendingAttestations} pending · ${failedAttestations} failed`,
      icon: <ShieldCheck size={15} aria-hidden="true" />,
      tone: 'success',
    },
    {
      key: 'keys',
      label: 'Agent API keys',
      value: (
        <>
          {usableKeys}
          <span className="sec-stat__denom">/{apiKeys.length}</span>
        </>
      ),
      hint: `${usableKeys} usable · ${expiredKeys} expired · ${disabledKeys} disabled · ${terminalKeys} revoked/rotated`,
      icon: <KeySquare size={15} aria-hidden="true" />,
      tone: usableKeys > 0 ? 'accent' : 'default',
    },
    {
      key: 'bindings',
      label: 'Role bindings',
      value: roleBindings.length,
      hint: `${activeBindings} active · ${reviewBindings} in review · ${reviewOrSuspended} identit${reviewOrSuspended === 1 ? 'y' : 'ies'} flagged`,
      icon: <KeyRound size={15} aria-hidden="true" />,
      tone: reviewBindings > 0 ? 'warning' : 'default',
    },
    {
      key: 'mfa',
      label: 'Human MFA coverage',
      value: (
        <>
          {mfaHumans}
          <span className="sec-stat__denom">/{humanIdentityCount}</span>
        </>
      ),
      hint: 'Configured passkey flag in the DEMO REGISTRY — not a live WebAuthn session',
      icon: <Fingerprint size={15} aria-hidden="true" />,
      tone: mfaHumans === humanIdentityCount ? 'success' : 'warning',
    },
  ];

  const tabItems: TabItem[] = [
    { id: 'identities', label: 'Identities', count: identities.length, icon: <IdCard size={13} aria-hidden="true" /> },
    { id: 'bindings', label: 'Role Bindings', count: roleBindings.length, icon: <KeyRound size={13} aria-hidden="true" /> },
    { id: 'keys', label: 'Agent API Keys', count: apiKeys.length, icon: <KeySquare size={13} aria-hidden="true" /> },
  ];

  /* ---------------- table columns ---------------- */

  const identityColumns: Column<Identity>[] = [
    {
      key: 'name',
      header: 'Identity / principal',
      width: '284px',
      sortable: true,
      sortValue: (identity) => identity.displayName,
      render: (identity) => (
        <div className="sec-identity-cell">
          <span
            className={cx('sec-identity-avatar', identity.type === 'human' && 'is-human')}
            aria-hidden="true"
          >
            {identity.type === 'agent' ? <Bot size={14} /> : <UserRound size={14} />}
          </span>
          <span className="sec-identity-copy">
            <span className="sec-identity-name">{identity.displayName}</span>
            <span className="sec-identity-sub" title={identity.principal}>
              <span className="id-text">{identity.id}</span>
              <span className="sec-sep" aria-hidden="true">·</span>
              <span className="sec-identity-principal">{identity.principal}</span>
            </span>
          </span>
        </div>
      ),
    },
    {
      key: 'type',
      header: 'Type',
      width: '80px',
      sortable: true,
      sortValue: (identity) => identity.type,
      render: (identity) => <IdentityTypeBadge type={identity.type} />,
    },
    {
      key: 'agent',
      header: 'Agent',
      width: '134px',
      sortable: true,
      sortValue: (identity) =>
        identity.agentId ? (agentById.get(identity.agentId)?.name ?? '') : '',
      render: (identity) => {
        const agent = identity.agentId ? agentById.get(identity.agentId) : undefined;
        return agent ? (
          <Link
            to={`/agents/${encodeURIComponent(agent.id)}`}
            className="sec-agent-link"
            onClick={(event) => event.stopPropagation()}
          >
            {agent.name}
            <ArrowUpRight size={10} aria-hidden="true" />
          </Link>
        ) : (
          <span className="sec-muted">—</span>
        );
      },
    },
    {
      key: 'role',
      header: 'Owner / role',
      width: '144px',
      sortable: true,
      sortValue: (identity) => identity.role,
      render: (identity) => (
        <div className="sec-role-cell">
          <span className="sec-role-cell__role">{identity.role}</span>
          <span className="sec-sub">{identity.owner}</span>
        </div>
      ),
    },
    {
      key: 'auth',
      header: 'Auth & attestation',
      width: '160px',
      sortable: true,
      sortValue: (identity) => identity.attestation,
      render: (identity) => (
        <div className="sec-auth-cell">
          <span>{identity.authMethod}</span>
          <AttestationBadge status={identity.attestation} />
        </div>
      ),
    },
    {
      key: 'risk',
      header: 'Risk',
      width: '108px',
      sortable: true,
      sortValue: (identity) => severityRank(identity.riskLevel),
      render: (identity) => <RiskBadge level={identity.riskLevel} size="sm" />,
    },
    {
      key: 'lastAuth',
      header: 'Last auth',
      width: '92px',
      sortable: true,
      sortValue: (identity) => new Date(identity.lastAuthenticated).getTime(),
      render: (identity) => (
        <div className="sec-lastauth">
          <span>{formatTime(identity.lastAuthenticated)}</span>
          <span className="sec-sub">{formatRelative(identity.lastAuthenticated)}</span>
        </div>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      width: '96px',
      sortable: true,
      sortValue: (identity) => identity.status,
      render: (identity) => <IdentityStatusBadge status={identity.status} />,
    },
  ];

  const bindingColumns: Column<RoleBinding>[] = [
    {
      key: 'role',
      header: 'Role / binding',
      sortable: true,
      sortValue: (binding) => binding.role,
      render: (binding) => (
        <div className="sec-role-cell">
          <span className="sec-role-cell__role">{binding.role}</span>
          <span className="id-text sec-role-cell__id">{binding.id}</span>
        </div>
      ),
    },
    {
      key: 'principal',
      header: 'Principal / identity',
      sortable: true,
      sortValue: (binding) => identityById.get(binding.identityId)?.displayName ?? binding.principal,
      render: (binding) => {
        const identity = identityById.get(binding.identityId);
        return (
          <div className="sec-role-cell">
            <span className="sec-role-cell__role">{identity?.displayName ?? binding.principal}</span>
            <span className="sec-sub">
              <span className="id-text">{binding.identityId}</span>
              {identity ? ` · ${identity.type === 'agent' ? 'agent' : 'human'}` : ''}
            </span>
          </div>
        );
      },
    },
    {
      key: 'scope',
      header: 'Scope',
      sortable: true,
      sortValue: (binding) => binding.scope,
      render: (binding) => <span className="sec-scope-cell">{binding.scope}</span>,
    },
    {
      key: 'permissions',
      header: 'Permissions',
      sortable: true,
      sortValue: (binding) => binding.permissions.length,
      render: (binding) => (
        <div className="sec-perm-cell">
          <span className="sec-perm-cell__count">
            <strong className="tabular">{binding.permissions.length}</strong> permissions
          </span>
          <span className="sec-perm-chips">
            {binding.permissions.slice(0, 2).map((permission) => (
              <code key={permission} className="sec-perm-chip">
                {permission}
              </code>
            ))}
            {binding.permissions.length > 2 && (
              <span className="sec-perm-more">+{binding.permissions.length - 2}</span>
            )}
          </span>
        </div>
      ),
    },
    {
      key: 'granted',
      header: 'Granted',
      sortable: true,
      sortValue: (binding) => new Date(binding.grantedAt).getTime(),
      render: (binding) => (
        <div className="sec-role-cell">
          <span className="sec-role-cell__role sec-role-cell__small">{binding.grantedBy}</span>
          <span className="sec-sub">{formatDateLong(binding.grantedAt)}</span>
        </div>
      ),
    },
    {
      key: 'expires',
      header: 'Expires',
      sortable: true,
      sortValue: (binding) =>
        binding.expiresAt ? new Date(binding.expiresAt).getTime() : Number.MAX_SAFE_INTEGER,
      render: (binding) =>
        binding.expiresAt ? (
          <div className="sec-role-cell">
            <span className="sec-role-cell__role sec-role-cell__small">
              {formatDateLong(binding.expiresAt)}
            </span>
            <span className="sec-sub">{formatRelative(binding.expiresAt)}</span>
          </div>
        ) : (
          <div className="sec-role-cell">
            <span className="sec-role-cell__role sec-role-cell__small">No expiry</span>
            <span className="sec-sub">standing grant</span>
          </div>
        ),
    },
    {
      key: 'status',
      header: 'Status',
      width: '90px',
      sortable: true,
      sortValue: (binding) => binding.status,
      render: (binding) => <BindingStatusBadge status={binding.status} />,
    },
  ];

  const keyColumns: Column<ApiKey>[] = [
    {
      key: 'key',
      header: 'Key',
      width: '228px',
      sortable: true,
      sortValue: (key) => key.name,
      render: (key) => {
        const displayStatus = effectiveKeyStatus(key, nowMs);
        return (
          <div className="key-cell">
            <span className="key-cell__top">
              <span className="key-cell__name">{key.name}</span>
              <KeyStatusBadge status={displayStatus} />
            </span>
            <span className="key-cell__hint">
              <span className="id-text">
                {key.prefix}…{key.lastFour}
              </span>
              <span className="sec-sep" aria-hidden="true">·</span>
              <span className="id-text">{key.id}</span>
            </span>
          </div>
        );
      },
    },
    {
      key: 'agent',
      header: 'Agent / identity',
      sortable: true,
      sortValue: (key) => key.agentName,
      render: (key) => (
        <div className="sec-role-cell">
          <span className="sec-role-cell__role">{key.agentName}</span>
          <span className="sec-sub">
            {key.identityName}
            <span className="sec-sep" aria-hidden="true">·</span>
            <span className="id-text">{key.identityId}</span>
          </span>
        </div>
      ),
    },
    {
      key: 'scopes',
      header: 'Scopes',
      sortable: true,
      sortValue: (key) => key.scopes.length,
      render: (key) => (
        <span className="sec-perm-chips key-scope-chips">
          {key.scopes.slice(0, 2).map((scope) => (
            <code key={scope} className="sec-perm-chip">
              {scope}
            </code>
          ))}
          {key.scopes.length > 2 && (
            <span className="sec-perm-more">+{key.scopes.length - 2}</span>
          )}
        </span>
      ),
    },
    {
      key: 'created',
      header: 'Created',
      sortable: true,
      sortValue: (key) => new Date(key.createdAt).getTime(),
      render: (key) => (
        <div className="sec-role-cell">
          <span className="sec-role-cell__role sec-role-cell__small">
            {formatDateLong(key.createdAt)}
          </span>
          <span className="sec-sub">by {key.createdBy}</span>
        </div>
      ),
    },
    {
      key: 'lastUsed',
      header: 'Last used',
      sortable: true,
      sortValue: (key) => (key.lastUsedAt ? new Date(key.lastUsedAt).getTime() : 0),
      render: (key) => (
        <div className="sec-lastauth">
          {key.lastUsedAt ? (
            <>
              <span>{formatRelative(key.lastUsedAt)}</span>
              <span className="sec-sub">{formatTime(key.lastUsedAt)}</span>
            </>
          ) : (
            <>
              <span className="sec-muted">Never used</span>
              <span className="sec-sub">no authenticated calls yet</span>
            </>
          )}
        </div>
      ),
    },
    {
      key: 'expires',
      header: 'Expiry',
      sortable: true,
      sortValue: (key) =>
        key.expiresAt ? new Date(key.expiresAt).getTime() : Number.MAX_SAFE_INTEGER,
      render: (key) => {
        const displayStatus = effectiveKeyStatus(key, nowMs);
        if (!key.expiresAt) {
          return (
            <div className="sec-role-cell">
              <span className="sec-role-cell__role sec-role-cell__small">No expiry</span>
              <span className="sec-sub">until disabled / revoked</span>
            </div>
          );
        }
        return (
          <div className="sec-role-cell">
            <span
              className={cx(
                'sec-role-cell__role',
                'sec-role-cell__small',
                displayStatus === 'expired' && 'key-expiry--lapsed',
              )}
            >
              {formatDateLong(key.expiresAt)}
            </span>
            <span className="sec-sub">
              {displayStatus === 'expired' ? 'expired · rejected' : formatRelative(key.expiresAt)}
            </span>
          </div>
        );
      },
    },
    {
      key: 'lineage',
      header: 'Rotation / revocation',
      sortable: false,
      render: (key) => {
        if (key.status === 'revoked') {
          return (
            <div className="sec-role-cell">
              <span className="sec-role-cell__role sec-role-cell__small">Revoked</span>
              <span className="sec-sub" title={key.revokedReason ?? undefined}>
                {key.revokedAt ? formatRelative(key.revokedAt) : '—'}
                {key.revokedReason ? ` · ${key.revokedReason}` : ''}
              </span>
            </div>
          );
        }
        if (key.status === 'rotated') {
          return (
            <div className="sec-role-cell">
              <span className="sec-role-cell__role sec-role-cell__small">Rotated</span>
              <span className="sec-sub" title={key.rotatedTo ?? undefined}>
                → {key.rotatedTo ? `${key.rotatedTo.slice(0, 14)}…` : 'replacement'}
              </span>
            </div>
          );
        }
        return (
          <div className="sec-role-cell">
            <span className="sec-role-cell__role sec-role-cell__small">
              {key.rotatedFrom ? 'Replacement key' : 'Not rotated'}
            </span>
            <span className="sec-sub">
              {key.rotatedFrom ? `from ${key.rotatedFrom.slice(0, 14)}…` : 'current lineage'}
            </span>
          </div>
        );
      },
    },
    {
      key: 'actions',
      header: '',
      width: '86px',
      align: 'right',
      render: (key) => (
        <Button
          variant="ghost"
          size="sm"
          icon={<ArrowUpRight size={12} aria-hidden="true" />}
          onClick={(event) => {
            event.stopPropagation();
            openKey(key.id);
          }}
          aria-label={`Manage API key ${key.name}`}
        >
          Manage
        </Button>
      ),
    },
  ];

  const bindingStatusOptions = [
    { value: 'all', label: 'All binding statuses' },
    { value: 'active', label: `Active (${activeBindings})` },
    { value: 'review', label: `In review (${reviewBindings})` },
  ];

  const panelTitle = tab === 'keys' ? 'Agent API keys' : 'Access inventory';
  const panelSubtitle =
    tab === 'keys'
      ? `${apiKeys.length} real local agent credential${apiKeys.length === 1 ? '' : 's'} issued for this runtime. Plaintext is returned once; only prefix, last four characters and a keyed hash are stored.`
      : `${identities.length} identities and ${roleBindings.length} role bindings in the synthetic DEMO REGISTRY inventory. Open a row for scopes, attestation, policies and linked roles.`;
  const shownCount =
    tab === 'identities'
      ? filteredIdentities.length
      : tab === 'bindings'
        ? filteredBindings.length
        : filteredKeys.length;
  const totalCount =
    tab === 'identities' ? identities.length : tab === 'bindings' ? roleBindings.length : apiKeys.length;

  const createErrorText = errorText(createError);
  const rotateErrorText = errorText(rotateError);
  const revokeErrorText = errorText(revokeError);
  const rotateIsExpired = rotateTarget ? effectiveKeyStatus(rotateTarget, nowMs) === 'expired' : false;
  const rotateCanSubmit =
    !rotateSubmitting && !(rotateIsExpired && rotateExpiry.trim().length === 0);

  const keysEmptyState = hasKeyFilters ? (
    <EmptyState
      compact
      icon={<SearchX size={22} aria-hidden="true" />}
      title="No API keys match these filters"
      description="Try a different search term, key status or agent. Only real local API keys issued for this gateway are shown."
      action={
        <Button variant="secondary" size="sm" onClick={clearKeyFilters}>
          Clear filters
        </Button>
      }
    />
  ) : (
    <EmptyState
      compact
      icon={<KeySquare size={22} aria-hidden="true" />}
      title="No Agent API keys yet"
      description="Create an API key so an agent can authenticate to the local gateway. The plaintext secret is shown once at creation — only the prefix, last four characters and a keyed hash are stored, and the secret cannot be retrieved again."
      action={
        <Button
          variant="primary"
          size="sm"
          icon={<Plus size={13} aria-hidden="true" />}
          onClick={openCreate}
        >
          Create first API key
        </Button>
      }
    />
  );

  return (
    <div className="page sec-page sec-identity">
      <PageHeader
        eyebrow="Identities · role bindings · agent credentials"
        title="Identity & Access"
        description="Review the identities and role bindings the gateway evaluates, and manage the real API keys agents use to authenticate to this local runtime. Identities and bindings are DEMO REGISTRY synthetic configuration; API keys and their lifecycle are LIVE LOCAL gateway credentials."
        demo={false}
        meta={
          <>
            <span className="key-inline-meta">
              <span className="status-dot status-dot--amber" aria-hidden="true" />
              DEMO REGISTRY · synthetic identities &amp; role bindings · read-only
            </span>
            <span className="sec-sep" aria-hidden="true">·</span>
            <span className="key-inline-meta">
              <span className="status-dot status-dot--green" aria-hidden="true" />
              LIVE LOCAL · real Agent API key metadata
            </span>
          </>
        }
        actions={
          <>
            <Button
              variant="secondary"
              icon={<RefreshCw size={14} aria-hidden="true" />}
              loading={manualRefreshing}
              onClick={() => void handleRefresh()}
            >
              Refresh
            </Button>
            <Button
              variant="primary"
              icon={<Plus size={14} aria-hidden="true" />}
              onClick={openCreate}
            >
              New API key
            </Button>
            <Link to="/policies" className="btn btn--ghost">
              <Shield size={14} aria-hidden="true" /> Policy registry
            </Link>
          </>
        }
      />

      <div className="notice notice--info sec-banner" role="note">
        <Fingerprint size={16} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">Mixed provenance — read the labels on each tab</span>
          <strong>DEMO REGISTRY</strong> — identities, principals, scopes, attestation and role
          bindings are synthetic configured inventory seeded for this RC. They drive real local
          policy evaluation but are not production identities, and this console does not perform
          SSO, role grants or credential issuance for them.{' '}
          <strong>LIVE LOCAL</strong> — Agent API keys are real credentials for the local gateway.
          Create, rotate, disable, enable and revoke take effect immediately and are audited.
          Plaintext secrets are shown once and never stored or retrievable in this console.
        </div>
      </div>

      {dataError && (
        <div className="notice notice--warning sec-banner" role="alert">
          <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">Live data may be stale</span>
            {dataError}{' '}
            <button type="button" className="link" onClick={() => void handleRefresh()}>
              Retry refresh
            </button>
          </div>
        </div>
      )}

      <SecurityStatStrip items={stats} ariaLabel="Identity, access and API key summary" />

      {invalidFocusId && (
        <div className="notice notice--warning sec-banner" role="status">
          <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">
              Identity, binding or API key “{invalidFocusId}” was not found
            </span>
            It may not exist in the live local gateway database.{' '}
            <button type="button" className="link" onClick={clearFocus}>
              Clear focus
            </button>
          </div>
        </div>
      )}

      {tab !== 'keys' && reviewIdentity && (
        <section className="sec-review" aria-labelledby="sec-review-title">
          <span className="sec-review__icon" aria-hidden="true">
            <ShieldAlert size={19} />
          </span>
          <div className="sec-review__copy">
            <span className="eyebrow">Access review flag · DEMO REGISTRY synthetic inventory signal</span>
            <h2 className="sec-review__title" id="sec-review-title">
              {reviewIdentity.displayName}
              {reviewBinding ? ` · ${reviewBinding.role}` : ''} is flagged for review
            </h2>
            <p>
              The identity is marked <strong>{IDENTITY_STATUS_META[reviewIdentity.status].label}</strong>{' '}
              in the configured access inventory
              {reviewBinding?.expiresAt
                ? ` and the related role binding expires ${formatDateLong(reviewBinding.expiresAt)}`
                : ''}
              . The review flag is DEMO REGISTRY configuration data and is read-only here — no
              access is granted, changed or revoked by this console. Real agent credentials are
              managed in the Agent API Keys tab.
            </p>
          </div>
          <div className="sec-review__actions">
            <Button
              variant="secondary"
              size="sm"
              icon={<UserRound size={12} aria-hidden="true" />}
              onClick={() => openIdentity(reviewIdentity.id)}
            >
              View identity
            </Button>
            {reviewBinding && (
              <Button
                variant="secondary"
                size="sm"
                icon={<KeyRound size={12} aria-hidden="true" />}
                onClick={() => openBinding(reviewBinding.id)}
              >
                Review binding
              </Button>
            )}
            {reviewAgent && (
              <Link
                to={`/agents/${encodeURIComponent(reviewAgent.id)}`}
                className="link sec-review__link"
              >
                Agent <ArrowUpRight size={11} aria-hidden="true" />
              </Link>
            )}
          </div>
        </section>
      )}

      <section className="panel sec-id-panel" aria-labelledby="sec-id-inventory-title">
        <div className="panel__header sec-id-panel__header">
          <div>
            <h2 className="panel__title" id="sec-id-inventory-title">
              {panelTitle}
            </h2>
            <p className="panel__subtitle">{panelSubtitle}</p>
          </div>
          <span className="sec-result-count" aria-live="polite">
            <strong>{shownCount}</strong> / {totalCount}
          </span>
        </div>

        <div className="sec-id-tabs">
          <Tabs
            items={tabItems}
            active={tab}
            onChange={(id) => changeTab(id as IdentityTab)}
            ariaLabel="Identity, role binding and API key tabs"
          />
        </div>

        {tab === 'identities' && (
          <>
            <div className="sec-toolbar" role="search" aria-label="Filter identities">
              <SearchInput
                value={identityQuery}
                onChange={setIdentityQuery}
                placeholder="Search name, ID, principal, owner, role or scope…"
                ariaLabel="Search identities"
                className="sec-toolbar__search"
              />
              <FilterSelect
                value={identityType}
                onChange={setIdentityType}
                options={IDENTITY_TYPE_OPTIONS}
                ariaLabel="Filter by identity type"
              />
              <FilterSelect
                value={identityStatus}
                onChange={setIdentityStatus}
                options={IDENTITY_STATUS_OPTIONS}
                ariaLabel="Filter by identity status"
              />
              <FilterSelect
                value={identityRisk}
                onChange={setIdentityRisk}
                options={RISK_OPTIONS}
                ariaLabel="Filter by identity risk"
              />
              {hasIdentityFilters && (
                <button
                  type="button"
                  className="link sec-toolbar__clear"
                  onClick={clearIdentityFilters}
                >
                  Clear filters
                </button>
              )}
            </div>

            <div className="sec-result-meta">
              <span>
                Showing <strong className="tabular">{filteredIdentities.length}</strong> of{' '}
                <strong className="tabular">{identities.length}</strong> identities · default sort:
                name ascending
              </span>
              <span className="sec-result-meta__hint">
                <Info size={11} aria-hidden="true" /> Row click opens identity scopes, attestation,
                policies and role bindings.
              </span>
            </div>

            <DataTable
              key="sec-identity-table"
              columns={identityColumns}
              rows={filteredIdentities}
              rowKey={(identity) => identity.id}
              onRowClick={(identity) => openIdentity(identity.id)}
              rowAriaLabel={(identity) => `Review identity ${identity.displayName}, ${identity.id}`}
              initialSort={{ key: 'name', direction: 'asc' }}
              pageSize={25}
              highlightedRowKey={activeIdentity?.id ?? null}
              className="sec-identity-table"
              ariaLabel="Identities"
              caption="Configured identities (agent workloads and human operators) from the DEMO REGISTRY"
              emptyTitle="No identities match these filters"
              emptyDescription="Adjust the search, type, status or risk filter. Identities are DEMO REGISTRY configured inventory."
              emptyAction={
                <Button variant="secondary" size="sm" onClick={clearIdentityFilters}>
                  Clear filters
                </Button>
              }
            />

            <div className="sec-apr-footnote sec-id-panel__foot">
              <LockKeyhole size={12} aria-hidden="true" />
              <span>
                DEMO REGISTRY configured inventory · read-only. Identity status, attestation and
                scopes drive local policy evaluation; no live SSO, credential issuance or role
                administration occurs here. Real agent credentials live in the Agent API Keys tab.
              </span>
            </div>
          </>
        )}

        {tab === 'bindings' && (
          <>
            <div className="sec-toolbar" role="search" aria-label="Filter role bindings">
              <SearchInput
                value={bindingQuery}
                onChange={setBindingQuery}
                placeholder="Search role, principal, scope, permission or ID…"
                ariaLabel="Search role bindings"
                className="sec-toolbar__search"
              />
              <FilterSelect
                value={bindingStatus}
                onChange={setBindingStatus}
                options={bindingStatusOptions}
                ariaLabel="Filter by binding status"
              />
              {hasBindingFilters && (
                <button
                  type="button"
                  className="link sec-toolbar__clear"
                  onClick={clearBindingFilters}
                >
                  Clear filters
                </button>
              )}
            </div>

            <div className="sec-result-meta">
              <span>
                Showing <strong className="tabular">{filteredBindings.length}</strong> of{' '}
                <strong className="tabular">{roleBindings.length}</strong> role bindings · default
                sort: role ascending
              </span>
              <span className="sec-result-meta__hint">
                <Info size={11} aria-hidden="true" /> Row click opens permission chips, scope,
                expiry and least-privilege notes.
              </span>
            </div>

            <DataTable
              key="sec-role-bindings-table"
              columns={bindingColumns}
              rows={filteredBindings}
              rowKey={(binding) => binding.id}
              onRowClick={(binding) => openBinding(binding.id)}
              rowAriaLabel={(binding) => `Review role binding ${binding.id}, ${binding.role}`}
              initialSort={{ key: 'role', direction: 'asc' }}
              pageSize={25}
              highlightedRowKey={activeBinding?.id ?? null}
              ariaLabel="Role bindings"
              caption="Configured role bindings with scope and permission inventory (DEMO REGISTRY)"
              emptyTitle="No role bindings match these filters"
              emptyDescription="Adjust the search or status filter. Role bindings are DEMO REGISTRY configured inventory."
              emptyAction={
                <Button variant="secondary" size="sm" onClick={clearBindingFilters}>
                  Clear filters
                </Button>
              }
            />

            <div className="sec-apr-footnote sec-id-panel__foot">
              <LockKeyhole size={12} aria-hidden="true" />
              <span>
                Role bindings are DEMO REGISTRY configured inventory and read-only in this console.
                No real authorization decision, token issuance or grant change occurs; the review
                flag is configuration data. Agent API keys are managed in the Agent API Keys tab.
              </span>
            </div>

            <section className="panel sec-lp-panel" aria-labelledby="sec-lp-title">
              <div className="panel__header panel__header--tight">
                <div>
                  <h2 className="panel__title" id="sec-lp-title">
                    <LockKeyhole size={14} aria-hidden="true" /> Least-privilege observations
                  </h2>
                  <p className="panel__subtitle">
                    Live observations over the DEMO REGISTRY role inventory. These notes are
                    read-only and do not enforce or change anything in this console.
                  </p>
                </div>
                <Badge tone="neutral" size="sm">
                  Read-only observations
                </Badge>
              </div>
              <div className="panel__body">
                <ul className="sec-lp-list">
                  <li>
                    <span className="sec-lp-list__icon" aria-hidden="true">
                      {wildcardBindings === 0 ? <CheckCircle2 size={13} /> : <ShieldAlert size={13} />}
                    </span>
                    <div>
                      <strong>
                        {wildcardBindings === 0 ? 'No wildcard grants' : 'Wildcard grant present'}
                      </strong>
                      <p>
                        {wildcardBindings === 0
                          ? `All ${roleBindings.length} configured role binding${roleBindings.length === 1 ? '' : 's'} list explicit permissions — none grants global * access.`
                          : `${wildcardBindings} binding${wildcardBindings === 1 ? '' : 's'} include a wildcard permission and would need manual review.`}
                      </p>
                    </div>
                  </li>
                  <li>
                    <span className="sec-lp-list__icon" aria-hidden="true">
                      <CheckCircle2 size={13} />
                    </span>
                    <div>
                      <strong>Scope-limited</strong>
                      <p>
                        Every configured binding carries an explicit scope (workspace, domain or
                        environment) rather than a global role. Scopes are declared in the DEMO
                        REGISTRY and evaluated locally.
                      </p>
                    </div>
                  </li>
                  <li>
                    <span
                      className={cx('sec-lp-list__icon', standingBindings > 0 && 'is-warn')}
                      aria-hidden="true"
                    >
                      {standingBindings > 0 ? <ShieldAlert size={13} /> : <CheckCircle2 size={13} />}
                    </span>
                    <div>
                      <strong>Time-bound review</strong>
                      <p>
                        {roleBindings.length - standingBindings} of {roleBindings.length} bindings
                        carry an expiry; {standingBindings} {standingBindings === 1 ? 'is a' : 'are'}{' '}
                        standing grant{standingBindings === 1 ? '' : 's'} in the configured
                        inventory. Review flags are read-only signals — no access is renewed,
                        changed or revoked by this console.
                      </p>
                    </div>
                  </li>
                  <li>
                    <span
                      className={cx('sec-lp-list__icon', reviewBindings > 0 && 'is-warn')}
                      aria-hidden="true"
                    >
                      {reviewBindings > 0 ? <ShieldAlert size={13} /> : <CheckCircle2 size={13} />}
                    </span>
                    <div>
                      <strong>Review flags</strong>
                      <p>
                        {reviewBindings > 0
                          ? `${reviewBindings} role binding${reviewBindings === 1 ? '' : 's'} and ${reviewOrSuspended} identit${reviewOrSuspended === 1 ? 'y' : 'ies'} carry a review or suspended flag in the DEMO REGISTRY. The flag is configuration data and does not itself block gateway traffic.`
                          : 'No role binding is currently flagged for review in the DEMO REGISTRY inventory.'}
                      </p>
                    </div>
                  </li>
                </ul>
              </div>
            </section>
          </>
        )}

        {tab === 'keys' && (
          <>
            <div className="sec-toolbar" role="search" aria-label="Filter agent API keys">
              <SearchInput
                value={keyQuery}
                onChange={setKeyQuery}
                placeholder="Search key name, prefix, agent, identity or ID…"
                ariaLabel="Search agent API keys"
                className="sec-toolbar__search"
              />
              <FilterSelect
                value={keyStatus}
                onChange={setKeyStatus}
                options={KEY_STATUS_OPTIONS}
                ariaLabel="Filter by key status"
              />
              <FilterSelect
                value={keyAgent}
                onChange={setKeyAgent}
                options={keyAgentOptions}
                ariaLabel="Filter by agent"
              />
              {hasKeyFilters && (
                <button type="button" className="link sec-toolbar__clear" onClick={clearKeyFilters}>
                  Clear filters
                </button>
              )}
            </div>

            <div className="sec-result-meta">
              <span>
                Showing <strong className="tabular">{filteredKeys.length}</strong> of{' '}
                <strong className="tabular">{apiKeys.length}</strong> API keys · newest first ·
                auto-syncs every 20s
              </span>
              <span className="sec-result-meta__hint">
                <Info size={11} aria-hidden="true" /> Row click opens key metadata and lifecycle
                actions. Plaintext secrets are never displayed after the one-time dialog.
              </span>
            </div>

            <DataTable
              key="sec-api-keys-table"
              columns={keyColumns}
              rows={filteredKeys}
              rowKey={(key) => key.id}
              onRowClick={(key) => openKey(key.id)}
              rowAriaLabel={(key) => `Manage API key ${key.name}, ${key.prefix}…${key.lastFour}`}
              pageSize={25}
              highlightedRowKey={activeKey?.id ?? null}
              className="sec-keys-table"
              ariaLabel="Agent API keys"
              caption="Real LIVE LOCAL agent API keys with status, scopes, lifecycle and lineage"
              emptyState={keysEmptyState}
            />

            <div className="sec-apr-footnote sec-id-panel__foot">
              <LockKeyhole size={12} aria-hidden="true" />
              <span>
                LIVE LOCAL · real gateway credentials. Secrets are shown once at creation or
                rotation and stored only as a keyed hash; plaintext is never retrievable in this
                console and is never written to browser storage or logs. Disable, enable, rotate and
                revoke take effect immediately and are recorded in the audit trail.
              </span>
            </div>
          </>
        )}
      </section>

      {activeIdentity && (
        <IdentityDetail
          key={activeIdentity.id}
          identity={activeIdentity}
          onClose={closeFocus}
          onOpenBinding={openBinding}
        />
      )}
      {activeBinding && (
        <BindingDetail
          key={activeBinding.id}
          binding={activeBinding}
          onClose={closeFocus}
          onOpenIdentity={openIdentity}
        />
      )}
      {activeKey && (
        <KeyDetail
          key={activeKey.id}
          apiKey={activeKey}
          nowMs={nowMs}
          statusBusy={statusBusyId === activeKey.id}
          actionError={errorText(keyActionError)}
          onClose={closeFocus}
          onOpenKey={openKey}
          onRequestRotate={openRotate}
          onRequestRevoke={openRevoke}
          onToggleStatus={(key) => void toggleKeyStatus(key)}
        />
      )}

      {/* Create key */}
      <Modal
        open={createOpen}
        onClose={closeCreate}
        size="md"
        eyebrow="LIVE LOCAL · credential issuance"
        title="Create agent API key"
        description="Issue a new local agent credential. The gateway returns the plaintext secret once; only its prefix, last four characters and a keyed hash are stored."
        footer={
          <>
            <Button variant="ghost" onClick={closeCreate} disabled={createSubmitting}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="key-create-form"
              variant="primary"
              icon={<KeySquare size={13} aria-hidden="true" />}
              loading={createSubmitting}
              disabled={createSubmitting}
            >
              Create key
            </Button>
          </>
        }
      >
        <form id="key-create-form" className="key-form" onSubmit={(event) => void submitCreate(event)} noValidate>
          {createErrorText && (
            <p className="sec-field-error" role="alert">
              <CircleAlert size={13} aria-hidden="true" /> {createErrorText}
            </p>
          )}

          <div className="form-field">
            <label className="field-label" htmlFor="key-create-agent">
              Agent <span className="sec-required">Required</span>
            </label>
            <select
              id="key-create-agent"
              className="field"
              value={createAgentId}
              onChange={(event) => {
                setCreateAgentId(event.target.value);
                setCreateError(null);
              }}
              disabled={createSubmitting}
              data-autofocus
            >
              <option value="">Select an agent…</option>
              {agents.map((agent) => {
                const agentStatus: string = agent.status;
                const suspended = agentStatus === 'suspended';
                return (
                  <option key={agent.id} value={agent.id} disabled={suspended}>
                    {agent.name}
                    {suspended ? ' (suspended — unavailable)' : ` · ${agent.id}`}
                  </option>
                );
              })}
            </select>
            <p className="field-hint">
              The key authenticates as this agent and its linked workload identity. Suspended agents
              cannot receive new keys.
            </p>
          </div>

          <div className="form-field">
            <label className="field-label" htmlFor="key-create-name">
              Key name <span className="sec-required">Required</span>
            </label>
            <input
              id="key-create-name"
              className="input"
              type="text"
              value={createName}
              maxLength={MAX_KEY_NAME}
              onChange={(event) => {
                setCreateName(event.target.value);
                setCreateError(null);
              }}
              placeholder="e.g. Triage runtime — local"
              autoComplete="off"
              disabled={createSubmitting}
              aria-describedby="key-create-name-hint"
            />
            <p className="field-hint" id="key-create-name-hint">
              {MIN_KEY_NAME}–{MAX_KEY_NAME} characters. Shown in key metadata and audit events.
            </p>
          </div>

          <fieldset className="key-scope-fieldset">
            <legend className="field-label">
              Scopes <span className="sec-required">At least one</span>
            </legend>
            <div className="key-scope-options">
              {API_SCOPES.map((scope) => {
                const checked = createScopes.includes(scope);
                return (
                  <label
                    key={scope}
                    className={cx('key-scope-option', checked && 'is-checked')}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleCreateScope(scope)}
                      disabled={createSubmitting}
                    />
                    <span className="key-scope-option__copy">
                      <code>{scope}</code>
                      <span>{SCOPE_DESCRIPTIONS[scope]}</span>
                    </span>
                  </label>
                );
              })}
            </div>
            <p className="field-hint">
              Scopes restrict what the key can call. Policy evaluation, tool approval binding and
              audit logging still apply to every request.
            </p>
          </fieldset>

          <div className="form-field">
            <label className="field-label" htmlFor="key-create-expiry">
              Expiry <span className="sec-label-hint">Optional</span>
            </label>
            <input
              id="key-create-expiry"
              className="input"
              type="datetime-local"
              value={createExpiry}
              onChange={(event) => {
                setCreateExpiry(event.target.value);
                setCreateError(null);
              }}
              disabled={createSubmitting}
              aria-describedby="key-create-expiry-hint"
            />
            <p className="field-hint" id="key-create-expiry-hint">
              Leave empty for no expiry. Expired keys are rejected at authentication. Times use this
              browser’s local timezone.
            </p>
          </div>
        </form>
      </Modal>

      {/* Rotate key */}
      <Modal
        open={rotateTarget !== null}
        onClose={closeRotate}
        size="md"
        tone="warning"
        eyebrow="LIVE LOCAL · key rotation"
        title="Rotate this API key?"
        description="Rotation issues a new secret immediately and marks the current key unusable. Any runtime still using the old key will be rejected."
        footer={
          <>
            <Button variant="ghost" onClick={closeRotate} disabled={rotateSubmitting}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="key-rotate-form"
              variant="primary"
              icon={<RotateCw size={13} aria-hidden="true" />}
              loading={rotateSubmitting}
              disabled={!rotateCanSubmit}
            >
              Rotate key
            </Button>
          </>
        }
      >
        {rotateTarget && (
          <form id="key-rotate-form" className="key-form" onSubmit={(event) => void submitRotate(event)} noValidate>
            <div className="sec-confirm-card">
              <div className="sec-confirm-card__top">
                <span className="id-text">
                  {rotateTarget.prefix}…{rotateTarget.lastFour}
                </span>
                <KeyStatusBadge status={effectiveKeyStatus(rotateTarget, nowMs)} />
              </div>
              <strong className="sec-confirm-card__title">{rotateTarget.name}</strong>
              <span className="sec-confirm-card__meta">
                {rotateTarget.agentName}
                <span className="sec-sep" aria-hidden="true">·</span>
                {rotateTarget.identityName}
                <span className="sec-sep" aria-hidden="true">·</span>
                {rotateTarget.scopes.length} scopes
              </span>
            </div>

            <div className="notice notice--warning sec-inline-notice">
              <ShieldAlert size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">Old key becomes unusable immediately</span>
                After rotation the current key is marked <strong>rotated</strong> and can no longer
                authenticate, be re-enabled or be rotated again. The new secret is shown once in the
                next dialog — the old plaintext cannot be recovered or displayed.
              </div>
            </div>

            <div className="form-field">
              <label className="field-label" htmlFor="key-rotate-expiry">
                New expiry{' '}
                <span className="sec-label-hint">
                  {rotateIsExpired
                    ? 'Required for an expired key'
                    : 'Optional · blank inherits the current expiry'}
                </span>
              </label>
              <input
                id="key-rotate-expiry"
                className="input"
                type="datetime-local"
                value={rotateExpiry}
                onChange={(event) => {
                  setRotateExpiry(event.target.value);
                  setRotateError(null);
                }}
                disabled={rotateSubmitting}
                data-autofocus
                aria-describedby="key-rotate-expiry-hint"
              />
              <p className="field-hint" id="key-rotate-expiry-hint">
                {rotateIsExpired
                  ? 'This key has already expired. Choose a future expiry so the replacement key is usable — inheriting the expired window would leave it immediately rejected.'
                  : 'Leave blank to inherit the current expiry, or set a new future expiry for the replacement key. Times use this browser’s local timezone.'}
              </p>
            </div>

            {rotateErrorText && (
              <p className="sec-field-error" role="alert">
                <CircleAlert size={13} aria-hidden="true" /> {rotateErrorText}
              </p>
            )}
          </form>
        )}
      </Modal>

      {/* Revoke key */}
      <Modal
        open={revokeTarget !== null}
        onClose={closeRevoke}
        size="md"
        tone="danger"
        eyebrow="LIVE LOCAL · key revocation"
        title="Revoke this API key?"
        description="Revocation is permanent. The key is marked revoked immediately and can never be re-enabled or rotated; the reason is recorded in the audit trail."
        footer={
          <>
            <Button variant="ghost" onClick={closeRevoke} disabled={revokeSubmitting}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="key-revoke-form"
              variant="danger"
              icon={<Ban size={13} aria-hidden="true" />}
              loading={revokeSubmitting}
              disabled={revokeSubmitting || revokeReason.trim().length < MIN_REVOKE_REASON}
            >
              Revoke key
            </Button>
          </>
        }
      >
        {revokeTarget && (
          <form id="key-revoke-form" className="key-form" onSubmit={(event) => void submitRevoke(event)} noValidate>
            <div className="sec-confirm-card">
              <div className="sec-confirm-card__top">
                <span className="id-text">
                  {revokeTarget.prefix}…{revokeTarget.lastFour}
                </span>
                <KeyStatusBadge status={effectiveKeyStatus(revokeTarget, nowMs)} />
              </div>
              <strong className="sec-confirm-card__title">{revokeTarget.name}</strong>
              <span className="sec-confirm-card__meta">
                {revokeTarget.agentName}
                <span className="sec-sep" aria-hidden="true">·</span>
                {revokeTarget.identityName}
                <span className="sec-sep" aria-hidden="true">·</span>
                created {formatDateLong(revokeTarget.createdAt)}
              </span>
            </div>

            <div className="notice notice--danger sec-inline-notice">
              <Ban size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">Permanent — the key cannot be restored</span>
                Requests using this key are rejected as soon as the revocation is recorded. A revoked
                key cannot be re-enabled or rotated; create a new key if the agent still needs
                access. The reason below is stored on the key and in the audit trail.
              </div>
            </div>

            <div className="form-field">
              <label className="field-label" htmlFor="key-revoke-reason">
                Revocation reason <span className="sec-required">Required</span>
              </label>
              <textarea
                id="key-revoke-reason"
                className="input"
                rows={3}
                value={revokeReason}
                onChange={(event) => {
                  setRevokeReason(event.target.value);
                  setRevokeError(null);
                }}
                placeholder="Why is this key being revoked? e.g. suspected leak, operator offboarding, rotation policy…"
                disabled={revokeSubmitting}
                data-autofocus
                aria-describedby="key-revoke-reason-hint"
              />
              <p className="field-hint" id="key-revoke-reason-hint">
                Minimum {MIN_REVOKE_REASON} characters. Stored as revokedReason on the key metadata
                and recorded with the audit event.
              </p>
            </div>

            {revokeErrorText && (
              <p className="sec-field-error" role="alert">
                <CircleAlert size={13} aria-hidden="true" /> {revokeErrorText}
              </p>
            )}
          </form>
        )}
      </Modal>

      {/* Plaintext-once secret dialog — mounted only while the secret is in React state */}
      {secret && <SecretModal key={secret.result.key.id} secret={secret} onClose={closeSecret} />}

      <style>{`
        .key-inline-meta {
          display: inline-flex;
          align-items: center;
          gap: 6px;
        }
        .key-cell {
          display: flex;
          flex-direction: column;
          gap: 2px;
          min-width: 0;
        }
        .key-cell__top {
          display: flex;
          align-items: center;
          flex-wrap: wrap;
          gap: 6px;
        }
        .key-cell__name {
          font-size: 12px;
          font-weight: 600;
          color: var(--text-primary);
          overflow-wrap: anywhere;
        }
        .key-cell__hint {
          display: inline-flex;
          align-items: center;
          flex-wrap: wrap;
          gap: 3px;
          font-size: 9.5px;
          color: var(--text-tertiary);
          line-height: 1.45;
        }
        .key-cell__hint .id-text {
          font-size: 9.5px;
        }
        .key-scope-chips {
          display: inline-flex;
          align-items: center;
          flex-wrap: wrap;
          gap: 3px;
        }
        .key-expiry--lapsed {
          color: var(--amber);
        }
        .key-scope-notes {
          list-style: none;
          margin: 10px 0 0;
          padding: 0;
          display: flex;
          flex-direction: column;
          gap: 6px;
        }
        .key-scope-notes li {
          display: flex;
          align-items: flex-start;
          flex-wrap: wrap;
          gap: 6px;
          font-size: 10.5px;
          line-height: 1.55;
          color: var(--text-secondary);
        }
        .key-scope-notes code {
          flex: none;
          padding: 1px 5px;
          border: 1px solid var(--border-subtle);
          border-radius: 4px;
          background: rgba(6, 13, 24, 0.55);
          color: var(--accent-strong);
          font-family: var(--font-mono);
          font-size: 9.5px;
        }
        .key-form {
          display: flex;
          flex-direction: column;
          gap: 13px;
        }
        .key-form .sec-field-error {
          margin: 0;
        }
        .key-scope-fieldset {
          min-width: 0;
          margin: 0;
          padding: 0;
          border: 0;
        }
        .key-scope-fieldset legend {
          padding: 0;
        }
        .key-scope-options {
          display: grid;
          grid-template-columns: minmax(0, 1fr);
          gap: 6px;
        }
        .key-scope-option {
          display: flex;
          align-items: flex-start;
          gap: 8px;
          padding: 8px 10px;
          border: 1px solid var(--border-subtle);
          border-radius: 7px;
          background: rgba(6, 13, 24, 0.38);
          cursor: pointer;
          transition: border-color 0.15s var(--ease), background 0.15s var(--ease);
        }
        .key-scope-option:hover {
          border-color: var(--border-strong);
        }
        .key-scope-option.is-checked {
          border-color: var(--accent-border);
          background: var(--accent-bg);
        }
        .key-scope-option input {
          flex: none;
          margin: 3px 0 0;
          accent-color: var(--accent);
          width: 14px;
          height: 14px;
        }
        .key-scope-option__copy {
          display: flex;
          flex-direction: column;
          gap: 2px;
          min-width: 0;
        }
        .key-scope-option__copy code {
          align-self: flex-start;
          color: var(--accent-strong);
          font-family: var(--font-mono);
          font-size: 10.5px;
          font-weight: 600;
        }
        .key-scope-option__copy span {
          font-size: 10.5px;
          line-height: 1.5;
          color: var(--text-tertiary);
        }
        .key-secret {
          display: flex;
          flex-direction: column;
          gap: 12px;
        }
        .key-secret__warning {
          margin: 0;
        }
        .key-secret__meta {
          display: grid;
          grid-template-columns: repeat(2, minmax(0, 1fr));
          gap: 8px 14px;
          margin: 0;
          padding: 10px 12px;
          border: 1px solid var(--border-subtle);
          border-radius: var(--radius-md);
          background: rgba(6, 13, 24, 0.38);
        }
        .key-secret__meta > div {
          min-width: 0;
        }
        .key-secret__meta dt {
          margin: 0 0 2px;
          font-size: 9px;
          font-weight: 600;
          letter-spacing: 0.07em;
          text-transform: uppercase;
          color: var(--text-tertiary);
        }
        .key-secret__meta dd {
          margin: 0;
          font-size: 11px;
          line-height: 1.5;
          color: var(--text-primary);
          overflow-wrap: anywhere;
        }
        .key-secret__meta dd.id-text {
          font-size: 10px;
        }
        .key-secret__scopes {
          display: flex;
          flex-wrap: wrap;
          gap: 3px;
        }
        .key-secret__scopes code {
          padding: 1px 5px;
          border: 1px solid var(--border-subtle);
          border-radius: 4px;
          background: rgba(6, 13, 24, 0.55);
          font-family: var(--font-mono);
          font-size: 9.5px;
          color: var(--accent-strong);
        }
        .key-secret__value {
          display: flex;
          flex-direction: column;
          gap: 5px;
        }
        .key-secret__row {
          display: flex;
          align-items: stretch;
          flex-wrap: wrap;
          gap: 8px;
        }
        .key-secret__plaintext {
          flex: 1 1 260px;
          min-width: 0;
          display: block;
          padding: 10px 11px;
          border: 1px solid var(--accent-border);
          border-radius: 7px;
          background: rgba(4, 10, 19, 0.9);
          color: var(--accent-strong);
          font-family: var(--font-mono);
          font-size: 11px;
          line-height: 1.6;
          letter-spacing: 0.01em;
          word-break: break-all;
          user-select: all;
        }
        .key-secret__notice {
          display: flex;
          align-items: flex-start;
          gap: 5px;
          margin: 0;
          font-size: 10.5px;
          line-height: 1.55;
          color: var(--text-tertiary);
        }
        .key-secret__notice svg {
          flex: none;
          margin-top: 2px;
        }
        @media (max-width: 560px) {
          .key-secret__meta {
            grid-template-columns: minmax(0, 1fr);
          }
        }
      `}</style>
    </div>
  );
}
