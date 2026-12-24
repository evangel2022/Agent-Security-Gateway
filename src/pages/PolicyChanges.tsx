import { useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  CircleAlert,
  Clock,
  GitPullRequest,
  Info,
  Lock,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTable,
  Drawer,
  ErrorState,
  LoadingState,
  Modal,
  PageHeader,
  SearchInput,
  Tabs,
  type Column,
  type TabItem,
} from '../components/ui';
import { SecurityStatStrip, type SecurityStatItem } from '../features/security/SecurityStat';
import { apiGet, apiPost } from '../lib/api';
import { cx, formatDateTime, formatFullDateTime, formatRelative } from '../lib/format';
import {
  approverLabel,
  errorWithCode,
  isForbiddenError,
  partitionPolicyChanges,
  policyChangeDecision,
  policyChangeStatusLabel,
  policyChangeView,
  requesterLabel,
  type PolicyChangeView,
} from '../lib/v11';
import { useAuth } from '../state/AuthContext';
import { useConsole } from '../state/ConsoleContext';
import { useData } from '../state/DataContext';
import { useApiResource } from '../state/useApiResource';
import type {
  PolicyChangeRequest,
  PolicyChangeRequestListResponse,
  PolicyChangeRequestMutationResponse,
  PolicyChangeStatus,
} from '../types';
import '../styles/security.css';
import '../styles/admin-v11.css';

type ChangeTab = 'pending' | 'approved' | 'denied' | 'expired' | 'all';

interface DecisionState {
  request: PolicyChangeRequest;
  decision: 'approved' | 'denied';
}

function effectiveStatus(view: PolicyChangeView): PolicyChangeStatus {
  return view.expired && view.status === 'pending' ? 'expired' : view.status;
}

function statusTone(status: PolicyChangeStatus): 'warning' | 'success' | 'danger' | 'neutral' | 'info' {
  switch (status) {
    case 'pending':
      return 'warning';
    case 'approved':
      return 'success';
    case 'denied':
      return 'danger';
    case 'expired':
    case 'cancelled':
      return 'neutral';
    default:
      return 'neutral';
  }
}

function displayValue(value: unknown): string {
  if (value === null) return 'null';
  if (value === undefined) return '—';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

function ProposedFields({ request, currentPolicy }: { request: PolicyChangeRequest; currentPolicy: Record<string, unknown> | undefined }) {
  const view = policyChangeView(request, undefined, null);
  const fields = view.proposedFields;
  const entries = fields ? Object.entries(fields) : [];
  if (entries.length === 0) {
    return (
      <div className="notice adm-inline-note" role="note">
        <Info size={14} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">No field overrides proposed</span>
          Approving this request publishes the current definition as a new policy version, with the requester recorded as author and you
          recorded as approver. The change note describes the intent.
        </div>
      </div>
    );
  }
  return (
    <dl className="adm-proposal">
      {entries.map(([key, value]) => {
        const liveValue = currentPolicy ? currentPolicy[key] : undefined;
        return (
          <div className="adm-proposal__row" key={key}>
            <dt>
              <code className="adm-proposal__key">{key}</code>
            </dt>
            <dd>
              <pre className="adm-proposal__value">{displayValue(value)}</pre>
              {currentPolicy && liveValue !== undefined && (
                <span className="adm-sub adm-proposal__live">
                  Current live value: <code>{displayValue(liveValue)}</code>
                </span>
              )}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

/* -------------------------------------------------------------------------- */
/*  Decision modal                                                             */
/* -------------------------------------------------------------------------- */

function DecisionModal({
  state,
  currentVersion,
  onClose,
  onDone,
}: {
  state: DecisionState;
  currentVersion: string | undefined;
  onClose: () => void;
  onDone: (decision: 'approved' | 'denied', result: PolicyChangeRequestMutationResponse | null) => Promise<void> | void;
}) {
  const { request, decision } = state;
  const view = policyChangeView(request, currentVersion, null);
  const [note, setNote] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const approving = decision === 'approved';

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    const cleanNote = note.trim();
    if (cleanNote.length < 3) {
      setError('A decision note is required (at least 3 characters). It is recorded in the audit trail and shown to the requester.');
      return;
    }
    setSubmitting(true);
    try {
      const response = await apiPost<PolicyChangeRequestMutationResponse>(
        `/api/policy-change-requests/${encodeURIComponent(request.id)}/decision`,
        { decision, note: cleanNote },
      );
      await onDone(decision, response);
    } catch (err) {
      setError(errorWithCode(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => {
        if (!submitting) onClose();
      }}
      eyebrow={`Maker-checker decision · ${request.id}`}
      title={approving ? `Approve change to ${request.policyName ?? request.policyId}?` : `Deny change to ${request.policyName ?? request.policyId}?`}
      description={
        approving
          ? 'Approving applies the proposed fields to the live policy as a new immutable version. The requester is recorded as author and you as the approver; both are written to the audit chain.'
          : 'Denying closes this request without changing the live policy. The requester must submit a new change request to try again.'
      }
      tone="warning"
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="adm-decision-form"
            variant={approving ? 'primary' : 'danger'}
            icon={approving ? <CheckCircle2 size={14} /> : <XCircle size={14} />}
            loading={submitting}
          >
            {approving ? 'Confirm approve & apply' : 'Confirm deny request'}
          </Button>
        </>
      }
    >
      <form id="adm-decision-form" className="adm-form" onSubmit={handleSubmit} noValidate>
        {error && (
          <div className="notice notice--danger adm-form-error" role="alert">
            <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">The backend rejected this decision — the request was not applied</span>
              {error}
            </div>
          </div>
        )}
        <div className="adm-decision-summary">
          <div>
            <span className="meta-label">Policy</span>
            <span className="adm-decision-summary__value">
              {request.policyName ?? request.policyId} <span className="mono adm-sub">{request.policyId}</span>
            </span>
          </div>
          <div>
            <span className="meta-label">Version</span>
            <span className="adm-decision-summary__value">
              base <span className="mono">{view.baseVersion}</span> → current <span className="mono">{view.currentVersion}</span>
              {view.stale && (
                <Badge tone="danger" size="sm">
                  Stale base
                </Badge>
              )}
              {view.expired && (
                <Badge tone="neutral" size="sm">
                  Expired
                </Badge>
              )}
            </span>
          </div>
          <div>
            <span className="meta-label">Requester (maker)</span>
            <span className="adm-decision-summary__value">{requesterLabel(request)}</span>
          </div>
          <div>
            <span className="meta-label">Change note</span>
            <span className="adm-decision-summary__value adm-decision-summary__note">{request.changeNote}</span>
          </div>
        </div>
        {view.stale && (
          <div className="notice notice--warning" role="note">
            <AlertTriangle size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">This request is stale</span>
              It was proposed against {view.baseVersion}, but the live policy is now {view.currentVersion}. The backend rejects the decision with
              409 POLICY_VERSION_STALE. Cancel and deny the request, or ask the requester to submit a new change request against the current
              version.
            </div>
          </div>
        )}
        {approving ? (
          <div className="notice notice--warning adm-inline-note" role="note">
            <AlertTriangle size={14} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">This takes effect immediately for new gateway evaluations</span>
              Approving applies the proposed fields right away. In-flight requests are not re-evaluated. The action is audited as
              <span className="mono"> policy.change_approved</span> and a new policy version is recorded.
            </div>
          </div>
        ) : (
          <div className="notice adm-inline-note" role="note">
            <Info size={14} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Live policy is not changed by a denial</span>
              The request is closed as denied, the note is recorded and audited as <span className="mono">policy.change_denied</span>, and the
              requester can submit a fresh request.
            </div>
          </div>
        )}
        <label className="field" htmlFor="adm-decision-note">
          <span className="field-label">
            Decision note <span className="sec-required">required</span>
          </span>
          <textarea
            id="adm-decision-note"
            className="input"
            rows={4}
            value={note}
            onChange={(event) => setNote(event.target.value)}
            placeholder={
              approving
                ? 'Explain why this change is approved for the live policy chain, e.g. “Reviewed proposed priority and action; matches the change review.”'
                : 'Explain why this change is denied, e.g. “Needs a fresh request against the current policy version.”'
            }
            disabled={submitting}
            aria-invalid={error ? true : undefined}
            data-autofocus
          />
          <span className="field-hint">
            The note is recorded with your operator identity (and identity ID) in the audit trail and shown on the decided request. Minimum 3
            characters.
          </span>
        </label>
      </form>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  Request detail drawer                                                      */
/* -------------------------------------------------------------------------- */

function RequestDrawer({
  request,
  view,
  canDecide,
  decisionReasons,
  currentPolicy,
  onClose,
  onDecide,
}: {
  request: PolicyChangeRequest;
  view: PolicyChangeView;
  canDecide: boolean;
  decisionReasons: string[];
  currentPolicy: Record<string, unknown> | undefined;
  onClose: () => void;
  onDecide: (decision: 'approved' | 'denied') => void;
}) {
  const status = effectiveStatus(view);
  const pending = status === 'pending';
  const decided = request.status === 'approved' || request.status === 'denied';
  return (
    <Drawer
      open
      onClose={onClose}
      size="xl"
      ariaLabel={`Policy change request ${request.id}`}
      eyebrow={
        <span className="row gap-6">
          Policy change request · <span className="mono">{request.id}</span>
        </span>
      }
      title={
        <span className="row gap-8 adm-drawer-title">
          {request.policyName ?? request.policyId}
          <Badge tone={statusTone(status)} size="sm" dot>
            {policyChangeStatusLabel(status)}
          </Badge>
          {view.stale && (
            <Badge tone="danger" size="sm" icon={<AlertTriangle size={10} aria-hidden="true" />}>
              Stale base version
            </Badge>
          )}
        </span>
      }
      subtitle={
        <>
          <span className="mono">{request.policyId}</span> · requested by {requesterLabel(request)} · {formatFullDateTime(request.createdAt)}
        </>
      }
      footer={
        <>
          <span className="sec-drawer-footer-note">
            <ShieldCheck size={12} aria-hidden="true" /> Maker-checker: the requester and approver must be different administrators. The backend
            enforces all rules and audits every decision.
          </span>
          <Link to={`/policies?focus=${encodeURIComponent(request.policyId)}`} className="btn btn--ghost btn--sm">
            <ArrowUpRight size={13} aria-hidden="true" /> Open policy
          </Link>
          {pending && canDecide && (
            <>
              <Button variant="danger" size="sm" icon={<XCircle size={13} />} onClick={() => onDecide('denied')}>
                Deny request
              </Button>
              <Button variant="primary" size="sm" icon={<CheckCircle2 size={13} />} onClick={() => onDecide('approved')}>
                Approve &amp; apply
              </Button>
            </>
          )}
        </>
      }
    >
      <div className="adm-request-detail">
        {view.selfRequested && (
          <div className="notice notice--warning" role="note">
            <Lock size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Self-approval blocked — you requested this change</span>
              You cannot decide your own request. The backend rejects the attempt with 403 SELF_APPROVAL_FORBIDDEN; another eligible approver
              must review it.
            </div>
          </div>
        )}
        {pending && view.stale && (
          <div className="notice notice--warning" role="note">
            <AlertTriangle size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Stale base version — the live policy has moved on</span>
              This request was proposed against <strong>{view.baseVersion}</strong>, but the live policy is now <strong>{view.currentVersion}</strong>.
              Approval is blocked by the backend with 409 POLICY_VERSION_STALE. Deny it or ask the requester to submit a fresh change request
              against the current version.
            </div>
          </div>
        )}
        {pending && view.expired && (
          <div className="notice notice--warning" role="note">
            <Clock size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">This request has expired</span>
              It expired at {formatFullDateTime(request.expiresAt)} ({formatRelative(request.expiresAt)}). The backend rejects decisions on
              expired requests with 409 CHANGE_REQUEST_EXPIRED; a new request is required.
            </div>
          </div>
        )}
        {pending && !canDecide && decisionReasons.length > 0 && (
          <div className="notice adm-inline-note" role="note">
            <Lock size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">You cannot decide this request</span>
              <ul className="adm-reason-list">
                {decisionReasons.map((reason) => (
                  <li key={reason}>{reason}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        <div className="adm-request-state">
          <div className={cx('adm-request-state__side', 'is-maker')}>
            <span className="adm-request-state__label">Maker · requested by</span>
            <span className="adm-request-state__name">{requesterLabel(request)}</span>
            <span className="adm-request-state__meta">
              <span className="mono">{request.requestedByAdminId}</span>
              <span className="adm-sep" aria-hidden="true">·</span>
              <span className="mono">{request.requestedByIdentityId}</span>
            </span>
            <span className="adm-request-state__time">{formatFullDateTime(request.createdAt)}</span>
          </div>
          <div className="adm-request-state__arrow" aria-hidden="true">
            →
          </div>
          <div className={cx('adm-request-state__side', 'is-checker')}>
            <span className="adm-request-state__label">Checker · approver</span>
            {approverLabel(request) ? (
              <>
                <span className="adm-request-state__name">{approverLabel(request)}</span>
                <span className="adm-request-state__meta">
                  {request.approverAdminId && <span className="mono">{request.approverAdminId}</span>}
                  {request.approverIdentityId && (
                    <>
                      <span className="adm-sep" aria-hidden="true">·</span>
                      <span className="mono">{request.approverIdentityId}</span>
                    </>
                  )}
                </span>
                <span className="adm-request-state__time">
                  {request.decidedAt ? `${formatFullDateTime(request.decidedAt)} · ${formatRelative(request.decidedAt)}` : 'Decision recorded'}
                </span>
              </>
            ) : (
              <>
                <span className="adm-request-state__name adm-sub">Awaiting an eligible approver</span>
                <span className="adm-request-state__meta">The maker and checker must be different administrators.</span>
                <span className="adm-request-state__time">Expires {formatFullDateTime(request.expiresAt)}</span>
              </>
            )}
          </div>
        </div>

        <div className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <GitPullRequest size={14} aria-hidden="true" /> Requested change
            </h3>
            <Badge tone={view.stale ? 'danger' : 'neutral'} size="sm">
              base <span className="mono">{view.baseVersion}</span> · current <span className="mono">{view.currentVersion}</span>
            </Badge>
          </div>
          <div className="adm-changenote">
            <span className="meta-label">Change note</span>
            <p>{request.changeNote}</p>
          </div>
          <div className="adm-proposal-head">
            <h4 className="adm-mfa-subtitle">Proposed fields</h4>
            <span className="adm-sub">
              {view.proposedFields && Object.keys(view.proposedFields).length > 0
                ? `${Object.keys(view.proposedFields).length} field override(s)`
                : 'No field overrides'}
            </span>
          </div>
          <ProposedFields request={request} currentPolicy={currentPolicy} />
          {request.appliedVersion && (
            <p className="adm-sub adm-applied-note">
              <CheckCircle2 size={12} aria-hidden="true" /> Applied as version <strong className="mono">{request.appliedVersion}</strong>.
            </p>
          )}
        </div>

        {decided && (
          <div className="sec-block">
            <div className="sec-block__head">
              <h3 className="sec-block__title">Decision record</h3>
              <Badge tone={request.status === 'approved' ? 'success' : 'danger'} size="sm" dot>
                {policyChangeStatusLabel(request.status)}
              </Badge>
            </div>
            <dl className="adm-decision-record">
              <div>
                <dt>Decision</dt>
                <dd>{request.status === 'approved' ? 'Approved and applied' : 'Denied'}</dd>
              </div>
              <div>
                <dt>Approver</dt>
                <dd>{approverLabel(request) ?? '—'}</dd>
              </div>
              <div>
                <dt>Decided at</dt>
                <dd>{request.decidedAt ? `${formatFullDateTime(request.decidedAt)} · ${formatRelative(request.decidedAt)}` : '—'}</dd>
              </div>
              <div>
                <dt>Applied version</dt>
                <dd className="mono">{request.appliedVersion ?? '—'}</dd>
              </div>
              <div className="adm-decision-record__wide">
                <dt>Decision note</dt>
                <dd>{request.decisionNote || <span className="adm-sub">No note recorded.</span>}</dd>
              </div>
            </dl>
          </div>
        )}

        <div className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">Request metadata</h3>
          </div>
          <dl className="sec-meta-grid">
            <div>
              <dt className="meta-label">Request ID</dt>
              <dd className="meta-value mono">{request.id}</dd>
            </div>
            <div>
              <dt className="meta-label">Policy ID</dt>
              <dd className="meta-value mono">{request.policyId}</dd>
            </div>
            <div>
              <dt className="meta-label">Base / current version</dt>
              <dd className="meta-value">
                <span className="mono">{view.baseVersion}</span> → <span className="mono">{view.currentVersion}</span>
              </dd>
            </div>
            <div>
              <dt className="meta-label">Created</dt>
              <dd className="meta-value">{formatFullDateTime(request.createdAt)}</dd>
            </div>
            <div>
              <dt className="meta-label">Expires</dt>
              <dd className="meta-value">
                {formatFullDateTime(request.expiresAt)} <span className="sec-sub">· {formatRelative(request.expiresAt)}</span>
              </dd>
            </div>
            <div>
              <dt className="meta-label">Decided</dt>
              <dd className="meta-value">{request.decidedAt ? formatFullDateTime(request.decidedAt) : '—'}</dd>
            </div>
            <div>
              <dt className="meta-label">Requester admin / identity</dt>
              <dd className="meta-value mono">
                {request.requestedByAdminId} · {request.requestedByIdentityId}
              </dd>
            </div>
            <div>
              <dt className="meta-label">Approver admin / identity</dt>
              <dd className="meta-value mono">
                {request.approverAdminId ?? '—'} · {request.approverIdentityId ?? '—'}
              </dd>
            </div>
            <div>
              <dt className="meta-label">Updated</dt>
              <dd className="meta-value">{request.updatedAt ? formatFullDateTime(request.updatedAt) : '—'}</dd>
            </div>
          </dl>
        </div>
      </div>
    </Drawer>
  );
}

/* -------------------------------------------------------------------------- */
/*  Page                                                                       */
/* -------------------------------------------------------------------------- */

export default function PolicyChanges() {
  const { user, can } = useAuth();
  const { policies, pushToast } = useConsole();
  const { refresh: refreshBootstrap } = useData();
  const [searchParams, setSearchParams] = useSearchParams();
  const [query, setQuery] = useState('');
  const [decisionState, setDecisionState] = useState<DecisionState | null>(null);

  const requestsRes = useApiResource(async () => {
    const res = await apiGet<PolicyChangeRequestListResponse>('/api/policy-change-requests');
    return res.changeRequests ?? res.requests ?? [];
  });
  const requests = useMemo(() => requestsRes.data ?? [], [requestsRes.data]);
  const [now] = useState(() => Date.now());

  const currentVersions = useMemo(() => {
    const map = new Map<string, string>();
    for (const policy of policies) map.set(policy.id, policy.version);
    return map;
  }, [policies]);

  const policyMap = useMemo(() => {
    const map = new Map<string, Record<string, unknown>>();
    for (const policy of policies) map.set(policy.id, policy as unknown as Record<string, unknown>);
    return map;
  }, [policies]);

  const focusId = searchParams.get('focus');
  const activeRequest = focusId ? (requests.find((request) => request.id === focusId) ?? null) : null;
  const invalidFocusId = focusId && !activeRequest ? focusId : null;

  function setFocus(id: string | null) {
    const next = new URLSearchParams(searchParams);
    if (id) next.set('focus', id);
    else next.delete('focus');
    setSearchParams(next, { replace: true });
  }

  const partitions = useMemo(
    () => partitionPolicyChanges(requests, currentVersions, user, now),
    [requests, currentVersions, user, now],
  );

  const rawTab = searchParams.get('tab');
  const tab: ChangeTab = rawTab === 'approved' || rawTab === 'denied' || rawTab === 'expired' || rawTab === 'all' ? rawTab : 'pending';
  function setTab(next: ChangeTab) {
    const params = new URLSearchParams(searchParams);
    params.delete('focus');
    if (next === 'pending') params.delete('tab');
    else params.set('tab', next);
    setSearchParams(params, { replace: true });
  }

  const baseRequests = partitions[tab];
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return baseRequests;
    return baseRequests.filter((request) => {
      const view = policyChangeView(request, currentVersions.get(request.policyId), user);
      return [
        request.id,
        request.policyId,
        request.policyName ?? '',
        request.changeNote,
        requesterLabel(request),
        approverLabel(request) ?? '',
        request.decisionNote ?? '',
        request.baseVersion,
        view.currentVersion,
        request.status,
      ]
        .join(' ')
        .toLowerCase()
        .includes(needle);
    });
  }, [baseRequests, query, currentVersions, user]);

  const canApprove = can('policies.approve') && can('approvals.decide');
  const canRead = can('policies.read');
  const forbidden = isForbiddenError(requestsRes.error);

  const pendingViews = partitions.pending.map((request) => ({
    request,
    view: policyChangeView(request, currentVersions.get(request.policyId), user),
  }));
  const readyForMe = pendingViews.filter(({ request }) => policyChangeDecision(request, currentVersions.get(request.policyId), user).allowed).length;
  const selfBlocked = pendingViews.filter(({ view }) => view.selfRequested).length;
  const staleCount = pendingViews.filter(({ view }) => view.stale).length;
  const expiredCount = pendingViews.filter(({ view }) => view.expired).length;

  const stats: SecurityStatItem[] = [
    {
      key: 'pending',
      label: 'Pending requests',
      value: partitions.pending.length,
      hint: `${selfBlocked} self-requested · ${staleCount} stale · ${expiredCount} past expiry`,
      icon: <Clock size={15} aria-hidden="true" />,
      tone: partitions.pending.length > 0 ? 'warning' : 'default',
    },
    {
      key: 'ready',
      label: 'Ready for your decision',
      value: readyForMe,
      hint: canApprove
        ? readyForMe > 0
          ? 'Eligible pending requests you can approve or deny'
          : 'No pending request is currently decidable by you'
        : 'Requires policies.approve and approvals.decide (and not Policy Admin)',
      icon: <ShieldCheck size={15} aria-hidden="true" />,
      tone: readyForMe > 0 ? 'accent' : 'default',
    },
    {
      key: 'approved',
      label: 'Approved & applied',
      value: partitions.approved.length,
      hint: 'Each approval applied a new immutable policy version',
      icon: <CheckCircle2 size={15} aria-hidden="true" />,
      tone: partitions.approved.length > 0 ? 'success' : 'default',
    },
    {
      key: 'denied',
      label: 'Denied',
      value: partitions.denied.length,
      hint: 'Denied or cancelled requests — live policy unchanged',
      icon: <XCircle size={15} aria-hidden="true" />,
      tone: partitions.denied.length > 0 ? 'danger' : 'default',
    },
    {
      key: 'expired',
      label: 'Expired',
      value: partitions.expired.length,
      hint: 'Unapproved requests past their 24h decision window',
      icon: <AlertTriangle size={15} aria-hidden="true" />,
      tone: partitions.expired.length > 0 ? 'violet' : 'default',
    },
  ];

  const tabs: TabItem[] = [
    { id: 'pending', label: 'Pending', count: partitions.pending.length, icon: <Clock size={13} aria-hidden="true" /> },
    { id: 'approved', label: 'Approved', count: partitions.approved.length, icon: <CheckCircle2 size={13} aria-hidden="true" /> },
    { id: 'denied', label: 'Denied', count: partitions.denied.length, icon: <XCircle size={13} aria-hidden="true" /> },
    { id: 'expired', label: 'Expired', count: partitions.expired.length, icon: <AlertTriangle size={13} aria-hidden="true" /> },
    { id: 'all', label: 'All', count: requests.length },
  ];

  const columns: Column<PolicyChangeRequest>[] = [
    {
      key: 'policy',
      header: 'Policy & change note',
      sortable: true,
      sortValue: (request) => request.policyName ?? request.policyId,
      render: (request) => (
        <div className="adm-request-cell">
          <span className="adm-request-cell__policy">{request.policyName ?? request.policyId}</span>
          <span className="adm-request-cell__meta">
            <span className="id-text">{request.policyId}</span>
            <span className="adm-sep" aria-hidden="true">·</span>
            <span className="id-text">{request.id}</span>
          </span>
          <span className="adm-request-cell__note" title={request.changeNote}>
            {request.changeNote}
          </span>
        </div>
      ),
    },
    {
      key: 'version',
      header: 'Version',
      width: '148px',
      sortable: true,
      sortValue: (request) => request.baseVersion,
      render: (request) => {
        const view = policyChangeView(request, currentVersions.get(request.policyId), user);
        const pending = request.status === 'pending' && !view.expired;
        return (
          <div className="adm-version-cell">
            <span className="adm-version-cell__pair">
              <span className="mono">{view.baseVersion}</span>
              <span className="adm-version-arrow" aria-hidden="true">→</span>
              <span className="mono">{view.currentVersion}</span>
            </span>
            <span className="adm-version-cell__labels">
              <span className="adm-sub">base → live</span>
              {pending && view.stale && (
                <Badge tone="danger" size="sm" icon={<AlertTriangle size={10} aria-hidden="true" />}>
                  Stale
                </Badge>
              )}
              {pending && !view.stale && (
                <Badge tone="success" size="sm" dot>
                  Current base
                </Badge>
              )}
            </span>
            <span className="adm-sub">
              {(() => {
                const count = view.proposedFields ? Object.keys(view.proposedFields).length : 0;
                return count > 0 ? `${count} field override${count === 1 ? '' : 's'}` : 'no field overrides';
              })()}
            </span>
          </div>
        );
      },
    },
    {
      key: 'requester',
      header: 'Requester (maker)',
      width: '164px',
      sortable: true,
      sortValue: (request) => requesterLabel(request),
      render: (request) => {
        const view = policyChangeView(request, currentVersions.get(request.policyId), user);
        return (
          <div className="adm-person-cell">
            <span className="adm-person-cell__name">{requesterLabel(request)}</span>
            <span className="adm-person-cell__meta mono">{request.requestedByAdminId}</span>
            {view.selfRequested && (
              <Badge tone="warning" size="sm" icon={<Lock size={10} aria-hidden="true" />} title="You requested this change — self-approval is blocked by the backend">
                You · self-approval blocked
              </Badge>
            )}
          </div>
        );
      },
    },
    {
      key: 'approver',
      header: 'Approver (checker)',
      width: '168px',
      sortable: true,
      sortValue: (request) => approverLabel(request) ?? '',
      render: (request) => {
        const approver = approverLabel(request);
        if (approver) {
          return (
            <div className="adm-person-cell">
              <span className="adm-person-cell__name">{approver}</span>
              <span className="adm-person-cell__meta mono">{request.approverAdminId ?? request.approverIdentityId ?? '—'}</span>
              {request.decidedAt && <span className="adm-sub">{formatRelative(request.decidedAt)}</span>}
            </div>
          );
        }
        return (
          <div className="adm-person-cell">
            <span className="adm-person-cell__name adm-sub">
              {request.status === 'expired' ? 'No decision' : 'Awaiting decision'}
            </span>
            <span className="adm-person-cell__meta adm-sub">maker ≠ checker</span>
          </div>
        );
      },
    },
    {
      key: 'status',
      header: 'Status',
      width: '132px',
      sortable: true,
      sortValue: (request) => request.status,
      render: (request) => {
        const view = policyChangeView(request, currentVersions.get(request.policyId), user);
        const status = effectiveStatus(view);
        return (
          <div className="adm-status-cell">
            <Badge tone={statusTone(status)} size="sm" dot>
              {policyChangeStatusLabel(status)}
            </Badge>
            {request.status === 'expired' && request.expiresAt && <span className="adm-sub">{formatRelative(request.expiresAt)}</span>}
          </div>
        );
      },
    },
    {
      key: 'expires',
      header: 'Expiry',
      width: '118px',
      sortable: true,
      sortValue: (request) => new Date(request.expiresAt).getTime(),
      render: (request) => {
        const decided = request.status === 'approved' || request.status === 'denied' || request.status === 'cancelled';
        if (decided) {
          return (
            <span className="adm-sub" title={request.expiresAt}>
              closed
            </span>
          );
        }
        const view = policyChangeView(request, currentVersions.get(request.policyId), user);
        return (
          <span className={cx('adm-expiry', view.expired && 'is-expired')} title={`Expires ${formatFullDateTime(request.expiresAt)}`}>
            {view.expired ? `expired ${formatRelative(request.expiresAt)}` : formatRelative(request.expiresAt)}
            <span className="adm-sub">{formatDateTime(request.expiresAt)}</span>
          </span>
        );
      },
    },
    {
      key: 'actions',
      header: 'Review',
      width: '100px',
      align: 'right',
      render: (request) => (
        <Button
          variant="secondary"
          size="sm"
          icon={<ArrowUpRight size={13} />}
          onClick={(event) => {
            event.stopPropagation();
            setFocus(request.id);
          }}
          aria-label={`Review change request for ${request.policyName ?? request.policyId}`}
        >
          Review
        </Button>
      ),
    },
  ];

  const activeView = activeRequest ? policyChangeView(activeRequest, currentVersions.get(activeRequest.policyId), user) : null;
  const activeDecision = activeRequest
    ? policyChangeDecision(activeRequest, currentVersions.get(activeRequest.policyId), user)
    : { allowed: false, reasons: [] as string[] };

  function openDecision(decision: 'approved' | 'denied') {
    if (!activeRequest) return;
    setDecisionState({ request: activeRequest, decision });
  }

  async function handleDecided(decision: 'approved' | 'denied', result: PolicyChangeRequestMutationResponse | null) {
    const target = decisionState?.request;
    setDecisionState(null);
    setFocus(null);
    await Promise.all([requestsRes.reload(), refreshBootstrap()]);
    if (!target) return;
    const policyName = target.policyName ?? target.policyId;
    const appliedVersion = result?.changeRequest?.appliedVersion ?? result?.policy?.version;
    if (decision === 'approved') {
      pushToast(
        `Change to ${policyName} was approved and applied${appliedVersion ? ` as ${appliedVersion}` : ''}. New gateway evaluations use the new version immediately.`,
        'success',
        'Policy change approved',
      );
    } else {
      pushToast(`Change to ${policyName} was denied. The live policy is unchanged and the decision note is recorded.`, 'warning', 'Policy change denied');
    }
  }

  return (
    <div className="page sec-page adm-page">
      <PageHeader
        eyebrow="Security control · Maker-checker"
        title="Policy Changes"
        description="Review policy change requests proposed by makers and decided by a different approver. Approving a request applies the proposed fields as a new immutable policy version; denying leaves the live policy unchanged. Every decision is bound to the base version, recorded against both operators and written to the audit chain."
        demo={false}
        meta={
          <>
            <span className="adm-meta-inline">
              <span className="status-dot status-dot--green" aria-hidden="true" />
              LIVE LOCAL policy registry · maker-checker · backend-enforced
            </span>
            <span className="adm-meta-sep" aria-hidden="true">·</span>
            <span>
              Signed in as <strong>{user?.displayName}</strong> ({user?.roleName ?? user?.role}) ·{' '}
              {canApprove ? 'eligible to decide' : 'decision requires policies.approve + approvals.decide'}
            </span>
          </>
        }
        actions={
          <>
            <Link to="/policies" className="btn btn--secondary">
              <ShieldCheck size={14} aria-hidden="true" /> Security policies
            </Link>
            <Link to="/approvals" className="btn btn--ghost">
              Tool approvals
            </Link>
          </>
        }
      />

      <div className="notice sec-banner" role="note">
        <GitPullRequest size={16} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">Maker-checker: a different administrator must approve every policy change</span>
          A maker submits a change request from <Link to="/policies" className="link">Security Policies</Link> with a change note and optional
          field overrides. A checker with <span className="mono">policies.approve</span> + <span className="mono">approvals.decide</span>{' '}
          (not the requester, not Policy Admin) approves or denies with a required note. Self-approval is rejected by the backend (403
          SELF_APPROVAL_FORBIDDEN), and approvals against a superseded base version are rejected as stale (409 POLICY_VERSION_STALE).
          Super Admin direct publish remains available as an audited emergency path on Security Policies; all other roles must use this
          maker-checker flow.
        </div>
      </div>

      {requestsRes.data && <SecurityStatStrip items={stats} ariaLabel="Policy change request summary" />}

      <div className="adm-tabs-row">
        <Tabs items={tabs} active={tab} onChange={(id) => setTab(id as ChangeTab)} ariaLabel="Policy change request states" />
        <div className="row gap-8">
          {!canRead && (
            <Badge tone="warning" size="sm" icon={<Lock size={10} aria-hidden="true" />}>
              Missing policies.read
            </Badge>
          )}
          <Button
            variant="ghost"
            size="sm"
            icon={<RefreshCw size={13} className={requestsRes.refreshing || requestsRes.loading ? 'spin' : undefined} />}
            loading={requestsRes.refreshing}
            onClick={() => void Promise.all([requestsRes.reload(), refreshBootstrap()])}
          >
            Refresh
          </Button>
        </div>
      </div>

      {invalidFocusId && (
        <div className="notice notice--warning sec-banner" role="status">
          <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">Change request “{invalidFocusId}” was not found</span>
            It is not in the current policy change request list.{' '}
            <button type="button" className="link" onClick={() => setFocus(null)}>
              Clear focus
            </button>
          </div>
        </div>
      )}

      <section className="panel sec-table-panel adm-requests-panel" aria-labelledby="adm-requests-title">
        <div className="panel__header">
          <div>
            <h2 className="panel__title" id="adm-requests-title">
              {tab === 'pending'
                ? 'Pending change requests'
                : tab === 'approved'
                  ? 'Approved change requests'
                  : tab === 'denied'
                    ? 'Denied change requests'
                    : tab === 'expired'
                      ? 'Expired change requests'
                      : 'All change requests'}
            </h2>
            <p className="panel__subtitle">
              Source: <span className="mono">GET /api/policy-change-requests</span> · version staleness compared with the live policy
              registry · click a row to review the proposal and decide.
            </p>
          </div>
          <span className="sec-result-count" aria-live="polite">
            <strong>{filtered.length}</strong> / {baseRequests.length}
          </span>
        </div>

        <div className="sec-toolbar" role="search" aria-label="Search policy change requests">
          <SearchInput
            value={query}
            onChange={setQuery}
            placeholder="Search policy, requester, approver, note, request ID…"
            ariaLabel="Search policy change requests"
            className="sec-toolbar__search"
          />
          {query.trim() && (
            <button type="button" className="link sec-toolbar__clear" onClick={() => setQuery('')}>
              Clear search
            </button>
          )}
        </div>

        <div className="sec-result-meta">
          <span>
            Showing <strong className="tabular">{filtered.length}</strong> of <strong className="tabular">{baseRequests.length}</strong>{' '}
            {tab === 'all' ? 'change requests' : `${tab} change requests`}
            {query.trim() ? ' · search active' : ''}
          </span>
          <span className="sec-result-meta__hint">
            <Info size={11} aria-hidden="true" /> {canApprove ? 'You can decide eligible requests; self-requested, stale or expired requests are blocked.' : 'Your role can review requests but not decide them.'}
          </span>
        </div>

        {requestsRes.loading && !requestsRes.data ? (
          <LoadingState label="Loading policy change requests…" description="Reading maker-checker requests from the local gateway." />
        ) : requestsRes.error && !requestsRes.data ? (
          <ErrorState
            title={forbidden ? 'Policy change requests are restricted' : 'Unable to load policy change requests'}
            description={
              forbidden
                ? `Your role does not include the policies.read permission. Ask a Super Admin to grant it. Backend response: ${errorWithCode(requestsRes.error)}`
                : `The backend did not return policy change requests. ${errorWithCode(requestsRes.error)}`
            }
            onRetry={() => void requestsRes.reload()}
          />
        ) : (
          <DataTable
            columns={columns}
            rows={filtered}
            rowKey={(request) => request.id}
            onRowClick={(request) => setFocus(request.id)}
            rowAriaLabel={(request) => `Review change request for ${request.policyName ?? request.policyId}, ${request.id}`}
            initialSort={{ key: 'policy', direction: 'asc' }}
            pageSize={25}
            highlightedRowKey={activeRequest?.id ?? null}
            ariaLabel="Policy change requests"
            caption="Maker-checker policy change requests"
            emptyTitle={
              tab === 'pending'
                ? 'No pending policy change requests'
                : requests.length === 0
                  ? 'No policy change requests yet'
                  : `No ${tab === 'all' ? '' : `${tab} `}change requests match this view`
            }
            emptyDescription={
              tab === 'pending'
                ? 'When a policy administrator or security administrator submits a change request from Security Policies, it appears here for a different approver to decide.'
                : 'Switch tabs or clear the search to review other policy change requests.'
            }
            emptyAction={
              tab === 'pending' ? (
                <Link to="/policies" className="btn btn--secondary btn--sm">
                  <ShieldCheck size={13} aria-hidden="true" /> Open Security Policies
                </Link>
              ) : undefined
            }
          />
        )}
      </section>

      {activeRequest && activeView && (
        <RequestDrawer
          key={activeRequest.id}
          request={activeRequest}
          view={activeView}
          canDecide={activeDecision.allowed && activeRequest.status === 'pending' && !activeView.stale && !activeView.expired}
          decisionReasons={activeDecision.reasons}
          currentPolicy={policyMap.get(activeRequest.policyId)}
          onClose={() => setFocus(null)}
          onDecide={openDecision}
        />
      )}

      {decisionState && (
        <DecisionModal
          key={`${decisionState.request.id}:${decisionState.decision}`}
          state={decisionState}
          currentVersion={currentVersions.get(decisionState.request.policyId)}
          onClose={() => setDecisionState(null)}
          onDone={handleDecided}
        />
      )}
    </div>
  );
}
