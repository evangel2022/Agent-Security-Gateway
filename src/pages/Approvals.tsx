import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowUpRight,
  Ban,
  Bot,
  CheckCircle2,
  CircleAlert,
  Clock3,
  FileKey2,
  Info,
  Link2,
  Loader2,
  LockKeyhole,
  RefreshCw,
  RotateCcw,
  SearchX,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Timer,
  UserRound,
  XCircle,
} from 'lucide-react';
import {
  ApprovalStatusBadge,
  Badge,
  Button,
  CopyButton,
  DataTable,
  Drawer,
  EmptyState,
  FilterSelect,
  Modal,
  PageHeader,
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
import { apiErrorMessage } from '../lib/api';
import {
  cx,
  formatDateTime,
  formatFullDateTime,
  formatTime,
  severityRank,
} from '../lib/format';
import { agentById, identityById, policyById, toolById } from '../data';
import { useConsole } from '../state/ConsoleContext';
import { useData } from '../state/DataContext';
import type { Approval, ApprovalStatus, BindingPreview } from '../types';
import '../styles/security.css';

/* -------------------------------------------------------------------------- */
/*  Local helpers                                                              */
/* -------------------------------------------------------------------------- */

type ApprovalTab = 'all' | ApprovalStatus;
type Decision = 'approved' | 'denied';
type SortId = 'expiry-asc' | 'expiry-desc' | 'created-desc' | 'created-asc' | 'risk-desc' | 'risk-asc';

const TAB_OPTIONS: Array<{ id: ApprovalTab; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'pending', label: 'Pending' },
  { id: 'approved', label: 'Approved' },
  { id: 'denied', label: 'Denied' },
  { id: 'expired', label: 'Expired' },
];

const SORT_OPTIONS = [
  { value: 'expiry-asc', label: 'Expiry · soonest first' },
  { value: 'expiry-desc', label: 'Expiry · latest first' },
  { value: 'created-desc', label: 'Created · newest first' },
  { value: 'created-asc', label: 'Created · oldest first' },
  { value: 'risk-desc', label: 'Risk · highest first' },
  { value: 'risk-asc', label: 'Risk · lowest first' },
];

const RISK_OPTIONS = [
  { value: 'all', label: 'All risk levels' },
  { value: 'critical', label: 'Critical risk' },
  { value: 'high', label: 'High risk' },
  { value: 'medium', label: 'Medium risk' },
  { value: 'low', label: 'Low risk' },
];

const HOUR_MS = 60 * 60 * 1000;
const MIN_DECISION_NOTE = 4;
const POLL_MS = 10_000;

const APPROVAL_RESULT_LABEL: Record<ApprovalStatus, string> = {
  pending: 'Pending',
  approved: 'Approved',
  denied: 'Denied',
  expired: 'Expired',
};

const APPROVAL_RESULT_TONE: Record<ApprovalStatus, BadgeTone> = {
  pending: 'warning',
  approved: 'success',
  denied: 'danger',
  expired: 'neutral',
};

interface ExecutionResult {
  raw: string | null;
  label: string;
  tone: BadgeTone;
  note: string;
}

function isApprovalTab(value: string | null): value is ApprovalTab {
  return value !== null && TAB_OPTIONS.some((tab) => tab.id === value);
}

/**
 * The backend expires pending and approved-but-unconsumed approvals lazily. Derive the
 * effective state from the real clock as well so an open page never offers a decision on
 * an approval whose window has already closed.
 */
function effectiveApprovalStatus(approval: Approval, nowMs: number): ApprovalStatus {
  if ((approval.status === 'pending' || approval.status === 'approved') && !approval.consumedAt) {
    if (new Date(approval.expiresAt).getTime() <= nowMs) return 'expired';
  }
  return approval.status;
}

function executionResultFor(approval: Approval, effStatus: ApprovalStatus): ExecutionResult {
  const raw = approval.executionStatus ?? null;
  if (raw === 'succeeded') {
    return {
      raw,
      label: 'Succeeded',
      tone: 'success',
      note: 'The approval was consumed and the bound tool execution completed.',
    };
  }
  if (raw === 'failed') {
    return {
      raw,
      label: 'Failed',
      tone: 'danger',
      note: 'The approval was consumed, but the bound tool execution failed. It cannot be replayed.',
    };
  }
  if (raw === 'executing') {
    return {
      raw,
      label: 'Executing',
      tone: 'info',
      note: 'The approval has been consumed and the bound execution is in flight.',
    };
  }
  if (approval.consumedAt) {
    return {
      raw,
      label: 'Consumed · result pending',
      tone: 'info',
      note: 'Consumption was recorded; the execution result has not been attached yet.',
    };
  }
  if (effStatus === 'approved') {
    return {
      raw: null,
      label: 'Awaiting execution',
      tone: 'neutral',
      note: 'Approved but not yet consumed. The paused tool call must retry with the bound parameters before expiry.',
    };
  }
  if (effStatus === 'denied') {
    return {
      raw: null,
      label: 'Not executed',
      tone: 'neutral',
      note: 'The request was denied, so the approval can never authorize execution.',
    };
  }
  if (effStatus === 'expired') {
    return {
      raw: null,
      label: 'Not executed',
      tone: 'neutral',
      note: 'The approval window closed before the binding could be consumed.',
    };
  }
  return {
    raw: null,
    label: 'Not started',
    tone: 'neutral',
    note: 'No execution has been attempted; the request is still awaiting a human decision.',
  };
}

function approvalResultNote(effStatus: ApprovalStatus, consumed: boolean): string {
  switch (effStatus) {
    case 'pending':
      return 'No decision recorded yet. The bound tool call is paused and cannot execute.';
    case 'approved':
      return consumed
        ? 'Human approval was recorded and has since been consumed by the matching retry.'
        : 'Human approval recorded. The binding is live until expiry and may be consumed once.';
    case 'denied':
      return 'The approver denied the request. No execution is authorized.';
    default:
      return 'The approval window closed. Any recorded decision is no longer executable.';
  }
}

/** Human-readable countdown for an approval window, computed against the live clock. */
function formatCountdown(targetIso: string, nowMs: number): string {
  const diff = new Date(targetIso).getTime() - nowMs;
  if (!Number.isFinite(diff)) return '—';
  const abs = Math.abs(diff);
  const totalSeconds = Math.floor(abs / 1000);
  const days = Math.floor(totalSeconds / 86_400);
  const hours = Math.floor((totalSeconds % 86_400) / 3_600);
  const mins = Math.floor((totalSeconds % 3_600) / 60);
  const secs = totalSeconds % 60;
  let label: string;
  if (days > 0) label = `${days}d ${hours}h`;
  else if (hours > 0) label = `${hours}h ${String(mins).padStart(2, '0')}m`;
  else if (mins > 0) label = `${mins}m ${String(secs).padStart(2, '0')}s`;
  else label = `${secs}s`;
  return diff > 0 ? `in ${label}` : `${label} ago`;
}

function expirySummary(approval: Approval, effStatus: ApprovalStatus, nowMs: number): string {
  const remaining = new Date(approval.expiresAt).getTime() - nowMs;
  if (effStatus === 'expired') {
    return remaining > 0 ? 'window closed' : `expired ${formatCountdown(approval.expiresAt, nowMs)}`;
  }
  if (effStatus === 'approved' && approval.consumedAt) return 'consumed · window spent';
  if (effStatus === 'denied') return 'denied before expiry';
  return `expires ${formatCountdown(approval.expiresAt, nowMs)}`;
}

function approvalSearchText(approval: Approval): string {
  const agent = approval.agentId ? agentById.get(approval.agentId) : undefined;
  const tool = approval.toolId ? toolById.get(approval.toolId) : undefined;
  const identity = identityById.get(approval.identityId);
  const policy = policyById.get(approval.policyId);
  return [
    approval.id,
    approval.title,
    approval.requester,
    approval.requesterType,
    approval.agentId,
    agent?.name,
    approval.agentName,
    approval.identityId,
    identity?.displayName,
    identity?.principal,
    approval.toolId,
    approval.toolName,
    approval.toolMcpName,
    tool?.name,
    approval.targetResource,
    approval.action,
    approval.parameterSummary,
    approval.policyId,
    approval.policyName,
    policy?.name,
    approval.policyVersion,
    approval.traceId,
    approval.requestId,
    approval.decisionId,
    approval.approver,
    approval.approverIdentityId,
    approval.binding.argsDigest,
    approval.binding.nonce,
    approval.approvalResult,
    approval.executionStatus,
    approval.executionId,
    approval.consumedRequestId,
    approval.consumedTraceId,
    'tool execution',
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
}

function sortApprovals(list: Approval[], sort: SortId): Approval[] {
  const byExpiry = (a: Approval, b: Approval) =>
    new Date(a.expiresAt).getTime() - new Date(b.expiresAt).getTime();
  const byCreated = (a: Approval, b: Approval) =>
    new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
  const byRisk = (a: Approval, b: Approval) => severityRank(a.riskLevel) - severityRank(b.riskLevel);
  const tie = (a: Approval, b: Approval) =>
    byExpiry(a, b) || byCreated(a, b) || a.id.localeCompare(b.id);
  const comparators: Record<SortId, (a: Approval, b: Approval) => number> = {
    'expiry-asc': byExpiry,
    'expiry-desc': (a, b) => -byExpiry(a, b),
    'created-desc': (a, b) => -byCreated(a, b),
    'created-asc': byCreated,
    'risk-desc': (a, b) => -byRisk(a, b) || byExpiry(a, b),
    'risk-asc': (a, b) => byRisk(a, b) || byExpiry(a, b),
  };
  return [...list].sort((a, b) => comparators[sort](a, b) || tie(a, b));
}

/** Tick once per second so expiry countdowns and effective state stay honest. */
function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState<number>(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}

/**
 * Refresh the live bootstrap while the page is visible so externally consumed, expired or
 * newly created approvals show up without a manual reload.
 */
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

function MetaItem({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="meta-item">
      <span className="meta-label">{label}</span>
      <div className="meta-value">{children}</div>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/*  Approval detail drawer                                                     */
/* -------------------------------------------------------------------------- */

function ApprovalDetail({
  approval,
  nowMs,
  onClose,
  onRequestDecision,
}: {
  approval: Approval;
  nowMs: number;
  onClose: () => void;
  onRequestDecision: (decision: Decision) => void;
}) {
  const { previewApproval, policies } = useConsole();
  const [preview, setPreview] = useState<BindingPreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const previewSeq = useRef(0);

  const runPreview = useCallback(async () => {
    const seq = ++previewSeq.current;
    setPreviewLoading(true);
    setPreviewError(null);
    try {
      const result = await previewApproval(approval.id);
      if (seq === previewSeq.current) setPreview(result);
    } catch (err) {
      if (seq === previewSeq.current) {
        setPreview(null);
        setPreviewError(apiErrorMessage(err));
      }
    } finally {
      if (seq === previewSeq.current) setPreviewLoading(false);
    }
  }, [approval.id, previewApproval]);

  // Auto-run the real backend preview whenever the binding (or its state) changes.
  // Scheduled so the drawer mounts first and the effect itself never sets state synchronously.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      void runPreview();
    }, 80);
    return () => {
      window.clearTimeout(timer);
      previewSeq.current += 1;
    };
  }, [
    runPreview,
    approval.status,
    approval.consumedAt,
    approval.decidedAt,
    approval.approvalResult,
    approval.executionStatus,
    approval.expiresAt,
  ]);

  const effStatus = effectiveApprovalStatus(approval, nowMs);
  const isPending = effStatus === 'pending' && !approval.consumedAt;
  const isExpired = effStatus === 'expired';
  const isApproved = effStatus === 'approved';
  const isDenied = effStatus === 'denied';
  const exec = executionResultFor(approval, effStatus);

  const agent = approval.agentId ? agentById.get(approval.agentId) : undefined;
  const identity = identityById.get(approval.identityId);
  const tool = approval.toolId ? toolById.get(approval.toolId) : undefined;
  const policy = policyById.get(approval.policyId) ?? policies.find((item) => item.id === approval.policyId);
  const policyName = approval.policyName ?? policy?.name ?? approval.policyId;
  const boundPolicyVersion = approval.policyVersion ?? approval.binding.policyVersion ?? '—';
  const currentPolicyVersion = policy?.version;
  const toolName = approval.toolName ?? tool?.name ?? approval.toolId ?? 'Tool';
  const agentName = approval.agentName ?? agent?.name ?? approval.requester;
  const approverIdentityId =
    approval.approverIdentityId ?? approval.binding.approverIdentityId ?? '—';
  const remaining = new Date(approval.expiresAt).getTime() - nowMs;
  const soon = (isPending || (isApproved && !approval.consumedAt)) && remaining > 0 && remaining <= HOUR_MS;

  const policyLink = `/policies?focus=${encodeURIComponent(approval.policyId)}`;
  const traceLink = `/audit?trace=${encodeURIComponent(approval.traceId)}`;
  const identityLink = `/identity?focus=${encodeURIComponent(approval.identityId)}`;

  const expiryLabel = (() => {
    if (effStatus === 'expired') {
      return remaining > 0 ? 'window closed' : `expired ${formatCountdown(approval.expiresAt, nowMs)}`;
    }
    if (isApproved && approval.consumedAt) return 'consumed · single-use window spent';
    if (isDenied) return 'denied before expiry';
    return `expires ${formatCountdown(approval.expiresAt, nowMs)}`;
  })();

  return (
    <Drawer
      open
      onClose={onClose}
      size="xl"
      className="sec-drawer sec-approval-drawer"
      eyebrow="Approval request · tool execution"
      title={approval.title}
      subtitle={
        <span className="sec-drawer-sub">
          <span className="id-text">{approval.id}</span>
          <span className="sec-sep" aria-hidden="true">·</span>
          Requested by {agentName}
        </span>
      }
      meta={
        <div className="sec-drawer-meta">
          <ApprovalStatusBadge status={effStatus} />
          <RiskBadge level={approval.riskLevel} size="sm" />
          <Badge tone="info" size="sm" icon={<FileKey2 size={10} aria-hidden="true" />}>
            Tool execution
          </Badge>
        </div>
      }
      footer={
        isPending ? (
          <>
            <span className="sec-drawer-footer-note">
              Live decision · approves a single-use binding, does not execute the tool
            </span>
            <Button variant="ghost" onClick={onClose}>
              Close
            </Button>
            <Button
              variant="danger"
              icon={<Ban size={13} aria-hidden="true" />}
              onClick={() => onRequestDecision('denied')}
            >
              Deny request
            </Button>
            <Button
              variant="success"
              icon={<ShieldCheck size={13} aria-hidden="true" />}
              onClick={() => onRequestDecision('approved')}
            >
              Approve request
            </Button>
          </>
        ) : (
          <>
            <span className="sec-drawer-footer-note">
              {isApproved && approval.consumedAt
                ? 'Consumed · single-use · replay rejected'
                : isApproved
                  ? 'Approved · awaiting the bound retry before expiry'
                  : isExpired
                    ? 'Expired · no decision or execution is possible'
                    : 'Denied · the bound tool call cannot execute'}
            </span>
            <Button variant="ghost" onClick={onClose}>
              Close
            </Button>
            <Link to={traceLink} className="btn btn--secondary">
              View audit trace <ArrowUpRight size={12} aria-hidden="true" />
            </Link>
          </>
        )
      }
    >
      <div className="sec-tabpanel sec-approval-body">
        {isPending && (
          <div className="sec-apr-state is-pending">
            <span className="sec-apr-state__icon" aria-hidden="true">
              <Clock3 size={17} />
            </span>
            <div className="sec-apr-state__copy">
              <span className="eyebrow">Awaiting human decision</span>
              <strong className="sec-apr-state__title">Approve or deny this bound tool execution</strong>
              <p>
                Expires {formatFullDateTime(approval.expiresAt)}
                <span className="sec-sep" aria-hidden="true">·</span>
                <span className={soon ? 'sec-apr-amber' : undefined}>
                  {formatCountdown(approval.expiresAt, nowMs)}
                </span>
                . Approving records a single-use approval for this exact request, trace, argument
                digest and policy version. The paused tool call executes only if the agent retries
                before expiry with the same bound parameters. Nothing executes at decision time.
              </p>
            </div>
          </div>
        )}

        {isApproved && approval.consumedAt && (
          <div className="sec-apr-state is-approved">
            <span className="sec-apr-state__icon" aria-hidden="true">
              <CheckCircle2 size={17} />
            </span>
            <div className="sec-apr-state__copy">
              <span className="eyebrow">Approval consumed · single-use</span>
              <strong className="sec-apr-state__title">
                Approved by {approval.approver} · execution {exec.label.toLowerCase()}
              </strong>
              <p>
                Decided {formatFullDateTime(approval.decidedAt ?? approval.createdAt)}
                {approval.consumedAt
                  ? `, consumed ${formatFullDateTime(approval.consumedAt)} by request ${approval.consumedRequestId ?? '—'}`
                  : ''}
                . The approval has been consumed and cannot be used again — a replay attempt is
                rejected by the gateway.
              </p>
            </div>
          </div>
        )}

        {isApproved && !approval.consumedAt && (
          <div className="sec-apr-state is-approved">
            <span className="sec-apr-state__icon" aria-hidden="true">
              <ShieldCheck size={17} />
            </span>
            <div className="sec-apr-state__copy">
              <span className="eyebrow">Approved — awaiting execution</span>
              <strong className="sec-apr-state__title">Approved by {approval.approver}</strong>
              <p>
                Decided {formatFullDateTime(approval.decidedAt ?? approval.createdAt)}. This
                single-use approval is live until {formatFullDateTime(approval.expiresAt)} (
                {formatCountdown(approval.expiresAt, nowMs)}). It has not been consumed yet — the
                paused tool call must retry with the same bound parameters and policy version before
                the window closes.
              </p>
            </div>
          </div>
        )}

        {isDenied && (
          <div className="sec-apr-state is-denied">
            <span className="sec-apr-state__icon" aria-hidden="true">
              <Ban size={17} />
            </span>
            <div className="sec-apr-state__copy">
              <span className="eyebrow">Decision recorded</span>
              <strong className="sec-apr-state__title">Denied by {approval.approver}</strong>
              <p>
                Decided {formatFullDateTime(approval.decidedAt ?? approval.createdAt)}. The bound
                tool call cannot execute and this approval cannot be decided again; the requester
                needs a fresh request and a new decision.
              </p>
            </div>
          </div>
        )}

        {isExpired && (
          <div className="sec-apr-state is-expired">
            <span className="sec-apr-state__icon" aria-hidden="true">
              <XCircle size={17} />
            </span>
            <div className="sec-apr-state__copy">
              <span className="eyebrow">Not actionable</span>
              <strong className="sec-apr-state__title">
                {approval.decidedAt
                  ? 'Approval expired before it was consumed'
                  : 'Expired before a decision'}
              </strong>
              <p>
                {approval.decidedAt
                  ? `A decision was recorded ${formatFullDateTime(approval.decidedAt)}, but the approval window closed ${formatFullDateTime(approval.expiresAt)} before the binding was consumed. No execution is authorized; a fresh approval is required.`
                  : `The approval window closed ${formatFullDateTime(approval.expiresAt)} without a decision. No approver action was recorded and no execution is authorized; resubmit a fresh request if the action is still needed.`}
              </p>
            </div>
          </div>
        )}

        <div className="apr-outcomes" aria-label="Approval result and execution result">
          <div className={cx('apr-outcome', `apr-outcome--${effStatus}`)}>
            <div className="apr-outcome__head">
              <span className="apr-outcome__label">Approval result</span>
              <Badge tone={APPROVAL_RESULT_TONE[effStatus]} dot size="sm">
                {APPROVAL_RESULT_LABEL[effStatus]}
              </Badge>
            </div>
            <div className="apr-outcome__value">{APPROVAL_RESULT_LABEL[effStatus]}</div>
            <p className="apr-outcome__note">
              {approvalResultNote(effStatus, Boolean(approval.consumedAt))}
            </p>
            <div className="apr-outcome__raw">
              <span>approvalResult</span>
              <code>{approval.approvalResult ?? 'null'}</code>
            </div>
          </div>
          <div className={cx('apr-outcome', `apr-outcome--exec-${exec.tone}`)}>
            <div className="apr-outcome__head">
              <span className="apr-outcome__label">Execution result</span>
              <Badge tone={exec.tone} dot size="sm">
                {exec.label}
              </Badge>
            </div>
            <div className="apr-outcome__value">{exec.label}</div>
            <p className="apr-outcome__note">{exec.note}</p>
            <div className="apr-outcome__raw">
              <span>executionStatus</span>
              <code>{exec.raw ?? 'null'}</code>
            </div>
          </div>
        </div>

        <section className="sec-block" aria-labelledby="sec-exec-evidence-title">
          <div className="sec-block__head">
            <h3 className="sec-block__title" id="sec-exec-evidence-title">
              <ShieldCheck size={14} aria-hidden="true" /> Execution &amp; replay evidence
            </h3>
            <Badge tone={approval.consumedAt ? 'info' : 'neutral'} size="sm" dot>
              {approval.consumedAt ? 'Consumed · single-use' : 'Not consumed'}
            </Badge>
          </div>
          {approval.consumedAt ? (
            <div className="notice notice--info sec-inline-notice">
              <LockKeyhole size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">Approval consumed — replay is rejected</span>
                Consumption was recorded at {formatFullDateTime(approval.consumedAt)}. The binding
                nonce and argument digest are spent; the gateway refuses a second execution with
                this approval even if the original request is repeated.
              </div>
            </div>
          ) : (
            <div className="notice notice--info sec-inline-notice">
              <LockKeyhole size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">No consumption recorded yet</span>
                Once an approved binding is used, the gateway consumes it atomically with the tool
                execution and writes the evidence below. A consumed approval cannot be reused.
              </div>
            </div>
          )}
          <div className="meta-grid meta-grid--3 sec-meta-grid">
            <MetaItem label="CONSUMED AT">
              {approval.consumedAt ? formatFullDateTime(approval.consumedAt) : '— · not consumed'}
            </MetaItem>
            <MetaItem label="EXECUTION ID">
              {approval.executionId ? (
                <span className="sec-id-copy">
                  <span className="id-text">{approval.executionId}</span>
                  <CopyButton value={approval.executionId} label="execution ID" />
                </span>
              ) : (
                '— · none attached'
              )}
            </MetaItem>
            <MetaItem label="EXECUTION RESULT">
              <Badge tone={exec.tone} dot size="sm">
                {exec.label}
              </Badge>
              <div className="sec-sub sec-apr-idline">
                executionStatus: <span className="mono">{exec.raw ?? 'null'}</span>
              </div>
            </MetaItem>
            <MetaItem label="CONSUMED REQUEST ID">
              {approval.consumedRequestId ? (
                <span className="sec-id-copy">
                  <span className="id-text">{approval.consumedRequestId}</span>
                  <CopyButton value={approval.consumedRequestId} label="consumed request ID" />
                </span>
              ) : (
                '— · none'
              )}
            </MetaItem>
            <MetaItem label="CONSUMED TRACE ID">
              {approval.consumedTraceId ? (
                <span className="sec-id-copy">
                  <Link
                    to={`/audit?trace=${encodeURIComponent(approval.consumedTraceId)}`}
                    className="id-text sec-corr__link"
                  >
                    {approval.consumedTraceId}
                  </Link>
                  <CopyButton value={approval.consumedTraceId} label="consumed trace ID" />
                </span>
              ) : (
                '— · none'
              )}
            </MetaItem>
            <MetaItem label="BINDING NONCE">
              <span className="sec-id-copy">
                <span className="id-text">{approval.binding.nonce}</span>
                <CopyButton value={approval.binding.nonce} label="binding nonce" />
              </span>
            </MetaItem>
          </div>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">Request details</h3>
            <span className="sec-hint">Tool execution request · {approval.id}</span>
          </div>
          <div className="meta-grid meta-grid--3 sec-meta-grid">
            <MetaItem label="REQUESTER">
              <span className="sec-apr-meta-line">
                {approval.requesterType === 'agent' ? (
                  <Bot size={12} aria-hidden="true" />
                ) : (
                  <UserRound size={12} aria-hidden="true" />
                )}
                {approval.requester}
                <span className="sec-sub">· {approval.requesterType === 'agent' ? 'Agent' : 'Human'}</span>
              </span>
            </MetaItem>
            <MetaItem label="AGENT IDENTITY">
              {agent && approval.agentId ? (
                <>
                  <Link to={`/agents/${encodeURIComponent(approval.agentId)}`} className="link">
                    {agent.name}
                  </Link>
                  <div className="sec-sub sec-apr-idline">
                    <span className="id-text">{approval.agentId}</span>
                    <span className="sec-sep" aria-hidden="true">·</span>
                    <Link to={identityLink} className="sec-sub-link">
                      {identity?.displayName ?? approval.identityId}
                    </Link>
                  </div>
                </>
              ) : (
                <span className="sec-apr-meta-line">
                  <UserRound size={12} aria-hidden="true" /> {agentName}
                  <span className="sec-sub">· {approval.identityId}</span>
                </span>
              )}
            </MetaItem>
            <MetaItem label="TOOL">
              {tool ? (
                <>
                  <Link to={`/tools?focus=${encodeURIComponent(tool.id)}`} className="link">
                    {tool.name}
                  </Link>
                  <div className="sec-sub sec-apr-idline">
                    <span className="id-text">{tool.mcpName ?? approval.toolMcpName ?? tool.id}</span>
                  </div>
                </>
              ) : (
                <>
                  <span>{toolName}</span>
                  <div className="sec-sub sec-apr-idline">
                    <span className="id-text">
                      {approval.toolMcpName ?? approval.toolId ?? '—'}
                    </span>
                  </div>
                </>
              )}
            </MetaItem>
            <MetaItem label="ACTION">{approval.action}</MetaItem>
            <MetaItem label="TARGET RESOURCE">{approval.targetResource}</MetaItem>
            <MetaItem label="RISK LEVEL">
              <RiskBadge level={approval.riskLevel} size="sm" />
            </MetaItem>
            <MetaItem label="APPROVAL RESULT">
              <ApprovalStatusBadge status={effStatus} />
              <div className="sec-sub sec-apr-idline">
                <span className="mono">approvalResult: {approval.approvalResult ?? 'null'}</span>
              </div>
            </MetaItem>
            <MetaItem label="EXECUTION RESULT">
              <Badge tone={exec.tone} dot size="sm">
                {exec.label}
              </Badge>
              <div className="sec-sub sec-apr-idline">
                <span className="mono">executionStatus: {exec.raw ?? 'null'}</span>
              </div>
            </MetaItem>
            <MetaItem label="ASSIGNED APPROVER IDENTITY">
              <span>{approval.approver}</span>
              <div className="sec-sub sec-apr-idline">
                <span className="id-text">{approverIdentityId}</span>
              </div>
              <div className="sec-sub">
                {isPending
                  ? 'Assigned local approver · awaiting decision'
                  : approval.decidedAt
                    ? `Decision recorded ${formatFullDateTime(approval.decidedAt)}`
                    : 'No decision recorded'}
              </div>
            </MetaItem>
            <MetaItem label="BOUND POLICY + VERSION">
              <Link to={policyLink} className="link sec-apr-policy-link">
                {policyName} <ArrowUpRight size={11} aria-hidden="true" />
              </Link>
              <div className="sec-sub sec-apr-idline">
                Bound <span className="mono">{boundPolicyVersion}</span> ·{' '}
                <span className="id-text">{approval.policyId}</span>
              </div>
              <div className="sec-sub">
                {currentPolicyVersion && currentPolicyVersion !== boundPolicyVersion
                  ? `Policy is now ${currentPolicyVersion} — the preview flags the stale binding.`
                  : `Policy version ${boundPolicyVersion} is the version evaluated for this request.`}
              </div>
            </MetaItem>
            <MetaItem label="CREATED">{formatFullDateTime(approval.createdAt)}</MetaItem>
            <MetaItem label="EXPIRATION">
              <span>{formatFullDateTime(approval.expiresAt)}</span>
              <div className="sec-sub sec-apr-idline">
                <span className={soon ? 'sec-apr-amber' : undefined}>{expiryLabel}</span>
              </div>
            </MetaItem>
          </div>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">
              <FileKey2 size={14} aria-hidden="true" /> Parameter summary &amp; digest
            </h3>
            <span className="sec-param-note">
              <LockKeyhole size={11} aria-hidden="true" /> Redacted display · raw arguments not stored
            </span>
          </div>
          <pre className="sec-param" tabIndex={0} aria-label="Redacted parameter summary">
            {approval.parameterSummary}
          </pre>
          <div className="apr-digest">
            <span className="meta-label">ARGUMENT DIGEST</span>
            <span className="apr-digest__value">
              <code>{approval.binding.argsDigest}</code>
              <CopyButton value={approval.binding.argsDigest} label="argument digest" />
            </span>
          </div>
          <p className="sec-param-hint">
            The gateway stores only the SHA-256 argument digest and this redacted summary. The
            digest binds this approval to the exact tool arguments — a retry with different
            parameters fails the digest check and is rejected.
          </p>
        </section>

        <section className="sec-block">
          <div className="sec-block__head">
            <h3 className="sec-block__title">Correlation &amp; trace</h3>
            <span className="sec-hint">Follow this request through the live audit trail</span>
          </div>
          <div className="sec-corr-grid">
            <div className="sec-corr">
              <span className="meta-label">Request ID</span>
              <span className="sec-corr__val">
                <span className="id-text">{approval.requestId}</span>
                <CopyButton value={approval.requestId} label="request ID" />
              </span>
            </div>
            <div className="sec-corr">
              <span className="meta-label">Trace ID</span>
              <span className="sec-corr__val">
                <Link to={traceLink} className="id-text sec-corr__link">
                  {approval.traceId}
                </Link>
                <CopyButton value={approval.traceId} label="trace ID" />
                <Link to={traceLink} className="sec-corr__open">
                  Audit <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
              </span>
            </div>
            <div className="sec-corr">
              <span className="meta-label">Decision ID</span>
              <span className="sec-corr__val">
                <span className="id-text">{approval.decisionId}</span>
                <CopyButton value={approval.decisionId} label="decision ID" />
              </span>
            </div>
          </div>
        </section>

        <section className="sec-binding" aria-labelledby="sec-binding-title">
          <div className="sec-binding__head">
            <div className="sec-binding__heading">
              <div className="sec-binding__title-row">
                <h3 className="sec-block__title" id="sec-binding-title">
                  <Link2 size={14} aria-hidden="true" /> Execution binding
                </h3>
                <Badge tone="info" size="sm">
                  Enforced at execution
                </Badge>
                <Badge tone={approval.binding.revalidationRequired ? 'warning' : 'neutral'} size="sm">
                  revalidationRequired: {approval.binding.revalidationRequired ? 'true' : 'false'}
                </Badge>
              </div>
              <p className="sec-binding__sub">
                Binds the decision to the exact request, trace, decision, argument digest, nonce,
                policy version and assigned approver. The gateway revalidates every check below at
                execution and consumes the approval atomically — a stale or replayed binding is
                rejected before any tool side effect.
              </p>
            </div>
            <Button
              variant="secondary"
              size="sm"
              icon={previewLoading ? <Loader2 size={13} className="spin" aria-hidden="true" /> : <RotateCcw size={13} aria-hidden="true" />}
              loading={previewLoading}
              onClick={() => void runPreview()}
            >
              {preview ? 'Re-run preview' : 'Run preview'}
            </Button>
          </div>

          <dl className="sec-binding__grid">
            <div>
              <dt>requestId</dt>
              <dd>
                <span className="id-text">{approval.binding.requestId}</span>
              </dd>
            </div>
            <div>
              <dt>traceId</dt>
              <dd>
                <Link
                  to={`/audit?trace=${encodeURIComponent(approval.binding.traceId)}`}
                  className="id-text sec-corr__link"
                >
                  {approval.binding.traceId}
                </Link>
              </dd>
            </div>
            <div>
              <dt>decisionId</dt>
              <dd>
                <span className="id-text">{approval.binding.decisionId}</span>
              </dd>
            </div>
            <div>
              <dt>argsDigest</dt>
              <dd>
                <span className="id-text">{approval.binding.argsDigest}</span>
              </dd>
            </div>
            <div>
              <dt>nonce</dt>
              <dd>
                <span className="id-text">{approval.binding.nonce}</span>
              </dd>
            </div>
            <div>
              <dt>expiresAt</dt>
              <dd>{formatFullDateTime(approval.binding.expiresAt)}</dd>
            </div>
            <div>
              <dt>policyVersion</dt>
              <dd>
                <span className="mono sec-meta-strong">{boundPolicyVersion}</span>{' '}
                <span className="sec-sub">bound</span>
              </dd>
            </div>
            <div>
              <dt>approverIdentityId</dt>
              <dd>
                <span className="id-text">{approverIdentityId}</span>
              </dd>
            </div>
            <div>
              <dt>revalidationRequired</dt>
              <dd>
                <Badge tone={approval.binding.revalidationRequired ? 'warning' : 'neutral'} size="sm">
                  {approval.binding.revalidationRequired ? 'true' : 'false'}
                </Badge>
              </dd>
            </div>
          </dl>

          <div className="sec-binding__checks">
            <div className="sec-binding__checks-head">
              <span className="eyebrow">
                requiredChecks · {approval.binding.requiredChecks.length}
              </span>
              <span className="sec-hint">Evaluated on every real preview and again at execution</span>
            </div>
            <ol className="sec-required-list">
              {approval.binding.requiredChecks.map((check, index) => (
                <li key={check}>
                  <span className="sec-required-list__num" aria-hidden="true">
                    {String(index + 1).padStart(2, '0')}
                  </span>
                  <span>{check}</span>
                </li>
              ))}
            </ol>
          </div>

          <div
            className="sec-checks"
            id="sec-binding-checks"
            role="region"
            aria-live="polite"
            aria-label="Real binding preview result"
          >
            {previewLoading && !preview && (
              <div className="apr-preview-loading" role="status">
                <Loader2 size={15} className="spin" aria-hidden="true" />
                Running the real binding preview against the gateway…
              </div>
            )}
            {previewError && (
              <div className="notice notice--danger sec-inline-notice" role="alert">
                <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
                <div>
                  <span className="notice__title">Binding preview failed</span>
                  {previewError}{' '}
                  <button type="button" className="link" onClick={() => void runPreview()}>
                    Try again
                  </button>
                </div>
              </div>
            )}
            {preview && (
              <>
                <div className={cx('sec-checks__summary', preview.allPassed ? 'is-pass' : 'is-warn')}>
                  <span className="sec-checks__summary-icon" aria-hidden="true">
                    {preview.allPassed ? <CheckCircle2 size={16} /> : <AlertTriangle size={16} />}
                  </span>
                  <div className="sec-checks__summary-copy">
                    <strong>{preview.headline}</strong>
                    <p>{preview.detail}</p>
                  </div>
                  <span className="sec-checks__stamp">
                    {previewLoading ? 'Re-checking…' : `Live · ${formatTime(preview.checkedAt)}`}
                  </span>
                </div>
                <ul className="sec-checks__list">
                  {preview.checks.map((check, index) => (
                    <li key={check.key} className={check.passed ? 'is-pass' : 'is-fail'}>
                      <span className="sec-checks__icon" aria-hidden="true">
                        {check.passed ? <CheckCircle2 size={14} /> : <XCircle size={14} />}
                      </span>
                      <span className="sec-checks__copy">
                        <span className="sec-checks__label">
                          {String(index + 1).padStart(2, '0')} · {check.label}
                        </span>
                        {check.note && <span className="sec-checks__note">{check.note}</span>}
                      </span>
                      <Badge tone={check.passed ? 'success' : 'danger'} size="sm">
                        {check.passed ? 'Pass' : 'Fail'}
                      </Badge>
                    </li>
                  ))}
                </ul>
                <p className="sec-checks__foot">
                  <Info size={11} aria-hidden="true" /> Real backend preview · checked at{' '}
                  {formatFullDateTime(preview.checkedAt)}. Preview only — no tool executed, nothing
                  consumed. The gateway revalidates all checks again before consuming the approval.
                </p>
              </>
            )}
          </div>
        </section>

        {(approval.decidedAt || isExpired) && (
          <section className="sec-decision-record" aria-label="Decision record">
            <div className="sec-decision-record__head">
              <h3 className="sec-block__title">
                <ShieldCheck size={14} aria-hidden="true" /> Decision record
              </h3>
              <ApprovalStatusBadge status={effStatus} />
            </div>
            {approval.decidedAt ? (
              <>
                <div className="sec-decision-record__meta">
                  <div>
                    <span className="meta-label">Approver</span>
                    <span className="sec-decision-record__value">{approval.approver}</span>
                  </div>
                  <div>
                    <span className="meta-label">Approver identity</span>
                    <span className="sec-decision-record__value">
                      <span className="id-text">{approverIdentityId}</span>
                    </span>
                  </div>
                  <div>
                    <span className="meta-label">Decided at</span>
                    <span className="sec-decision-record__value">
                      {formatFullDateTime(approval.decidedAt)}
                    </span>
                  </div>
                  <div>
                    <span className="meta-label">Outcome</span>
                    <ApprovalStatusBadge status={effStatus} />
                  </div>
                </div>
                <blockquote className="sec-decision-record__note">
                  “{approval.decisionNote ?? 'No decision note was recorded.'}”
                </blockquote>
                {isExpired && (
                  <p className="sec-decision-record__empty">
                    The approval expired before it was consumed. The decision above remains in the
                    audit record but no longer authorizes execution.
                  </p>
                )}
              </>
            ) : (
              <p className="sec-decision-record__empty">
                The approval window closed without a recorded decision. No approver action was taken
                and no execution is authorized; a fresh request is required.
              </p>
            )}
          </section>
        )}

        {isPending && (
          <p className="sec-apr-footnote">
            <Info size={12} aria-hidden="true" />
            <span>
              A decision is recorded live against this bound request and audited. Approving does not
              run the tool: the paused agent call must retry with the same request, trace,
              parameters and policy version before the window closes, and the approval is consumed
              exactly once.
            </span>
          </p>
        )}
      </div>
    </Drawer>
  );
}

/* -------------------------------------------------------------------------- */
/*  Page                                                                       */
/* -------------------------------------------------------------------------- */

export default function Approvals() {
  const { approvals, decideApproval, toasts } = useConsole();
  const { refresh, error: dataError } = useData();
  const [searchParams, setSearchParams] = useSearchParams();
  const [query, setQuery] = useState('');
  const [risk, setRisk] = useState('all');
  const [sort, setSort] = useState<SortId>('expiry-asc');
  const [decisionRequest, setDecisionRequest] = useState<{
    approvalId: string;
    decision: Decision;
  } | null>(null);
  const [decisionNote, setDecisionNote] = useState('');
  const [decisionTouched, setDecisionTouched] = useState(false);
  const [decisionError, setDecisionError] = useState<string | null>(null);
  const [deciding, setDeciding] = useState(false);
  const [manualRefreshing, setManualRefreshing] = useState(false);

  const nowMs = useNow();
  useAutoRefresh(refresh, POLL_MS);

  const focusId = searchParams.get('focus');
  const tabParam = searchParams.get('tab');
  const activeTab: ApprovalTab = isApprovalTab(tabParam) ? tabParam : 'all';
  const activeApproval = focusId
    ? (approvals.find((approval) => approval.id === focusId) ?? null)
    : null;
  const invalidFocusId = focusId && !activeApproval ? focusId : null;

  const closeDecision = useCallback(() => {
    if (deciding) return;
    setDecisionRequest(null);
    setDecisionNote('');
    setDecisionTouched(false);
    setDecisionError(null);
  }, [deciding]);
  useOverlayEscape(decisionRequest !== null, closeDecision);

  async function handleRefresh() {
    if (manualRefreshing) return;
    setManualRefreshing(true);
    try {
      await refresh();
    } finally {
      setManualRefreshing(false);
    }
  }

  function updateParam(key: string, value: string | null) {
    const next = new URLSearchParams(searchParams);
    if (value) next.set(key, value);
    else next.delete(key);
    setSearchParams(next, { replace: true });
  }

  function openApproval(id: string) {
    updateParam('focus', id);
  }

  function closeApproval() {
    updateParam('focus', null);
  }

  function changeTab(nextTab: ApprovalTab) {
    updateParam('tab', nextTab === 'all' ? null : nextTab);
  }

  function requestDecision(approval: Approval, decision: Decision) {
    setDecisionNote('');
    setDecisionTouched(false);
    setDecisionError(null);
    setDecisionRequest({ approvalId: approval.id, decision });
  }

  const noteTooShort = decisionNote.trim().length < MIN_DECISION_NOTE;
  const decisionApproval = decisionRequest
    ? (approvals.find((approval) => approval.id === decisionRequest.approvalId) ?? null)
    : null;
  const decisionKind: Decision = decisionRequest?.decision ?? 'approved';
  const decisionEffStatus = decisionApproval
    ? effectiveApprovalStatus(decisionApproval, nowMs)
    : null;
  const decisionActionable =
    decisionEffStatus === 'pending' && !decisionApproval?.consumedAt && !deciding;
  const decisionFailure = useMemo(
    () =>
      [...toasts]
        .reverse()
        .find((toast) => toast.tone === 'danger' && toast.title === 'Decision failed'),
    [toasts],
  );

  async function confirmDecision() {
    if (!decisionRequest || deciding || !decisionApproval) return;
    setDecisionTouched(true);
    if (noteTooShort) return;
    if (!decisionActionable) {
      setDecisionError('This request is no longer pending. Refresh the queue to see its current state.');
      return;
    }
    setDecisionError(null);
    setDeciding(true);
    try {
      const updated = await decideApproval(
        decisionRequest.approvalId,
        decisionRequest.decision,
        decisionNote.trim(),
      );
      if (updated) {
        setDecisionRequest(null);
        setDecisionNote('');
        setDecisionTouched(false);
      } else {
        setDecisionError(
          'The gateway did not record this decision. The queue has been refreshed — review the error notification for the exact server message.',
        );
        await refresh();
      }
    } finally {
      setDeciding(false);
    }
  }

  const counts = useMemo(
    () => ({
      all: approvals.length,
      pending: approvals.filter((approval) => effectiveApprovalStatus(approval, nowMs) === 'pending').length,
      approved: approvals.filter((approval) => effectiveApprovalStatus(approval, nowMs) === 'approved').length,
      denied: approvals.filter((approval) => effectiveApprovalStatus(approval, nowMs) === 'denied').length,
      expired: approvals.filter((approval) => effectiveApprovalStatus(approval, nowMs) === 'expired').length,
    }),
    [approvals, nowMs],
  );

  const pendingApprovals = approvals.filter(
    (approval) => effectiveApprovalStatus(approval, nowMs) === 'pending',
  );
  const highPending = pendingApprovals.filter(
    (approval) => approval.riskLevel === 'high' || approval.riskLevel === 'critical',
  ).length;
  const expiringSoon = pendingApprovals.filter((approval) => {
    const remaining = new Date(approval.expiresAt).getTime() - nowMs;
    return remaining > 0 && remaining <= HOUR_MS;
  }).length;
  const consumedCount = approvals.filter((approval) => Boolean(approval.consumedAt)).length;
  const awaitingExecution = approvals.filter(
    (approval) =>
      effectiveApprovalStatus(approval, nowMs) === 'approved' && !approval.consumedAt,
  ).length;

  const filteredApprovals = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const inTab = approvals.filter(
      (approval) =>
        activeTab === 'all' || effectiveApprovalStatus(approval, nowMs) === activeTab,
    );
    const matched = inTab.filter((approval) => {
      if (needle && !approvalSearchText(approval).includes(needle)) return false;
      if (risk !== 'all' && approval.riskLevel !== risk) return false;
      return true;
    });
    return sortApprovals(matched, sort);
  }, [approvals, activeTab, query, risk, sort, nowMs]);

  const tabCount = activeTab === 'all' ? approvals.length : counts[activeTab];
  const hasFilters = query.trim().length > 0 || risk !== 'all';
  const sortLabel = SORT_OPTIONS.find((option) => option.value === sort)?.label ?? '';

  function clearFilters() {
    setQuery('');
    setRisk('all');
  }

  const stats: SecurityStatItem[] = [
    {
      key: 'pending',
      label: 'Pending review',
      value: counts.pending,
      hint: 'Awaiting a human decision',
      icon: <Clock3 size={15} aria-hidden="true" />,
      tone: counts.pending > 0 ? 'warning' : 'default',
    },
    {
      key: 'high',
      label: 'High / critical pending',
      value: highPending,
      hint: 'Review these first — highest risk and soonest expiry',
      icon: <ShieldAlert size={15} aria-hidden="true" />,
      tone: highPending > 0 ? 'danger' : 'default',
    },
    {
      key: 'soon',
      label: 'Expiring within 1h',
      value: expiringSoon,
      hint: 'Pending requests whose window closes within 60 minutes',
      icon: <Timer size={15} aria-hidden="true" />,
      tone: expiringSoon > 0 ? 'warning' : 'default',
    },
    {
      key: 'approved',
      label: 'Approved',
      value: counts.approved,
      hint: `${consumedCount} consumed · ${awaitingExecution} awaiting execution`,
      icon: <CheckCircle2 size={15} aria-hidden="true" />,
      tone: 'success',
    },
    {
      key: 'consumed',
      label: 'Consumed · single-use',
      value: consumedCount,
      hint: 'Replay of a consumed binding is rejected',
      icon: <ShieldCheck size={15} aria-hidden="true" />,
      tone: 'accent',
    },
    {
      key: 'closed',
      label: 'Denied / expired',
      value: (
        <>
          {counts.denied}
          <span className="sec-stat__denom"> / {counts.expired}</span>
        </>
      ),
      hint: 'Closed without execution · denied / expired',
      icon: <Ban size={15} aria-hidden="true" />,
      tone: counts.denied > 0 ? 'danger' : 'default',
    },
  ];

  const tabItems: TabItem[] = TAB_OPTIONS.map((tab) => ({
    id: tab.id,
    label: tab.label,
    count: counts[tab.id],
  }));

  const emptyTitle = hasFilters
    ? 'No approvals match these filters'
    : activeTab === 'all'
      ? 'No approval requests yet'
      : activeTab === 'pending'
        ? 'No tool calls are waiting for a decision'
        : activeTab === 'approved'
          ? 'No approved requests yet'
          : activeTab === 'denied'
            ? 'No denied requests'
            : 'No expired requests';
  const emptyDescription = hasFilters
    ? 'Try a different search term or risk level. Only live gateway approval records are shown here.'
    : activeTab === 'pending'
      ? 'High-risk tool calls pause at the gateway and appear here for a human decision. When one arrives, it will be bound to its request, parameters and policy version.'
      : activeTab === 'all'
        ? 'High-risk tool calls pause at the gateway and appear here for a human decision. Approving records a single-use approval; the paused call must retry with the same bound parameters before expiry, and every decision is audited.'
        : activeTab === 'approved'
          ? 'Approved tool calls appear here after a human decision, with separate evidence for the approval result and the tool execution result.'
          : activeTab === 'denied'
            ? 'Requests denied by an approver are listed here. Denied approvals cannot authorize execution or be decided again.'
            : 'Pending or approved requests whose approval window closes before execution appear here. Expired approvals are not actionable.';

  const emptyState = hasFilters ? (
    <EmptyState
      compact
      icon={<SearchX size={22} aria-hidden="true" />}
      title={emptyTitle}
      description={emptyDescription}
      action={
        <Button variant="secondary" size="sm" onClick={clearFilters}>
          Clear filters
        </Button>
      }
    />
  ) : (
    <EmptyState
      compact
      icon={
        activeTab === 'pending' ? (
          <Clock3 size={22} aria-hidden="true" />
        ) : activeTab === 'approved' ? (
          <CheckCircle2 size={22} aria-hidden="true" />
        ) : activeTab === 'denied' ? (
          <Ban size={22} aria-hidden="true" />
        ) : activeTab === 'expired' ? (
          <XCircle size={22} aria-hidden="true" />
        ) : (
          <FileKey2 size={22} aria-hidden="true" />
        )
      }
      title={emptyTitle}
      description={emptyDescription}
      action={
        activeTab !== 'all' ? (
          <Button variant="secondary" size="sm" onClick={() => changeTab('all')}>
            View all requests
          </Button>
        ) : (
          <Link to="/policies" className="btn btn--secondary btn--sm">
            <Shield size={13} aria-hidden="true" /> Review tool policies
          </Link>
        )
      }
    />
  );

  const columns: Column<Approval>[] = [
    {
      key: 'request',
      header: 'Request',
      render: (approval) => (
        <div className="sec-apr-request">
          <span className="sec-apr-request__top">
            <span className="id-text sec-apr-request__id">{approval.id}</span>
            <Badge tone="info" size="sm" icon={<FileKey2 size={9} aria-hidden="true" />}>
              Tool execution
            </Badge>
          </span>
          <span className="sec-apr-request__title">{approval.title}</span>
          <span className="sec-apr-request__action">{approval.action}</span>
        </div>
      ),
    },
    {
      key: 'requester',
      header: 'Requester / tool',
      render: (approval) => {
        const agent = approval.agentId ? agentById.get(approval.agentId) : undefined;
        const tool = approval.toolId ? toolById.get(approval.toolId) : undefined;
        const agentName = approval.agentName ?? agent?.name ?? approval.requester;
        const toolName = approval.toolName ?? tool?.name ?? approval.toolId ?? 'Tool';
        return (
          <div className="sec-apr-requester">
            <span className="sec-apr-requester__name">
              <Bot size={12} aria-hidden="true" />
              {agentName}
            </span>
            <span className="sec-sub">
              {toolName}
              {approval.toolMcpName ? ` · ${approval.toolMcpName}` : ''}
            </span>
            <span className="sec-sub sec-apr-target__res" title={approval.targetResource}>
              {approval.targetResource}
            </span>
          </div>
        );
      },
    },
    {
      key: 'risk',
      header: 'Risk',
      width: '104px',
      render: (approval) => <RiskBadge level={approval.riskLevel} size="sm" />,
    },
    {
      key: 'approvalResult',
      header: 'Approval result',
      width: '132px',
      render: (approval) => {
        const effStatus = effectiveApprovalStatus(approval, nowMs);
        return (
          <div className="sec-apr-expiry">
            <ApprovalStatusBadge status={effStatus} />
            <span className="sec-sub">
              {approval.decidedAt
                ? `decided ${formatTime(approval.decidedAt)}`
                : effStatus === 'pending'
                  ? 'awaiting review'
                  : 'no decision'}
            </span>
          </div>
        );
      },
    },
    {
      key: 'executionResult',
      header: 'Execution result',
      width: '162px',
      render: (approval) => {
        const effStatus = effectiveApprovalStatus(approval, nowMs);
        const exec = executionResultFor(approval, effStatus);
        return (
          <div className="sec-apr-expiry">
            <Badge tone={exec.tone} dot size="sm">
              {exec.label}
            </Badge>
            <span className="sec-sub">
              {approval.consumedAt
                ? `consumed ${formatTime(approval.consumedAt)}`
                : 'not consumed'}
            </span>
          </div>
        );
      },
    },
    {
      key: 'expires',
      header: 'Expiry',
      width: '144px',
      render: (approval) => {
        const effStatus = effectiveApprovalStatus(approval, nowMs);
        const remaining = new Date(approval.expiresAt).getTime() - nowMs;
        const soon =
          (effStatus === 'pending' || (effStatus === 'approved' && !approval.consumedAt)) &&
          remaining > 0 &&
          remaining <= HOUR_MS;
        return (
          <div className="sec-apr-expiry">
            <span>{formatDateTime(approval.expiresAt)}</span>
            <span className={cx('sec-sub', soon && 'sec-apr-amber')}>
              {expirySummary(approval, effStatus, nowMs)}
            </span>
          </div>
        );
      },
    },
    {
      key: 'approver',
      header: 'Approver',
      width: '136px',
      render: (approval) => (
        <div className="sec-apr-approver">
          <span className="sec-apr-approver__name">{approval.approver}</span>
          <span className="sec-sub sec-apr-idline">
            <span className="id-text">
              {approval.approverIdentityId ?? approval.binding.approverIdentityId ?? '—'}
            </span>
          </span>
          <span className="sec-sub">
            {approval.status === 'pending'
              ? 'Assigned · awaiting decision'
              : approval.decidedAt
                ? `Decided ${formatTime(approval.decidedAt)}`
                : 'No decision'}
          </span>
        </div>
      ),
    },
  ];

  const decisionIsNoLongerPending =
    decisionRequest !== null && decisionApproval !== null && !decisionActionable;
  const decisionTitle =
    decisionKind === 'approved' ? 'Approve this tool request?' : 'Deny this tool request?';
  const decisionDescription =
    decisionKind === 'approved'
      ? 'Record a live approval against this single-use binding. The paused tool call executes only if the agent retries with the same request, trace, arguments and policy version before expiry — approving alone does not run it.'
      : 'Record a live denial. The bound tool call cannot execute; the requester will need a new request and a new decision.';

  return (
    <div className="page sec-page">
      <PageHeader
        eyebrow="Human decision queue · tool execution"
        title="Approvals"
        description="Review high-risk tool calls paused by the live gateway. Every request is bound to one request, trace, parameter digest and policy version; decisions are single-use and recorded in the audit trail. Approving does not execute the tool — the paused call must retry with the same bound parameters before the window closes."
        demo={false}
        meta={
          <>
            <span className="apr-meta-inline">
              <span className="status-dot status-dot--amber" aria-hidden="true" />
              LIVE LOCAL runtime · real gateway approval bindings
            </span>
            <span className="apr-meta-sep" aria-hidden="true">·</span>
            <span>Tool, agent and policy names from DEMO REGISTRY (synthetic config)</span>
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
              Refresh queue
            </Button>
            <Link to="/policies" className="btn btn--ghost">
              <Shield size={14} aria-hidden="true" /> Policy registry
            </Link>
          </>
        }
      />

      <div className="notice notice--info sec-banner" role="note">
        <ShieldCheck size={16} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">
            LIVE LOCAL · real approval workflow — decisions are recorded, not simulated
          </span>
          Approving records a single-use approval for the bound request, trace, argument digest and
          policy version. The paused tool call executes only if the agent retries before expiry with
          the same bound parameters. Denying blocks that call. Consumed, denied or expired approvals
          cannot be decided or replayed. Tool, agent, identity and policy names come from the
          synthetic DEMO REGISTRY configuration.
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

      <SecurityStatStrip items={stats} ariaLabel="Approval queue summary" />

      {invalidFocusId && (
        <div className="notice notice--warning sec-banner" role="status">
          <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">Approval “{invalidFocusId}” was not found</span>
            It may not exist in the live gateway records, or it was removed from the local
            database.{' '}
            <button type="button" className="link" onClick={closeApproval}>
              Clear focus
            </button>
          </div>
        </div>
      )}

      <section className="panel sec-apr-panel" aria-labelledby="sec-apr-queue-title">
        <div className="panel__header sec-apr-panel__header">
          <div>
            <h2 className="panel__title" id="sec-apr-queue-title">
              Approval queue
            </h2>
            <p className="panel__subtitle">
              {counts.pending > 0
                ? `${counts.pending} request${counts.pending === 1 ? '' : 's'} currently awaiting a human decision. Open a row to review the live binding preview and record a decision.`
                : 'No requests are currently awaiting a decision. Open any row to review its binding preview, approval result and execution evidence.'}
            </p>
          </div>
          <span className="sec-result-count" aria-live="polite">
            <strong>{filteredApprovals.length}</strong> / {approvals.length}
          </span>
        </div>

        <div className="sec-apr-tabs">
          <Tabs
            items={tabItems}
            active={activeTab}
            onChange={(id) => changeTab(id as ApprovalTab)}
            ariaLabel="Approval status tabs"
          />
        </div>

        <div className="sec-toolbar" role="search" aria-label="Filter approvals">
          <SearchInput
            value={query}
            onChange={setQuery}
            placeholder="Search requester, agent, tool, target, ID or digest…"
            ariaLabel="Search approvals"
            className="sec-toolbar__search"
          />
          <FilterSelect
            value={risk}
            onChange={setRisk}
            options={RISK_OPTIONS}
            ariaLabel="Filter by risk level"
          />
          <FilterSelect
            value={sort}
            onChange={(value) => setSort(value as SortId)}
            options={SORT_OPTIONS}
            ariaLabel="Sort approvals"
            prefix="Sort"
          />
          {hasFilters && (
            <button type="button" className="link sec-toolbar__clear" onClick={clearFilters}>
              Clear filters
            </button>
          )}
        </div>

        <div className="sec-result-meta">
          <span>
            Showing <strong className="tabular">{filteredApprovals.length}</strong> of{' '}
            <strong className="tabular">{tabCount}</strong>{' '}
            {activeTab === 'all' ? 'requests' : `${activeTab} requests`} · sorted by {sortLabel}
          </span>
          <span className="sec-result-meta__hint">
            <Info size={11} aria-hidden="true" /> Auto-syncs every 10s · row click opens the request
            drawer with the live binding preview and decision controls.
          </span>
        </div>

        <DataTable
          columns={columns}
          rows={filteredApprovals}
          rowKey={(approval) => approval.id}
          onRowClick={(approval) => openApproval(approval.id)}
          rowAriaLabel={(approval) => `Review approval ${approval.id}: ${approval.title}`}
          pageSize={25}
          highlightedRowKey={activeApproval?.id ?? null}
          ariaLabel="Approval requests"
          caption="Live gateway approval requests with approval result, execution result, expiry and assigned approver"
          emptyState={emptyState}
        />

        <div className="sec-apr-footnote sec-apr-panel__foot">
          <Info size={12} aria-hidden="true" />
          <span>
            Live approval workflow: a decision is written to the local gateway database and the
            audit trail. Consumed state, execution results and expiry are refreshed from the
            backend; the queue also polls every 10 seconds while this tab is visible.
          </span>
        </div>
      </section>

      {activeApproval && (
        <ApprovalDetail
          key={activeApproval.id}
          approval={activeApproval}
          nowMs={nowMs}
          onClose={closeApproval}
          onRequestDecision={(decision) => requestDecision(activeApproval, decision)}
        />
      )}

      <Modal
        open={decisionRequest !== null && decisionApproval !== null}
        onClose={closeDecision}
        size="md"
        tone={decisionKind === 'denied' ? 'danger' : 'warning'}
        eyebrow="LIVE LOCAL · approval decision"
        title={decisionTitle}
        description={decisionDescription}
        footer={
          <>
            <Button variant="ghost" onClick={closeDecision} disabled={deciding}>
              Cancel
            </Button>
            <Button
              variant={decisionKind === 'denied' ? 'danger' : 'success'}
              icon={
                decisionKind === 'denied' ? (
                  <Ban size={13} aria-hidden="true" />
                ) : (
                  <ShieldCheck size={13} aria-hidden="true" />
                )
              }
              loading={deciding}
              disabled={!decisionActionable || noteTooShort}
              onClick={() => void confirmDecision()}
            >
              {deciding
                ? 'Recording decision…'
                : decisionKind === 'denied'
                  ? 'Confirm deny'
                  : 'Confirm approve'}
            </Button>
          </>
        }
      >
        {decisionApproval && (
          <div className="sec-modal-body">
            <div className="sec-confirm-card">
              <div className="sec-confirm-card__top">
                <span className="id-text">{decisionApproval.id}</span>
                <RiskBadge level={decisionApproval.riskLevel} size="sm" />
              </div>
              <strong className="sec-confirm-card__title">{decisionApproval.title}</strong>
              <span className="sec-confirm-card__meta">
                {decisionApproval.agentName ?? decisionApproval.requester}
                <span className="sec-sep" aria-hidden="true">·</span>
                {decisionApproval.toolName ?? decisionApproval.toolId ?? 'Tool'}
                <span className="sec-sep" aria-hidden="true">·</span>
                expires {formatDateTime(decisionApproval.expiresAt)}
              </span>
            </div>

            {decisionIsNoLongerPending && decisionApproval && (
              <div className="notice notice--warning sec-inline-notice" role="alert">
                <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
                <div>
                  <span className="notice__title">This request is no longer actionable</span>
                  It is now{' '}
                  <strong>
                    {decisionEffStatus === 'approved'
                      ? 'approved'
                      : decisionEffStatus === 'denied'
                        ? 'denied'
                        : decisionEffStatus === 'expired'
                          ? 'expired'
                          : decisionEffStatus ?? 'changed'}
                  </strong>
                  {decisionApproval.consumedAt ? ' and consumed' : ''}. No decision can be recorded;
                  close this dialog and review the refreshed approval details.
                </div>
              </div>
            )}

            <div className="notice notice--warning sec-inline-notice">
              <ShieldAlert size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">
                  {decisionKind === 'approved'
                    ? 'Approving authorizes one bound retry — it does not execute the tool'
                    : 'Denying blocks this bound request'}
                </span>
                {decisionKind === 'approved'
                  ? 'The paused tool call still has to retry with the original request, trace, arguments and policy version before expiry. The gateway revalidates the binding and consumes the approval at most once.'
                  : 'No tool executes. The requester would need a fresh request and a new approval decision.'}
              </div>
            </div>

            <ul className="sec-modal-list">
              {decisionKind === 'approved' ? (
                <>
                  <li>
                    <CheckCircle2 size={13} aria-hidden="true" />
                    <span>
                      Approval result becomes <strong>Approved</strong>, assigned approver{' '}
                      <strong>{decisionApproval.approver}</strong> records the decision, and the
                      decision is written to the audit trail.
                    </span>
                  </li>
                  <li>
                    <CheckCircle2 size={13} aria-hidden="true" />
                    <span>
                      Execution result stays separate: it is <strong>not started (null)</strong>{' '}
                      until the matching retry consumes the binding; consumed and replay evidence
                      then appears on this request.
                    </span>
                  </li>
                </>
              ) : (
                <>
                  <li>
                    <Ban size={13} aria-hidden="true" />
                    <span>
                      Approval result becomes <strong>Denied</strong>; execution is not authorized
                      and the approval can never be decided again.
                    </span>
                  </li>
                  <li>
                    <CheckCircle2 size={13} aria-hidden="true" />
                    <span>
                      The requester needs a fresh tool call and a new approval decision before
                      anything can execute.
                    </span>
                  </li>
                </>
              )}
              <li>
                <Info size={13} aria-hidden="true" />
                <span>
                  A review note is required and is stored with the decision record and audit event.
                </span>
              </li>
            </ul>

            <div className="form-field">
              <label className="field-label" htmlFor="sec-decision-note">
                Review note <span className="sec-required">Required</span>{' '}
                <span className="sec-label-hint">
                  {Math.min(decisionNote.trim().length, 999)} characters · min {MIN_DECISION_NOTE}
                </span>
              </label>
              <textarea
                id="sec-decision-note"
                className="input sec-decision-note"
                rows={3}
                value={decisionNote}
                onChange={(event) => setDecisionNote(event.target.value)}
                onBlur={() => setDecisionTouched(true)}
                placeholder={
                  decisionKind === 'approved'
                    ? 'Explain what you reviewed — bound tool, target resource, parameter digest and policy version…'
                    : 'Explain why the bound tool call is denied and what the requester must change…'
                }
                aria-invalid={decisionTouched && noteTooShort ? true : undefined}
                aria-describedby="sec-decision-note-hint"
                disabled={deciding}
                data-autofocus
              />
              <p className="field-hint" id="sec-decision-note-hint">
                Recorded with the decision record and the audit event for this request.
              </p>
              {decisionTouched && noteTooShort && (
                <p className="sec-field-error" role="alert">
                  <CircleAlert size={13} aria-hidden="true" /> Add a review note of at least{' '}
                  {MIN_DECISION_NOTE} characters before confirming.
                </p>
              )}
              {decisionError && (
                <p className="sec-field-error" role="alert">
                  <CircleAlert size={13} aria-hidden="true" />
                  {decisionFailure?.message ?? decisionError}
                </p>
              )}
            </div>
          </div>
        )}
      </Modal>

      <style>{`
        .apr-meta-inline {
          display: inline-flex;
          align-items: center;
          gap: 6px;
        }
        .apr-meta-sep {
          color: var(--text-muted);
        }
        .apr-outcomes {
          display: grid;
          grid-template-columns: repeat(2, minmax(0, 1fr));
          gap: 10px;
        }
        .apr-outcome {
          position: relative;
          display: flex;
          flex-direction: column;
          gap: 5px;
          min-width: 0;
          padding: 11px 12px 10px;
          border: 1px solid var(--border-subtle);
          border-radius: var(--radius-md);
          background: rgba(6, 13, 24, 0.38);
        }
        .apr-outcome--pending {
          border-color: var(--amber-border);
          background: linear-gradient(180deg, rgba(243, 186, 91, 0.06) 0%, rgba(6, 13, 24, 0.38) 100%);
        }
        .apr-outcome--approved,
        .apr-outcome--exec-success {
          border-color: var(--green-border);
          background: linear-gradient(180deg, rgba(74, 216, 163, 0.055) 0%, rgba(6, 13, 24, 0.38) 100%);
        }
        .apr-outcome--denied,
        .apr-outcome--exec-danger {
          border-color: var(--red-border);
          background: linear-gradient(180deg, rgba(255, 124, 124, 0.055) 0%, rgba(6, 13, 24, 0.38) 100%);
        }
        .apr-outcome--exec-info {
          border-color: var(--accent-border);
          background: linear-gradient(180deg, rgba(91, 215, 235, 0.055) 0%, rgba(6, 13, 24, 0.38) 100%);
        }
        .apr-outcome__head {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 8px;
          flex-wrap: wrap;
        }
        .apr-outcome__label {
          font-size: 9.5px;
          font-weight: 650;
          letter-spacing: 0.09em;
          text-transform: uppercase;
          color: var(--text-tertiary);
        }
        .apr-outcome__value {
          font-size: 14px;
          font-weight: 600;
          line-height: 1.3;
          color: var(--text-primary);
        }
        .apr-outcome__note {
          margin: 0;
          font-size: 11px;
          line-height: 1.5;
          color: var(--text-secondary);
        }
        .apr-outcome__raw {
          display: flex;
          align-items: center;
          gap: 6px;
          flex-wrap: wrap;
          margin-top: 2px;
          font-size: 9.5px;
          color: var(--text-muted);
        }
        .apr-outcome__raw code {
          padding: 1px 5px;
          border-radius: 4px;
          background: rgba(6, 13, 24, 0.7);
          border: 1px solid var(--border-subtle);
          color: var(--text-tertiary);
          font-family: var(--font-mono);
          font-size: 9.5px;
          word-break: break-all;
        }
        .apr-preview-loading {
          display: flex;
          align-items: center;
          gap: 8px;
          padding: 14px 12px;
          border: 1px dashed var(--border-default);
          border-radius: var(--radius-md);
          color: var(--text-secondary);
          font-size: 11.5px;
        }
        .apr-digest {
          display: flex;
          align-items: flex-start;
          gap: 8px;
          flex-wrap: wrap;
          margin-top: 8px;
          padding: 8px 10px;
          border: 1px solid var(--border-subtle);
          border-radius: var(--radius-sm);
          background: rgba(6, 13, 24, 0.45);
        }
        .apr-digest__value {
          display: inline-flex;
          align-items: flex-start;
          gap: 6px;
          min-width: 0;
          flex: 1;
        }
        .apr-digest__value code {
          font-family: var(--font-mono);
          font-size: 10.5px;
          line-height: 1.5;
          color: var(--text-secondary);
          word-break: break-all;
        }
        @media (max-width: 720px) {
          .apr-outcomes {
            grid-template-columns: minmax(0, 1fr);
          }
        }
      `}</style>
    </div>
  );
}
