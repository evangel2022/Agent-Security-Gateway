import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  Activity,
  ArrowLeft,
  ArrowUpRight,
  Check,
  CheckCircle2,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  ClipboardList,
  Clock,
  Fingerprint,
  History,
  Layers,
  Link2,
  ListChecks,
  LockKeyhole,
  MessageSquarePlus,
  Network,
  PencilLine,
  RefreshCw,
  RotateCcw,
  Save,
  ScrollText,
  SearchX,
  ShieldCheck,
  Siren,
  Target,
  TriangleAlert,
  UserRound,
} from 'lucide-react';
import {
  ApprovalStatusBadge,
  Badge,
  Button,
  CopyButton,
  DataTable,
  DetectionBadge,
  EmptyState,
  ErrorState,
  IncidentStatusBadge,
  LoadingState,
  OutcomeBadge,
  SeverityBadge,
  type BadgeTone,
  type Column,
} from '../components/ui';
import {
  agentById,
  approvals,
  auditLogs,
  incidentById,
  incidents,
  identityById,
  policyById,
  threatById,
} from '../data';
import { useConsole } from '../state/ConsoleContext';
import { useAuth } from '../state/AuthContext';
import { useData } from '../state/DataContext';
import { apiErrorMessage, apiGet, apiPatch, apiPost } from '../lib/api';
import type {
  Approval,
  AuditLog,
  Incident,
  IncidentStatus,
  ThreatEvent,
  ThreatEvidence,
} from '../types';
import {
  formatConfidence,
  formatDateTime,
  formatFullDateTime,
  formatLatency,
  formatRelative,
  formatTime,
  formatTimeSeconds,
  initials,
} from '../lib/format';
import '../styles/v11-enterprise.css';
import {
  AuditOutcomeBadge,
  IdValue,
  RequestTimeline,
} from '../features/investigation/ui';
import '../styles/investigation.css';

/* -------------------------------------------------------------------------- */
/*  Local helpers & constants                                                  */
/* -------------------------------------------------------------------------- */

const POLL_MS = 20_000;
const MIN_CLOSE_REASON = 5;
const MIN_HANDLING_NOTE = 2;

/** Allowed transition graph, mirrored from the backend incident service. */
const NEXT_STATUSES: Record<IncidentStatus, IncidentStatus[]> = {
  open: ['investigating', 'contained', 'resolved'],
  investigating: ['contained', 'resolved', 'open'],
  contained: ['resolved', 'investigating', 'open'],
  resolved: ['open'],
};

const NEXT_STATUS_LABEL: Record<IncidentStatus, string> = {
  open: 'Reopen as open',
  investigating: 'Start investigating',
  contained: 'Mark contained',
  resolved: 'Resolve incident…',
};

const STATUS_TONE: Record<IncidentStatus, BadgeTone> = {
  open: 'danger',
  investigating: 'warning',
  contained: 'accent',
  resolved: 'success',
};

const STATUS_LABEL: Record<IncidentStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  resolved: 'Resolved',
};

function nextStatusLabel(current: IncidentStatus, next: IncidentStatus): string {
  if (next === 'investigating' && current === 'contained') return 'Return to investigating';
  return NEXT_STATUS_LABEL[next];
}

function nextStatusIcon(next: IncidentStatus): ReactNode {
  if (next === 'resolved') return <CheckCircle2 size={13} aria-hidden="true" />;
  if (next === 'contained') return <ShieldCheck size={13} aria-hidden="true" />;
  if (next === 'investigating') return <Activity size={13} aria-hidden="true" />;
  return <RotateCcw size={13} aria-hidden="true" />;
}

function executionTone(status: string | null | undefined): BadgeTone {
  if (status === 'succeeded') return 'success';
  if (status === 'failed') return 'danger';
  if (status === 'executing') return 'info';
  return 'neutral';
}

function isAutoNote(author: string): boolean {
  return author === 'Incident Service' || author === 'Gateway Runtime';
}

/** Refresh the live bootstrap while the page is visible so external case changes appear. */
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

function IndexItem({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="inv-index__item">
      <dt className="inv-index__label">{label}</dt>
      <dd className="inv-index__value">{children}</dd>
    </div>
  );
}

function CopyLinkButton({ incidentId }: { incidentId: string }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current);
    },
    [],
  );

  async function copyLink() {
    try {
      await navigator.clipboard.writeText(`${window.location.origin}/incidents/${incidentId}`);
      setCopied(true);
      if (timer.current) window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  return (
    <Button
      variant="secondary"
      icon={copied ? <Check size={14} aria-hidden="true" /> : <Link2 size={14} aria-hidden="true" />}
      onClick={() => void copyLink()}
    >
      {copied ? 'Case link copied' : 'Copy case link'}
    </Button>
  );
}

/* -------------------------------------------------------------------------- */
/*  Loading / error / not-found states                                         */
/* -------------------------------------------------------------------------- */

function IncidentBackRow({ requestedId, snapshot }: { requestedId?: string; snapshot: string }) {
  return (
    <div className="inv-backrow">
      <Link to="/incidents" className="inv-back">
        <ArrowLeft size={13} aria-hidden="true" /> Back to incidents
      </Link>
      <span className="inv-backrow__crumb" aria-hidden="true">
        <ChevronRight size={11} /> Investigation <ChevronRight size={11} />{' '}
        <span className="mono">{requestedId || 'Case'}</span>
      </span>
      <span className="inv-backrow__snapshot">
        <span className="status-dot status-dot--amber" aria-hidden="true" /> {snapshot}
      </span>
    </div>
  );
}

function IncidentLoading({ requestedId }: { requestedId: string }) {
  return (
    <div className="page inv-page inv-incident">
      <IncidentBackRow requestedId={requestedId.toUpperCase()} snapshot="LIVE LOCAL · loading case from the gateway" />
      <section className="panel" aria-label="Loading incident">
        <LoadingState
          label="Loading incident case…"
          description="Fetching the live case record, linked threats, redacted evidence and audit timeline from the local gateway."
        />
      </section>
    </div>
  );
}

function IncidentLoadError({
  requestedId,
  message,
  onRetry,
}: {
  requestedId: string;
  message: string;
  onRetry: () => void;
}) {
  return (
    <div className="page inv-page inv-incident">
      <IncidentBackRow requestedId={requestedId.toUpperCase()} snapshot="LIVE LOCAL · case not loaded" />
      <section className="panel inv-notfound" aria-label="Incident could not be loaded">
        <ErrorState
          title="Could not load this incident"
          description={message}
          onRetry={onRetry}
          retryLabel="Retry case load"
          action={
            <Link to="/incidents" className="btn btn--ghost">
              <ArrowLeft size={14} aria-hidden="true" /> Back to incidents
            </Link>
          }
        />
      </section>
    </div>
  );
}

function IncidentNotFound({ requestedId }: { requestedId: string }) {
  const activeCases = incidents.filter((incident) => incident.status !== 'resolved').slice(0, 4);
  return (
    <div className="page inv-page inv-incident inv-incident-notfound">
      <IncidentBackRow snapshot="LIVE LOCAL case register · not found" />

      <section className="panel inv-notfound" aria-labelledby="inv-notfound-title">
        <div className="inv-notfound__glow" aria-hidden="true" />
        <div className="inv-notfound__icon" aria-hidden="true">
          <SearchX size={26} />
        </div>
        <div className="inv-notfound__eyebrow">
          <span className="eyebrow">Incident investigation</span>
          <Badge tone="neutral" size="sm">
            Not found
          </Badge>
        </div>
        <h1 id="inv-notfound-title" className="inv-notfound__title">
          Incident not found
        </h1>
        <p className="inv-notfound__text">
          No live incident matches{' '}
          <span className="id-text id-text--accent inv-notfound__id">
            {requestedId || 'this identifier'}
          </span>
          . The case may be mistyped, or it is not present in the current local gateway database
          ({incidents.length} case{incidents.length === 1 ? '' : 's'} recorded).
        </p>
        <div className="inv-notfound__actions">
          <Link to="/incidents" className="btn btn--primary">
            <ArrowLeft size={14} aria-hidden="true" /> Back to incidents
          </Link>
          <Link to="/audit" className="btn btn--secondary">
            <ScrollText size={14} aria-hidden="true" /> Browse audit logs
          </Link>
          <Link to="/threats" className="btn btn--ghost">
            <TriangleAlert size={14} aria-hidden="true" /> Threat detection
          </Link>
        </div>

        {activeCases.length > 0 && (
          <div className="inv-notfound__recent">
            <span className="inv-notfound__recent-label">Or open an active case</span>
            <div className="inv-notfound__cases">
              {activeCases.map((incident) => (
                <Link
                  key={incident.id}
                  to={`/incidents/${encodeURIComponent(incident.id)}`}
                  className="inv-notfound__case"
                >
                  <span className="inv-notfound__case-id">
                    <Siren size={11} aria-hidden="true" /> {incident.id.toUpperCase()}
                  </span>
                  <span className="inv-notfound__case-title">{incident.title}</span>
                  <ArrowUpRight size={12} className="inv-notfound__case-arrow" aria-hidden="true" />
                </Link>
              ))}
            </div>
          </div>
        )}
      </section>

      <p className="inv-page-note">
        <ShieldCheck size={12} aria-hidden="true" /> Unknown incident IDs resolve to this recovery
        state instead of a blank cockpit. Cases are opened automatically from real gateway detections
        and are listed in the incident register.
      </p>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/*  Page shell                                                                 */
/* -------------------------------------------------------------------------- */

export default function IncidentDetail() {
  const { incidentId } = useParams<{ incidentId: string }>();
  const { data, error, refresh } = useData();

  useAutoRefresh(refresh, POLL_MS);

  const requestedId = (incidentId ?? '').trim().toLowerCase();
  const incident = requestedId
    ? (incidentById.get(requestedId) ??
      incidents.find((item) => item.id.toLowerCase() === requestedId))
    : undefined;

  if (incident) {
    return <IncidentCockpit key={incident.id} incident={incident} refresh={refresh} />;
  }
  // No live bootstrap snapshot yet: show loading, or the real fetch error, instead of a
  // misleading "not found" while the first bootstrap request is still in flight.
  if (!data && !error) return <IncidentLoading requestedId={incidentId ?? ''} />;
  if (!data && error) {
    return (
      <IncidentLoadError
        requestedId={incidentId ?? ''}
        message={error}
        onRetry={() => void refresh()}
      />
    );
  }
  return <IncidentNotFound requestedId={incidentId ?? ''} />;
}

/* -------------------------------------------------------------------------- */
/*  Incident cockpit                                                           */
/* -------------------------------------------------------------------------- */

function IncidentCockpit({
  incident,
  refresh,
}: {
  incident: Incident;
  refresh: () => Promise<unknown>;
}) {
  const navigate = useNavigate();
  const { updateIncident, addIncidentNote, toasts } = useConsole();
  const { can } = useAuth();

  const [ownerDraft, setOwnerDraft] = useState<string | null>(null);
  const [ownerError, setOwnerError] = useState<string | null>(null);
  const [ownerSaving, setOwnerSaving] = useState(false);
  const [handlingNote, setHandlingNote] = useState('');
  const [noteError, setNoteError] = useState<string | null>(null);
  const [noteSaving, setNoteSaving] = useState(false);
  const [statusSaving, setStatusSaving] = useState<IncidentStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [resolveOpen, setResolveOpen] = useState(false);
  const [closeReason, setCloseReason] = useState('');
  const [closeError, setCloseError] = useState<string | null>(null);
  const [resolveSaving, setResolveSaving] = useState(false);
  const [manualRefreshing, setManualRefreshing] = useState(false);
  // V1.1 triage: false-positive classification, duplicate merge and evidence export.
  const [fpOpen, setFpOpen] = useState(false);
  const [fpReason, setFpReason] = useState('');
  const [fpSaving, setFpSaving] = useState(false);
  const [mergeTarget, setMergeTarget] = useState('');
  const [mergeSaving, setMergeSaving] = useState(false);
  const [exportSaving, setExportSaving] = useState(false);
  const [triageError, setTriageError] = useState<string | null>(null);
  const [triageNotice, setTriageNotice] = useState<string | null>(null);

  // ConsoleContext surfaces the real backend message in a toast; reuse it inline so server
  // 400/409 responses are readable next to the control that caused them.
  const updateFailure = useMemo(
    () =>
      [...toasts]
        .reverse()
        .find((toast) => toast.tone === 'danger' && toast.title === 'Incident update failed'),
    [toasts],
  );
  const noteFailure = useMemo(
    () =>
      [...toasts]
        .reverse()
        .find((toast) => toast.tone === 'danger' && toast.title === 'Note failed'),
    [toasts],
  );

  const uppercaseId = incident.id.toUpperCase();
  const auditUrl = `/audit?incident=${encodeURIComponent(uppercaseId)}`;
  const agent = agentById.get(incident.agentId);
  const identity = identityById.get(incident.identityId);

  const linkedThreats: ThreatEvent[] =
    incident.threats && incident.threats.length > 0
      ? incident.threats
      : incident.threatIds
          .map((threatId) => threatById.get(threatId))
          .filter((threat): threat is ThreatEvent => Boolean(threat));

  const incidentAudit = auditLogs.filter(
    (log) =>
      log.incidentId === incident.id ||
      incident.traceIds.includes(log.traceId) ||
      incident.requestIds.includes(log.requestId),
  );
  const auditApprovalIds = new Set(
    incidentAudit
      .map((log) => log.approvalId)
      .filter((value): value is string => Boolean(value)),
  );
  const linkedApprovals: Approval[] = approvals.filter(
    (approval) =>
      incident.requestIds.includes(approval.requestId) ||
      incident.traceIds.includes(approval.traceId) ||
      (approval.consumedRequestId ? incident.requestIds.includes(approval.consumedRequestId) : false) ||
      (approval.consumedTraceId ? incident.traceIds.includes(approval.consumedTraceId) : false) ||
      auditApprovalIds.has(approval.id),
  );
  const linkedLogs = [...incidentAudit].sort(
    (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
  );

  const redactedEvidence = linkedThreats.flatMap((threat) =>
    (threat.evidence ?? [])
      .filter((item) => item.redacted === true)
      .map((item: ThreatEvidence) => ({
        ...item,
        threatId: threat.id,
        threatTitle: threat.title,
      })),
  );
  const withheldEvidenceCount = linkedThreats.reduce(
    (count, threat) => count + (threat.evidence ?? []).filter((item) => item.redacted !== true).length,
    0,
  );

  const notes = incident.notes ?? [];
  const validNextStatuses = NEXT_STATUSES[incident.status] ?? [];
  const canResolve = validNextStatuses.includes('resolved');

  const ownerValue = ownerDraft ?? incident.owner;
  const ownerDirty = ownerDraft !== null && ownerDraft.trim() !== incident.owner;

  const traceTimes = incident.timeline
    .map((step) => new Date(step.timestamp).getTime())
    .filter((value) => Number.isFinite(value));
  const traceDuration =
    traceTimes.length > 1 ? Math.max(...traceTimes) - Math.min(...traceTimes) : 0;
  const primaryTraceId = incident.traceIds[0] ?? '—';

  const requestLabel = incident.requestIds.length === 1 ? 'Request ID' : 'Request IDs';
  const traceLabel = incident.traceIds.length === 1 ? 'Trace ID' : 'Trace IDs';
  const decisionLabel = incident.decisionIds.length === 1 ? 'Decision ID' : 'Decision IDs';
  const policyLabel = incident.policyIds.length === 1 ? 'Policy ID' : 'Policy IDs';
  const threatLabel = incident.threatIds.length === 1 ? 'Threat ID' : 'Threat IDs';
  const idGroupCount = 8 + (linkedApprovals.length > 0 ? 1 : 0);

  async function handleRefresh() {
    if (manualRefreshing) return;
    setManualRefreshing(true);
    try {
      await refresh();
    } finally {
      setManualRefreshing(false);
    }
  }

  async function handleFalsePositive(next: boolean) {
    if (fpSaving) return;
    const reason = fpReason.trim();
    if (next && reason.length < 3) {
      setTriageError('A reason of at least 3 characters is required to mark an incident as a false positive.');
      return;
    }
    setTriageError(null);
    setTriageNotice(null);
    setFpSaving(true);
    try {
      await apiPatch(`/api/incidents/${encodeURIComponent(incident.id)}/false-positive`, {
        falsePositive: next,
        ...(reason ? { reason } : {}),
      });
      setFpOpen(false);
      setFpReason('');
      setTriageNotice(next ? 'Incident marked as a false positive. The classification and reason are recorded in the timeline and audit trail.' : 'False-positive flag cleared. The change is recorded in the timeline and audit trail.');
      await refresh();
    } catch (err) {
      setTriageError(apiErrorMessage(err));
    } finally {
      setFpSaving(false);
    }
  }

  async function handleMerge() {
    if (mergeSaving) return;
    if (!mergeTarget) {
      setTriageError('Choose an incident to merge this case into.');
      return;
    }
    setTriageError(null);
    setTriageNotice(null);
    setMergeSaving(true);
    try {
      const res = await apiPost<{ movedThreats?: number; copiedNotes?: number }>(`/api/incidents/${encodeURIComponent(incident.id)}/merge`, { intoIncidentId: mergeTarget });
      setTriageNotice(`Merged into ${mergeTarget}: ${res.movedThreats ?? 0} threat(s) moved and ${res.copiedNotes ?? 0} note(s) copied. This case is retained as a resolved duplicate linked to the surviving incident.`);
      setMergeTarget('');
      await refresh();
      navigate(`/incidents/${encodeURIComponent(mergeTarget)}`);
    } catch (err) {
      setTriageError(apiErrorMessage(err));
    } finally {
      setMergeSaving(false);
    }
  }

  async function handleExportEvidence() {
    if (exportSaving) return;
    setTriageError(null);
    setTriageNotice(null);
    setExportSaving(true);
    try {
      const evidence = await apiGet<Record<string, unknown>>(`/api/incidents/${encodeURIComponent(incident.id)}/evidence-export`);
      const blob = new Blob([JSON.stringify(evidence, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `incident-${incident.id}-evidence.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      const manifest = evidence.manifest as { sha256?: string; evidenceCount?: number } | undefined;
      setTriageNotice(`Evidence export prepared (${manifest?.evidenceCount ?? '—'} evidence item(s), SHA-256 ${String(manifest?.sha256 ?? '').slice(0, 20)}…). The export is redacted and its creation is audited.`);
    } catch (err) {
      setTriageError(apiErrorMessage(err));
    } finally {
      setExportSaving(false);
    }
  }

  async function applyStatus(next: IncidentStatus) {
    if (statusSaving || resolveSaving) return;
    setStatusError(null);
    setStatusSaving(next);
    try {
      const updated = await updateIncident(incident.id, { status: next });
      if (updated) {
        setResolveOpen(false);
        setCloseReason('');
        setCloseError(null);
      } else {
        setStatusError(
          'The gateway rejected this status change. The case has been refreshed — review the error notification for the server message.',
        );
        await refresh();
      }
    } finally {
      setStatusSaving(null);
    }
  }

  async function submitResolve(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (resolveSaving) return;
    const reason = closeReason.trim();
    if (reason.length < MIN_CLOSE_REASON) {
      setCloseError(
        `A close reason is required to resolve an incident (at least ${MIN_CLOSE_REASON} characters).`,
      );
      return;
    }
    setCloseError(null);
    setStatusError(null);
    setResolveSaving(true);
    try {
      const updated = await updateIncident(incident.id, {
        status: 'resolved',
        closeNote: reason,
      });
      if (updated) {
        setResolveOpen(false);
        setCloseReason('');
      } else {
        setStatusError(
          'The gateway rejected the close request. Review the error notification for the server message — the case has been refreshed.',
        );
        await refresh();
      }
    } finally {
      setResolveSaving(false);
    }
  }

  async function submitOwner(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (ownerSaving) return;
    const nextOwner = ownerValue.trim();
    if (nextOwner.length < 2) {
      setOwnerError('Owner must be at least 2 characters.');
      return;
    }
    if (nextOwner === incident.owner) {
      setOwnerDraft(null);
      setOwnerError(null);
      return;
    }
    setOwnerError(null);
    setOwnerSaving(true);
    try {
      const updated = await updateIncident(incident.id, { owner: nextOwner });
      if (updated) {
        setOwnerDraft(null);
      } else {
        setOwnerError(
          'The gateway rejected the owner change. Review the error notification for the server message.',
        );
        await refresh();
      }
    } finally {
      setOwnerSaving(false);
    }
  }

  async function submitNote(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (noteSaving) return;
    const note = handlingNote.trim();
    if (note.length < MIN_HANDLING_NOTE) {
      setNoteError(
        `Enter a handling note of at least ${MIN_HANDLING_NOTE} characters.`,
      );
      return;
    }
    setNoteError(null);
    setNoteSaving(true);
    try {
      const updated = await addIncidentNote(incident.id, note);
      if (updated) {
        setHandlingNote('');
      } else {
        setNoteError(
          'The gateway rejected the note. Review the error notification for the server message.',
        );
        await refresh();
      }
    } finally {
      setNoteSaving(false);
    }
  }

  const auditColumns: Column<AuditLog>[] = [
    {
      key: 'time',
      header: 'Time',
      sortable: true,
      sortValue: (log) => new Date(log.timestamp).getTime(),
      render: (log) => (
        <span className="inv-time inv-time--single" title={formatFullDateTime(log.timestamp)}>
          <span className="mono inv-time__clock">{formatTimeSeconds(log.timestamp)}</span>
        </span>
      ),
    },
    {
      key: 'event',
      header: 'Event',
      sortable: true,
      sortValue: (log) => log.action,
      render: (log) => (
        <div className="inv-event-cell">
          <span className="inv-event-cell__action">{log.action}</span>
          <span className="inv-event-cell__meta">
            <span className="mono">{log.eventType}</span>
            <span aria-hidden="true">·</span>
            <span className="mono">{log.id}</span>
          </span>
        </div>
      ),
    },
    {
      key: 'actor',
      header: 'Actor',
      sortable: true,
      sortValue: (log) => log.actor,
      render: (log) => <span className="inv-actor-cell">{log.actor}</span>,
    },
    {
      key: 'outcome',
      header: 'Outcome',
      sortable: true,
      sortValue: (log) => log.outcome,
      render: (log) => <AuditOutcomeBadge outcome={log.outcome} />,
    },
    {
      key: 'latency',
      header: 'Latency',
      sortable: true,
      align: 'right',
      sortValue: (log) => log.latencyMs,
      render: (log) => <span className="mono inv-latency">{formatLatency(log.latencyMs)}</span>,
    },
  ];

  return (
    <div className="page inv-page inv-incident">
      <IncidentBackRow
        requestedId={uppercaseId}
        snapshot={`LIVE LOCAL case · updated ${formatRelative(incident.updatedAt)}`}
      />

      <header className="inv-case-head">
        <div className="inv-case-head__main">
          <div className="inv-case-head__eyebrow">
            <span className="eyebrow">Incident investigation</span>
            <span className="inv-case-head__idrow">
              <span className="id-text id-text--accent inv-case-head__id">{uppercaseId}</span>
              <CopyButton value={uppercaseId} label="Incident ID" />
              <Badge tone="accent" size="sm" dot>
                LIVE LOCAL
              </Badge>
              <Badge tone="neutral" size="sm">
                DEMO REGISTRY assets
              </Badge>
            </span>
          </div>
          <h1 className="inv-case-head__title">{incident.title}</h1>
          <div className="inv-case-head__badges">
            <SeverityBadge level={incident.severity} size="lg" />
            <IncidentStatusBadge status={incident.status} />
            {incident.falsePositive && <Badge tone="warning" size="md">False positive</Badge>}
            {incident.mergedInto && <Badge tone="neutral" size="md">Merged into {incident.mergedInto.toUpperCase()}</Badge>}
            <Badge tone="neutral" size="md" icon={<UserRound size={11} aria-hidden="true" />}>
              Owner · {incident.owner}
            </Badge>
            <span className="inv-case-head__stamp">
              Opened {formatFullDateTime(incident.createdAt)} · updated {formatRelative(incident.updatedAt)}
              {incident.resolvedAt ? ` · resolved ${formatRelative(incident.resolvedAt)}` : ''}
            </span>
          </div>
          <p className="inv-case-head__summary">{incident.summary}</p>
        </div>
        <div className="inv-case-head__actions">
          {can('incidents.export') && (
            <Button variant="secondary" icon={<ScrollText size={14} aria-hidden="true" />} loading={exportSaving} onClick={() => void handleExportEvidence()}>
              Export evidence
            </Button>
          )}
          {can('incidents.write') && !incident.mergedInto && (
            <Button
              variant="secondary"
              icon={<TriangleAlert size={14} aria-hidden="true" />}
              onClick={() => {
                setTriageError(null);
                if (incident.falsePositive) {
                  void handleFalsePositive(false);
                } else {
                  setFpOpen((open) => !open);
                  setTriageNotice(null);
                }
              }}
            >
              {incident.falsePositive ? 'Clear false-positive flag' : 'Flag false positive'}
            </Button>
          )}
          <Button
            variant="secondary"
            icon={<RefreshCw size={14} aria-hidden="true" />}
            loading={manualRefreshing}
            onClick={() => void handleRefresh()}
          >
            Refresh case
          </Button>
          <CopyLinkButton incidentId={incident.id} />
        </div>
      </header>

      <div className="notice notice--info sec-banner inc-live-banner" role="note">
        <ShieldCheck size={16} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">LIVE LOCAL case record — investigation is editable</span>
          This case, its status, owner, handling notes, close reason and eight-step trace come from
          real gateway activity in the local database. Changes are written immediately, audited and
          appended to the notes timeline. Asset names, identity labels and recommended actions are
          derived from the synthetic DEMO REGISTRY configuration; no production systems or external
          AI services are involved.
        </div>
      </div>

      {/* V1.1 triage enhancements: false-positive classification, duplicate merge, redacted evidence export. */}
      <section className="ent-card" aria-label="Incident triage and evidence" style={{ gap: 10 }}>
        <div className="ent-card__head">
          <div>
            <h2 className="ent-card__title">Triage &amp; evidence</h2>
            <p className="ent-card__sub">V1.1 case enrichment: mark a false positive with a reason, merge a duplicate into a surviving incident (threats/notes move, source stays linked), or export redacted evidence with a SHA-256 manifest. Every action is backend-authorized and audited.</p>
          </div>
          <div className="ent-actions">
            {incident.falsePositive && <span className="ent-pill ent-pill--warn">false positive</span>}
            {incident.mergedInto && <span className="ent-pill">merged → <span className="ent-code">{incident.mergedInto}</span></span>}
          </div>
        </div>
        {triageError && <div className="ent-notice ent-notice--bad" role="alert">{triageError}</div>}
        {triageNotice && <div className="ent-notice" role="status">{triageNotice}</div>}
        {incident.falsePositive && (
          <div className="ent-notice ent-notice--warn">
            Marked false positive{incident.falsePositiveMarkedBy ? ` by ${incident.falsePositiveMarkedBy}` : ''}{incident.falsePositiveMarkedAt ? ` at ${formatDateTime(incident.falsePositiveMarkedAt)}` : ''}: {incident.falsePositiveReason ?? 'no reason stored'}
          </div>
        )}
        {incident.mergedInto && (
          <div className="ent-notice">
            This incident was merged into <Link to={`/incidents/${encodeURIComponent(incident.mergedInto)}`} className="inv-index__link">{incident.mergedInto.toUpperCase()} <ArrowUpRight size={10} aria-hidden="true" /></Link>. It is retained as a resolved duplicate; classify or triage the surviving incident instead.
          </div>
        )}
        {can('incidents.write') && !incident.mergedInto && (
          <div className="ent-split">
            <div>
              {incident.falsePositive ? (
                <div className="ent-actions">
                  <Button size="sm" variant="secondary" icon={<RotateCcw size={13} />} loading={fpSaving} onClick={() => void handleFalsePositive(false)}>Clear false-positive flag</Button>
                  <span className="ent-muted">Clearing the flag is recorded in the timeline and audit trail.</span>
                </div>
              ) : fpOpen ? (
                <div className="ent-form">
                  <label className="ent-field ent-field--wide">Why is this incident a false positive? (3–500 chars, required)
                    <textarea className="input" rows={2} value={fpReason} maxLength={500} onChange={(e) => setFpReason(e.target.value)} placeholder="e.g. Benign security-documentation quote; no adversarial instruction or data egress." />
                  </label>
                  <div className="ent-actions">
                    <Button size="sm" variant="primary" loading={fpSaving} onClick={() => void handleFalsePositive(true)}>Mark false positive</Button>
                    <Button size="sm" variant="ghost" onClick={() => { setFpOpen(false); setFpReason(''); }}>Cancel</Button>
                  </div>
                </div>
              ) : (
                <span className="ent-muted">Use “Flag false positive” above to classify this case with an audited reason.</span>
              )}
            </div>
            <div>
              <label className="ent-field">Merge duplicate into a surviving incident
                <select className="input" value={mergeTarget} onChange={(e) => setMergeTarget(e.target.value)}>
                  <option value="">Select target incident…</option>
                  {incidents.filter((other) => other.id !== incident.id && !other.mergedInto).map((other) => (
                    <option key={other.id} value={other.id}>{other.id.toUpperCase()} · {other.title}</option>
                  ))}
                </select>
              </label>
              <div className="ent-actions" style={{ marginTop: 8 }}>
                <Button size="sm" variant="secondary" icon={<Layers size={13} />} disabled={!mergeTarget} loading={mergeSaving} onClick={() => void handleMerge()}>Merge duplicate</Button>
                <span className="ent-muted">Moves linked threats and copies notes to the target; this case is marked resolved and linked. Self/cycle merges are rejected by the backend.</span>
              </div>
            </div>
          </div>
        )}
        <div className="ent-actions">
          {can('incidents.export') && <Button size="sm" variant="outline" icon={<ScrollText size={13} />} loading={exportSaving} onClick={() => void handleExportEvidence()}>Export redacted evidence (JSON)</Button>}
          <span className="ent-muted">Evidence export contains incident, threats, redacted evidence, audit references, executions and approvals; it never includes raw secrets.</span>
        </div>
      </section>

      {/* Unified investigation index — every identifier needed to pivot across the console. */}
      <section className="panel inv-index" aria-labelledby="inv-index-title">
        <div className="panel__header inv-index__head">
          <div>
            <h2 id="inv-index-title" className="panel__title">
              <Link2 size={14} aria-hidden="true" /> Linked identifiers
              <Badge tone="accent" size="sm">
                Unified investigation index
              </Badge>
            </h2>
            <p className="panel__subtitle">
              One request, one trace. Copy any identifier to pivot between the threat queue, policy
              inspector, approval queue, agent profile and audit evidence.
            </p>
          </div>
          <span className="inv-index__count">
            {idGroupCount} ID groups · {incident.requestIds.length} request
            {incident.requestIds.length === 1 ? '' : 's'}
          </span>
        </div>
        <div className="panel__body">
          <dl className="inv-index__grid">
            <IndexItem label="Incident ID">
              <IdValue value={uppercaseId} label="Incident ID" tone="accent" />
              <span className="inv-index__sub">Current live case file</span>
            </IndexItem>
            <IndexItem label={requestLabel}>
              {incident.requestIds.length > 0 ? (
                incident.requestIds.map((requestId) => (
                  <IdValue key={requestId} value={requestId} label="Request ID" />
                ))
              ) : (
                <span className="inv-index__sub">No request ID recorded</span>
              )}
            </IndexItem>
            <IndexItem label={traceLabel}>
              {incident.traceIds.length > 0 ? (
                incident.traceIds.map((traceId) => (
                  <span key={traceId} className="inv-index__stack">
                    <IdValue
                      value={traceId}
                      label="Trace ID"
                      to={`/audit?trace=${encodeURIComponent(traceId)}`}
                    />
                    <span className="inv-index__sub">Open trace in audit trail</span>
                  </span>
                ))
              ) : (
                <span className="inv-index__sub">No trace ID recorded</span>
              )}
            </IndexItem>
            <IndexItem label={decisionLabel}>
              {incident.decisionIds.length > 0 ? (
                incident.decisionIds.map((decisionId) => (
                  <IdValue key={decisionId} value={decisionId} label="Decision ID" />
                ))
              ) : (
                <span className="inv-index__sub">No decision ID recorded</span>
              )}
            </IndexItem>
            <IndexItem label="Agent ID">
              {incident.agentId ? (
                <>
                  <IdValue value={incident.agentId} label="Agent ID" />
                  <Link
                    to={`/agents/${encodeURIComponent(incident.agentId)}`}
                    className="inv-index__link"
                  >
                    {agent?.name ?? incident.agentId} <ArrowUpRight size={10} aria-hidden="true" />
                  </Link>
                </>
              ) : (
                <span className="inv-index__sub">No agent linked to this case</span>
              )}
            </IndexItem>
            <IndexItem label="Identity ID">
              {incident.identityId ? (
                <>
                  <IdValue value={incident.identityId} label="Identity ID" />
                  <Link
                    to={`/identity?focus=${encodeURIComponent(incident.identityId)}`}
                    className="inv-index__link"
                  >
                    {identity?.displayName ?? 'Workload identity'}{' '}
                    <ArrowUpRight size={10} aria-hidden="true" />
                  </Link>
                  {identity && <span className="inv-index__sub">{identity.role}</span>}
                </>
              ) : (
                <span className="inv-index__sub">No identity linked to this case</span>
              )}
            </IndexItem>
            <IndexItem label={policyLabel}>
              {incident.policyIds.length > 0 ? (
                incident.policyIds.map((policyId) => {
                  const policy = policyById.get(policyId);
                  return (
                    <span key={policyId} className="inv-index__listrow">
                      <IdValue value={policyId} label="Policy ID" />
                      {policy && (
                        <Link
                          to={`/policies?focus=${encodeURIComponent(policyId)}`}
                          className="inv-index__link"
                        >
                          {policy.name} <ArrowUpRight size={10} aria-hidden="true" />
                        </Link>
                      )}
                    </span>
                  );
                })
              ) : (
                <span className="inv-index__sub">No policy ID recorded</span>
              )}
            </IndexItem>
            <IndexItem label={threatLabel}>
              {incident.threatIds.length > 0 ? (
                incident.threatIds.map((threatId) => {
                  const threat = linkedThreats.find((item) => item.id === threatId) ?? threatById.get(threatId);
                  return (
                    <span key={threatId} className="inv-index__listrow">
                      <IdValue value={threatId} label="Threat ID" />
                      {threat && (
                        <Link
                          to={`/threats?focus=${encodeURIComponent(threatId)}`}
                          className="inv-index__link"
                        >
                          {threat.title} <ArrowUpRight size={10} aria-hidden="true" />
                        </Link>
                      )}
                    </span>
                  );
                })
              ) : (
                <span className="inv-index__sub">No threat ID recorded</span>
              )}
            </IndexItem>
            {linkedApprovals.length > 0 && (
              <IndexItem label={linkedApprovals.length === 1 ? 'Approval ID' : 'Approval IDs'}>
                {linkedApprovals.map((approval) => (
                  <span key={approval.id} className="inv-index__listrow">
                    <IdValue
                      value={approval.id}
                      label="Approval ID"
                      to={`/approvals?focus=${encodeURIComponent(approval.id)}`}
                    />
                    <span className="inv-index__sub">
                      {approval.toolName ?? approval.title} · approval{' '}
                      {approval.approvalResult ?? approval.status}
                      {approval.executionStatus ? ` · execution ${approval.executionStatus}` : ''}
                    </span>
                  </span>
                ))}
              </IndexItem>
            )}
          </dl>
        </div>
      </section>

      <div className="inv-case-grid">
        <div className="inv-case-main">
          {/* Case management — real status transitions, owner, close reason and notes. */}
          <section className="panel inc-manage" aria-labelledby="inc-manage-title">
            <div className="panel__header inc-manage__head">
              <div>
                <h2 id="inc-manage-title" className="panel__title">
                  <PencilLine size={14} aria-hidden="true" /> Case management
                  <Badge tone="accent" size="sm" dot>
                    LIVE LOCAL · writes persisted
                  </Badge>
                </h2>
                <p className="panel__subtitle">
                  Status transitions, ownership, handling notes and the close reason are written to
                  the live local gateway and appended to the audit trail. Only the transitions valid
                  for the current status are offered; stale or invalid transitions are rejected by
                  the server.
                </p>
              </div>
              <span className="inc-manage__state">
                <Clock size={11} aria-hidden="true" /> updated {formatRelative(incident.updatedAt)}
              </span>
            </div>
            <div className="panel__body inc-manage__body">
              {statusError && (
                <p className="sec-field-error inc-manage__error" role="alert">
                  <CircleAlert size={13} aria-hidden="true" />
                  {updateFailure?.message ?? statusError}
                </p>
              )}

              <div className="inc-manage__grid">
                <div className="inc-manage__col">
                  <span className="meta-label">STATUS TRANSITION</span>
                  <div className="inc-manage__statusline">
                    <IncidentStatusBadge status={incident.status} />
                    <span className="inc-sub">
                      Current status · {validNextStatuses.length} valid next step
                      {validNextStatuses.length === 1 ? '' : 's'}
                    </span>
                  </div>
                  {validNextStatuses.length > 0 ? (
                    <div className="inc-manage__buttons">
                      {validNextStatuses.map((next) => (
                        <Button
                          key={next}
                          variant={next === 'resolved' ? 'primary' : 'secondary'}
                          size="sm"
                          icon={nextStatusIcon(next)}
                          loading={statusSaving === next}
                          disabled={
                            statusSaving !== null ||
                            resolveSaving ||
                            (next === 'resolved' && resolveOpen)
                          }
                          onClick={() => {
                            if (next === 'resolved') {
                              setResolveOpen(true);
                              setCloseError(null);
                              setStatusError(null);
                            } else {
                              void applyStatus(next);
                            }
                          }}
                        >
                          {nextStatusLabel(incident.status, next)}
                        </Button>
                      ))}
                    </div>
                  ) : (
                    <p className="sec-hint">No further transitions are defined for this status.</p>
                  )}
                  <p className="field-hint">
                    Transition graph: open → investigating / contained / resolved · investigating →
                    contained / resolved / open · contained → resolved / investigating / open ·
                    resolved → open.
                  </p>
                </div>

                <form className="inc-manage__col" onSubmit={(event) => void submitOwner(event)}>
                  <label className="field-label" htmlFor="inc-owner">
                    Case owner
                  </label>
                  <div className="inc-manage__inline">
                    <input
                      id="inc-owner"
                      className="input"
                      type="text"
                      value={ownerValue}
                      onChange={(event) => {
                        setOwnerDraft(event.target.value);
                        setOwnerError(null);
                      }}
                      placeholder="Owner display name"
                      aria-invalid={ownerError ? true : undefined}
                      aria-describedby="inc-owner-hint"
                      autoComplete="off"
                      disabled={ownerSaving}
                    />
                    <Button
                      type="submit"
                      variant="secondary"
                      size="sm"
                      icon={<Save size={13} aria-hidden="true" />}
                      loading={ownerSaving}
                      disabled={!ownerDirty || ownerSaving || statusSaving !== null}
                    >
                      {ownerDirty ? 'Save owner' : 'Saved'}
                    </Button>
                  </div>
                  <p className="field-hint" id="inc-owner-hint">
                    Current owner: {incident.owner}. Owner changes are recorded on the case and in
                    the audit trail.
                  </p>
                  {ownerError && (
                    <p className="sec-field-error" role="alert">
                      <CircleAlert size={13} aria-hidden="true" />
                      {updateFailure?.message ?? ownerError}
                    </p>
                  )}
                </form>
              </div>

              {resolveOpen && canResolve && (
                <form
                  className="inc-manage__resolve"
                  onSubmit={(event) => void submitResolve(event)}
                  aria-label="Resolve incident"
                >
                  <div className="inc-manage__resolve-head">
                    <div>
                      <h3 className="sec-block__title">
                        <CheckCircle2 size={14} aria-hidden="true" /> Resolve incident
                      </h3>
                      <p className="field-hint">
                        Resolving closes the case and records the close reason. The server requires a
                        non-empty close reason; a resolved case can be reopened later.
                      </p>
                    </div>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        setResolveOpen(false);
                        setCloseError(null);
                      }}
                      disabled={resolveSaving}
                    >
                      Cancel
                    </Button>
                  </div>
                  <label className="field-label" htmlFor="inc-close-reason">
                    Close reason <span className="sec-required">Required</span>
                  </label>
                  <textarea
                    id="inc-close-reason"
                    className="input inc-manage__textarea"
                    rows={3}
                    value={closeReason}
                    onChange={(event) => {
                      setCloseReason(event.target.value);
                      setCloseError(null);
                    }}
                    placeholder="What was done, why the case can be closed, and any residual risk or follow-up…"
                    aria-invalid={closeError ? true : undefined}
                    aria-describedby="inc-close-hint"
                    disabled={resolveSaving}
                  />
                  <p className="field-hint" id="inc-close-hint">
                    Minimum {MIN_CLOSE_REASON} characters. Stored as closeNote, shown on the case and
                    written to the audit trail when the status becomes resolved.
                  </p>
                  {closeError && (
                    <p className="sec-field-error" role="alert">
                      <CircleAlert size={13} aria-hidden="true" />
                      {updateFailure?.message ?? closeError}
                    </p>
                  )}
                  <div className="inc-manage__resolve-actions">
                    <Button
                      type="submit"
                      variant="success"
                      icon={<CheckCircle2 size={13} aria-hidden="true" />}
                      loading={resolveSaving}
                      disabled={resolveSaving || closeReason.trim().length < MIN_CLOSE_REASON}
                    >
                      Confirm resolve
                    </Button>
                    <span className="sec-hint">
                      Writes status: resolved and the close reason to the live gateway.
                    </span>
                  </div>
                </form>
              )}

              <form
                className="inc-manage__note-form"
                onSubmit={(event) => void submitNote(event)}
              >
                <label className="field-label" htmlFor="inc-handling-note">
                  Add handling note
                </label>
                <textarea
                  id="inc-handling-note"
                  className="input inc-manage__textarea"
                  rows={2}
                  value={handlingNote}
                  onChange={(event) => {
                    setHandlingNote(event.target.value);
                    setNoteError(null);
                  }}
                  placeholder="Document what you checked, concluded, contained or need to follow up on…"
                  aria-invalid={noteError ? true : undefined}
                  aria-describedby="inc-note-hint"
                  disabled={noteSaving}
                />
                <div className="inc-manage__note-actions">
                  <p className="field-hint" id="inc-note-hint">
                    Minimum {MIN_HANDLING_NOTE} characters. Notes are authored by the signed-in
                    operator, appended to the notes timeline and do not change status.
                  </p>
                  <Button
                    type="submit"
                    variant="secondary"
                    size="sm"
                    icon={<MessageSquarePlus size={13} aria-hidden="true" />}
                    loading={noteSaving}
                    disabled={noteSaving || handlingNote.trim().length < MIN_HANDLING_NOTE}
                  >
                    Add note
                  </Button>
                </div>
                {noteError && (
                  <p className="sec-field-error" role="alert">
                    <CircleAlert size={13} aria-hidden="true" />
                    {noteFailure?.message ?? noteError}
                  </p>
                )}
              </form>
            </div>
          </section>

          <section className="panel inv-trace" aria-labelledby="inv-trace-title">
            <div className="panel__header inv-trace__head">
              <div>
                <h2 id="inv-trace-title" className="panel__title">
                  <Activity size={14} aria-hidden="true" /> Request timeline
                  <Badge tone="neutral" size="sm">
                    {incident.timeline.length} steps · in order
                  </Badge>
                </h2>
                <p className="panel__subtitle">
                  Every gateway stage for the primary request trace, reconstructed from sealed audit
                  events in execution order. Statuses reflect the real enforcement decision recorded
                  on this trace.
                </p>
              </div>
              <div className="inv-trace__meta">
                <span className="inv-trace__pill">
                  <Clock size={11} aria-hidden="true" /> {formatLatency(traceDuration)} end-to-end
                </span>
                <span className="inv-trace__pill">
                  <Network size={11} aria-hidden="true" /> <span className="mono">{primaryTraceId}</span>
                </span>
              </div>
            </div>
            <div className="panel__body">
              {incident.timeline.length > 0 ? (
                <RequestTimeline steps={incident.timeline} variant="full" testId="incident-timeline" />
              ) : (
                <EmptyState
                  compact
                  icon={<Activity size={22} aria-hidden="true" />}
                  title="No trace stages recorded"
                  description="No audit events were found for the linked request trace yet. The trace may predate audit retention or the event may still be sealing."
                />
              )}
              <div className="inv-trace__foot">
                <ShieldCheck size={12} aria-hidden="true" />
                Live trace — {incident.timeline.length} ordered stages reconstructed from hash-chained
                audit events for trace <span className="mono">{primaryTraceId}</span>. Timestamps are
                stored in UTC and rendered in Asia/Shanghai; no synthetic telemetry is used.
              </div>
            </div>
          </section>

          <section className="panel inc-notes-panel" aria-labelledby="inc-notes-title">
            <div className="panel__header">
              <div>
                <h2 id="inc-notes-title" className="panel__title">
                  <History size={14} aria-hidden="true" /> Handling notes
                  <Badge tone="neutral" size="sm">
                    {notes.length}
                  </Badge>
                </h2>
                <p className="panel__subtitle">
                  Operator handling notes and automated gateway notes in the order they were
                  recorded. Status changes are captured alongside the note text.
                </p>
              </div>
              <span className="inv-index__count">
                {notes.length} note{notes.length === 1 ? '' : 's'}
              </span>
            </div>
            <div className="panel__body">
              {notes.length === 0 ? (
                <EmptyState
                  compact
                  icon={<History size={22} aria-hidden="true" />}
                  title="No handling notes yet"
                  description="Add a handling note above to start the investigation record. Automated notes from approval consumption and incident linkage will appear here too."
                />
              ) : (
                <ol className="inc-notes" aria-label="Handling notes timeline">
                  {notes.map((note) => {
                    const statusChanged =
                      note.statusBefore !== null &&
                      note.statusAfter !== null &&
                      note.statusBefore !== note.statusAfter;
                    return (
                      <li key={note.id} className="inc-notes__item">
                        <div className="inc-notes__rail" aria-hidden="true">
                          <span
                            className={
                              isAutoNote(note.author)
                                ? 'inc-notes__dot inc-notes__dot--auto'
                                : 'inc-notes__dot'
                            }
                          >
                            {initials(note.author)}
                          </span>
                        </div>
                        <div className="inc-notes__body">
                          <div className="inc-notes__head">
                            <span className="inc-notes__author">{note.author}</span>
                            {isAutoNote(note.author) ? (
                              <Badge tone="neutral" size="sm">
                                Gateway
                              </Badge>
                            ) : (
                              <Badge tone="info" size="sm">
                                Operator
                              </Badge>
                            )}
                            <time
                              className="inc-notes__time mono"
                              dateTime={note.createdAt}
                              title={formatFullDateTime(note.createdAt)}
                            >
                              {formatFullDateTime(note.createdAt)} · {formatRelative(note.createdAt)}
                            </time>
                            <span className="inc-notes__change">
                              {note.statusBefore === null && note.statusAfter ? (
                                <>
                                  <span className="inc-notes__arrow">Opened as</span>
                                  <Badge tone={STATUS_TONE[note.statusAfter]} size="sm">
                                    {STATUS_LABEL[note.statusAfter]}
                                  </Badge>
                                </>
                              ) : note.statusBefore && note.statusAfter && statusChanged ? (
                                <>
                                  <span className="inc-notes__arrow">Status</span>
                                  <Badge tone={STATUS_TONE[note.statusBefore]} size="sm">
                                    {STATUS_LABEL[note.statusBefore]}
                                  </Badge>
                                  <span className="inc-notes__arrow" aria-hidden="true">
                                    →
                                  </span>
                                  <Badge tone={STATUS_TONE[note.statusAfter]} size="sm">
                                    {STATUS_LABEL[note.statusAfter]}
                                  </Badge>
                                </>
                              ) : note.statusAfter ? (
                                <Badge tone={STATUS_TONE[note.statusAfter]} size="sm">
                                  {STATUS_LABEL[note.statusAfter]}
                                </Badge>
                              ) : null}
                            </span>
                          </div>
                          <p className="inc-notes__text">{note.note}</p>
                        </div>
                      </li>
                    );
                  })}
                </ol>
              )}
            </div>
          </section>

          <section className="panel inc-evidence-panel" aria-labelledby="inc-evidence-title">
            <div className="panel__header">
              <div>
                <h2 id="inc-evidence-title" className="panel__title">
                  <Fingerprint size={14} aria-hidden="true" /> Linked evidence
                  <Badge tone="neutral" size="sm">
                    {redactedEvidence.length} redacted excerpt
                    {redactedEvidence.length === 1 ? '' : 's'}
                  </Badge>
                </h2>
                <p className="panel__subtitle">
                  Redacted evidence metadata captured at ingestion for the linked threats. Only
                  masked excerpts are displayed — raw prompts, responses and tool payloads never
                  appear in this console.
                </p>
              </div>
              <span className="inv-index__count">
                <LockKeyhole size={10} aria-hidden="true" /> redacted only
              </span>
            </div>
            <div className="panel__body">
              {redactedEvidence.length === 0 ? (
                <EmptyState
                  compact
                  icon={<Fingerprint size={22} aria-hidden="true" />}
                  title="No redacted evidence excerpts attached"
                  description="The linked threats have no evidence bundle in the local database. Evidence references, if any, are listed in the case brief."
                />
              ) : (
                <ul className="inv-evidence-list" aria-label="Redacted evidence metadata">
                  {redactedEvidence.map((item) => (
                    <li key={`${item.threatId}-${item.id}`} className="inv-evidence">
                      <div className="inv-evidence__head">
                        <span className="inv-evidence__label">{item.label}</span>
                        <span className="inv-evidence__badges">
                          <Badge tone="neutral" size="sm">
                            {item.type}
                          </Badge>
                          <Badge tone="info" size="sm" dot>
                            Redacted
                          </Badge>
                          <Link
                            to={`/threats?focus=${encodeURIComponent(item.threatId)}`}
                            className="link"
                          >
                            {item.threatId} <ArrowUpRight size={10} aria-hidden="true" />
                          </Link>
                        </span>
                      </div>
                      <code className="inv-evidence__excerpt">{item.excerpt}</code>
                      <div className="inv-evidence__foot">
                        <span>
                          Threat: <span className="mono">{item.threatId}</span> · {item.threatTitle}
                        </span>
                        <span className="mono">
                          {item.id} · redacted: true
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
              {withheldEvidenceCount > 0 && (
                <p className="inv-evidence-note">
                  <LockKeyhole size={11} aria-hidden="true" />
                  {withheldEvidenceCount} evidence item{withheldEvidenceCount === 1 ? '' : 's'} not
                  flagged as redacted {withheldEvidenceCount === 1 ? 'is' : 'are'} withheld from this
                  view; only redacted metadata is displayed.
                </p>
              )}
              <p className="inv-evidence-note">
                <LockKeyhole size={11} aria-hidden="true" /> Evidence is redacted at ingestion. Raw
                prompts, responses, secrets and tool payloads are never displayed here; open the
                linked threat to inspect its redacted evidence bundle.
              </p>
            </div>
          </section>

          <section className="panel inv-audit-linked" aria-labelledby="inv-linked-audit-title">
            <div className="panel__header inv-audit-linked__head">
              <div>
                <h2 id="inv-linked-audit-title" className="panel__title">
                  <ScrollText size={14} aria-hidden="true" /> Linked audit logs
                  <Badge tone="neutral" size="sm">
                    {linkedLogs.length} event{linkedLogs.length === 1 ? '' : 's'}
                  </Badge>
                </h2>
                <p className="panel__subtitle">
                  Hash-chained audit events emitted for this incident&apos;s requests and request
                  traces. Select a row to inspect that event in the full audit trail.
                </p>
              </div>
              <Link to={auditUrl} className="btn btn--primary inv-audit-linked__cta">
                <ScrollText size={14} aria-hidden="true" /> View all related audit logs
              </Link>
            </div>
            <div className="panel__body panel__body--flush">
              <DataTable<AuditLog>
                columns={auditColumns}
                rows={linkedLogs}
                rowKey={(log) => log.id}
                onRowClick={(log) =>
                  navigate(
                    `/audit?incident=${encodeURIComponent(uppercaseId)}&focus=${encodeURIComponent(log.id)}`,
                  )
                }
                rowAriaLabel={(log) => `Inspect audit event ${log.id}: ${log.action} in the audit trail`}
                initialSort={{ key: 'time', direction: 'asc' }}
                pageSize={10}
                dense
                className="inv-table inv-linked-audit-table"
                ariaLabel="Linked audit logs for this incident"
                caption="Audit events emitted for the incident requests and trace"
                emptyState={
                  <EmptyState
                    compact
                    icon={<ScrollText size={22} aria-hidden="true" />}
                    title="No audit events linked yet"
                    description="No audit events are linked to this case's request trace in the local audit trail."
                    action={
                      <Link to={auditUrl} className="btn btn--secondary btn--sm">
                        Open audit trail
                      </Link>
                    }
                  />
                }
              />
              <div className="inv-audit-linked__foot">
                <span>
                  <ShieldCheck size={12} aria-hidden="true" /> Audit events are metadata-only and
                  sealed in the local SHA-256 hash chain.
                </span>
                <Link
                  to={`/audit?trace=${encodeURIComponent(primaryTraceId)}`}
                  className="link inv-audit-linked__trace"
                >
                  Trace-scoped audit view <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
              </div>
            </div>
          </section>
        </div>

        <aside className="inv-case-side" aria-label="Case brief and linked evidence">
          <section className="panel inv-side-card">
            <header className="inv-side-card__head">
              <h2 className="panel__title">
                <ClipboardList size={14} aria-hidden="true" /> Case brief
              </h2>
              <IncidentStatusBadge status={incident.status} />
            </header>
            <div className="inv-side-card__body">
              <dl className="inv-brief-meta">
                <div className="inv-brief-meta__item">
                  <dt>Owner</dt>
                  <dd>
                    <span className="inv-owner">
                      <span className="inv-owner__avatar" aria-hidden="true">
                        {initials(incident.owner)}
                      </span>
                      <span className="inv-owner__name">{incident.owner}</span>
                    </span>
                  </dd>
                </div>
                <div className="inv-brief-meta__item">
                  <dt>Severity</dt>
                  <dd>
                    <SeverityBadge level={incident.severity} />
                  </dd>
                </div>
                <div className="inv-brief-meta__item">
                  <dt>Opened</dt>
                  <dd>{formatDateTime(incident.createdAt)}</dd>
                </div>
                <div className="inv-brief-meta__item">
                  <dt>Last updated</dt>
                  <dd>
                    {formatRelative(incident.updatedAt)}{' '}
                    <span className="inv-brief-meta__muted">· {formatTime(incident.updatedAt)}</span>
                  </dd>
                </div>
                {incident.resolvedAt && (
                  <div className="inv-brief-meta__item">
                    <dt>Resolved</dt>
                    <dd>
                      {formatDateTime(incident.resolvedAt)}{' '}
                      <span className="inv-brief-meta__muted">· {formatRelative(incident.resolvedAt)}</span>
                    </dd>
                  </div>
                )}
                {incident.source && (
                  <div className="inv-brief-meta__item">
                    <dt>Source</dt>
                    <dd>{incident.source}</dd>
                  </div>
                )}
              </dl>

              <div className="inv-brief-block">
                <h3 className="inv-brief-block__title">Summary</h3>
                <p>{incident.summary}</p>
              </div>
              <div className="inv-brief-block">
                <h3 className="inv-brief-block__title">
                  <Target size={12} aria-hidden="true" /> Impact
                </h3>
                <p>{incident.impact}</p>
              </div>

              {incident.status === 'resolved' && (
                <div className="inv-resolved-note">
                  <CircleCheck size={15} aria-hidden="true" />
                  <div>
                    <strong>Resolution record</strong>
                    <p>
                      {incident.closeNote ??
                        'Marked resolved, but no close reason was recorded on this case.'}
                    </p>
                    {incident.resolvedAt && (
                      <p className="inc-notes__time">
                        Resolved {formatFullDateTime(incident.resolvedAt)}
                      </p>
                    )}
                  </div>
                </div>
              )}

              <p className="inv-readonly-note">
                <PencilLine size={12} aria-hidden="true" /> Live case controls are in the Case
                management panel. Every transition, owner change, note and close reason is persisted
                and audited; this brief reflects the latest backend state.
              </p>
            </div>
          </section>

          <section className="panel inv-side-card">
            <header className="inv-side-card__head">
              <h2 className="panel__title">
                <ShieldCheck size={14} aria-hidden="true" /> Linked approvals
                <Badge tone="neutral" size="sm">
                  {linkedApprovals.length}
                </Badge>
              </h2>
            </header>
            <div className="inv-side-card__body inv-side-card__body--tight">
              {linkedApprovals.length === 0 ? (
                <p className="sec-empty-line">
                  No approval record is bound to this case&apos;s requests or traces. The linked
                  tool call was decided without a human approval binding.
                </p>
              ) : (
                <div className="inv-threat-links">
                  {linkedApprovals.map((approval) => {
                    const exec = approval.executionStatus ?? null;
                    return (
                      <Link
                        key={approval.id}
                        to={`/approvals?focus=${encodeURIComponent(approval.id)}`}
                        className="inv-threat-link"
                      >
                        <span className="inv-threat-link__top">
                          <span className="id-text id-text--accent">{approval.id}</span>
                          <ApprovalStatusBadge status={approval.status} />
                        </span>
                        <span className="inv-threat-link__title">
                          {approval.toolName ?? approval.title}
                        </span>
                        <span className="inv-threat-link__badges">
                          <Badge tone="info" size="sm">
                            Approval: {approval.approvalResult ?? approval.status}
                          </Badge>
                          <Badge tone={executionTone(exec)} size="sm" dot>
                            Execution: {exec ?? 'pending'}
                          </Badge>
                          {approval.consumedAt && (
                            <Badge tone="accent" size="sm">
                              Consumed
                            </Badge>
                          )}
                        </span>
                        <span className="inv-threat-link__foot">
                          <span>
                            {approval.approver}
                            {approval.decidedAt ? ` · ${formatDateTime(approval.decidedAt)}` : ''}
                          </span>
                          <span className="inv-threat-link__open">
                            Open in Approvals <ArrowUpRight size={11} aria-hidden="true" />
                          </span>
                        </span>
                      </Link>
                    );
                  })}
                </div>
              )}
              <p className="inv-side-note">
                <ShieldCheck size={11} aria-hidden="true" /> Approval result and execution result
                are shown separately from the live approval queue. Consumed bindings include replay
                evidence.
              </p>
            </div>
          </section>

          <section className="panel inv-side-card">
            <header className="inv-side-card__head">
              <h2 className="panel__title">
                <Layers size={14} aria-hidden="true" /> Affected assets
                <Badge tone="neutral" size="sm">
                  {incident.affectedAssets.length}
                </Badge>
              </h2>
            </header>
            <div className="inv-side-card__body inv-side-card__body--tight">
              {incident.affectedAssets.length > 0 ? (
                <ul className="inv-asset-list">
                  {incident.affectedAssets.map((asset, index) => (
                    <li key={asset}>
                      <span className="inv-asset-list__idx" aria-hidden="true">
                        {String(index + 1).padStart(2, '0')}
                      </span>
                      <span>{asset}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="sec-empty-line">
                  No affected asset names were derived for this case.
                </p>
              )}
              <p className="inv-side-note">
                <Layers size={11} aria-hidden="true" /> Derived from the linked threat&apos;s agent,
                configured data sources and invoked tool in the DEMO REGISTRY. Asset names are
                synthetic configuration labels; no production system was accessed.
              </p>
            </div>
          </section>

          <section className="panel inv-side-card">
            <header className="inv-side-card__head">
              <h2 className="panel__title">
                <ListChecks size={14} aria-hidden="true" /> Recommended actions
                <Badge tone="neutral" size="sm">
                  {incident.recommendedActions.length}
                </Badge>
              </h2>
            </header>
            <div className="inv-side-card__body inv-side-card__body--tight">
              {incident.recommendedActions.length > 0 ? (
                <ol className="inv-action-list">
                  {incident.recommendedActions.map((action, index) => (
                    <li key={action}>
                      <span className="inv-action-list__num" aria-hidden="true">
                        {index + 1}
                      </span>
                      <span>{action}</span>
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="sec-empty-line">
                  No specific next steps are mapped to the detected attack type.
                </p>
              )}
              <p className="inv-side-note">
                <ListChecks size={11} aria-hidden="true" /> Gateway response guidance generated for
                the detected attack type. Steps are recommendations only — the console does not
                execute them automatically, and containment is recorded through the case controls.
              </p>
            </div>
          </section>

          <section className="panel inv-side-card">
            <header className="inv-side-card__head">
              <h2 className="panel__title">
                <TriangleAlert size={14} aria-hidden="true" /> Linked threats
                <Badge tone="neutral" size="sm">
                  {linkedThreats.length}
                </Badge>
              </h2>
            </header>
            <div className="inv-side-card__body inv-side-card__body--tight">
              {linkedThreats.length > 0 ? (
                <div className="inv-threat-links">
                  {linkedThreats.map((threat) => (
                    <Link
                      key={threat.id}
                      to={`/threats?focus=${encodeURIComponent(threat.id)}`}
                      className="inv-threat-link"
                    >
                      <span className="inv-threat-link__top">
                        <span className="id-text id-text--accent">{threat.id}</span>
                        <SeverityBadge level={threat.severity} size="sm" />
                      </span>
                      <span className="inv-threat-link__title">{threat.title}</span>
                      <span className="inv-threat-link__badges">
                        <DetectionBadge result={threat.detectionResult} />
                        <OutcomeBadge result={threat.enforcementResult} />
                      </span>
                      <span className="inv-threat-link__foot">
                        <span>
                          {formatTimeSeconds(threat.timestamp)} · {formatConfidence(threat.confidence)}{' '}
                          confidence
                        </span>
                        <span className="inv-threat-link__open">
                          Open in threat queue <ArrowUpRight size={11} aria-hidden="true" />
                        </span>
                      </span>
                    </Link>
                  ))}
                </div>
              ) : (
                <p className="sec-empty-line">No threat records are linked to this case.</p>
              )}
              <p className="inv-side-note">
                <TriangleAlert size={11} aria-hidden="true" /> Detection result and enforcement
                result are shown separately from the live threat queue. All linked threats are
                persisted local gateway records.
              </p>
            </div>
          </section>

          <section className="panel inv-side-card">
            <header className="inv-side-card__head">
              <h2 className="panel__title">
                <Fingerprint size={14} aria-hidden="true" /> Evidence references
                <Badge tone="neutral" size="sm">
                  {incident.evidenceRefs.length}
                </Badge>
              </h2>
            </header>
            <div className="inv-side-card__body inv-side-card__body--tight">
              {incident.evidenceRefs.length > 0 ? (
                <ul className="inv-evidence-refs">
                  {incident.evidenceRefs.map((ref) => {
                    const threat = linkedThreats.find((item) => item.evidenceRef === ref);
                    return (
                      <li key={ref}>
                        <span className="inv-evidence-refs__row">
                          <IdValue value={ref} label="Evidence reference" tone="accent" />
                          {threat && <SeverityBadge level={threat.severity} size="sm" />}
                        </span>
                        {threat && (
                          <Link
                            to={`/threats?focus=${encodeURIComponent(threat.id)}`}
                            className="inv-evidence-refs__link"
                          >
                            Inspect redacted evidence for {threat.id}{' '}
                            <ArrowUpRight size={11} aria-hidden="true" />
                          </Link>
                        )}
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <p className="sec-empty-line">No evidence references recorded for this case.</p>
              )}
              <p className="inv-side-note">
                <LockKeyhole size={11} aria-hidden="true" /> Evidence bundles are redacted at
                ingestion; only masked metadata excerpts are displayed, never raw payloads.
              </p>
            </div>
          </section>
        </aside>
      </div>

      <p className="inv-page-note">
        <ShieldCheck size={12} aria-hidden="true" /> Live case data from the local gateway ·{' '}
        {notes.length} handling note{notes.length === 1 ? '' : 's'} · {linkedLogs.length} linked audit
        event{linkedLogs.length === 1 ? '' : 's'} · case changes are written to the tamper-evident
        audit chain. Asset names, identity labels and playbook steps come from the synthetic DEMO
        REGISTRY configuration.
      </p>

      <style>{`
        .inc-live-banner {
          margin-top: 2px;
        }
        .inc-manage__head {
          align-items: flex-start;
          flex-wrap: wrap;
          gap: 8px 16px;
        }
        .inc-manage__state {
          display: inline-flex;
          align-items: center;
          gap: 5px;
          flex: none;
          padding: 3px 7px;
          border: 1px solid var(--border-subtle);
          border-radius: 6px;
          color: var(--text-tertiary);
          font-size: 9.5px;
          font-family: var(--font-mono);
          white-space: nowrap;
        }
        .inc-manage__body {
          display: flex;
          flex-direction: column;
          gap: 14px;
        }
        .inc-manage__error {
          margin: 0;
        }
        .inc-manage__grid {
          display: grid;
          grid-template-columns: minmax(0, 1.08fr) minmax(0, 0.92fr);
          gap: 16px;
          align-items: start;
        }
        .inc-manage__col {
          display: flex;
          flex-direction: column;
          gap: 7px;
          min-width: 0;
        }
        .inc-manage__statusline {
          display: flex;
          align-items: center;
          flex-wrap: wrap;
          gap: 8px;
        }
        .inc-sub {
          font-size: 10px;
          color: var(--text-tertiary);
        }
        .inc-manage__buttons {
          display: flex;
          flex-wrap: wrap;
          gap: 7px;
        }
        .inc-manage__inline {
          display: flex;
          align-items: center;
          flex-wrap: wrap;
          gap: 7px;
        }
        .inc-manage__inline .input {
          flex: 1 1 170px;
          min-width: 150px;
        }
        .inc-manage__resolve {
          display: flex;
          flex-direction: column;
          gap: 7px;
          padding: 12px 13px 13px;
          border: 1px solid var(--amber-border);
          border-radius: var(--radius-md);
          background: linear-gradient(180deg, rgba(243, 186, 91, 0.055) 0%, rgba(6, 13, 24, 0.35) 100%);
        }
        .inc-manage__resolve-head {
          display: flex;
          align-items: flex-start;
          justify-content: space-between;
          gap: 10px;
          flex-wrap: wrap;
        }
        .inc-manage__resolve-head .sec-block__title {
          display: flex;
          align-items: center;
          gap: 6px;
          font-size: 12.5px;
          color: var(--text-primary);
        }
        .inc-manage__resolve-head .field-hint {
          margin-top: 3px;
        }
        .inc-manage__textarea {
          min-height: 66px;
        }
        .inc-manage__resolve-actions,
        .inc-manage__note-actions {
          display: flex;
          align-items: center;
          justify-content: space-between;
          flex-wrap: wrap;
          gap: 8px 12px;
        }
        .inc-manage__note-form {
          display: flex;
          flex-direction: column;
          gap: 6px;
          padding-top: 12px;
          border-top: 1px dashed var(--border-subtle);
        }
        .inc-manage__note-form .field-hint {
          margin-top: 0;
          flex: 1 1 240px;
        }
        .inc-notes {
          list-style: none;
          margin: 0;
          padding: 0;
          display: flex;
          flex-direction: column;
        }
        .inc-notes__item {
          position: relative;
          display: flex;
          gap: 10px;
          padding-bottom: 16px;
        }
        .inc-notes__item:last-child {
          padding-bottom: 0;
        }
        .inc-notes__rail {
          position: relative;
          flex: none;
          width: 24px;
          display: flex;
          justify-content: center;
        }
        .inc-notes__rail::before {
          content: '';
          position: absolute;
          top: 24px;
          bottom: -16px;
          left: 50%;
          width: 1px;
          background: var(--border-default);
        }
        .inc-notes__item:last-child .inc-notes__rail::before {
          display: none;
        }
        .inc-notes__dot {
          position: relative;
          z-index: 1;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          width: 24px;
          height: 24px;
          border-radius: 50%;
          border: 1px solid var(--accent-border);
          background: var(--bg-surface-raised);
          color: var(--accent-strong);
          font-family: var(--font-mono);
          font-size: 8px;
          font-weight: 600;
          letter-spacing: 0.02em;
        }
        .inc-notes__dot--auto {
          border-color: var(--border-default);
          color: var(--text-tertiary);
          background: rgba(8, 16, 29, 0.8);
        }
        .inc-notes__body {
          flex: 1;
          min-width: 0;
          display: flex;
          flex-direction: column;
          gap: 4px;
          padding-top: 1px;
        }
        .inc-notes__head {
          display: flex;
          align-items: center;
          flex-wrap: wrap;
          gap: 5px 8px;
        }
        .inc-notes__author {
          font-size: 11.5px;
          font-weight: 600;
          color: var(--text-primary);
        }
        .inc-notes__time {
          font-size: 9px;
          color: var(--text-tertiary);
          line-height: 1.5;
        }
        .inc-notes__change {
          display: inline-flex;
          align-items: center;
          flex-wrap: wrap;
          gap: 4px;
          margin-left: auto;
        }
        .inc-notes__arrow {
          font-size: 9.5px;
          color: var(--text-tertiary);
        }
        .inc-notes__text {
          margin: 0;
          font-size: 11.5px;
          line-height: 1.62;
          color: var(--text-secondary);
          white-space: pre-wrap;
          overflow-wrap: anywhere;
        }
        @media (max-width: 900px) {
          .inc-manage__grid {
            grid-template-columns: minmax(0, 1fr);
            gap: 13px;
          }
        }
        @media (max-width: 560px) {
          .inc-manage__head .inc-manage__state {
            margin-top: 2px;
          }
          .inc-notes__change {
            margin-left: 0;
            width: 100%;
          }
        }
      `}</style>
    </div>
  );
}
