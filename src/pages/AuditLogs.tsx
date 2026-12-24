import { useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  ArrowUpRight,
  Ban,
  Bot,
  CheckCircle2,
  Clock,
  Filter,
  Layers,
  ListFilter,
  RefreshCw,
  ScrollText,
  SearchX,
  ShieldCheck,
  Siren,
  TriangleAlert,
  X,
  XCircle,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTable,
  EmptyState,
  FilterSelect,
  PageHeader,
  SearchInput,
  type Column,
  type SelectOption,
} from '../components/ui';
import {
  agents,
  auditLogs,
  agentById,
  incidentById,
  traceIncidentMap,
  traceTimelines,
} from '../data';
import type { AuditEventType, AuditLog, AuditOutcome, ChainVerification } from '../types';
import { useData } from '../state/DataContext';
import { useConsole } from '../state/ConsoleContext';
import {
  formatFullDateTime,
  formatLatency,
  formatNumber,
  formatRelative,
  formatTimeSeconds,
} from '../lib/format';
import AuditDrawer from '../features/investigation/AuditDrawer';
import { useFocusParam } from '../features/investigation/helpers';
import { AuditOutcomeBadge, InvStat, RedactionBadge } from '../features/investigation/ui';
import '../styles/investigation.css';

type EventTypeFilter = 'all' | AuditEventType;
type OutcomeFilter = 'all' | AuditOutcome;

const OUTCOME_OPTIONS: SelectOption[] = [
  { value: 'all', label: 'All outcomes' },
  { value: 'success', label: 'Success' },
  { value: 'blocked', label: 'Blocked' },
  { value: 'redacted', label: 'Redacted' },
  { value: 'pending', label: 'Pending' },
  { value: 'flagged', label: 'Flagged' },
  { value: 'failed', label: 'Failed' },
];

const STAGE_OPTIONS: SelectOption[] = [
  { value: 'all', label: 'All stages' },
  { value: 'request', label: 'request · agent request' },
  { value: 'gateway', label: 'gateway · accepted' },
  { value: 'identity', label: 'identity · verified' },
  { value: 'policy', label: 'policy · evaluated' },
  { value: 'detection', label: 'detection · inspected' },
  { value: 'enforcement', label: 'enforcement · applied' },
  { value: 'audit', label: 'audit · sealed' },
  { value: 'incident', label: 'incident · linked' },
  { value: 'system', label: 'system · operator/admin' },
];

function plural(count: number, singular: string, pluralLabel?: string): string {
  return `${count} ${count === 1 ? singular : (pluralLabel ?? `${singular}s`)}`;
}

export default function AuditLogs() {
  useData();
  const { verifyAuditIntegrity } = useConsole();
  const [searchParams, setSearchParams] = useSearchParams();
  const { focus, openFocus, replaceFocus, closeFocus } = useFocusParam();

  const [query, setQuery] = useState('');
  const [eventType, setEventType] = useState<EventTypeFilter>('all');
  const [outcome, setOutcome] = useState<OutcomeFilter>('all');
  const [stageFilter, setStageFilter] = useState('all');
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<ChainVerification | null>(null);

  // Event types are discovered from the live audit trail (gateway stages + system/admin events).
  const eventTypeOptions: SelectOption[] = [
    { value: 'all', label: 'All event types' },
    ...Array.from(new Set(auditLogs.map((log) => log.eventType)))
      .sort((a, b) => a.localeCompare(b))
      .map((type) => ({ value: type, label: type })),
  ];

  async function runVerification() {
    if (verifying) return;
    setVerifying(true);
    try {
      const result = await verifyAuditIntegrity();
      if (result) setVerification(result);
    } finally {
      setVerifying(false);
    }
  }

  const rawIncident = searchParams.get('incident');
  const rawTrace = searchParams.get('trace');
  const rawAgent = searchParams.get('agent');
  const rawPolicy = searchParams.get('policy');

  const incidentFilter = rawIncident && rawIncident.trim() ? rawIncident.trim().toUpperCase() : null;
  const traceFilter = rawTrace && rawTrace.trim() ? rawTrace.trim().toLowerCase() : null;
  const agentKey = rawAgent && rawAgent.trim() ? rawAgent.trim() : null;
  const policyFilter = rawPolicy && rawPolicy.trim() ? rawPolicy.trim() : null;
  const scopeAgent = agentKey
    ? agents.find(
        (agent) =>
          agent.id.toLowerCase() === agentKey.toLowerCase() ||
          agent.name.toLowerCase() === agentKey.toLowerCase(),
      ) ?? null
    : null;
  const agentLabel = scopeAgent?.name ?? agentKey ?? '';
  const keyLower = agentKey?.toLowerCase() ?? '';

  /** URL-scoped audit rows (incident / trace / agent). */
  const scoped = auditLogs.filter((log) => {
    if (incidentFilter && (log.incidentId?.toUpperCase() ?? '') !== incidentFilter) return false;
    if (traceFilter && log.traceId.toLowerCase() !== traceFilter) return false;
    if (policyFilter && (log.policyId ?? '') !== policyFilter) return false;
    if (agentKey) {
      if (scopeAgent) {
        if (log.agentId !== scopeAgent.id) return false;
      } else {
        const agentName = agentById.get(log.agentId)?.name.toLowerCase() ?? '';
        if (log.agentId.toLowerCase() !== keyLower && agentName !== keyLower) return false;
      }
    }
    return true;
  });

  /** Local search / event type / outcome filters on top of the URL scope. */
  const needle = query.trim().toLowerCase();
  const filtered = scoped.filter((log) => {
    if (eventType !== 'all' && log.eventType !== eventType) return false;
    if (outcome !== 'all' && log.outcome !== outcome) return false;
    if (stageFilter !== 'all' && log.stage !== stageFilter) return false;
    if (!needle) return true;
    const agent = agentById.get(log.agentId);
    const haystack = [
      log.id,
      log.action,
      log.summary,
      log.eventType,
      log.stage,
      log.traceId,
      log.requestId,
      log.decisionId,
      log.incidentId ?? '',
      log.actor,
      log.agentId,
      agent?.name ?? '',
      log.identityId,
      log.policyId ?? '',
      log.threatId ?? '',
      log.route,
    ]
      .join(' ')
      .toLowerCase();
    return haystack.includes(needle);
  });

  const hasScopeFilter = Boolean(incidentFilter || traceFilter || agentKey || policyFilter);
  const hasLocalFilters = query.trim() !== '' || eventType !== 'all' || outcome !== 'all' || stageFilter !== 'all';

  const selectedLog = focus ? auditLogs.find((log) => log.id === focus) : undefined;

  const stats = {
    total: scoped.length,
    sealed: scoped.filter((log) => log.stage === 'audit').length,
    blocked: scoped.filter((log) => log.outcome === 'blocked').length,
    redacted: scoped.filter((log) => log.outcome === 'redacted').length,
    pending: scoped.filter((log) => log.outcome === 'pending').length,
    flagged: scoped.filter((log) => log.outcome === 'flagged').length,
    failed: scoped.filter((log) => log.outcome === 'failed').length,
    system: scoped.filter((log) => log.stage === 'system').length,
  };
  const traceCount = new Set(scoped.map((log) => log.traceId)).size;
  const incidentCount = new Set(scoped.map((log) => log.incidentId).filter(Boolean)).size;
  const incidentWord = incidentCount === 1 ? 'incident' : 'incidents';

  const bannerTitle = incidentFilter
    ? `Showing audit events for ${incidentFilter}`
    : traceFilter
      ? `Showing audit events for trace ${traceFilter}`
      : agentKey
        ? `Showing audit events for agent ${agentLabel}`
        : policyFilter
          ? `Showing audit events for policy ${policyFilter}`
          : '';

  const scopeCaseId =
    incidentFilter && incidentById.has(incidentFilter.toLowerCase())
      ? incidentFilter.toLowerCase()
      : traceFilter
        ? traceIncidentMap[traceFilter] ?? null
        : null;

  function resetLocal() {
    setQuery('');
    setEventType('all');
    setOutcome('all');
    setStageFilter('all');
  }

  /** Clear the URL scope (incident / trace / agent) and any local filters — returns the full trail. */
  function clearScope() {
    resetLocal();
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      next.delete('incident');
      next.delete('trace');
      next.delete('agent');
      next.delete('policy');
      next.delete('focus');
      return next;
    });
  }

  const columns: Column<AuditLog>[] = [
    {
      key: 'time',
      header: 'Time',
      sortable: true,
      sortValue: (log) => new Date(log.timestamp).getTime(),
      render: (log) => (
        <span className="inv-time" title={formatFullDateTime(log.timestamp)}>
          <span className="mono inv-time__clock">{formatTimeSeconds(log.timestamp)}</span>
          <span className="inv-time__rel">{formatRelative(log.timestamp)}</span>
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
      key: 'agent',
      header: 'Agent',
      sortable: true,
      sortValue: (log) => agentById.get(log.agentId)?.name ?? log.agentId,
      render: (log) => {
        const agent = agentById.get(log.agentId);
        return (
          <span className="inv-agent-cell">
            <span className="inv-agent-cell__name">{agent?.name ?? log.agentId}</span>
            <span className="inv-agent-cell__id mono">{log.agentId}</span>
          </span>
        );
      },
    },
    {
      key: 'trace',
      header: 'Trace ID',
      sortValue: (log) => log.traceId,
      render: (log) => <span className="id-text">{log.traceId}</span>,
    },
    {
      key: 'decision',
      header: 'Decision ID',
      sortValue: (log) => log.decisionId,
      render: (log) => <span className="id-text">{log.decisionId}</span>,
    },
    {
      key: 'outcome',
      header: 'Outcome',
      sortable: true,
      sortValue: (log) => log.outcome,
      render: (log) => <AuditOutcomeBadge outcome={log.outcome} />,
    },
    {
      key: 'incident',
      header: 'Incident',
      sortValue: (log) => log.incidentId ?? '',
      render: (log) =>
        log.incidentId ? (
          <Link
            to={`/incidents/${log.incidentId}`}
            className="inv-incident-link"
            onClick={(event) => event.stopPropagation()}
            aria-label={`Open incident ${log.incidentId.toUpperCase()}`}
          >
            {log.incidentId.toUpperCase()} <ArrowUpRight size={10} aria-hidden="true" />
          </Link>
        ) : (
          <span className="inv-dash" aria-label="No linked incident">
            —
          </span>
        ),
    },
    {
      key: 'latency',
      header: 'Latency',
      sortable: true,
      align: 'right',
      sortValue: (log) => log.latencyMs,
      render: (log) => <span className="mono inv-latency">{formatLatency(log.latencyMs)}</span>,
    },
    {
      key: 'redaction',
      header: 'Redaction',
      sortValue: (log) => log.redaction,
      render: (log) => <RedactionBadge redaction={log.redaction} />,
    },
  ];

  return (
    <div className="page inv-page inv-audit">
      <PageHeader
        eyebrow="Security operations · Evidence"
        title="Activity & Audit Logs"
        description="Unified request timeline and audit trail. Every gateway stage emits a metadata-only event, so a request can be traced from the agent's first call through identity, policy, detection, enforcement and audit sealing. Operator and system actions are recorded alongside gateway events in the same append-only hash chain."
        meta={
          <>
            <span className="inv-meta-inline">
              <span className="status-dot status-dot--green" aria-hidden="true" />
              LIVE LOCAL audit trail · hash-chained · metadata-only
            </span>
            <span className="inv-meta-sep" aria-hidden="true">
              ·
            </span>
            <span>
              {auditLogs.length} events · {Object.keys(traceTimelines).length} traces · {incidentCount} linked incidents · {stats.system} system events
            </span>
          </>
        }
        actions={
          <>
            <Button
              variant="primary"
              icon={<RefreshCw size={14} className={verifying ? 'spin' : undefined} />}
              loading={verifying}
              onClick={() => void runVerification()}
            >
              {verifying ? 'Verifying chain…' : 'Verify audit chain'}
            </Button>
            <Link to="/incidents" className="btn btn--secondary">
              <Siren size={14} aria-hidden="true" /> Incident register
            </Link>
            <Link to="/threats" className="btn btn--ghost">
              <TriangleAlert size={14} aria-hidden="true" /> Threat detection
            </Link>
          </>
        }
      />

      {verification && (
        <div
          className={`notice ${verification.verified ? '' : 'notice--warning'}`}
          role="status"
          aria-live="polite"
          style={{ marginBottom: 14 }}
        >
          {verification.verified ? (
            <CheckCircle2 size={16} className="notice__icon" aria-hidden="true" />
          ) : (
            <XCircle size={16} className="notice__icon" aria-hidden="true" />
          )}
          <div>
            <span className="notice__title">
              {verification.verified ? 'Audit hash chain verified' : 'Audit hash chain verification FAILED'}
            </span>
            Recomputed SHA-256 hashes and previous-hash links across <strong>{formatNumber(verification.checkedEvents)}</strong> sealed events at{' '}
            {formatFullDateTime(verification.checkedAt)}. Head hash <span className="mono">{verification.headHash.slice(0, 32)}…</span>.{' '}
            {verification.brokenAtEventId
              ? `First break detected at event ${verification.brokenAtEventId} (index ${verification.brokenAtIndex ?? '?'}).`
              : 'No breaks detected.'}{' '}
            <button type="button" className="link" onClick={() => setVerification(null)}>
              Dismiss
            </button>
          </div>
        </div>
      )}

      {hasScopeFilter && (
        <section
          className="inv-scope-banner"
          data-testid="active-filter-banner"
          aria-live="polite"
          aria-label="Active audit filter"
        >
          <span className="inv-scope-banner__icon" aria-hidden="true">
            <Filter size={16} />
          </span>
          <div className="inv-scope-banner__body">
            <p className="inv-scope-banner__title">{bannerTitle}</p>
            <p className="inv-scope-banner__sub">
              {scoped.length === 0
                ? `No audit events match this scope filter. The full live trail contains ${auditLogs.length} events.`
                : `${scoped.length} of ${auditLogs.length} audit events in scope. Search, event type and outcome filters still apply on top of this scope.`}
            </p>
            <div className="inv-scope-banner__chips">
              {incidentFilter && (
                <span className="chip chip--accent inv-scope-chip">
                  <span className="inv-scope-chip__key">Incident</span>
                  <span className="mono">{incidentFilter}</span>
                </span>
              )}
              {traceFilter && (
                <span className="chip chip--accent inv-scope-chip">
                  <span className="inv-scope-chip__key">Trace</span>
                  <span className="mono">{traceFilter}</span>
                </span>
              )}
              {agentKey && (
                <span className="chip chip--accent inv-scope-chip">
                  <span className="inv-scope-chip__key">Agent</span>
                  <span>{agentLabel}</span>
                </span>
              )}
              {policyFilter && (
                <span className="chip chip--accent inv-scope-chip">
                  <span className="inv-scope-chip__key">Policy</span>
                  <span className="mono">{policyFilter}</span>
                </span>
              )}
              <span className="inv-scope-banner__url">URL filter · scope preserved while you search</span>
            </div>
          </div>
          <div className="inv-scope-banner__actions">
            {scopeCaseId && (
              <Link to={`/incidents/${scopeCaseId}`} className="btn btn--secondary btn--sm">
                <Siren size={13} aria-hidden="true" /> Open case {scopeCaseId.toUpperCase()}
              </Link>
            )}
            {!scopeCaseId && scopeAgent && (
              <Link to={`/agents/${scopeAgent.id}`} className="btn btn--secondary btn--sm">
                <Bot size={13} aria-hidden="true" /> View agent profile
              </Link>
            )}
            <Button variant="primary" size="sm" icon={<X size={13} aria-hidden="true" />} onClick={clearScope}>
              Clear filter
            </Button>
          </div>
        </section>
      )}

      <section className="inv-stats panel" aria-label="Audit event summary for the current scope">
        <InvStat
          label="Events in scope"
          value={stats.total}
          hint={`${plural(traceCount, 'trace')} · ${plural(incidentCount, incidentWord)}`}
          tone="accent"
          icon={<ScrollText size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Sealed"
          value={stats.sealed}
          hint="Hash-chained audit events"
          tone="success"
          icon={<ShieldCheck size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Blocked"
          value={stats.blocked}
          hint="Terminated before execution"
          tone="danger"
          icon={<Ban size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Redacted"
          value={stats.redacted}
          hint="Masked before egress"
          tone="warning"
          icon={<Layers size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Pending"
          value={stats.pending}
          hint="Awaiting bound approval"
          tone="violet"
          icon={<Clock size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Flagged"
          value={stats.flagged}
          hint="Allowed with monitoring"
          tone="info"
          icon={<TriangleAlert size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Failed"
          value={stats.failed}
          hint="Failed / rejected operations"
          tone="danger"
          icon={<XCircle size={12} aria-hidden="true" />}
        />
      </section>

      <section className="panel inv-queue inv-audit-panel" aria-labelledby="inv-audit-stream-title">
        <div className="inv-queue__head">
          <div>
            <h2 id="inv-audit-stream-title" className="panel__title">
              <ListFilter size={14} aria-hidden="true" /> Audit event stream
              <Badge tone={hasScopeFilter || hasLocalFilters ? 'accent' : 'neutral'} size="sm">
                {filtered.length} shown
              </Badge>
            </h2>
            <p className="panel__subtitle">
              Newest first. Select a row to open the request investigation drawer with all bound IDs, the eight-step
              trace timeline and every audit event on the same trace. System events open with the event hash and no trace
              timeline.
            </p>
          </div>
          <span className="inv-queue__aside">
            <ShieldCheck size={12} aria-hidden="true" /> Metadata-only · hash-chained · payloads redacted
          </span>
        </div>

        <div className="inv-toolbar" role="search" aria-label="Audit log filters">
          <SearchInput
            value={query}
            onChange={setQuery}
            ariaLabel="Search audit logs"
            placeholder="Search log, action, trace, request, decision, incident, actor or agent…"
            className="inv-toolbar__search inv-toolbar__search--wide"
          />
          <FilterSelect
            value={eventType}
            onChange={(value) => setEventType(value as EventTypeFilter)}
            options={eventTypeOptions}
            ariaLabel="Event type"
          />
          <FilterSelect
            value={stageFilter}
            onChange={setStageFilter}
            options={STAGE_OPTIONS}
            ariaLabel="Audit stage"
          />
          <FilterSelect
            value={outcome}
            onChange={(value) => setOutcome(value as OutcomeFilter)}
            options={OUTCOME_OPTIONS}
            ariaLabel="Outcome"
          />
          {hasLocalFilters && filtered.length > 0 && (
            <Button
              variant="ghost"
              size="sm"
              className="inv-toolbar__clear"
              icon={<X size={12} aria-hidden="true" />}
              onClick={resetLocal}
            >
              Clear filters
            </Button>
          )}
          <span className="inv-toolbar__count" aria-live="polite">
            {hasScopeFilter ? (
              <>
                <strong className="tabular">{filtered.length}</strong> of {scoped.length} in scope ·{' '}
                {auditLogs.length} total
              </>
            ) : (
              <>
                <strong className="tabular">{filtered.length}</strong> of {auditLogs.length} events
              </>
            )}
          </span>
        </div>

        <DataTable<AuditLog>
          columns={columns}
          rows={filtered}
          rowKey={(log) => log.id}
          onRowClick={(log) => openFocus(log.id)}
          rowAriaLabel={(log) => `Inspect audit event ${log.id}: ${log.action}`}
          initialSort={{ key: 'time', direction: 'desc' }}
          highlightedRowKey={selectedLog?.id ?? null}
          pageSize={100}
          dense
          className="inv-table inv-audit-table"
          ariaLabel="Audit event stream"
          caption="Audit events with trace, decision, outcome and incident context"
          emptyState={
            <EmptyState
              compact
              icon={<SearchX size={22} aria-hidden="true" />}
              title={hasScopeFilter && scoped.length === 0 ? 'No audit events match this scope' : 'No audit events match this view'}
              description={
                hasScopeFilter && scoped.length === 0
                  ? `The active scope filter points at a record with no events in the live audit trail. Clear the scope filter to browse all ${auditLogs.length} events.`
                  : auditLogs.length === 0
                    ? 'The local gateway has not sealed any audit events yet.'
                    : 'No live audit events match the current search, stage, event type and outcome filters. Reset the view to browse the full audit trail.'
              }
              action={
                <Button variant="secondary" size="sm" onClick={clearScope}>
                  Clear all filters
                </Button>
              }
            />
          }
        />
      </section>

      <p className="inv-page-note">
        <ShieldCheck size={12} aria-hidden="true" />
        Live audit trail · {auditLogs.length} metadata-only events ({stats.system} system / operator, {auditLogs.length - stats.system} gateway)
        across {Object.keys(traceTimelines).length} traces. Each row links to its incident, and the drawer reconstructs the 8-step request timeline.
        Use “Verify audit chain” to recompute the SHA-256 hash chain over the live database.
      </p>

      {selectedLog && (
        <AuditDrawer
          log={selectedLog}
          onSelectLog={(logId) => replaceFocus(logId)}
          onClose={closeFocus}
        />
      )}
    </div>
  );
}
