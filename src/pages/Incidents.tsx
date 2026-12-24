import { useMemo, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowUpRight,
  ChevronRight,
  ListFilter,
  Plus,
  ScrollText,
  SearchX,
  Siren,
  TriangleAlert,
  X,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTable,
  EmptyState,
  FilterSelect,
  IncidentStatusBadge,
  Modal,
  PageHeader,
  SearchInput,
  SeverityBadge,
  type Column,
  type SelectOption,
} from '../components/ui';
import { agentById, auditLogs, incidents, threats, traceTimelines } from '../data';
import type { Incident, IncidentStatus, Severity } from '../types';
import { useData } from '../state/DataContext';
import { useConsole } from '../state/ConsoleContext';
import {
  formatDate,
  formatDateTime,
  formatRelative,
  formatTime,
  formatTimeSeconds,
  initials,
  severityRank,
} from '../lib/format';
import { InvStat } from '../features/investigation/ui';
import '../styles/investigation.css';

type SeverityFilter = 'all' | Severity;
type StatusFilter = 'all' | IncidentStatus;

const STATUS_ORDER: Record<IncidentStatus, number> = {
  open: 0,
  investigating: 1,
  contained: 2,
  resolved: 3,
};

const incidentStats = {
  total: incidents.length,
  critical: incidents.filter((incident) => incident.severity === 'critical').length,
  open: incidents.filter((incident) => incident.status === 'open').length,
  investigating: incidents.filter((incident) => incident.status === 'investigating').length,
  contained: incidents.filter((incident) => incident.status === 'contained').length,
  resolved: incidents.filter((incident) => incident.status === 'resolved').length,
};

const SEVERITY_OPTIONS: SelectOption[] = [
  { value: 'all', label: 'All severities' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
];

const STATUS_OPTIONS: SelectOption[] = [
  { value: 'all', label: 'All statuses' },
  { value: 'open', label: 'Open' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'contained', label: 'Contained' },
  { value: 'resolved', label: 'Resolved' },
];

export default function Incidents() {
  useData();
  const navigate = useNavigate();
  const { createIncident } = useConsole();
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState<SeverityFilter>('all');
  const [status, setStatus] = useState<StatusFilter>('all');
  const [createOpen, setCreateOpen] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newSummary, setNewSummary] = useState('');
  const [newSeverity, setNewSeverity] = useState<Severity>('high');
  const [newOwner, setNewOwner] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  function closeCreate() {
    if (creating) return;
    setCreateOpen(false);
    setCreateError(null);
  }

  async function submitIncident(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (creating) return;
    setCreateError(null);
    const title = newTitle.trim();
    const summary = newSummary.trim();
    if (title.length < 5 || title.length > 160) {
      setCreateError('Title must be between 5 and 160 characters.');
      return;
    }
    if (summary.length < 10 || summary.length > 1500) {
      setCreateError('Summary must be between 10 and 1500 characters.');
      return;
    }
    setCreating(true);
    try {
      const created = await createIncident({
        title,
        summary,
        severity: newSeverity,
        ...(newOwner.trim() ? { owner: newOwner.trim() } : {}),
      });
      if (created) {
        setCreateOpen(false);
        setNewTitle('');
        setNewSummary('');
        setNewSeverity('high');
        setNewOwner('');
        navigate(`/incidents/${created.id}`);
      }
    } finally {
      setCreating(false);
    }
  }

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return incidents.filter((incident) => {
      if (severity !== 'all' && incident.severity !== severity) return false;
      if (status !== 'all' && incident.status !== status) return false;
      if (!needle) return true;
      const agent = agentById.get(incident.agentId);
      const haystack = [
        incident.id,
        incident.id.toUpperCase(),
        incident.title,
        incident.summary,
        incident.owner,
        agent?.name ?? '',
        incident.agentId,
        incident.identityId,
        ...incident.threatIds,
        ...incident.traceIds,
        ...incident.requestIds,
        ...incident.decisionIds,
        ...incident.policyIds,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [query, severity, status]);

  const hasFilters = query.trim() !== '' || severity !== 'all' || status !== 'all';

  function resetFilters() {
    setQuery('');
    setSeverity('all');
    setStatus('all');
  }

  const columns: Column<Incident>[] = [
    {
      key: 'incident',
      header: 'Incident',
      sortable: true,
      sortValue: (incident) => incident.id,
      render: (incident) => (
        <div className="inv-case-cell">
          <span className="id-text id-text--accent">{incident.id.toUpperCase()}</span>
          <span className="inv-case-cell__titlerow">
            <span className="inv-case-cell__title">{incident.title}</span>
            <ArrowUpRight size={12} className="inv-case-cell__arrow" aria-hidden="true" />
          </span>
        </div>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      sortable: true,
      // Negative rank so the first click surfaces critical cases first.
      sortValue: (incident) => -severityRank(incident.severity),
      render: (incident) => <SeverityBadge level={incident.severity} />,
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      sortValue: (incident) => STATUS_ORDER[incident.status],
      render: (incident) => <IncidentStatusBadge status={incident.status} />,
    },
    {
      key: 'agent',
      header: 'Agent',
      sortable: true,
      sortValue: (incident) => agentById.get(incident.agentId)?.name ?? incident.agentId,
      render: (incident) => {
        const agent = agentById.get(incident.agentId);
        return (
          <span className="inv-agent-cell">
            <span className="inv-agent-cell__name">{agent?.name ?? incident.agentId}</span>
            <span className="inv-agent-cell__id mono">{incident.agentId}</span>
          </span>
        );
      },
    },
    {
      key: 'owner',
      header: 'Owner',
      sortable: true,
      sortValue: (incident) => incident.owner,
      render: (incident) => (
        <span className="inv-owner">
          <span className="inv-owner__avatar" aria-hidden="true">
            {initials(incident.owner)}
          </span>
          <span className="inv-owner__name">{incident.owner}</span>
        </span>
      ),
    },
    {
      key: 'threats',
      header: 'Linked threats',
      sortable: true,
      sortValue: (incident) => incident.threatIds.length,
      render: (incident) => (
        <span className="inv-threat-count">
          <span className="inv-count-pill tabular">{incident.threatIds.length}</span>
          <span className="inv-threat-count__label">
            {incident.threatIds.length === 1 ? 'signal' : 'signals'}
          </span>
        </span>
      ),
    },
    {
      key: 'opened',
      header: 'Opened',
      sortable: true,
      sortValue: (incident) => new Date(incident.createdAt).getTime(),
      render: (incident) => (
        <span className="inv-time" title={formatDateTime(incident.createdAt)}>
          <span className="mono inv-time__clock">{formatTimeSeconds(incident.createdAt)}</span>
          <span className="inv-time__rel">{formatDate(incident.createdAt)}</span>
        </span>
      ),
    },
    {
      key: 'updated',
      header: 'Updated',
      sortable: true,
      sortValue: (incident) => new Date(incident.updatedAt).getTime(),
      render: (incident) => (
        <span className="inv-time" title={formatDateTime(incident.updatedAt)}>
          <span className="mono inv-time__clock">{formatTime(incident.updatedAt)}</span>
          <span className="inv-time__rel">{formatRelative(incident.updatedAt)}</span>
        </span>
      ),
    },
  ];

  return (
    <div className="page inv-page inv-incidents">
      <PageHeader
        eyebrow="Security operations · Incident response"
        title="Incidents"
        description="Correlated security incidents and the request traces behind them. Open a case to follow the eight-step path from agent request through detection, enforcement, audit sealing and incident linkage. Cases are opened from real gateway detections; open a case to update status, owner, handling notes and the close reason."
        meta={
          <>
            <span className="inv-meta-inline">
              <span className="status-dot status-dot--amber" aria-hidden="true" />
              LIVE LOCAL runtime · real gateway incident register
            </span>
            <span className="inv-meta-sep" aria-hidden="true">
              ·
            </span>
            <span>
              {incidentStats.critical} critical · {incidentStats.investigating} investigating ·{' '}
              {incidentStats.open} open
            </span>
          </>
        }
        actions={
          <>
            <Button variant="primary" icon={<Plus size={14} aria-hidden="true" />} onClick={() => setCreateOpen(true)}>
              Open incident
            </Button>
            <Link to="/threats" className="btn btn--secondary">
              <TriangleAlert size={14} aria-hidden="true" /> Threat detection
            </Link>
            <Link to="/audit" className="btn btn--ghost">
              <ScrollText size={14} aria-hidden="true" /> Audit trail
            </Link>
          </>
        }
      />

      <section className="inv-stats panel" aria-label="Incident summary">
        <InvStat label="Total cases" value={incidentStats.total} hint="Live gateway incident register" tone="accent" />
        <InvStat
          label="Critical"
          value={incidentStats.critical}
          hint="Require priority attention"
          tone="danger"
        />
        <InvStat label="Open" value={incidentStats.open} hint="Awaiting triage or decision" tone="danger" />
        <InvStat
          label="Investigating"
          value={incidentStats.investigating}
          hint="Under active review"
          tone="warning"
        />
        <InvStat label="Contained" value={incidentStats.contained} hint="Exposure limited" tone="info" />
        <InvStat label="Resolved" value={incidentStats.resolved} hint="Closed with a resolution note" tone="success" />
      </section>

      <nav className="inv-flow" aria-label="Investigation workflow">
        <Link to="/threats" className="inv-flow__step">
          <span className="inv-flow__num" aria-hidden="true">
            01
          </span>
          <span className="inv-flow__copy">
            <span className="inv-flow__label">Threat signals</span>
            <span className="inv-flow__meta">{threats.length} alerts · evidence bundles</span>
          </span>
        </Link>
        <ChevronRight size={13} className="inv-flow__sep" aria-hidden="true" />
        <span className="inv-flow__step is-current" aria-current="page">
          <span className="inv-flow__num" aria-hidden="true">
            02
          </span>
          <span className="inv-flow__copy">
            <span className="inv-flow__label">Incident cases</span>
            <span className="inv-flow__meta">{incidents.length} correlated cases · request traces</span>
          </span>
        </span>
        <ChevronRight size={13} className="inv-flow__sep" aria-hidden="true" />
        <Link to="/audit" className="inv-flow__step">
          <span className="inv-flow__num" aria-hidden="true">
            03
          </span>
          <span className="inv-flow__copy">
            <span className="inv-flow__label">Request timelines &amp; audit</span>
            <span className="inv-flow__meta">{auditLogs.length} audit events · {Object.keys(traceTimelines).length} traces</span>
          </span>
        </Link>
      </nav>

      <section className="panel inv-queue inv-incident-queue" aria-labelledby="inv-incident-queue-title">
        <div className="inv-queue__head">
          <div>
            <h2 id="inv-incident-queue-title" className="panel__title">
              <ListFilter size={14} aria-hidden="true" /> Incident register
              <Badge tone={hasFilters ? 'accent' : 'neutral'} size="sm">
                {filtered.length} shown
              </Badge>
            </h2>
            <p className="panel__subtitle">
              Newest first. Select a case to open the investigation cockpit with linked IDs, request timeline and
              audit evidence.
            </p>
          </div>
          <span className="inv-queue__aside">
            <Siren size={12} aria-hidden="true" /> Case owners on point · {incidentStats.investigating + incidentStats.open}{' '}
            active
          </span>
        </div>

        <div className="inv-toolbar" role="search" aria-label="Incident filters">
          <SearchInput
            value={query}
            onChange={setQuery}
            ariaLabel="Search incidents"
            placeholder="Search case ID, title, owner, agent or threat ID…"
            className="inv-toolbar__search"
          />
          <FilterSelect
            value={severity}
            onChange={(value) => setSeverity(value as SeverityFilter)}
            options={SEVERITY_OPTIONS}
            ariaLabel="Severity"
          />
          <FilterSelect
            value={status}
            onChange={(value) => setStatus(value as StatusFilter)}
            options={STATUS_OPTIONS}
            ariaLabel="Status"
          />
          {hasFilters && filtered.length > 0 && (
            <Button
              variant="ghost"
              size="sm"
              className="inv-toolbar__clear"
              icon={<X size={12} aria-hidden="true" />}
              onClick={resetFilters}
            >
              Clear filters
            </Button>
          )}
          <span className="inv-toolbar__count" aria-live="polite">
            <strong className="tabular">{filtered.length}</strong> of {incidents.length} cases
          </span>
        </div>

        <DataTable<Incident>
          columns={columns}
          rows={filtered}
          rowKey={(incident) => incident.id}
          onRowClick={(incident) => navigate(`/incidents/${incident.id}`)}
          rowAriaLabel={(incident) => `Open incident ${incident.id.toUpperCase()}: ${incident.title}`}
          initialSort={{ key: 'opened', direction: 'desc' }}
          pageSize={10}
          dense
          className="inv-table inv-incident-table"
          ariaLabel="Incident register"
          caption="Incident cases with severity, status, owner and linked threat counts"
          emptyState={
            <EmptyState
              compact
              icon={<SearchX size={22} aria-hidden="true" />}
              title={incidents.length === 0 ? 'No incidents recorded yet' : 'No incidents match this view'}
              description={
                incidents.length === 0
                  ? 'No gateway detection has opened an incident in this local database yet. Send traffic through the gateway, then refresh.'
                  : `No live cases match the current search and filters. Adjust the query or reset the view to return to all ${incidents.length} incidents.`
              }
              action={
                <Button variant="secondary" size="sm" onClick={resetFilters}>
                  Clear all filters
                </Button>
              }
            />
          }
        />
      </section>

      <p className="inv-page-note">
        <Siren size={12} aria-hidden="true" />
        Live incident register · {incidents.length} cases · case IDs resolve to{' '}
        <code>/incidents/&lt;id&gt;</code> detail routes. Open a case to update status, owner, handling notes and the close reason.
      </p>

      <Modal
        open={createOpen}
        onClose={closeCreate}
        eyebrow="Manual incident"
        title="Open an incident"
        description="Record a manual security incident. The case is stored with source “manual” and is audited; it has no linked threat, request or trace until evidence is associated. Use this for issues found outside gateway detections."
        size="md"
        footer={
          <>
            <Button variant="ghost" onClick={closeCreate} disabled={creating}>
              Cancel
            </Button>
            <Button type="submit" form="create-incident-form" variant="primary" icon={<Plus size={14} aria-hidden="true" />} loading={creating}>
              Open incident
            </Button>
          </>
        }
      >
        <form id="create-incident-form" className="form-grid" onSubmit={(event) => void submitIncident(event)} noValidate>
          <label className="field">
            <span className="field-label">Title <span className="sec-required">5–160 characters</span></span>
            <input
              className="input"
              type="text"
              value={newTitle}
              onChange={(event) => setNewTitle(event.target.value)}
              placeholder="e.g. Suspected API key leakage in shared notebook"
              maxLength={160}
              autoFocus
            />
          </label>
          <div className="form-grid form-grid--2">
            <label className="field">
              <span className="field-label">Severity</span>
              <select className="input" value={newSeverity} onChange={(event) => setNewSeverity(event.target.value as Severity)}>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </label>
            <label className="field">
              <span className="field-label">Owner (optional)</span>
              <input
                className="input"
                type="text"
                value={newOwner}
                onChange={(event) => setNewOwner(event.target.value)}
                placeholder="Defaults to Maya Chen"
              />
            </label>
          </div>
          <label className="field">
            <span className="field-label">Summary <span className="sec-required">10–1500 characters</span></span>
            <textarea
              className="input"
              rows={5}
              value={newSummary}
              onChange={(event) => setNewSummary(event.target.value)}
              placeholder="What was observed, how it was found, and what is known so far. Do not paste credentials or raw sensitive data."
              maxLength={1500}
            />
            <span className="sec-sub">{newSummary.trim().length} / 1500 characters · metadata-only; do not include secrets or personal data.</span>
          </label>
          {createError && (
            <p className="sec-field-error" role="alert">
              <TriangleAlert size={13} aria-hidden="true" /> {createError}
            </p>
          )}
        </form>
      </Modal>
    </div>
  );
}
