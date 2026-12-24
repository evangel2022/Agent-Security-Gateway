import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  Ban,
  Clock,
  FlaskConical,
  Layers,
  ListFilter,
  Radar,
  ScrollText,
  ShieldAlert,
  Siren,
  TriangleAlert,
  X,
} from 'lucide-react';
import {
  Badge,
  Button,
  DataTable,
  DetectionBadge,
  EmptyState,
  FilterSelect,
  OutcomeBadge,
  PageHeader,
  SearchInput,
  SeverityBadge,
  type Column,
  type SelectOption,
} from '../components/ui';
import { agentById, policyById, threatById, threats } from '../data';
import type { EnforcementResult, Severity, ThreatAttackType, ThreatEvent } from '../types';
import { useData } from '../state/DataContext';
import { formatConfidence, formatFullDateTime, formatRelative, formatTimeSeconds, severityRank } from '../lib/format';
import ThreatDrawer from '../features/investigation/ThreatDrawer';
import { useFocusParam } from '../features/investigation/helpers';
import { InvStat } from '../features/investigation/ui';
import '../styles/investigation.css';

type AttackFilter = 'all' | ThreatAttackType;
type SeverityFilter = 'all' | Severity;
type OutcomeFilter = 'all' | EnforcementResult;

const SEVERITY_OPTIONS: SelectOption[] = [
  { value: 'all', label: 'All severities' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
];

const OUTCOME_LABELS: Record<string, string> = {
  blocked: 'Blocked',
  redacted: 'Redacted',
  pending_approval: 'Pending approval',
  allowed: 'Allowed',
  logged: 'Logged',
  approved_executed: 'Approved + executed',
  approval_revalidation_failed: 'Binding rejected',
};

export default function ThreatDetection() {
  useData();
  const { focus, openFocus, closeFocus } = useFocusParam();
  // Derived on each render: live bindings are replaced by DataProvider after bootstrap / refresh.
  const attackTypes = Array.from(new Set(threats.map((threat) => threat.attackType))).sort((a, b) => a.localeCompare(b));
  const attackCounts = attackTypes.map((type) => ({
    type,
    count: threats.filter((threat) => threat.attackType === type).length,
  }));
  const maxAttackCount = Math.max(...attackCounts.map((item) => item.count), 1);
  const threatStats = {
    total: threats.length,
    critical: threats.filter((threat) => threat.severity === 'critical').length,
    blocked: threats.filter((threat) => threat.enforcementResult === 'blocked').length,
    pending: threats.filter((threat) => threat.enforcementResult === 'pending_approval').length,
    redacted: threats.filter((threat) => threat.enforcementResult === 'redacted').length,
    logged: threats.filter((threat) => threat.enforcementResult === 'logged').length,
    detected: threats.filter((threat) => threat.detectionResult === 'detected').length,
    inconclusive: threats.filter((threat) => threat.detectionResult === 'inconclusive').length,
  };
  const attackOptions: SelectOption[] = [
    { value: 'all', label: 'All attack types' },
    ...attackTypes.map((type) => ({ value: type, label: type })),
  ];
  const observedOutcomes = Array.from(new Set(threats.map((threat) => threat.enforcementResult)));
  const knownOutcomes = ['blocked', 'redacted', 'pending_approval', 'allowed', 'logged', 'approved_executed', 'approval_revalidation_failed'];
  const outcomeOptions: SelectOption[] = [
    { value: 'all', label: 'All outcomes' },
    ...knownOutcomes
      .filter((value) => observedOutcomes.includes(value as EnforcementResult) || ['blocked', 'pending_approval'].includes(value))
      .map((value) => ({ value, label: OUTCOME_LABELS[value] ?? value })),
  ];
  const [query, setQuery] = useState('');
  const [attackType, setAttackType] = useState<AttackFilter>('all');
  const [severity, setSeverity] = useState<SeverityFilter>('all');
  const [enforcement, setEnforcement] = useState<OutcomeFilter>('all');

  const selectedThreat = focus ? threatById.get(focus) : undefined;

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return threats.filter((threat) => {
      if (attackType !== 'all' && threat.attackType !== attackType) return false;
      if (severity !== 'all' && threat.severity !== severity) return false;
      if (enforcement !== 'all' && threat.enforcementResult !== enforcement) return false;
      if (!needle) return true;
      const agent = agentById.get(threat.agentId);
      const policy = policyById.get(threat.policyId);
      const haystack = [
        threat.id,
        threat.title,
        threat.summary,
        threat.attackType,
        agent?.name ?? '',
        agent?.id ?? '',
        policy?.name ?? '',
        threat.policyId,
        threat.traceId,
        threat.requestId,
        threat.decisionId,
        threat.detector,
        threat.incidentId ?? '',
        threat.evidenceRef,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [query, attackType, severity, enforcement]);

  const hasFilters = query.trim() !== '' || attackType !== 'all' || severity !== 'all' || enforcement !== 'all';

  function resetFilters() {
    setQuery('');
    setAttackType('all');
    setSeverity('all');
    setEnforcement('all');
  }

  function toggleAttackType(type: ThreatAttackType) {
    setAttackType((current) => (current === type ? 'all' : type));
  }

  const columns: Column<ThreatEvent>[] = [
    {
      key: 'id',
      header: 'Threat ID',
      sortable: true,
      sortValue: (threat) => threat.id,
      className: 'inv-cell-id',
      render: (threat) => (
        <div className="inv-threat-id">
          <span className="id-text id-text--accent">{threat.id}</span>
          {threat.incidentId ? (
            <Link
              to={`/incidents/${threat.incidentId}`}
              className="inv-row-incident"
              onClick={(event) => event.stopPropagation()}
              aria-label={`Open linked incident ${threat.incidentId.toUpperCase()} for ${threat.id}`}
            >
              <Siren size={10} aria-hidden="true" /> {threat.incidentId.toUpperCase()}
            </Link>
          ) : (
            <span className="inv-row-incident inv-row-incident--none">Standalone</span>
          )}
        </div>
      ),
    },
    {
      key: 'signal',
      header: 'Attack type / signal',
      sortable: true,
      sortValue: (threat) => `${threat.attackType} ${threat.title}`,
      render: (threat) => (
        <div className="inv-threat-signal">
          <span className="inv-threat-type">{threat.attackType}</span>
          <span className="inv-threat-title" title={threat.title}>
            {threat.title}
          </span>
        </div>
      ),
    },
    {
      key: 'agent',
      header: 'Agent',
      sortable: true,
      sortValue: (threat) => agentById.get(threat.agentId)?.name ?? threat.agentId,
      render: (threat) => {
        const agent = agentById.get(threat.agentId);
        return (
          <span className="inv-agent-cell">
            <span className="inv-agent-cell__name">{agent?.name ?? threat.agentId}</span>
            <span className="inv-agent-cell__id mono">{threat.agentId}</span>
          </span>
        );
      },
    },
    {
      key: 'severity',
      header: 'Severity',
      sortable: true,
      // Negative rank so the first click surfaces critical signals first.
      sortValue: (threat) => -severityRank(threat.severity),
      render: (threat) => <SeverityBadge level={threat.severity} />,
    },
    {
      key: 'confidence',
      header: 'Confidence',
      sortable: true,
      sortValue: (threat) => -threat.confidence,
      render: (threat) => (
        <span className="inv-conf" title={`${formatConfidence(threat.confidence)} detector confidence`}>
          <span className="inv-conf__num tabular">{formatConfidence(threat.confidence)}</span>
          <span className="inv-conf__bar" aria-hidden="true">
            <span style={{ width: `${Math.round(threat.confidence * 100)}%` }} />
          </span>
        </span>
      ),
    },
    {
      key: 'detection',
      header: 'Detection',
      sortable: true,
      sortValue: (threat) => threat.detectionResult,
      render: (threat) => <DetectionBadge result={threat.detectionResult} />,
    },
    {
      key: 'enforcement',
      header: 'Enforcement',
      sortable: true,
      sortValue: (threat) => threat.enforcementResult,
      render: (threat) => <OutcomeBadge result={threat.enforcementResult} />,
    },
    {
      key: 'time',
      header: 'Timestamp',
      sortable: true,
      sortValue: (threat) => new Date(threat.timestamp).getTime(),
      render: (threat) => (
        <span className="inv-time" title={formatFullDateTime(threat.timestamp)}>
          <span className="mono inv-time__clock">{formatTimeSeconds(threat.timestamp)}</span>
          <span className="inv-time__rel">{formatRelative(threat.timestamp)}</span>
        </span>
      ),
    },
  ];

  return (
    <div className="page inv-page inv-threats">
      <PageHeader
        eyebrow="Security operations · Investigation"
        title="Threat Detection"
        description="Priority alert queue for AI-agent traffic. Detection records what a detector observed; enforcement records what the gateway did about it — the two are tracked separately, so a detected signal can be blocked, redacted, paused for approval, only logged, or executed after a bound approval. Signals are real detection records from the local gateway."
        meta={
          <>
            <span className="inv-meta-inline">
              <span className="status-dot status-dot--green" aria-hidden="true" />
              LIVE LOCAL runtime · real gateway detections · updated {formatRelative(threats[0]?.timestamp ?? '')}
            </span>
            <span className="inv-meta-sep" aria-hidden="true">
              ·
            </span>
            <span>
              {threatStats.detected} detected · {threatStats.inconclusive} inconclusive · {threatStats.total}{' '}
              signals
            </span>
          </>
        }
        actions={
          <>
            <Link to="/incidents" className="btn btn--secondary">
              <Siren size={14} aria-hidden="true" /> Incident queue
            </Link>
            <Link to="/audit" className="btn btn--ghost">
              <ScrollText size={14} aria-hidden="true" /> Audit trail
            </Link>
          </>
        }
      />

      <section className="inv-stats panel" aria-label="Threat signal summary">
        <InvStat
          label="Total alerts"
          value={threatStats.total}
          hint="Live gateway detections"
          tone="accent"
          icon={<ShieldAlert size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Critical"
          value={threatStats.critical}
          hint="Require priority triage"
          tone="danger"
          icon={<TriangleAlert size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Blocked"
          value={threatStats.blocked}
          hint="Terminated before execution"
          tone="danger"
          icon={<Ban size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Pending approval"
          value={threatStats.pending}
          hint="Paused · bound to an approval"
          tone="violet"
          icon={<Clock size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Redacted"
          value={threatStats.redacted}
          hint="Masked before egress"
          tone="warning"
          icon={<Layers size={12} aria-hidden="true" />}
        />
        <InvStat
          label="Logged"
          value={threatStats.logged}
          hint="Allowed with monitoring"
          tone="info"
          icon={<Activity size={12} aria-hidden="true" />}
        />
      </section>

      <section className="panel inv-dist" aria-labelledby="inv-dist-title">
        <div className="inv-dist__head">
          <div>
            <h2 id="inv-dist-title" className="panel__title">
              <Radar size={14} aria-hidden="true" /> Attack-type distribution
            </h2>
            <p className="panel__subtitle">
              All {threats.length} alerts grouped by attack type. Select a type to scope the queue; select it again
              to clear.
            </p>
          </div>
          <span className="inv-dist__hint">
            <FlaskConical size={12} aria-hidden="true" /> LIVE LOCAL runtime · real detections from this gateway
          </span>
        </div>
        <div className="inv-dist__grid" role="group" aria-label="Filter threats by attack type">
          {attackCounts.map(({ type, count }) => {
            const active = attackType === type;
            return (
              <button
                key={type}
                type="button"
                className={`inv-dist__item${active ? ' is-active' : ''}`}
                aria-pressed={active}
                aria-label={`Filter by ${type}, ${count} alert${count === 1 ? '' : 's'}`}
                onClick={() => toggleAttackType(type)}
              >
                <span className="inv-dist__row">
                  <span className="inv-dist__label">{type}</span>
                  <span className="inv-dist__count tabular">{count}</span>
                </span>
                <span className="inv-dist__track" aria-hidden="true">
                  <span
                    className="inv-dist__fill"
                    style={{ width: `${Math.max(14, Math.round((count / maxAttackCount) * 100))}%` }}
                  />
                </span>
              </button>
            );
          })}
        </div>
      </section>

      <section className="panel inv-queue" aria-labelledby="inv-queue-title">
        <div className="inv-queue__head">
          <div>
            <h2 id="inv-queue-title" className="panel__title">
              <ListFilter size={14} aria-hidden="true" /> Priority alert queue
              <Badge tone={hasFilters ? 'accent' : 'neutral'} size="sm">
                {filtered.length} shown
              </Badge>
            </h2>
            <p className="panel__subtitle">
              Newest first. Select a row to inspect the full signal, redacted evidence bundle and linked case.
            </p>
          </div>
          <div className="inv-legend" aria-label="Detection versus enforcement legend">
            <span className="inv-legend__item">
              <span className="inv-legend__dot inv-legend__dot--detect" aria-hidden="true" /> Detection{' '}
              <span>observed</span>
            </span>
            <ArrowRight size={11} className="inv-legend__arrow" aria-hidden="true" />
            <span className="inv-legend__item">
              <span className="inv-legend__dot inv-legend__dot--enforce" aria-hidden="true" /> Enforcement{' '}
              <span>applied</span>
            </span>
          </div>
        </div>

        <div className="inv-toolbar" role="search" aria-label="Threat filters">
          <SearchInput
            value={query}
            onChange={setQuery}
            ariaLabel="Search threats"
            placeholder="Search ID, title, agent, attack type, policy or trace ID…"
            className="inv-toolbar__search"
          />
          <FilterSelect
            value={attackType}
            onChange={(value) => setAttackType(value as AttackFilter)}
            options={attackOptions}
            ariaLabel="Attack type"
          />
          <FilterSelect
            value={severity}
            onChange={(value) => setSeverity(value as SeverityFilter)}
            options={SEVERITY_OPTIONS}
            ariaLabel="Severity"
          />
          <FilterSelect
            value={enforcement}
            onChange={(value) => setEnforcement(value as OutcomeFilter)}
            options={outcomeOptions}
            ariaLabel="Enforcement outcome"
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
            <strong className="tabular">{filtered.length}</strong> of {threats.length} alerts
          </span>
        </div>

        <DataTable<ThreatEvent>
          columns={columns}
          rows={filtered}
          rowKey={(threat) => threat.id}
          onRowClick={(threat) => openFocus(threat.id)}
          rowAriaLabel={(threat) => `Inspect threat ${threat.id}: ${threat.title}`}
          initialSort={{ key: 'time', direction: 'desc' }}
          highlightedRowKey={selectedThreat?.id ?? null}
          pageSize={50}
          dense
          className="inv-table inv-threat-table"
          ariaLabel="Threat detection alerts"
          caption="Threat signals with detection and enforcement results"
          emptyState={
            <EmptyState
              compact
              icon={<ShieldAlert size={22} aria-hidden="true" />}
              title={threats.length === 0 ? 'No threat detections recorded yet' : 'No alerts match this view'}
              description={
                threats.length === 0
                  ? 'The gateway has not recorded any detection in this local database yet. Send traffic through /v1/chat/completions or /mcp with an agent API key, then refresh.'
                  : `No live signals match the current search and filters. Adjust the query or reset the view to return to all ${threats.length} alerts.`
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

      {selectedThreat && <ThreatDrawer threat={selectedThreat} onClose={closeFocus} />}
    </div>
  );
}

