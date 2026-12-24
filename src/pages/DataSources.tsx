import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowUpRight,
  Bot,
  Database,
  Info,
  Layers3,
  Lock,
  PlugZap,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  X,
} from 'lucide-react';
import {
  Badge,
  Button,
  CopyButton,
  DataTable,
  Drawer,
  FilterSelect,
  PageHeader,
  SearchInput,
  type Column,
} from '../components/ui';
import {
  AgentLinkRow,
  AgentStack,
  ClassificationBadge,
  DetailSection,
  FocusNotFound,
  PolicyLinkList,
  SensitivityBadge,
  SourceStatusBadge,
  SummaryStrip,
  type SummaryItem,
} from '../features/assets/AssetKit';
import { byIso, matchesQuery } from '../features/assets/assetUtils';
import { useFocusParam } from '../features/assets/useFocusParam';
import { dataSources } from '../data';
import type { DataSource, Severity } from '../types';
import { useData } from '../state/DataContext';
import {
  formatDateTime,
  formatRelative,
  formatTimeSeconds,
  severityRank,
} from '../lib/format';
import '../styles/assets.css';

const CLASS_ORDER: DataSource['classificationLevel'][] = ['Internal', 'Confidential', 'Restricted'];
const SENSITIVITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low'];
const CLASS_RANK: Record<DataSource['classificationLevel'], number> = { Internal: 1, Confidential: 2, Restricted: 3 };

const CLASS_OPTIONS = [
  { value: 'all', label: 'All classifications' },
  { value: 'Internal', label: 'Internal' },
  { value: 'Confidential', label: 'Confidential' },
  { value: 'Restricted', label: 'Restricted' },
];

const SENSITIVITY_OPTIONS = [
  { value: 'all', label: 'All sensitivity' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
];

const STATUS_OPTIONS = [
  { value: 'all', label: 'All statuses' },
  { value: 'connected', label: 'Connected' },
  { value: 'degraded', label: 'Degraded' },
  { value: 'review', label: 'In review' },
];

const SENSITIVITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

export default function DataSources() {
  useData();

  // Derived per render from the live bootstrap bindings so refreshes are reflected immediately.
const classCounts: Record<DataSource['classificationLevel'], number> = { Internal: 0, Confidential: 0, Restricted: 0 };
const sensitivityCounts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
for (const source of dataSources) {
  classCounts[source.classificationLevel] += 1;
  sensitivityCounts[source.sensitivity] += 1;
}
const highCriticalCount = sensitivityCounts.critical + sensitivityCounts.high;
const regionCount = new Set(dataSources.map((source) => source.region)).size;
const connectorCount = new Set(dataSources.map((source) => source.connector)).size;
const restrictedNames = dataSources
  .filter((source) => source.classificationLevel === 'Restricted')
  .map((source) => source.name);
  const { focus, openFocus, closeFocus } = useFocusParam();
  const [search, setSearch] = useState('');
  const [classificationFilter, setClassificationFilter] = useState('all');
  const [sensitivityFilter, setSensitivityFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');

  const focusedSource = focus ? dataSources.find((source) => source.id === focus) : undefined;
  const focusedSourcePolicies = focusedSource?.policyIds ?? [];
  const focusedFirstPolicy = focusedSourcePolicies[0] ?? 'pol-data-01';
  const focusedAgentCount = focusedSource?.agentIds.length ?? 0;

  const filtered = useMemo(
    () =>
      dataSources.filter((source) => {
        const matchesSearch = matchesQuery(search, [
          source.id,
          source.name,
          source.description,
          source.type,
          source.connector,
          source.classification,
          source.classificationLevel,
          source.sensitivity,
          source.records,
          source.owner,
          source.region,
          source.status,
        ]);
        return (
          matchesSearch &&
          (classificationFilter === 'all' || source.classificationLevel === classificationFilter) &&
          (sensitivityFilter === 'all' || source.sensitivity === sensitivityFilter) &&
          (statusFilter === 'all' || source.status === statusFilter)
        );
      }),
    [search, classificationFilter, sensitivityFilter, statusFilter],
  );

  const hasActiveFilters =
    search.trim() !== '' || classificationFilter !== 'all' || sensitivityFilter !== 'all' || statusFilter !== 'all';

  function clearFilters() {
    setSearch('');
    setClassificationFilter('all');
    setSensitivityFilter('all');
    setStatusFilter('all');
  }

  const summaryItems: SummaryItem[] = [
    {
      key: 'sources',
      label: 'Governed sources',
      value: dataSources.length,
      note: `${regionCount} regions · ${connectorCount} connectors`,
      icon: <Database size={14} />,
      tone: 'accent',
    },
    {
      key: 'restricted',
      label: 'Restricted',
      value: classCounts.Restricted,
      note: restrictedNames.join(' · '),
      icon: <Lock size={14} />,
      tone: 'danger',
    },
    {
      key: 'confidential',
      label: 'Confidential',
      value: classCounts.Confidential,
      note: 'Finance, support, telemetry, CMDB',
      icon: <ShieldAlert size={14} />,
      tone: 'warning',
    },
    {
      key: 'high-critical',
      label: 'High / critical',
      value: highCriticalCount,
      note: `${sensitivityCounts.critical} critical · ${sensitivityCounts.high} high`,
      icon: <TriangleAlert size={14} />,
      tone: 'warning',
    },
    {
      key: 'classified',
      label: 'Classified coverage',
      value: `${dataSources.length} / ${dataSources.length}`,
      note: '100% of registered sources',
      icon: <ShieldCheck size={14} />,
      tone: 'success',
    },
    {
      key: 'connected',
      label: 'Connected',
      value: dataSources.filter((source) => source.status === 'connected').length,
      note: 'All sources reporting',
      icon: <PlugZap size={14} />,
      tone: 'info',
    },
  ];

  const columns: Column<DataSource>[] = [
    {
      key: 'name',
      header: 'Data source',
      sortable: true,
      sortValue: (source) => source.name,
      width: '268px',
      render: (source) => (
        <span className="asset-name-cell asset-source-cell">
          <span className="asset-name-cell__title">{source.name}</span>
          <span className="asset-source-cell__desc" title={source.description}>
            {source.description}
          </span>
          <span className="asset-source-cell__meta">
            <span className="id-text">{source.id}</span>
            <span className="asset-sep" aria-hidden="true">
              ·
            </span>
            {source.type}
          </span>
        </span>
      ),
    },
    {
      key: 'sensitivity',
      header: 'Classification / sensitivity',
      sortable: true,
      sortValue: (source) => severityRank(source.sensitivity) * 10 + CLASS_RANK[source.classificationLevel],
      width: '162px',
      render: (source) => (
        <span className="asset-class-cell">
          <ClassificationBadge level={source.classificationLevel} label={source.classification} />
          <SensitivityBadge level={source.sensitivity} />
        </span>
      ),
    },
    {
      key: 'connector',
      header: 'Connector / owner',
      sortable: true,
      sortValue: (source) => source.connector,
      width: '152px',
      render: (source) => (
        <span className="asset-name-cell">
          <span className="asset-name-cell__title asset-name-cell__title--sm">{source.connector}</span>
          <span className="asset-name-cell__sub">{source.owner}</span>
        </span>
      ),
    },
    {
      key: 'records',
      header: 'Records',
      sortable: true,
      sortValue: (source) => source.records,
      width: '112px',
      render: (source) => <span className="asset-records-cell">{source.records}</span>,
    },
    {
      key: 'agents',
      header: 'Agents',
      sortable: true,
      sortValue: (source) => source.agentIds.length,
      width: '70px',
      render: (source) => <AgentStack ids={source.agentIds} />,
    },
    {
      key: 'policies',
      header: 'Policies',
      sortable: true,
      sortValue: (source) => source.policyIds.length,
      width: '72px',
      render: (source) => (
        <span className="asset-policy-count" title={`${source.policyIds.length} linked policies`}>
          <ShieldCheck size={11} aria-hidden="true" />
          {source.policyIds.length}
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      sortValue: (source) => ({ connected: 3, degraded: 2, review: 1 })[source.status],
      width: '98px',
      render: (source) => <SourceStatusBadge status={source.status} />,
    },
    {
      key: 'lastScan',
      header: 'Last scan',
      sortable: true,
      sortValue: (source) => byIso(source.lastScan),
      width: '88px',
      render: (source) => (
        <span className="asset-time-cell">
          <span className="asset-time-cell__time tabular">{formatTimeSeconds(source.lastScan)}</span>
          <span className="asset-time-cell__sub">{formatRelative(source.lastScan)}</span>
        </span>
      ),
    },
    {
      key: 'retention',
      header: 'Retention',
      sortable: true,
      sortValue: (source) => source.retentionDays,
      width: '74px',
      render: (source) => <span className="asset-retention">{source.retentionDays} days</span>,
    },
  ];

  return (
    <div className="page asset-page">
      <PageHeader
        eyebrow="Asset management · Data governance"
        title="Data Sources"
        description="Inventory of the knowledge stores, warehouses and SaaS records agents can retrieve from. Review classification, sensitivity, retention, ownership and the policies that govern each connector."
        actions={
          <>
            <Link to="/agents" className="btn btn--secondary btn--sm">
              <Bot size={13} aria-hidden="true" />
              Agent inventory
            </Link>
            <Link to="/policies?focus=pol-data-01" className="btn btn--outline btn--sm">
              <ShieldCheck size={13} aria-hidden="true" />
              Data protection policy
            </Link>
          </>
        }
      />

      <div className="notice asset-notice">
        <Info size={15} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">Configured data-source inventory — DEMO REGISTRY</span>
          No external dataset is connected and no record store is read by this console or gateway. Classification, record counts,
          retention windows and regions are seeded demo configuration. Linked policies operate on gateway requests and tool output,
          not on a live connection to these sources.
        </div>
      </div>

      {focus && !focusedSource && <FocusNotFound focus={focus} onClear={closeFocus} />}

      <SummaryStrip items={summaryItems} columns={6} label="Data source summary" />

      <section className="panel asset-mix-panel" aria-labelledby="classification-mix-title">
        <div className="asset-mix-panel__head">
          <div>
            <h2 id="classification-mix-title" className="asset-section-title">
              <Layers3 size={15} aria-hidden="true" />
              Classification posture
            </h2>
            <p className="asset-section-sub">
              How the {dataSources.length} governed sources are classified and how sensitive their contents are.
              Restricted and high/critical sources are gated by data-protection policy.
            </p>
          </div>
          <span className="asset-mix-panel__badge">
            <ShieldCheck size={12} aria-hidden="true" />
            {dataSources.length} of {dataSources.length} sources classified
          </span>
        </div>

        <div className="asset-mix">
          <div className="asset-mix__row">
            <span className="asset-mix__label">Classification</span>
            <div
              className="asset-mix__bar"
              role="img"
              aria-label={`Classification mix: ${CLASS_ORDER.map((level) => `${classCounts[level]} ${level}`).join(', ')}`}
            >
              {CLASS_ORDER.map((level) => (
                <span
                  key={level}
                  className={`asset-mix__seg asset-mix__seg--${level.toLowerCase()}`}
                  style={{ flexGrow: classCounts[level] }}
                >
                  <span className="asset-mix__seg-label">
                    {level} {classCounts[level]}
                  </span>
                </span>
              ))}
            </div>
            <div className="asset-mix__legend">
              {CLASS_ORDER.map((level) => (
                <span key={level} className="asset-mix-legend-item">
                  <i className={`asset-swatch asset-swatch--${level.toLowerCase()}`} aria-hidden="true" />
                  {level} <b>{classCounts[level]}</b>
                </span>
              ))}
            </div>
          </div>

          <div className="asset-mix__row">
            <span className="asset-mix__label">Sensitivity</span>
            <div
              className="asset-mix__bar asset-mix__bar--sensitivity"
              role="img"
              aria-label={`Sensitivity mix: ${SENSITIVITY_ORDER.map((level) => `${sensitivityCounts[level]} ${SENSITIVITY_LABEL[level]}`).join(', ')}`}
            >
              {SENSITIVITY_ORDER.map((level) => (
                <span
                  key={level}
                  className={`asset-mix__seg asset-mix__seg--${level}`}
                  style={{ flexGrow: sensitivityCounts[level] }}
                >
                  <span className="asset-mix__seg-label">
                    {SENSITIVITY_LABEL[level]} {sensitivityCounts[level]}
                  </span>
                </span>
              ))}
            </div>
            <div className="asset-mix__legend">
              {SENSITIVITY_ORDER.map((level) => (
                <span key={level} className="asset-mix-legend-item">
                  <i className={`asset-swatch asset-swatch--sens-${level}`} aria-hidden="true" />
                  {SENSITIVITY_LABEL[level]} <b>{sensitivityCounts[level]}</b>
                </span>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section className="panel asset-panel" aria-labelledby="data-source-registry-title">
        <header className="asset-panel__head">
          <div>
            <h2 id="data-source-registry-title" className="asset-panel__title">
              Source inventory
              <Badge tone="neutral" size="sm">
                {dataSources.length} sources
              </Badge>
            </h2>
            <p className="asset-panel__sub">
              Classification, sensitivity, connector, retention and policy coverage. Select a row to open the data
              source record.
            </p>
          </div>
          <div className="asset-panel__meta">
            {classificationFilter !== 'all' && (
              <span className="asset-filter-chip">
                Classification <b>{classificationFilter}</b>
                <button
                  type="button"
                  aria-label="Clear classification filter"
                  onClick={() => setClassificationFilter('all')}
                >
                  <X size={10} aria-hidden="true" />
                </button>
              </span>
            )}
            {sensitivityFilter !== 'all' && (
              <span className="asset-filter-chip">
                Sensitivity <b>{SENSITIVITY_LABEL[sensitivityFilter as Severity] ?? sensitivityFilter}</b>
                <button
                  type="button"
                  aria-label="Clear sensitivity filter"
                  onClick={() => setSensitivityFilter('all')}
                >
                  <X size={10} aria-hidden="true" />
                </button>
              </span>
            )}
            <span className="asset-result-count">
              Showing <b>{filtered.length}</b> of {dataSources.length}
            </span>
          </div>
        </header>

        <div className="asset-toolbar" role="search" aria-label="Filter data sources">
          <SearchInput
            value={search}
            onChange={setSearch}
            ariaLabel="Search data sources by name, connector, owner, classification or ID"
            placeholder="Search sources, connectors, owners, regions, IDs…"
            className="asset-toolbar__search"
          />
          <div className="asset-toolbar__filters">
            <FilterSelect
              value={classificationFilter}
              onChange={setClassificationFilter}
              options={CLASS_OPTIONS}
              ariaLabel="Filter by classification"
              prefix="Class"
            />
            <FilterSelect
              value={sensitivityFilter}
              onChange={setSensitivityFilter}
              options={SENSITIVITY_OPTIONS}
              ariaLabel="Filter by sensitivity"
              prefix="Sensitivity"
            />
            <FilterSelect
              value={statusFilter}
              onChange={setStatusFilter}
              options={STATUS_OPTIONS}
              ariaLabel="Filter by status"
              prefix="Status"
            />
          </div>
          {hasActiveFilters && (
            <Button variant="ghost" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearFilters}>
              Clear filters
            </Button>
          )}
        </div>

        <DataTable
          ariaLabel="Data source inventory"
          caption="Governed data sources with classification, sensitivity, connector, owner, records, linked agents, policies, status, last scan and retention"
          columns={columns}
          rows={filtered}
          rowKey={(source) => source.id}
          onRowClick={(source) => openFocus(source.id)}
          rowAriaLabel={(source) =>
            `Open data source ${source.name}, ${source.classification}, ${source.sensitivity} sensitivity, ${source.records}, owned by ${source.owner}`
          }
          initialSort={{ key: 'sensitivity', direction: 'desc' }}
          highlightedRowKey={focusedSource?.id ?? null}
          emptyTitle="No data sources match these filters"
            emptyDescription="Try a different classification, sensitivity or status, or clear the current search. Source records are configured demo-registry data."
          emptyAction={
            <Button variant="outline" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearFilters}>
              Clear filters
            </Button>
          }
        />
      </section>

      <Drawer
        open={Boolean(focusedSource)}
        onClose={closeFocus}
        size="lg"
        eyebrow="Data source · DEMO REGISTRY"
        title={
          focusedSource ? (
            <>
              {focusedSource.name}
              <SourceStatusBadge status={focusedSource.status} size="md" />
            </>
          ) : (
            'Data source details'
          )
        }
        subtitle={focusedSource?.description}
        meta={focusedSource ? <SensitivityBadge level={focusedSource.sensitivity} size="md" /> : undefined}
        footer={
          focusedSource ? (
            <>
              <Button variant="ghost" size="sm" onClick={closeFocus}>
                Close
              </Button>
              <Link to="/agents" className="btn btn--secondary btn--sm">
                <Bot size={13} aria-hidden="true" />
                Agent inventory
              </Link>
              <Link to={`/policies?focus=${focusedFirstPolicy}`} className="btn btn--outline btn--sm">
                <ShieldCheck size={13} aria-hidden="true" />
                Data policy
              </Link>
            </>
          ) : undefined
        }
      >
        {focusedSource && (
          <>
            <div className="asset-detail-hero">
              <span className="asset-detail-hero__icon" aria-hidden="true">
                <Database size={18} />
              </span>
              <div className="asset-detail-hero__copy">
                <span className="asset-detail-hero__eyebrow">Data classification</span>
                <span className="asset-detail-hero__title">{focusedSource.classification}</span>
                <span className="asset-detail-hero__sub">
                  {focusedSource.classificationLevel} classification · {SENSITIVITY_LABEL[focusedSource.sensitivity]}{' '}
                  sensitivity · {focusedSource.retentionDays}-day retention
                </span>
              </div>
              <div className="asset-detail-hero__badges">
                <ClassificationBadge
                  level={focusedSource.classificationLevel}
                  label={focusedSource.classification}
                  size="md"
                />
                <SensitivityBadge level={focusedSource.sensitivity} size="md" />
              </div>
            </div>

            <DetailSection
              title="Source profile"
              icon={<Database size={14} />}
              subtitle="Connector, ownership, residency and retention for this governed source."
            >
              <div className="meta-grid">
                <div className="meta-item">
                  <div className="meta-label">Source ID</div>
                  <div className="meta-value asset-id-line">
                    <span className="id-text id-text--accent">{focusedSource.id}</span>
                    <CopyButton value={focusedSource.id} label="data source ID" />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Type</div>
                  <div className="meta-value">{focusedSource.type}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Connector</div>
                  <div className="meta-value">{focusedSource.connector}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Owner</div>
                  <div className="meta-value">{focusedSource.owner}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Records in scope</div>
                  <div className="meta-value">{focusedSource.records}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Retention</div>
                  <div className="meta-value">
                    {focusedSource.retentionDays} days
                    <span className="asset-meta-faint"> · configured window</span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Region</div>
                  <div className="meta-value">{focusedSource.region}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Last scan</div>
                  <div className="meta-value">
                    {formatDateTime(focusedSource.lastScan)}
                    <span className="asset-meta-faint"> · {formatRelative(focusedSource.lastScan)}</span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Status</div>
                  <div className="meta-value">
                    <SourceStatusBadge status={focusedSource.status} />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Sensitivity</div>
                  <div className="meta-value">
                    <SensitivityBadge level={focusedSource.sensitivity} />
                  </div>
                </div>
              </div>
              <div className="asset-inline-note asset-inline-note--muted">
                <ShieldCheck size={13} aria-hidden="true" />
                <span>
                  Retention window is {focusedSource.retentionDays} days in {focusedSource.region}. Access is governed by{' '}
                  {focusedSource.policyIds.length} linked policies. No dataset or record store is connected; this is configured
                  classification metadata only.
                </span>
              </div>
            </DetailSection>

            <DetailSection
              title="Linked agents"
              icon={<Bot size={14} />}
              subtitle={`${focusedAgentCount} ${focusedAgentCount === 1 ? 'agent is' : 'agents are'} authorised to retrieve from this source.`}
              action={
                <Link to="/agents" className="link">
                  Agent inventory <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
              }
            >
              {focusedAgentCount > 0 ? (
                <div className="asset-linked-list">
                  {focusedSource.agentIds.map((agentId) => (
                    <AgentLinkRow key={agentId} agentId={agentId} note="data access" />
                  ))}
                </div>
              ) : (
                <div className="asset-inline-empty">
                  <Bot size={14} aria-hidden="true" />
                  <span>No agents are currently authorised to retrieve from this source.</span>
                </div>
              )}
            </DetailSection>

            <DetailSection
              title="Linked policies"
              icon={<ShieldCheck size={14} />}
              subtitle="Policies that govern access, egress, masking and retention for this source."
            >
              <PolicyLinkList
                ids={focusedSource.policyIds}
                emptyText="No policies are linked to this data source yet."
              />
              <div className="asset-inline-note asset-inline-note--muted">
                <ShieldAlert size={13} aria-hidden="true" />
                <span>
                  Linked policies are evaluated by the live gateway engine on requests and tool output. Policy records open in the
                  policy inspector; enforcement decisions and approvals are recorded in the audit chain.
                </span>
              </div>
            </DetailSection>
          </>
        )}
      </Drawer>
    </div>
  );
}
