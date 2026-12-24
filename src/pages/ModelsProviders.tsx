import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  ArrowUpRight,
  Bot,
  Boxes,
  Check,
  Clock3,
  CloudCog,
  Cpu,
  Globe2,
  Info,
  Layers3,
  Lock,
  RotateCcw,
  ScanEye,
  ShieldCheck,
  SlidersHorizontal,
  Type,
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
  RiskBadge,
  SearchInput,
  type Column,
} from '../components/ui';
import {
  AgentLinkRow,
  AgentStack,
  DetailSection,
  FocusNotFound,
  ModelStatusBadge,
  ProviderStatusBadge,
  SummaryStrip,
  type SummaryItem,
} from '../features/assets/AssetKit';
import { useFocusParam } from '../features/assets/useFocusParam';
import { matchesQuery } from '../features/assets/assetUtils';
import { agentById, models, providers } from '../data';
import type { Model, ModelStatus, Provider } from '../types';
import { useData } from '../state/DataContext';
import {
  cx,
  formatCompact,
  formatDateTime,
  formatLatency,
  formatNumber,
  formatRelative,
  severityRank,
} from '../lib/format';
import '../styles/assets.css';

const STATUS_OPTIONS = [
  { value: 'all', label: 'All statuses' },
  { value: 'approved', label: 'Approved' },
  { value: 'restricted', label: 'Restricted' },
  { value: 'review', label: 'In review' },
];

const RISK_OPTIONS = [
  { value: 'all', label: 'All risk levels' },
  { value: 'high', label: 'High risk' },
  { value: 'medium', label: 'Medium risk' },
  { value: 'low', label: 'Low risk' },
];

function modelGovernanceNotes(model: Model, provider: Provider | undefined): string[] {
  const notes: string[] = [];
  if (model.status === 'approved') {
    notes.push(
      'Approved for production bindings under the Approved Model Access policy; agent access is evaluated per request.',
    );
  } else if (model.status === 'restricted') {
    notes.push(
      'Restricted: production agent bindings are blocked until a model-risk review is approved. No agents are currently assigned.',
    );
  } else {
    notes.push(
      'In review: model-risk assessment is pending. Agent bindings stay disabled until the review completes and the status changes to approved.',
    );
  }
  if (model.riskLevel === 'high') {
    notes.push(
      'High-risk model: data-protection and output-safety policies must be attached to every route that invokes it.',
    );
  } else if (model.riskLevel === 'medium') {
    notes.push(
      'Medium-risk model: restricted data requires an active data-protection policy with redaction in the request chain.',
    );
  } else {
    notes.push('Low-risk model: standard prompt, tool and identity guardrails apply; no extra model-specific control is required.');
  }
  notes.push(
    model.costTier === 'High'
      ? 'High cost tier: usage should be reviewed against the route budget and rate-limit policy.'
      : `${model.costTier} cost tier: usage is tracked against the route budget and rate-limit policy.`,
  );
  if (provider) {
    notes.push(
      `Provider posture: ${provider.dataProcessing}. ${provider.approved ? 'The provider is approved for registered workloads.' : 'Provider approval is still pending.'}`,
    );
  }
  return notes;
}

export default function ModelsProviders() {
  useData();

  // Derived per render from the live bootstrap bindings so refreshes are reflected immediately.
const providerById = new Map(providers.map((provider) => [provider.id, provider]));
const modelCountByProvider = new Map(
  providers.map((provider) => [provider.id, models.filter((model) => model.providerId === provider.id).length]),
);
const modelStatusCounts: Record<ModelStatus, number> = {
  approved: models.filter((model) => model.status === 'approved').length,
  restricted: models.filter((model) => model.status === 'restricted').length,
  review: models.filter((model) => model.status === 'review').length,
};
const totalModelRequests = models.reduce((sum, model) => sum + model.requests24h, 0);
const familyCount = new Set(models.map((model) => model.family)).size;
const multimodalCount = models.filter((model) => model.modality === 'Multimodal').length;

  const { focus, openFocus, closeFocus } = useFocusParam();
  const [search, setSearch] = useState('');
  const [providerFilter, setProviderFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [riskFilter, setRiskFilter] = useState('all');

  const focusedModel = focus ? models.find((model) => model.id === focus) : undefined;
  const focusedProvider = focusedModel ? providerById.get(focusedModel.providerId) : undefined;
  const focusedProviderIndex = focusedModel
    ? Math.max(0, providers.findIndex((provider) => provider.id === focusedModel.providerId))
    : 0;

  const filtered = useMemo(
    () =>
      models.filter((model) => {
        // Resolve from the live binding inside the memo so no per-render Map identity is a dependency.
        const provider = providers.find((item) => item.id === model.providerId);
        const matchesSearch = matchesQuery(search, [
          model.id,
          model.name,
          model.provider,
          model.family,
          model.region,
          model.modality,
          model.contextWindow,
          provider?.shortName,
          provider?.region,
        ]);
        return (
          matchesSearch &&
          (providerFilter === 'all' || model.providerId === providerFilter) &&
          (statusFilter === 'all' || model.status === statusFilter) &&
          (riskFilter === 'all' || model.riskLevel === riskFilter)
        );
      }),
    [search, providerFilter, statusFilter, riskFilter],
  );

  const providerName = providerFilter !== 'all' ? providerById.get(providerFilter)?.name : undefined;
  const hasActiveFilters = search.trim() !== '' || providerFilter !== 'all' || statusFilter !== 'all' || riskFilter !== 'all';

  function clearFilters() {
    setSearch('');
    setProviderFilter('all');
    setStatusFilter('all');
    setRiskFilter('all');
  }

  const summaryItems: SummaryItem[] = [
    {
      key: 'models',
      label: 'Registered models',
      value: models.length,
      note: `${familyCount} families · ${multimodalCount} multimodal`,
      icon: <Boxes size={14} />,
      tone: 'accent',
    },
    {
      key: 'providers',
      label: 'Providers',
      value: providers.length,
      note: 'All connected · all approved',
      icon: <Layers3 size={14} />,
      tone: 'info',
    },
    {
      key: 'approved',
      label: 'Approved',
      value: modelStatusCounts.approved,
      note: 'Bindable in production',
      icon: <ShieldCheck size={14} />,
      tone: 'success',
    },
    {
      key: 'restricted',
      label: 'Restricted',
      value: modelStatusCounts.restricted,
      note: models.find((model) => model.status === 'restricted')?.name ?? '—',
      icon: <Lock size={14} />,
      tone: 'warning',
    },
    {
      key: 'review',
      label: 'In review',
      value: modelStatusCounts.review,
      note: models.find((model) => model.status === 'review')?.name ?? '—',
      icon: <Clock3 size={14} />,
      tone: 'violet',
    },
    {
      key: 'requests',
      label: 'Requests · 24h',
      value: formatNumber(totalModelRequests),
      note: 'Provider-attributed model calls',
      icon: <Activity size={14} />,
      tone: 'default',
    },
  ];

  const columns: Column<Model>[] = [
    {
      key: 'name',
      header: 'Model',
      sortable: true,
      sortValue: (model) => model.name,
      width: '218px',
      render: (model) => (
        <span className="asset-name-cell">
          <span className="asset-name-cell__title">{model.name}</span>
          <span className="asset-name-cell__sub">
            {model.family}
            <span className="asset-sep" aria-hidden="true">
              ·
            </span>
            <span className="id-text">{model.id}</span>
          </span>
        </span>
      ),
    },
    {
      key: 'provider',
      header: 'Provider',
      sortable: true,
      sortValue: (model) => model.provider,
      width: '122px',
      render: (model) => (
        <span className="asset-provider-inline">
          <span className="asset-provider-inline__mark" aria-hidden="true">
            {providerById.get(model.providerId)?.shortName ?? '—'}
          </span>
          <span className="asset-provider-inline__name">{model.provider}</span>
        </span>
      ),
    },
    {
      key: 'modality',
      header: 'Modality / context',
      sortable: true,
      sortValue: (model) => `${model.modality} ${model.contextWindow}`,
      width: '116px',
      render: (model) => (
        <span className="asset-modality-cell">
          <span className="asset-modality-cell__top">
            {model.modality === 'Multimodal' ? (
              <ScanEye size={12} aria-hidden="true" />
            ) : (
              <Type size={12} aria-hidden="true" />
            )}
            {model.modality}
          </span>
          <span className="asset-modality-cell__sub">
            <span className="tabular">{model.contextWindow}</span> context
          </span>
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      sortValue: (model) => ({ approved: 3, restricted: 2, review: 1 })[model.status],
      width: '96px',
      render: (model) => <ModelStatusBadge status={model.status} />,
    },
    {
      key: 'risk',
      header: 'Risk',
      sortable: true,
      sortValue: (model) => severityRank(model.riskLevel),
      width: '102px',
      render: (model) => <RiskBadge level={model.riskLevel} size="sm" />,
    },
    {
      key: 'agents',
      header: 'Agents',
      sortable: true,
      sortValue: (model) => model.agentIds.length,
      width: '84px',
      render: (model) => <AgentStack ids={model.agentIds} />,
    },
    {
      key: 'requests',
      header: 'Requests · 24h',
      sortable: true,
      align: 'right',
      sortValue: (model) => model.requests24h,
      width: '100px',
      render: (model) => (
        <span className={cx('asset-num tabular', model.requests24h === 0 && 'asset-num--zero')}>
          {formatNumber(model.requests24h)}
        </span>
      ),
    },
    {
      key: 'latency',
      header: 'Avg latency',
      sortable: true,
      align: 'right',
      sortValue: (model) => model.avgLatencyMs,
      width: '92px',
      render: (model) => <span className="asset-num tabular">{formatLatency(model.avgLatencyMs)}</span>,
    },
    {
      key: 'region',
      header: 'Region',
      sortable: true,
      sortValue: (model) => model.region,
      width: '88px',
      render: (model) => (
        <span className="asset-region">
          <Globe2 size={12} aria-hidden="true" />
          {model.region}
        </span>
      ),
    },
  ];

  return (
    <div className="page asset-page">
      <PageHeader
        eyebrow="Asset management · Model registry"
        title="Models & Providers"
        description="Registry of the foundation models and external providers available to agent workloads. Compare provider data-processing posture, model risk, usage and latency before a model is bound to an agent or route."
        actions={
          <>
            <Link to="/agents" className="btn btn--secondary btn--sm">
              <Bot size={13} aria-hidden="true" />
              Agent inventory
            </Link>
            <Link to="/policies?focus=pol-model-01" className="btn btn--outline btn--sm">
              <ShieldCheck size={13} aria-hidden="true" />
              Model access policy
            </Link>
          </>
        }
      />

      <div className="notice asset-notice">
        <Info size={15} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">Configured model registry — DEMO REGISTRY</span>
          Provider posture, model availability and risk tiers are seeded demo configuration. 24h request counts and average latency
          are real gateway metrics for this local node (0 means no recorded traffic). No live vendor APIs or API keys are called; the
          upstream is the built-in local mock.
        </div>
      </div>

      {focus && !focusedModel && <FocusNotFound focus={focus} onClear={closeFocus} />}

      <SummaryStrip items={summaryItems} columns={6} label="Model and provider summary" />

      <section className="asset-section" aria-labelledby="provider-posture-title">
        <div className="asset-section-head">
          <div>
            <h2 id="provider-posture-title" className="asset-section-title">
              <Layers3 size={15} aria-hidden="true" />
              Provider posture
              <span className="asset-section-title__count">{providers.length}</span>
            </h2>
            <p className="asset-section-sub">
              Data-processing posture and 24h usage for each registered provider. Select a provider card to filter the
              model registry; select it again to reset.
            </p>
          </div>
          <button
            type="button"
            className={cx('asset-all-providers', providerFilter === 'all' && 'is-active')}
            aria-pressed={providerFilter === 'all'}
            onClick={() => setProviderFilter('all')}
          >
            <RotateCcw size={12} aria-hidden="true" />
            All providers
            <span className="asset-all-providers__count">{models.length} models</span>
          </button>
        </div>

        <div className="asset-provider-grid" role="group" aria-label="Provider cards">
          {providers.map((provider, index) => {
            const selected = providerFilter === provider.id;
            const count = modelCountByProvider.get(provider.id) ?? 0;
            return (
              <button
                key={provider.id}
                type="button"
                className={cx('asset-provider-card', selected && 'is-selected')}
                aria-pressed={selected}
                aria-label={`${provider.name}: ${provider.status}, ${provider.approved ? 'approved' : 'approval pending'}, ${count} models, ${formatNumber(provider.requests24h)} requests in 24 hours, ${formatLatency(provider.avgLatencyMs)} average latency. ${selected ? 'Clear provider filter' : 'Filter models by this provider'}.`}
                onClick={() => setProviderFilter(selected ? 'all' : provider.id)}
              >
                <span className="asset-provider-card__top">
                  <span
                    className={cx('asset-provider-mark', `asset-provider-mark--${index % 5}`)}
                    aria-hidden="true"
                  >
                    {provider.shortName}
                  </span>
                  <span className="asset-provider-card__ident">
                    <span className="asset-provider-card__name">{provider.name}</span>
                    <span className="asset-provider-card__region">
                      <Globe2 size={11} aria-hidden="true" />
                      {provider.region}
                    </span>
                  </span>
                  <span
                    className={cx(
                      'asset-provider-card__status',
                      provider.status === 'connected' ? 'is-online' : 'is-warn',
                    )}
                  >
                    <span
                      className={cx(
                        'status-dot',
                        provider.status === 'connected' ? 'status-dot--green' : 'status-dot--amber',
                      )}
                      aria-hidden="true"
                    />
                    {provider.status === 'connected' ? 'Connected' : 'Degraded'}
                  </span>
                </span>

                <span className="asset-provider-card__posture">
                  <span className="asset-provider-card__posture-label">Data processing</span>
                  <span className="asset-provider-card__posture-text" title={provider.dataProcessing}>
                    {provider.dataProcessing}
                  </span>
                </span>

                <span className="asset-provider-card__metrics">
                  <span className="asset-provider-metric">
                    <span className="asset-provider-metric__value">{count}</span>
                    <span className="asset-provider-metric__label">Models</span>
                  </span>
                  <span className="asset-provider-metric">
                    <span className="asset-provider-metric__value" title={`${formatNumber(provider.requests24h)} requests / 24h`}>
                      {formatCompact(provider.requests24h)}
                    </span>
                    <span className="asset-provider-metric__label">Req / 24h</span>
                  </span>
                  <span className="asset-provider-metric">
                    <span className="asset-provider-metric__value">{formatLatency(provider.avgLatencyMs)}</span>
                    <span className="asset-provider-metric__label">Avg latency</span>
                  </span>
                </span>

                <span className="asset-provider-card__foot">
                  <Badge tone={provider.approved ? 'success' : 'warning'} size="sm" dot>
                    {provider.approved ? 'Approved' : 'Approval pending'}
                  </Badge>
                  <span className={cx('asset-provider-card__cta', selected && 'is-selected')}>
                    {selected ? (
                      <>
                        <Check size={11} aria-hidden="true" />
                        Filtering models
                      </>
                    ) : (
                      <>
                        Filter
                        <ArrowRight size={11} aria-hidden="true" />
                      </>
                    )}
                  </span>
                </span>
              </button>
            );
          })}
        </div>
      </section>

      <section className="panel asset-panel" aria-labelledby="model-registry-title">
        <header className="asset-panel__head">
          <div>
            <h2 id="model-registry-title" className="asset-panel__title">
              Model registry
              <Badge tone="neutral" size="sm">
                {models.length} registered
              </Badge>
            </h2>
            <p className="asset-panel__sub">
              Risk, governance status, bound agents and 24h performance. Select a row to open the model record.
            </p>
          </div>
          <div className="asset-panel__meta">
            {providerName && (
              <span className="asset-filter-chip">
                Provider <b>{providerName}</b>
                <button
                  type="button"
                  aria-label={`Clear provider filter ${providerName}`}
                  onClick={() => setProviderFilter('all')}
                >
                  <X size={10} aria-hidden="true" />
                </button>
              </span>
            )}
            <span className="asset-result-count">
              Showing <b>{filtered.length}</b> of {models.length}
            </span>
          </div>
        </header>

        <div className="asset-toolbar" role="search" aria-label="Filter models">
          <SearchInput
            value={search}
            onChange={setSearch}
            ariaLabel="Search models by name, provider, family, ID or region"
            placeholder="Search models, providers, families, IDs, regions…"
            className="asset-toolbar__search"
          />
          <div className="asset-toolbar__filters">
            <FilterSelect
              value={providerFilter}
              onChange={setProviderFilter}
              options={[{ value: 'all', label: 'All providers' }, ...providers.map((provider) => ({ value: provider.id, label: provider.name }))]}
              ariaLabel="Filter by provider"
              prefix="Provider"
            />
            <FilterSelect
              value={statusFilter}
              onChange={setStatusFilter}
              options={STATUS_OPTIONS}
              ariaLabel="Filter by status"
              prefix="Status"
            />
            <FilterSelect
              value={riskFilter}
              onChange={setRiskFilter}
              options={RISK_OPTIONS}
              ariaLabel="Filter by risk"
              prefix="Risk"
            />
          </div>
          {hasActiveFilters && (
            <Button variant="ghost" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearFilters}>
              Clear filters
            </Button>
          )}
        </div>

        <DataTable
          ariaLabel="Model registry"
          caption="Registered foundation models with family, provider, modality, status, risk, bound agents, 24h requests and latency"
          columns={columns}
          rows={filtered}
          rowKey={(model) => model.id}
          onRowClick={(model) => openFocus(model.id)}
          rowAriaLabel={(model) =>
            `Open model ${model.name}, ${model.provider}, ${model.status}, ${model.riskLevel} risk, ${formatNumber(model.requests24h)} requests in 24 hours`
          }
          initialSort={{ key: 'requests', direction: 'desc' }}
          highlightedRowKey={focusedModel?.id ?? null}
          emptyTitle="No models match these filters"
          emptyDescription="Try a different provider, status or risk level, or clear the current search. Registry records are configured demo data."
          emptyAction={
            <Button variant="outline" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearFilters}>
              Clear filters
            </Button>
          }
        />
      </section>

      <Drawer
        open={Boolean(focusedModel)}
        onClose={closeFocus}
        size="lg"
        eyebrow="Model registry · DEMO REGISTRY"
        title={
          focusedModel ? (
            <>
              {focusedModel.name}
              <ModelStatusBadge status={focusedModel.status} size="md" />
            </>
          ) : (
            'Model details'
          )
        }
        subtitle={
          focusedModel
            ? `${focusedModel.family} family · ${focusedModel.provider} · ${focusedModel.modality} · ${focusedModel.contextWindow} context`
            : undefined
        }
        meta={focusedModel ? <RiskBadge level={focusedModel.riskLevel} /> : undefined}
        footer={
          focusedModel ? (
            <>
              <Button variant="ghost" size="sm" onClick={closeFocus}>
                Close
              </Button>
              <Link to="/policies?focus=pol-model-01" className="btn btn--secondary btn--sm">
                <ShieldCheck size={13} aria-hidden="true" />
                Model access policy
              </Link>
              <Link to="/gateway-routes" className="btn btn--outline btn--sm">
                View routes
                <ArrowUpRight size={12} aria-hidden="true" />
              </Link>
            </>
          ) : undefined
        }
      >
        {focusedModel && (
          <>
            <div className="asset-detail-hero">
              <span
                className={cx('asset-provider-mark asset-provider-mark--lg', `asset-provider-mark--${focusedProviderIndex % 5}`)}
                aria-hidden="true"
              >
                {focusedProvider?.shortName ?? '—'}
              </span>
              <div className="asset-detail-hero__copy">
                <span className="asset-detail-hero__eyebrow">Provider context</span>
                <span className="asset-detail-hero__title">{focusedModel.provider}</span>
                <span className="asset-detail-hero__sub">
                  {focusedProvider?.region ?? focusedModel.region} · {focusedProvider?.dataProcessing ?? 'Posture not recorded'}
                </span>
              </div>
              <div className="asset-detail-hero__badges">
                {focusedProvider && <ProviderStatusBadge status={focusedProvider.status} size="md" />}
                <Badge tone={focusedProvider?.approved ? 'success' : 'warning'} size="md" dot>
                  {focusedProvider?.approved ? 'Approved provider' : 'Approval pending'}
                </Badge>
              </div>
            </div>

            <DetailSection
              title="Model details"
              icon={<Cpu size={14} />}
              subtitle="Registry record and deployment posture are seeded demo configuration; 24h requests and average latency are live gateway metrics."
            >
              <div className="meta-grid">
                <div className="meta-item">
                  <div className="meta-label">Model ID</div>
                  <div className="meta-value asset-id-line">
                    <span className="id-text id-text--accent">{focusedModel.id}</span>
                    <CopyButton value={focusedModel.id} label="model ID" />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Family</div>
                  <div className="meta-value">{focusedModel.family}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Modality</div>
                  <div className="meta-value">{focusedModel.modality}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Context window</div>
                  <div className="meta-value tabular">{focusedModel.contextWindow}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Status</div>
                  <div className="meta-value">
                    <ModelStatusBadge status={focusedModel.status} />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Risk level</div>
                  <div className="meta-value">
                    <RiskBadge level={focusedModel.riskLevel} size="sm" />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Requests · 24h</div>
                  <div className="meta-value tabular">{formatNumber(focusedModel.requests24h)}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Avg latency</div>
                  <div className="meta-value tabular">{formatLatency(focusedModel.avgLatencyMs)}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Cost tier / region</div>
                  <div className="meta-value">
                    {focusedModel.costTier} · {focusedModel.region}
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Last updated</div>
                  <div className="meta-value">
                    {formatDateTime(focusedModel.updatedAt)}
                    <span className="asset-meta-faint"> · {formatRelative(focusedModel.updatedAt)}</span>
                  </div>
                </div>
              </div>
            </DetailSection>

            <DetailSection
              title="Governance notes"
              icon={<ShieldCheck size={14} />}
              subtitle="Derived guardrails for binding this model to an agent or route."
            >
              <ul className="asset-note-list">
                {modelGovernanceNotes(focusedModel, focusedProvider).map((note, index) => (
                  <li key={index}>
                    <span className="asset-note-list__mark" aria-hidden="true">
                      <ShieldCheck size={11} />
                    </span>
                    <span>{note}</span>
                  </li>
                ))}
              </ul>
            </DetailSection>

            <DetailSection
              title="Linked agents"
              icon={<Bot size={14} />}
              subtitle={`${focusedModel.agentIds.length} of ${agentById.size} managed agents reference this model.`}
              action={
                <Link to="/agents" className="link">
                  Agent inventory <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
              }
            >
              {focusedModel.agentIds.length > 0 ? (
                <div className="asset-linked-list">
                  {focusedModel.agentIds.map((agentId) => (
                    <AgentLinkRow key={agentId} agentId={agentId} note="bound model" />
                  ))}
                </div>
              ) : (
                <div className="asset-inline-empty">
                  <Bot size={14} aria-hidden="true" />
                  <span>
                    {focusedModel.status === 'approved'
                      ? 'No agents are currently bound to this model. It remains available for a new route mapping.'
                      : 'No agents are bound. Binding stays disabled until the model clears governance review.'}
                  </span>
                </div>
              )}
            </DetailSection>

            <DetailSection
              title="Provider context"
              icon={<CloudCog size={14} />}
              subtitle="Data-processing posture, approval and operating notes for the upstream provider."
            >
              {focusedProvider ? (
                <div className="asset-context-card">
                  <div className="asset-context-card__head">
                    <span
                      className={cx('asset-provider-mark', `asset-provider-mark--${focusedProviderIndex % 5}`)}
                      aria-hidden="true"
                    >
                      {focusedProvider.shortName}
                    </span>
                    <div className="asset-context-card__ident">
                      <div className="asset-context-card__name">{focusedProvider.name}</div>
                      <div className="asset-context-card__meta">
                        {focusedProvider.region} · {focusedProvider.requests24h > 0 ? `${formatCompact(focusedProvider.requests24h)} req / 24h` : 'No production traffic'}
                      </div>
                    </div>
                    <ProviderStatusBadge status={focusedProvider.status} />
                  </div>
                  <dl className="asset-context-card__rows">
                    <div>
                      <dt>Data processing</dt>
                      <dd>{focusedProvider.dataProcessing}</dd>
                    </div>
                    <div>
                      <dt>Approval</dt>
                      <dd>{focusedProvider.approved ? 'Approved for registered workloads' : 'Approval pending'}</dd>
                    </div>
                    <div>
                      <dt>Provider notes</dt>
                      <dd>{focusedProvider.notes}</dd>
                    </div>
                  </dl>
                  <div className="asset-context-card__foot">
                    <span className="asset-context-card__hint">Provider details are DEMO REGISTRY configuration.</span>
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<SlidersHorizontal size={12} aria-hidden="true" />}
                      onClick={() => {
                        setProviderFilter(focusedProvider.id);
                        closeFocus();
                      }}
                    >
                      Filter models by {focusedProvider.name}
                    </Button>
                  </div>
                </div>
              ) : (
                <div className="asset-inline-empty">
                  <Info size={14} aria-hidden="true" />
                  <span>No provider record is linked to this model.</span>
                </div>
              )}
            </DetailSection>
          </>
        )}
      </Drawer>
    </div>
  );
}
