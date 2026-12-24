import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowUpRight,
  Bot,
  Gauge,
  RotateCcw,
  Route,
  Server,
  ShieldAlert,
  ShieldCheck,
  Waypoints,
  X,
} from 'lucide-react';
import {
  Badge,
  Button,
  CopyButton,
  DataTable,
  DemoTag,
  Drawer,
  FilterSelect,
  PageHeader,
  PolicyActionBadge,
  SearchInput,
  type Column,
} from '../components/ui';
import {
  DetailSection,
  FocusNotFound,
  MethodBadge,
  PolicyLinkList,
  RouteStatusBadge,
  SummaryStrip,
  type SummaryItem,
} from '../features/assets/AssetKit';
import { RouteFlow } from '../features/assets/RouteFlow';
import { matchesQuery, orderedPolicies } from '../features/assets/assetUtils';
import { useFocusParam } from '../features/assets/useFocusParam';
import { agentById, gatewayNodes, gatewayRoutes, models, nodeById, providers } from '../data';
import type { GatewayRoute } from '../types';
import { useData } from '../state/DataContext';
import {
  cx,
  formatCompact,
  formatDateTime,
  formatNumber,
  formatRelative,
} from '../lib/format';
import '../styles/assets.css';

const STATUS_OPTIONS = [
  { value: 'all', label: 'All statuses' },
  { value: 'active', label: 'Active' },
  { value: 'paused', label: 'Paused' },
  { value: 'draft', label: 'Draft' },
];

export default function GatewayRoutes() {
  useData();

  // Derived per render from the live bootstrap bindings so refreshes are reflected immediately.
const totalRouteRequests = gatewayRoutes.reduce((sum, route) => sum + route.requests24h, 0);
const weightedP95Ms = Math.round(
  gatewayRoutes.reduce((sum, route) => sum + route.requests24h * route.p95Ms, 0) / totalRouteRequests,
);
const simpleAvgP95Ms = Math.round(
  gatewayRoutes.reduce((sum, route) => sum + route.p95Ms, 0) / gatewayRoutes.length,
);
const weightedErrorRate =
  gatewayRoutes.reduce((sum, route) => sum + route.requests24h * route.errorRate, 0) / totalRouteRequests;
const nodesUsed = new Set(gatewayRoutes.map((route) => route.nodeId)).size;
const approvalGatedRouteIds = new Set(
  gatewayRoutes
    .filter((route) => orderedPolicies(route.policyIds).some((policy) => policy.action === 'approval'))
    .map((route) => route.id),
);
const activeRouteCount = gatewayRoutes.filter((route) => route.status === 'active').length;
const providerById = new Map(providers.map((provider) => [provider.id, provider]));
const modelById = new Map(models.map((model) => [model.id, model]));
const usedProviderIds = Array.from(new Set(gatewayRoutes.map((route) => route.providerId)));
const usedNodeIds = Array.from(new Set(gatewayRoutes.map((route) => route.nodeId)));

const PROVIDER_OPTIONS = [
  { value: 'all', label: 'All providers' },
  ...usedProviderIds.flatMap((id) => {
    const provider = providerById.get(id);
    return provider ? [{ value: id, label: provider.name }] : [];
  }),
];

const NODE_OPTIONS = [
  { value: 'all', label: 'All nodes' },
  ...usedNodeIds.flatMap((id) => {
    const node = nodeById.get(id);
    return node ? [{ value: id, label: `${node.name} · ${node.city}` }] : [];
  }),
];

  const { focus, openFocus, closeFocus } = useFocusParam();
  const [search, setSearch] = useState('');
  const [providerFilter, setProviderFilter] = useState('all');
  const [nodeFilter, setNodeFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [pathRouteId, setPathRouteId] = useState(gatewayRoutes[0]?.id ?? '');

  const focusedRoute = focus ? gatewayRoutes.find((route) => route.id === focus) : undefined;
  const pathRoute =
    focusedRoute ?? gatewayRoutes.find((route) => route.id === pathRouteId) ?? gatewayRoutes[0];
  const pathPolicies = orderedPolicies(pathRoute.policyIds);
  const pathHasApproval = pathPolicies.some((policy) => policy.action === 'approval');

  function openRoute(routeId: string) {
    setPathRouteId(routeId);
    openFocus(routeId);
  }

  const filtered = useMemo(
    () =>
      gatewayRoutes.filter((route) => {
        const agent = agentById.get(route.agentId);
        const node = nodeById.get(route.nodeId);
        // Resolve lookups from the live bindings inside the memo so no per-render Map identity is a dependency.
        const provider = providers.find((item) => item.id === route.providerId);
        const model = models.find((item) => item.id === route.modelId);
        const matchesSearch = matchesQuery(search, [
          route.id,
          route.name,
          route.path,
          route.method,
          route.upstream,
          route.status,
          route.authMode,
          route.tls,
          route.rateLimit,
          provider?.name,
          model?.name,
          agent?.name,
          agent?.id,
          node?.name,
          node?.city,
          node?.region,
        ]);
        return (
          matchesSearch &&
          (providerFilter === 'all' || route.providerId === providerFilter) &&
          (nodeFilter === 'all' || route.nodeId === nodeFilter) &&
          (statusFilter === 'all' || route.status === statusFilter)
        );
      }),
    [search, providerFilter, nodeFilter, statusFilter],
  );

  const hasActiveFilters = search.trim() !== '' || providerFilter !== 'all' || nodeFilter !== 'all' || statusFilter !== 'all';
  const activeProviderName = providerFilter !== 'all' ? providerById.get(providerFilter)?.name : undefined;
  const activeNodeName = nodeFilter !== 'all' ? nodeById.get(nodeFilter)?.name : undefined;

  function clearFilters() {
    setSearch('');
    setProviderFilter('all');
    setNodeFilter('all');
    setStatusFilter('all');
  }

  const summaryItems: SummaryItem[] = [
    {
      key: 'routes',
      label: 'Active routes',
      value: activeRouteCount,
      note: `${gatewayRoutes.length} registered · ${gatewayRoutes.length - activeRouteCount} paused or draft`,
      icon: <Route size={14} />,
      tone: 'accent',
    },
    {
      key: 'requests',
      label: 'Requests · 24h',
      value: formatNumber(totalRouteRequests),
      note: 'Sum of route counters (live gateway records)',
      icon: <Activity size={14} />,
      tone: 'default',
    },
    {
      key: 'p95',
      label: 'Weighted p95',
      value: `${weightedP95Ms} ms`,
      note: `Volume-weighted · simple avg ${simpleAvgP95Ms} ms`,
      icon: <Gauge size={14} />,
      tone: 'info',
    },
    {
      key: 'nodes',
      label: 'Nodes used',
      value: `${nodesUsed} / ${gatewayNodes.length}`,
      note: 'Every gateway node hosts at least one route',
      icon: <Server size={14} />,
      tone: 'success',
    },
    {
      key: 'approval',
      label: 'Approval-gated',
      value: approvalGatedRouteIds.size,
      note: 'Chains include an approval-required policy',
      icon: <ShieldCheck size={14} />,
      tone: 'violet',
    },
    {
      key: 'errors',
      label: 'Weighted error rate',
      value: `${weightedErrorRate.toFixed(2)}%`,
      note: 'Weighted by route volume · 24h',
      icon: <ShieldAlert size={14} />,
      tone: 'default',
    },
  ];

  const columns: Column<GatewayRoute>[] = [
    {
      key: 'name',
      header: 'Route',
      sortable: true,
      sortValue: (route) => route.name,
      width: '288px',
      render: (route) => {
        const agent = agentById.get(route.agentId);
        return (
          <span className="asset-route-cell">
            <span className="asset-route-cell__top">
              <MethodBadge method={route.method} />
              <span className="asset-route-cell__name">{route.name}</span>
            </span>
            <span className="asset-route-cell__path id-text">{route.path}</span>
            <span className="asset-route-agent">
              <Bot size={10} aria-hidden="true" />
              <span className="asset-route-agent__name">{agent?.name ?? 'Unmapped agent'}</span>
              <span className="id-text">{agent?.id ?? route.agentId}</span>
            </span>
          </span>
        );
      },
    },
    {
      key: 'upstream',
      header: 'Upstream / model',
      sortable: true,
      sortValue: (route) => route.upstream,
      width: '176px',
      render: (route) => {
        const model = modelById.get(route.modelId);
        return (
          <span className="asset-name-cell" title={`${route.upstream} · ${model?.name ?? route.modelId}`}>
            <span className="asset-name-cell__title asset-name-cell__title--sm">{model?.name ?? route.upstream}</span>
            <span className="asset-name-cell__sub">{route.upstream}</span>
          </span>
        );
      },
    },
    {
      key: 'node',
      header: 'Gateway node',
      sortable: true,
      sortValue: (route) => nodeById.get(route.nodeId)?.name ?? route.nodeId,
      width: '118px',
      render: (route) => {
        const node = nodeById.get(route.nodeId);
        return (
          <span className="asset-name-cell" title={node ? `${node.city} · ${node.region}` : undefined}>
            <span className="asset-node-inline">
              <span
                className={cx(
                  'status-dot',
                  node?.status === 'degraded' ? 'status-dot--amber' : 'status-dot--green',
                )}
                aria-hidden="true"
              />
              <span className="asset-name-cell__title asset-name-cell__title--sm asset-name-cell__title--mono">
                {node?.name ?? route.nodeId}
              </span>
            </span>
            <span className="asset-name-cell__sub">{node?.city ?? 'Unmapped'}</span>
          </span>
        );
      },
    },
    {
      key: 'policies',
      header: 'Policy chain',
      sortable: true,
      sortValue: (route) => route.policyIds.length,
      width: '122px',
      render: (route) => {
        const approval = approvalGatedRouteIds.has(route.id);
        return (
          <span className="asset-chain-cell">
            <span className="asset-policy-count" title={`${route.policyIds.length} policies in the evaluation chain`}>
              <ShieldCheck size={11} aria-hidden="true" />
              {route.policyIds.length}
            </span>
            {approval && (
              <Badge tone="violet" size="sm" dot>
                Approval
              </Badge>
            )}
          </span>
        );
      },
    },
    {
      key: 'requests',
      header: 'Req · 24h',
      sortable: true,
      align: 'right',
      sortValue: (route) => route.requests24h,
      width: '84px',
      render: (route) => <span className="asset-num tabular">{formatNumber(route.requests24h)}</span>,
    },
    {
      key: 'p95',
      header: 'p95',
      sortable: true,
      align: 'right',
      sortValue: (route) => route.p95Ms,
      width: '64px',
      render: (route) => <span className="asset-num tabular">{route.p95Ms} ms</span>,
    },
    {
      key: 'error',
      header: 'Error rate',
      sortable: true,
      align: 'right',
      sortValue: (route) => route.errorRate,
      width: '70px',
      render: (route) => (
        <span className={cx('asset-num tabular', route.errorRate >= 0.25 && 'asset-num--warn')}>
          {route.errorRate.toFixed(2)}%
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      sortValue: (route) => ({ active: 3, paused: 2, draft: 1 })[route.status],
      width: '82px',
      render: (route) => <RouteStatusBadge status={route.status} />,
    },
    {
      key: 'rateLimit',
      header: 'Rate limit',
      sortable: true,
      sortValue: (route) => Number.parseInt(route.rateLimit.replace(/[^0-9]/g, ''), 10) || 0,
      width: '90px',
      render: (route) => <span className="asset-rate-limit tabular">{route.rateLimit}</span>,
    },
  ];

  return (
    <div className="page asset-page">
      <PageHeader
        eyebrow="Security control · Traffic plane"
        title="Gateway & Routes"
        description="Routing table for live agent requests: which agent calls which model, through which local gateway node and policy chain. 24h request counters, p95 latency and error rate are computed from real gateway records; route definitions are seeded demo-registry configuration."
        actions={
          <>
            <Link to="/policies" className="btn btn--secondary btn--sm">
              <ShieldCheck size={13} aria-hidden="true" />
              Security policies
            </Link>
            <Link to="/gateway-nodes" className="btn btn--outline btn--sm">
              <Server size={13} aria-hidden="true" />
              Node fleet
            </Link>
          </>
        }
      />

      <div className="notice asset-notice asset-notice--prominent" role="note">
        <ShieldCheck size={16} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">Live routing table — real local gateway traffic, configured demo routes</span>
          The local gateway proxies chat requests and MCP tool calls through its route and policy chain; 24h counters, p95 latency
          and error rate are computed from real request records. Route definitions, upstream mappings, rate limits and policy chains
          are {`DEMO REGISTRY`} configuration. The upstream is the built-in local mock; no external AI service is contacted.
        </div>
      </div>

      {focus && !focusedRoute && <FocusNotFound focus={focus} onClear={closeFocus} />}

      <SummaryStrip items={summaryItems} columns={6} label="Gateway route summary" />

      <section className="panel asset-flow-panel" aria-labelledby="request-path-title">
        <header className="asset-flow-panel__head">
          <div>
            <h2 id="request-path-title" className="asset-section-title">
              <Waypoints size={15} aria-hidden="true" />
              Request path
              <DemoTag label="Configured route · live counters" />
            </h2>
            <p className="asset-section-sub">
              The path a request takes for the selected route — agent, identity, policy chain, gateway node and upstream model.
              Route configuration is demo-registry data; counters and latency are live gateway metrics.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            icon={<ArrowUpRight size={12} aria-hidden="true" />}
            onClick={() => openFocus(pathRoute.id)}
          >
            Open route detail
          </Button>
        </header>

        <div className="asset-route-picker" role="group" aria-label="Choose a route to preview its request path">
          {gatewayRoutes.map((route) => (
            <button
              key={route.id}
              type="button"
              className={cx('asset-route-chip', pathRoute.id === route.id && 'is-active')}
              aria-pressed={pathRoute.id === route.id}
              onClick={() => setPathRouteId(route.id)}
            >
              <span className="asset-route-chip__name">{route.name}</span>
              <span className="asset-route-chip__meta tabular">{formatCompact(route.requests24h)} req</span>
            </button>
          ))}
        </div>

        <div className="asset-flow-route-summary">
          <div className="asset-flow-route-summary__main">
            <MethodBadge method={pathRoute.method} />
            <span className="asset-flow-route-summary__name">{pathRoute.name}</span>
            <span className="asset-flow-route-summary__path id-text">{pathRoute.path}</span>
            <RouteStatusBadge status={pathRoute.status} />
            {pathHasApproval && (
              <Badge tone="violet" size="sm" dot>
                Approval gate
              </Badge>
            )}
          </div>
          <div className="asset-flow-route-summary__metrics">
            <span>
              <b className="tabular">{formatNumber(pathRoute.requests24h)}</b> req / 24h
            </span>
            <span>
              p95 <b className="tabular">{pathRoute.p95Ms} ms</b>
            </span>
            <span>
              errors <b className="tabular">{pathRoute.errorRate.toFixed(2)}%</b>
            </span>
            <span>
              limit <b>{pathRoute.rateLimit}</b>
            </span>
          </div>
        </div>

        <RouteFlow route={pathRoute} />

        <div className="asset-chain">
          <div className="asset-chain__head">
            <span className="asset-chain__title">
              <ShieldCheck size={13} aria-hidden="true" />
              Policy evaluation order
              <span className="asset-chain__count">{pathPolicies.length}</span>
            </span>
            <span className="asset-chain__meta">
              Lowest priority number evaluates first · unmatched requests fall through to default deny
            </span>
          </div>
          <div className="asset-chain__list">
            {pathPolicies.map((policy, index) => (
              <Link
                key={policy.id}
                to={`/policies?focus=${policy.id}`}
                className="asset-chain__item"
                aria-label={`Open policy ${policy.name}, priority ${policy.priority}`}
              >
                <span className="asset-chain__index" aria-hidden="true">
                  {String(index + 1).padStart(2, '0')}
                </span>
                <span className="asset-chain__name">{policy.name}</span>
                <PolicyActionBadge action={policy.action} size="sm" />
              </Link>
            ))}
          </div>
        </div>
      </section>

      <section className="panel asset-panel" aria-labelledby="route-table-title">
        <header className="asset-panel__head">
          <div>
            <h2 id="route-table-title" className="asset-panel__title">
              Routing table
              <Badge tone="neutral" size="sm">
                {gatewayRoutes.length} routes
              </Badge>
            </h2>
            <p className="asset-panel__sub">
              Agent → upstream mappings with gateway node, policy chain, rate limit and 24h performance. Select a row to
              open the full route record and ordered policy links.
            </p>
          </div>
          <div className="asset-panel__meta">
            {activeProviderName && (
              <span className="asset-filter-chip">
                Provider <b>{activeProviderName}</b>
                <button type="button" aria-label="Clear provider filter" onClick={() => setProviderFilter('all')}>
                  <X size={10} aria-hidden="true" />
                </button>
              </span>
            )}
            {activeNodeName && (
              <span className="asset-filter-chip">
                Node <b>{activeNodeName}</b>
                <button type="button" aria-label="Clear node filter" onClick={() => setNodeFilter('all')}>
                  <X size={10} aria-hidden="true" />
                </button>
              </span>
            )}
            <span className="asset-result-count">
              Showing <b>{filtered.length}</b> of {gatewayRoutes.length}
            </span>
          </div>
        </header>

        <div className="asset-toolbar" role="search" aria-label="Filter routes">
          <SearchInput
            value={search}
            onChange={setSearch}
            ariaLabel="Search routes by name, path, upstream, provider, agent or node"
            placeholder="Search routes, paths, upstreams, agents, nodes…"
            className="asset-toolbar__search"
          />
          <div className="asset-toolbar__filters">
            <FilterSelect
              value={providerFilter}
              onChange={setProviderFilter}
              options={PROVIDER_OPTIONS}
              ariaLabel="Filter by provider"
              prefix="Provider"
            />
            <FilterSelect
              value={nodeFilter}
              onChange={setNodeFilter}
              options={NODE_OPTIONS}
              ariaLabel="Filter by gateway node"
              prefix="Node"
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
          className="asset-routes-table"
          ariaLabel="Gateway routing table"
          caption="Gateway routes with agent, upstream model and provider, gateway node, policy chain, 24h requests, p95 latency, error rate, status and rate limit"
          columns={columns}
          rows={filtered}
          rowKey={(route) => route.id}
          onRowClick={(route) => openRoute(route.id)}
          rowAriaLabel={(route) => {
            const agent = agentById.get(route.agentId);
            return `Open route ${route.name}, ${route.method} ${route.path}, agent ${agent?.name ?? route.agentId}, ${formatNumber(route.requests24h)} requests in 24 hours`;
          }}
          initialSort={{ key: 'requests', direction: 'desc' }}
          highlightedRowKey={focusedRoute?.id ?? null}
          emptyTitle="No routes match these filters"
            emptyDescription="Try a different provider, gateway node or status, or clear the current search. Route records are configured demo-registry data."
          emptyAction={
            <Button variant="outline" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearFilters}>
              Clear filters
            </Button>
          }
        />
      </section>

      <Drawer
        open={Boolean(focusedRoute)}
        onClose={closeFocus}
        size="xl"
        eyebrow="Gateway route · DEMO REGISTRY"
        title={
          focusedRoute ? (
            <>
              {focusedRoute.name}
              <RouteStatusBadge status={focusedRoute.status} size="md" />
              {approvalGatedRouteIds.has(focusedRoute.id) && (
                <Badge tone="violet" size="md" dot>
                  Approval gate
                </Badge>
              )}
            </>
          ) : (
            'Route details'
          )
        }
        subtitle={
          focusedRoute
            ? `${focusedRoute.method} ${focusedRoute.path} · ${focusedRoute.upstream}`
            : undefined
        }
        footer={
          focusedRoute ? (
            <>
              <Button variant="ghost" size="sm" onClick={closeFocus}>
                Close
              </Button>
              <Link to={`/gateway-nodes?focus=${focusedRoute.nodeId}`} className="btn btn--secondary btn--sm">
                <Server size={13} aria-hidden="true" />
                Open node
              </Link>
              <Link to={`/models?focus=${focusedRoute.modelId}`} className="btn btn--outline btn--sm">
                <ArrowUpRight size={12} aria-hidden="true" />
                Open model
              </Link>
            </>
          ) : undefined
        }
      >
        {focusedRoute && (
          <>
            <DetailSection
              title="Request flow"
              icon={<Waypoints size={14} />}
              subtitle="Agent → identity → policy chain → gateway node → upstream provider. Configured topology; requests and latency are live gateway metrics."
            >
              <RouteFlow route={focusedRoute} compact />
            </DetailSection>

            <DetailSection
              title="Route record"
              icon={<Route size={14} />}
              subtitle="Mapping, security posture and 24h performance. Registry fields are configured demo data; requests, p95 and error rate are live gateway metrics."
            >
              <div className="meta-grid">
                <div className="meta-item">
                  <div className="meta-label">Route ID</div>
                  <div className="meta-value asset-id-line">
                    <span className="id-text id-text--accent">{focusedRoute.id}</span>
                    <CopyButton value={focusedRoute.id} label="route ID" />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Method / path</div>
                  <div className="meta-value asset-id-line">
                    <MethodBadge method={focusedRoute.method} />
                    <span className="id-text">{focusedRoute.path}</span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Agent</div>
                  <div className="meta-value">
                    <Link to={`/agents/${focusedRoute.agentId}`} className="link">
                      {agentById.get(focusedRoute.agentId)?.name ?? focusedRoute.agentId}
                      <ArrowUpRight size={11} aria-hidden="true" />
                    </Link>
                    <span className="asset-meta-faint"> · {focusedRoute.agentId}</span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Upstream / provider</div>
                  <div className="meta-value">
                    <Link to={`/models?focus=${focusedRoute.modelId}`} className="link">
                      {modelById.get(focusedRoute.modelId)?.name ?? focusedRoute.modelId}
                      <ArrowUpRight size={11} aria-hidden="true" />
                    </Link>
                    <span className="asset-meta-faint">
                      {' '}
                      · {providerById.get(focusedRoute.providerId)?.name ?? focusedRoute.providerId} ·{' '}
                      {focusedRoute.upstream}
                    </span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Gateway node</div>
                  <div className="meta-value">
                    <Link to={`/gateway-nodes?focus=${focusedRoute.nodeId}`} className="link">
                      {nodeById.get(focusedRoute.nodeId)?.name ?? focusedRoute.nodeId}
                      <ArrowUpRight size={11} aria-hidden="true" />
                    </Link>
                    <span className="asset-meta-faint">
                      {' '}
                      · {nodeById.get(focusedRoute.nodeId)?.city ?? 'Unmapped'} ·{' '}
                      {nodeById.get(focusedRoute.nodeId)?.zone ?? '—'}
                    </span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Policy chain</div>
                  <div className="meta-value">
                    {focusedRoute.policyIds.length} policies · {approvalGatedRouteIds.has(focusedRoute.id) ? 'approval gate' : 'no approval gate'}
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Auth mode / TLS</div>
                  <div className="meta-value">
                    {focusedRoute.authMode} · {focusedRoute.tls}
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Rate limit</div>
                  <div className="meta-value tabular">{focusedRoute.rateLimit}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Requests · 24h</div>
                  <div className="meta-value tabular">{formatNumber(focusedRoute.requests24h)}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">p95 latency / error rate</div>
                  <div className="meta-value tabular">
                    {focusedRoute.p95Ms} ms · {focusedRoute.errorRate.toFixed(2)}%
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Last updated</div>
                  <div className="meta-value">
                    {formatDateTime(focusedRoute.lastUpdated)}
                    <span className="asset-meta-faint"> · {formatRelative(focusedRoute.lastUpdated)}</span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Status</div>
                  <div className="meta-value">
                    <RouteStatusBadge status={focusedRoute.status} />
                  </div>
                </div>
              </div>
            </DetailSection>

            <DetailSection
              title="Policy chain"
              icon={<ShieldCheck size={14} />}
              subtitle={`${focusedRoute.policyIds.length} policies in evaluation order (lowest priority first). Select a policy to open its inspector.`}
            >
              <PolicyLinkList ids={focusedRoute.policyIds} ordered />
              <div className="asset-inline-note asset-inline-note--muted">
                <ShieldCheck size={13} aria-hidden="true" />
                <span>
                  Requests are evaluated top-down through this chain; unmatched requests fall through to the platform
                  default-deny guardrail. The live policy engine enforces this chain before upstream or tool execution.
                </span>
              </div>
            </DetailSection>
          </>
        )}
      </Drawer>
    </div>
  );
}
