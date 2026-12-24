import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowUpRight,
  Check,
  CircleCheck,
  Cpu,
  Gauge,
  Info,
  Network,
  Radio,
  RotateCcw,
  Route,
  Server,
  ShieldCheck,
  TriangleAlert,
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
  SearchInput,
  type Column,
} from '../components/ui';
import {
  DetailSection,
  FocusNotFound,
  LoadBar,
  MethodBadge,
  NodeStatusBadge,
  RouteStatusBadge,
  SummaryStrip,
  type SummaryItem,
} from '../features/assets/AssetKit';
import { byIso, matchesQuery } from '../features/assets/assetUtils';
import { useFocusParam } from '../features/assets/useFocusParam';
import { gatewayNodes, gatewayRoutes } from '../data';
import type { GatewayNode } from '../types';
import { useData } from '../state/DataContext';
import {
  cx,
  formatNumber,
  formatPercent,
  formatRelative,
  formatTimeSeconds,
} from '../lib/format';
import '../styles/assets.css';

const REGION_ORDER = ['AP Southeast', 'AP Northeast', 'EU Central', 'EU West', 'US East'];

export default function GatewayNodes() {
  useData();
  const { focus, openFocus, closeFocus } = useFocusParam();
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [regionFilter, setRegionFilter] = useState('all');

  // Derived per render from the live gatewayNodes / gatewayRoutes bindings.
const orderedNodes = [...gatewayNodes].sort((a, b) => {
  const aIndex = REGION_ORDER.indexOf(a.region);
  const bIndex = REGION_ORDER.indexOf(b.region);
  return (aIndex === -1 ? 99 : aIndex) - (bIndex === -1 ? 99 : bIndex);
});
const regionGroups = Array.from(new Set(orderedNodes.map((node) => node.region))).map((region) => {
  const nodes = orderedNodes.filter((node) => node.region === region);
  return {
    region,
    nodes,
    requestsPerMin: nodes.reduce((sum, node) => sum + node.requestsPerMin, 0),
  };
});
const healthyCount = gatewayNodes.filter((node) => node.status === 'healthy').length;
const degradedCount = gatewayNodes.filter((node) => node.status === 'degraded').length;
const offlineCount = gatewayNodes.filter((node) => node.status === 'offline').length;
const totalRequestsPerMin = gatewayNodes.reduce((sum, node) => sum + node.requestsPerMin, 0);
const avgUptime = gatewayNodes.reduce((sum, node) => sum + node.uptimePct, 0) / gatewayNodes.length;
const avgCpu = gatewayNodes.reduce((sum, node) => sum + node.cpuPct, 0) / gatewayNodes.length;
const avgMemory = gatewayNodes.reduce((sum, node) => sum + node.memoryPct, 0) / gatewayNodes.length;
const minCpu = Math.min(...gatewayNodes.map((node) => node.cpuPct));
const maxCpu = Math.max(...gatewayNodes.map((node) => node.cpuPct));
const latestHeartbeat = orderedNodes.reduce(
  (latest, node) => (byIso(node.lastHeartbeat) > byIso(latest) ? node.lastHeartbeat : latest),
  orderedNodes[0].lastHeartbeat,
);
const versionCounts = gatewayNodes.reduce((counts, node) => {
  counts.set(node.version, (counts.get(node.version) ?? 0) + 1);
  return counts;
}, new Map<string, number>());
const fleetVersion =
  Array.from(versionCounts.entries()).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0]?.[0] ?? '';
const regions = Array.from(new Set(orderedNodes.map((node) => node.region)));
const fleetRegionCount = regions.length;
const fleetZoneCount = new Set(gatewayNodes.map((node) => node.zone)).size;

const STATUS_OPTIONS = [
  { value: 'all', label: 'All statuses' },
  { value: 'healthy', label: 'Healthy' },
  { value: 'degraded', label: 'Degraded' },
  { value: 'offline', label: 'Offline' },
];

const REGION_OPTIONS = [
  { value: 'all', label: 'All regions' },
  ...regions.map((region) => ({ value: region, label: region })),
];

  const focusedNode = focus ? gatewayNodes.find((node) => node.id === focus) : undefined;
  const focusedNodeRoutes = focusedNode
    ? gatewayRoutes.filter((route) => focusedNode.routeIds.includes(route.id))
    : [];
  const firstFocusedRoute = focusedNodeRoutes[0];

  const filtered = useMemo(
    () =>
      gatewayNodes.filter((node) => {
        const matchesSearch = matchesQuery(search, [
          node.id,
          node.name,
          node.city,
          node.region,
          node.provider,
          node.version,
          node.zone,
          node.ip,
          node.status,
          node.healthNote,
        ]);
        return (
          matchesSearch &&
          (statusFilter === 'all' || node.status === statusFilter) &&
          (regionFilter === 'all' || node.region === regionFilter)
        );
      }),
    [search, statusFilter, regionFilter],
  );

  const hasActiveFilters = search.trim() !== '' || statusFilter !== 'all' || regionFilter !== 'all';
  const activeStatusName = statusFilter !== 'all' ? statusFilter : undefined;
  const activeRegionName = regionFilter !== 'all' ? regionFilter : undefined;

  function clearFilters() {
    setSearch('');
    setStatusFilter('all');
    setRegionFilter('all');
  }

  const summaryItems: SummaryItem[] = [
    {
      key: 'nodes',
      label: 'Gateway nodes',
      value: gatewayNodes.length,
      note: `${fleetRegionCount} regions · ${fleetZoneCount} zones`,
      icon: <Server size={14} />,
      tone: 'accent',
    },
    {
      key: 'healthy',
      label: 'Healthy',
      value: healthyCount,
      note: 'Heartbeat received within the last minute',
      icon: <CircleCheck size={14} />,
      tone: 'success',
    },
    {
      key: 'degraded',
      label: 'Degraded',
      value: degradedCount,
      note: degradedCount > 0 ? `${degradedCount} node${degradedCount === 1 ? '' : 's'} degraded · review` : 'No degraded nodes',
      icon: <TriangleAlert size={14} />,
      tone: 'warning',
    },
    {
      key: 'uptime',
      label: 'Fleet uptime',
      value: formatPercent(avgUptime, 2),
      note: `Simple average across ${gatewayNodes.length} nodes · 30d`,
      icon: <Activity size={14} />,
      tone: 'info',
    },
    {
      key: 'rpm',
      label: 'Requests / min',
      value: formatNumber(totalRequestsPerMin),
      note: `Across ${gatewayRoutes.length} gateway routes`,
      icon: <Gauge size={14} />,
      tone: 'default',
    },
    {
      key: 'cpu',
      label: 'Avg CPU',
      value: formatPercent(avgCpu, 1),
      note: `Memory avg ${formatPercent(avgMemory, 0)} · range ${minCpu}–${maxCpu}%`,
      icon: <Cpu size={14} />,
      tone: 'default',
    },
  ];

  const columns: Column<GatewayNode>[] = [
    {
      key: 'name',
      header: 'Node',
      sortable: true,
      sortValue: (node) => node.name,
      width: '152px',
      render: (node) => (
        <span className="asset-name-cell">
          <span className="asset-node-inline">
            <span
              className={cx(
                'status-dot',
                node.status === 'degraded'
                  ? 'status-dot--amber'
                  : node.status === 'offline'
                    ? 'status-dot--red'
                    : 'status-dot--green',
              )}
              aria-hidden="true"
            />
            <span className="asset-name-cell__title asset-name-cell__title--mono">{node.name}</span>
          </span>
          <span className="asset-name-cell__sub">
            {node.city} · {node.region}
          </span>
        </span>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      sortValue: (node) => ({ healthy: 3, degraded: 2, offline: 1 })[node.status],
      width: '94px',
      render: (node) => (
        <span className="asset-status-stack">
          <NodeStatusBadge status={node.status} />
          {node.status === 'degraded' && <span className="asset-status-stack__hint">Within SLO</span>}
        </span>
      ),
    },
    {
      key: 'zone',
      header: 'Zone / provider',
      sortable: true,
      sortValue: (node) => node.zone,
      width: '104px',
      render: (node) => (
        <span className="asset-name-cell">
          <span className="asset-name-cell__title asset-name-cell__title--mono asset-name-cell__title--sm">
            {node.zone}
          </span>
          <span className="asset-name-cell__sub">{node.provider} · configured node</span>
        </span>
      ),
    },
    {
      key: 'version',
      header: 'Version',
      sortable: true,
      sortValue: (node) => node.version,
      width: '112px',
      render: (node) => (
        <span className="asset-version-cell">
          <span className="id-text">{node.version}</span>
          {node.version !== fleetVersion && (
            <Badge tone="warning" size="sm" title={`Fleet baseline is ${fleetVersion}`}>
              behind
            </Badge>
          )}
        </span>
      ),
    },
    {
      key: 'uptime',
      header: 'Uptime',
      sortable: true,
      align: 'right',
      sortValue: (node) => node.uptimePct,
      width: '80px',
      render: (node) => (
        <span className={cx('asset-num tabular', node.uptimePct < 99.9 && 'asset-num--warn')}>
          {node.uptimePct.toFixed(2)}%
        </span>
      ),
    },
    {
      key: 'cpu',
      header: 'CPU',
      sortable: true,
      sortValue: (node) => node.cpuPct,
      width: '118px',
      render: (node) => <LoadBar label="CPU" value={node.cpuPct} compact />,
    },
    {
      key: 'memory',
      header: 'Memory',
      sortable: true,
      sortValue: (node) => node.memoryPct,
      width: '122px',
      render: (node) => <LoadBar label="MEM" value={node.memoryPct} compact />,
    },
    {
      key: 'requests',
      header: 'Req / min',
      sortable: true,
      align: 'right',
      sortValue: (node) => node.requestsPerMin,
      width: '82px',
      render: (node) => <span className="asset-num tabular">{formatNumber(node.requestsPerMin)}</span>,
    },
    {
      key: 'p95',
      header: 'p95',
      sortable: true,
      align: 'right',
      sortValue: (node) => node.p95Ms,
      width: '64px',
      render: (node) => (
        <span className={cx('asset-num tabular', node.p95Ms >= 150 && 'asset-num--warn')}>{node.p95Ms} ms</span>
      ),
    },
    {
      key: 'heartbeat',
      header: 'Heartbeat',
      sortable: true,
      sortValue: (node) => byIso(node.lastHeartbeat),
      width: '90px',
      render: (node) => (
        <span className="asset-time-cell">
          <span className="asset-time-cell__time tabular">{formatTimeSeconds(node.lastHeartbeat)}</span>
          <span className="asset-time-cell__sub">{formatRelative(node.lastHeartbeat)}</span>
        </span>
      ),
    },
    {
      key: 'routes',
      header: 'Routes',
      sortable: true,
      sortValue: (node) => node.routeIds.length,
      width: '72px',
      render: (node) => (
        <span className="asset-policy-count" title={`${node.routeIds.length} hosted routes`}>
          <Route size={11} aria-hidden="true" />
          {node.routeIds.length}
        </span>
      ),
    },
  ];

  return (
    <div className="page asset-page">
      <PageHeader
        eyebrow="Administration · Fleet health"
        title="Gateway Nodes"
        description="Health, capacity and heartbeat status for this single-node local gateway. Requests per minute and p95 are computed from real local traffic; uptime, CPU and memory are placeholder capacity values on the local node record, not host-level telemetry."
        actions={
          <>
            <Link to="/gateway-routes" className="btn btn--secondary btn--sm">
              <Route size={13} aria-hidden="true" />
              Gateway routes
            </Link>
            <Link to="/gateway-routes?focus=rte-customer-triage" className="btn btn--outline btn--sm">
              <Server size={13} aria-hidden="true" />
              Hosted route
            </Link>
          </>
        }
      />

      <div className="notice notice--info asset-notice">
        <Info size={15} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">Single-node local gateway — DEMO REGISTRY node metadata, LIVE traffic counters</span>
          This RC runs one local node on <span className="mono">127.0.0.1</span>. Requests per minute and p95 latency are computed from
          real local gateway requests; heartbeat and route membership come from the gateway node record. Uptime, CPU and memory are
          seeded configuration placeholders, not host-level telemetry. No remote node is monitored or contacted.
        </div>
      </div>

      {focus && !focusedNode && <FocusNotFound focus={focus} onClear={closeFocus} />}

      <SummaryStrip items={summaryItems} columns={6} label="Gateway node summary" />

      <section className="panel asset-fleet-panel" aria-labelledby="fleet-topology-title">
        <header className="asset-panel__head">
          <div>
            <h2 id="fleet-topology-title" className="asset-panel__title">
              <Network size={15} aria-hidden="true" />
              Fleet topology
              <Badge tone="neutral" size="sm">
                {gatewayNodes.length} nodes
              </Badge>
            </h2>
            <p className="asset-panel__sub">
              Region-grouped node health and load across the configured gateway fabric. Select a node in the topology
              to inspect capacity, transport profile and hosted routes.
            </p>
          </div>
          <div className="asset-fleet-legend" aria-label="Fleet legend">
            <span>
              <i className="asset-legend-dot asset-legend-dot--green" aria-hidden="true" />
              Healthy <b>{healthyCount}</b>
            </span>
            <span>
              <i className="asset-legend-dot asset-legend-dot--amber" aria-hidden="true" />
              Degraded <b>{degradedCount}</b>
            </span>
            {offlineCount > 0 && (
              <span>
                <i className="asset-legend-dot asset-legend-dot--red" aria-hidden="true" />
                Offline <b>{offlineCount}</b>
              </span>
            )}
            <DemoTag label="Configured node · live traffic counters" />
          </div>
        </header>

        <div className="asset-fleet">
          <div className="asset-fleet__spine" aria-hidden="true">
            <span className="asset-fleet__hub">
              <Network size={13} />
              ASG route plane
            </span>
            <span className="asset-fleet__rail">
              {orderedNodes.map((node) => (
                <i
                  key={node.id}
                  className={cx(
                    node.status === 'degraded'
                      ? 'is-warn'
                      : node.status === 'offline'
                        ? 'is-down'
                        : 'is-ok',
                  )}
                />
              ))}
            </span>
            <span className="asset-fleet__snapshot">
              Snapshot {formatTimeSeconds(latestHeartbeat)} · {formatNumber(totalRequestsPerMin)} req/min
            </span>
          </div>

          <div className="asset-fleet__grid">
            {regionGroups.map((group) => {
              const wide = group.nodes.length > 1;
              return (
                <div
                  key={group.region}
                  className={cx('asset-fleet__group', wide && 'asset-fleet__group--wide')}
                >
                  <div className="asset-fleet__group-head">
                    <span className="asset-fleet__group-name">{group.region}</span>
                    <span className="asset-fleet__group-meta">
                      {group.nodes.length} {group.nodes.length === 1 ? 'node' : 'nodes'} ·{' '}
                      <span className="tabular">{formatNumber(group.requestsPerMin)}</span> req/min
                    </span>
                  </div>
                  <div className="asset-fleet__nodes">
                    {group.nodes.map((node) => {
                      const isDegraded = node.status === 'degraded';
                      const isOffline = node.status === 'offline';
                      return (
                        <button
                          key={node.id}
                          type="button"
                          className={cx(
                            'asset-fleet-node',
                            isDegraded && 'is-degraded',
                            isOffline && 'is-offline',
                            focusedNode?.id === node.id && 'is-selected',
                          )}
                          aria-label={`Open node ${node.name}, ${node.city} — ${node.status}. CPU ${node.cpuPct}%, memory ${node.memoryPct}%, ${node.requestsPerMin} requests per minute, p95 ${node.p95Ms} milliseconds.`}
                          onClick={() => openFocus(node.id)}
                        >
                          <span className="asset-fleet-node__top">
                            <span
                              className={cx(
                                'status-dot',
                                isDegraded
                                  ? 'status-dot--amber'
                                  : isOffline
                                    ? 'status-dot--red'
                                    : 'status-dot--green',
                              )}
                              aria-hidden="true"
                            />
                            <span className="asset-fleet-node__name">{node.name}</span>
                            <span className="asset-fleet-node__city">{node.city}</span>
                            <span className={cx('asset-fleet-node__state', isDegraded && 'is-degraded')}>
                              {node.status === 'healthy' ? 'Healthy' : node.status === 'degraded' ? 'Degraded' : 'Offline'}
                            </span>
                          </span>
                          <span className="asset-fleet-node__loads">
                            <LoadBar label="CPU" value={node.cpuPct} compact />
                            <LoadBar label="MEM" value={node.memoryPct} compact />
                          </span>
                          <span className="asset-fleet-node__foot">
                            <span>
                              <b className="tabular">{formatNumber(node.requestsPerMin)}</b> req/min
                            </span>
                            <span>
                              p95 <b className="tabular">{node.p95Ms} ms</b>
                            </span>
                            {isDegraded && (
                              <span className="asset-fleet-node__slo">
                                <Check size={10} aria-hidden="true" /> Within SLO
                              </span>
                            )}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      <section className="panel asset-panel" aria-labelledby="node-registry-title">
        <header className="asset-panel__head">
          <div>
            <h2 id="node-registry-title" className="asset-panel__title">
              Node inventory
              <Badge tone="neutral" size="sm">
                {gatewayNodes.length} nodes
              </Badge>
            </h2>
            <p className="asset-panel__sub">
              Version, uptime, CPU and memory load, traffic, p95 and heartbeat per node. Select a row to inspect
              capacity, transport profile, node address and hosted routes.
            </p>
          </div>
          <div className="asset-panel__meta">
            {activeStatusName && (
              <span className="asset-filter-chip">
                Status <b>{activeStatusName}</b>
                <button type="button" aria-label="Clear status filter" onClick={() => setStatusFilter('all')}>
                  <X size={10} aria-hidden="true" />
                </button>
              </span>
            )}
            {activeRegionName && (
              <span className="asset-filter-chip">
                Region <b>{activeRegionName}</b>
                <button type="button" aria-label="Clear region filter" onClick={() => setRegionFilter('all')}>
                  <X size={10} aria-hidden="true" />
                </button>
              </span>
            )}
            <span className="asset-result-count">
              Showing <b>{filtered.length}</b> of {gatewayNodes.length}
            </span>
          </div>
        </header>

        <div className="asset-toolbar" role="search" aria-label="Filter gateway nodes">
          <SearchInput
            value={search}
            onChange={setSearch}
            ariaLabel="Search gateway nodes by name, city, region, zone, IP or version"
            placeholder="Search nodes, cities, regions, zones, IPs…"
            className="asset-toolbar__search"
          />
          <div className="asset-toolbar__filters">
            <FilterSelect
              value={statusFilter}
              onChange={setStatusFilter}
              options={STATUS_OPTIONS}
              ariaLabel="Filter by status"
              prefix="Status"
            />
            <FilterSelect
              value={regionFilter}
              onChange={setRegionFilter}
              options={REGION_OPTIONS}
              ariaLabel="Filter by region"
              prefix="Region"
            />
          </div>
          {hasActiveFilters && (
            <Button variant="ghost" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearFilters}>
              Clear filters
            </Button>
          )}
        </div>

        <DataTable
          ariaLabel="Gateway node inventory"
          caption="Gateway nodes with status, zone, version, uptime, CPU and memory load, requests per minute, p95 latency, heartbeat and hosted route count"
          columns={columns}
          rows={filtered}
          rowKey={(node) => node.id}
          onRowClick={(node) => openFocus(node.id)}
          rowAriaLabel={(node) =>
            `Open gateway node ${node.name}, ${node.city}, ${node.status}, CPU ${node.cpuPct}%, uptime ${node.uptimePct}%, ${node.routeIds.length} hosted routes`
          }
          initialSort={{ key: 'requests', direction: 'desc' }}
          highlightedRowKey={focusedNode?.id ?? null}
          emptyTitle="No gateway nodes match these filters"
            emptyDescription="Try a different status or region, or clear the current search. Node records are configured demo-registry data."
          emptyAction={
            <Button variant="outline" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearFilters}>
              Clear filters
            </Button>
          }
        />
      </section>

      <Drawer
        open={Boolean(focusedNode)}
        onClose={closeFocus}
        size="lg"
        eyebrow={focusedNode ? `Gateway node · ${focusedNode.region} · DEMO REGISTRY` : 'Gateway node · DEMO REGISTRY'}
        title={
          focusedNode ? (
            <>
              {focusedNode.name}
              <NodeStatusBadge status={focusedNode.status} size="md" />
            </>
          ) : (
            'Gateway node details'
          )
        }
        subtitle={
          focusedNode
            ? `${focusedNode.city} · ${focusedNode.zone} · ${focusedNode.provider} · fleet baseline ${fleetVersion}`
            : undefined
        }
        meta={
          focusedNode ? (
            <span className="asset-heartbeat-meta">
              <Radio size={11} aria-hidden="true" />
              <span className="tabular">{formatTimeSeconds(focusedNode.lastHeartbeat)}</span>
              <span className="asset-meta-faint"> · {formatRelative(focusedNode.lastHeartbeat)}</span>
            </span>
          ) : undefined
        }
        footer={
          focusedNode ? (
            <>
              <Button variant="ghost" size="sm" onClick={closeFocus}>
                Close
              </Button>
              <Link to="/gateway-routes" className="btn btn--secondary btn--sm">
                <Route size={13} aria-hidden="true" />
                Route table
              </Link>
              {firstFocusedRoute && (
                <Link to={`/gateway-routes?focus=${firstFocusedRoute.id}`} className="btn btn--outline btn--sm">
                  <ArrowUpRight size={12} aria-hidden="true" />
                  Open hosted route
                </Link>
              )}
            </>
          ) : undefined
        }
      >
        {focusedNode && (
          <>
            {focusedNode.status === 'degraded' && (
              <div className="notice notice--warning asset-health-callout" role="status">
                <TriangleAlert size={16} className="notice__icon" aria-hidden="true" />
                <div>
                  <span className="notice__title">Degraded — traffic remains within SLO</span>
                  {focusedNode.healthNote ??
                    'The node is reporting elevated latency. Traffic remains within SLO and no failover is required.'}
                  <span className="asset-health-callout__hint">
                    Monitoring continues at the current cadence. No failover is required while traffic remains within
                    SLO.
                  </span>
                </div>
              </div>
            )}

            <div className="asset-detail-hero">
              <span className="asset-detail-hero__icon" aria-hidden="true">
                <Server size={18} />
              </span>
              <div className="asset-detail-hero__copy">
                <span className="asset-detail-hero__eyebrow">Gateway fabric node</span>
                <span className="asset-detail-hero__title">
                  {focusedNode.name} · {focusedNode.city}
                </span>
                <span className="asset-detail-hero__sub">
                  {focusedNode.region} · {focusedNode.zone} · {focusedNode.version}
                  {focusedNode.version !== fleetVersion ? ` (fleet baseline ${fleetVersion})` : ''}
                </span>
              </div>
              <div className="asset-detail-hero__badges">
                <NodeStatusBadge status={focusedNode.status} size="md" />
                {focusedNode.status === 'degraded' && (
                  <Badge tone="success" size="md" dot>
                    Within SLO
                  </Badge>
                )}
              </div>
            </div>

            <DetailSection
              title="Node profile"
              icon={<Server size={14} />}
              subtitle="Identity, region, version and availability for this gateway node."
            >
              <div className="meta-grid">
                <div className="meta-item">
                  <div className="meta-label">Node ID</div>
                  <div className="meta-value asset-id-line">
                    <span className="id-text id-text--accent">{focusedNode.id}</span>
                    <CopyButton value={focusedNode.id} label="node ID" />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">City / region</div>
                  <div className="meta-value">
                    {focusedNode.city} · {focusedNode.region}
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Zone / provider</div>
                  <div className="meta-value">
                    {focusedNode.zone} · {focusedNode.provider}
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Version</div>
                  <div className="meta-value">
                    <span className="id-text">{focusedNode.version}</span>
                    {focusedNode.version !== fleetVersion && (
                      <span className="asset-meta-faint"> · one patch behind fleet baseline {fleetVersion}</span>
                    )}
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Uptime · 30d</div>
                  <div className="meta-value">
                    <span className="tabular">{focusedNode.uptimePct.toFixed(2)}%</span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Last heartbeat</div>
                  <div className="meta-value">
                    <span className="tabular">{formatTimeSeconds(focusedNode.lastHeartbeat)}</span>
                    <span className="asset-meta-faint"> · {formatRelative(focusedNode.lastHeartbeat)}</span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Requests / min</div>
                  <div className="meta-value tabular">{formatNumber(focusedNode.requestsPerMin)}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">p95 latency</div>
                  <div className={cx('meta-value tabular', focusedNode.p95Ms >= 150 && 'text-warning')}>
                    {focusedNode.p95Ms} ms
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Hosted routes</div>
                  <div className="meta-value">
                    {focusedNode.routeIds.length} {focusedNode.routeIds.length === 1 ? 'route' : 'routes'}
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Status</div>
                  <div className="meta-value">
                    <NodeStatusBadge status={focusedNode.status} />
                  </div>
                </div>
              </div>
            </DetailSection>

            <DetailSection
              title="Capacity"
              icon={<Cpu size={14} />}
              subtitle="CPU and memory utilization with remaining headroom. Seeded node values — not host-level telemetry; live request rate and p95 are shown under performance."
            >
              <div className="asset-capacity-card">
                <div className="asset-capacity-card__bars">
                  <div className="asset-capacity-bar">
                    <div className="asset-capacity-bar__head">
                      <span className="asset-capacity-bar__label">CPU utilization</span>
                    </div>
                    <LoadBar value={focusedNode.cpuPct} ariaLabel="CPU utilization" />
                    <span className="asset-capacity-bar__hint">
                      {100 - focusedNode.cpuPct}% headroom · fleet avg {formatPercent(avgCpu, 1)}
                    </span>
                  </div>
                  <div className="asset-capacity-bar">
                    <div className="asset-capacity-bar__head">
                      <span className="asset-capacity-bar__label">Memory utilization</span>
                    </div>
                    <LoadBar value={focusedNode.memoryPct} ariaLabel="Memory utilization" />
                    <span className="asset-capacity-bar__hint">
                      {100 - focusedNode.memoryPct}% headroom · fleet avg {formatPercent(avgMemory, 0)}
                    </span>
                  </div>
                </div>
                <div className="asset-capacity-card__note">
                  <Activity size={13} aria-hidden="true" />
                  <span>
                    CPU and memory are configuration values recorded for this demo node. Live request rate and p95 latency are
                    computed from real gateway traffic; review the performance section for the current load.
                  </span>
                </div>
              </div>
            </DetailSection>

            <DetailSection
              title="Network &amp; TLS"
              icon={<ShieldCheck size={14} />}
              subtitle="Transport profile and node address registered for this local gateway node."
            >
              <div className="asset-network-card">
                <div className="asset-network-card__row">
                  <span className="asset-network-card__label">TLS profile</span>
                  <span className="asset-network-card__value">
                    <ShieldCheck size={12} aria-hidden="true" />
                    {focusedNode.tls}
                  </span>
                </div>
                <div className="asset-network-card__row">
                  <span className="asset-network-card__label">Node address</span>
                  <span className="asset-network-card__value">
                    <span className="id-text id-text--accent">{focusedNode.ip}</span>
                    <CopyButton value={focusedNode.ip} label="node IP address" />
                    <Badge tone="warning" size="sm">
                      registered value
                    </Badge>
                  </span>
                </div>
                <div className="asset-network-card__row">
                  <span className="asset-network-card__label">TLS termination</span>
                  <span className="asset-network-card__value">Loopback HTTP only — no external ingress in this RC</span>
                </div>
              </div>
              <div className="asset-inline-note asset-inline-note--muted">
                <Info size={13} aria-hidden="true" />
                <span>
                  The gateway is bound to loopback (<span className="mono">127.0.0.1</span>) with no external ingress. Node address
                  and TLS profile are registry values; no external host is contacted by this RC.
                </span>
              </div>
            </DetailSection>

            <DetailSection
              title="Hosted routes"
              icon={<Route size={14} />}
              subtitle={`${focusedNodeRoutes.length} ${focusedNodeRoutes.length === 1 ? 'route is' : 'routes are'} mapped to this node. Select a route to open its full record.`}
              action={
                <Link to="/gateway-routes" className="link">
                  Route table <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
              }
            >
              {focusedNodeRoutes.length > 0 ? (
                <div className="asset-linked-list">
                  {focusedNodeRoutes.map((route) => (
                    <Link
                      key={route.id}
                      to={`/gateway-routes?focus=${route.id}`}
                      className="asset-linked-row asset-linked-row--route"
                      aria-label={`Open route ${route.name}`}
                    >
                      <MethodBadge method={route.method} />
                      <span className="asset-linked-row__main">
                        <span className="asset-linked-row__title">{route.name}</span>
                        <span className="asset-linked-row__sub">
                          <span className="id-text">{route.path}</span> · {formatNumber(route.requests24h)} req / 24h ·
                          p95 {route.p95Ms} ms
                        </span>
                      </span>
                      <RouteStatusBadge status={route.status} />
                      <ArrowUpRight size={13} className="asset-linked-row__arrow" aria-hidden="true" />
                    </Link>
                  ))}
                </div>
              ) : (
                <div className="asset-inline-empty">
                  <Route size={14} aria-hidden="true" />
                  <span>No routes are currently mapped to this node.</span>
                </div>
              )}
            </DetailSection>
          </>
        )}
      </Drawer>
    </div>
  );
}
