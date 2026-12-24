import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  Activity,
  ArrowUpRight,
  Bot,
  Check,
  Clock3,
  Database,
  FolderOpen,
  Info,
  KeyRound,
  Link2,
  Lock,
  MessageSquare,
  PlugZap,
  RotateCcw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  X,
} from 'lucide-react';
import {
  Badge,
  Button,
  CopyButton,
  DataTable,
  Drawer,
  EmptyState,
  FilterSelect,
  PageHeader,
  RiskBadge,
  SearchInput,
  Tabs,
  type Column,
} from '../components/ui';
import {
  AgentLinkRow,
  AgentStack,
  DetailSection,
  FocusNotFound,
  McpStatusBadge,
  PolicyLinkList,
  SummaryStrip,
  ToolStatusBadge,
  ToolTypeBadge,
  TrustBadge,
  type SummaryItem,
} from '../features/assets/AssetKit';
import { byIso, matchesQuery } from '../features/assets/assetUtils';
import { useFocusParam } from '../features/assets/useFocusParam';
import { agentById, mcpServers, tools } from '../data';
import type { Tool } from '../types';
import { useData } from '../state/DataContext';
import {
  cx,
  formatNumber,
  formatPercent,
  formatRelative,
  formatTime,
  formatTimeSeconds,
  severityRank,
} from '../lib/format';
import '../styles/assets.css';

const TOOL_TYPE_OPTIONS = [
  { value: 'all', label: 'All types' },
  { value: 'Read', label: 'Read' },
  { value: 'Write', label: 'Write' },
  { value: 'Execute', label: 'Execute' },
];

const TOOL_RISK_OPTIONS = [
  { value: 'all', label: 'All risk levels' },
  { value: 'high', label: 'High risk' },
  { value: 'medium', label: 'Medium risk' },
  { value: 'low', label: 'Low risk' },
];

const TOOL_STATUS_OPTIONS = [
  { value: 'all', label: 'All statuses' },
  { value: 'approved', label: 'Approved' },
  { value: 'restricted', label: 'Restricted' },
  { value: 'review', label: 'In review' },
];

const MCP_STATUS_OPTIONS = [
  { value: 'all', label: 'All statuses' },
  { value: 'connected', label: 'Connected' },
  { value: 'degraded', label: 'Degraded' },
  { value: 'review', label: 'In review' },
];

const MCP_TRUST_OPTIONS = [
  { value: 'all', label: 'All trust states' },
  { value: 'verified', label: 'Verified' },
  { value: 'pending', label: 'Trust pending' },
];

const CAPABILITY_ICON: Record<string, typeof Wrench> = {
  tools: Wrench,
  resources: FolderOpen,
  prompts: MessageSquare,
};

const CAPABILITY_LABEL: Record<string, string> = {
  tools: 'Tools',
  resources: 'Resources',
  prompts: 'Prompts',
};

export default function ToolsMcp() {
  useData();

  // Derived per render from the live bootstrap bindings so refreshes are reflected immediately.
const toolTypeCounts = {
  Read: tools.filter((tool) => tool.type === 'Read').length,
  Write: tools.filter((tool) => tool.type === 'Write').length,
  Execute: tools.filter((tool) => tool.type === 'Execute').length,
};
const totalToolCalls = tools.reduce((sum, tool) => sum + tool.calls24h, 0);
const approvedToolCount = tools.filter((tool) => tool.status === 'approved').length;
const connectedMcpCount = mcpServers.filter((server) => server.status === 'connected').length;
const degradedMcpCount = mcpServers.filter((server) => server.status === 'degraded').length;
const highRiskToolCount = tools.filter((tool) => tool.riskLevel === 'high' || tool.riskLevel === 'critical').length;
const highRiskMcpCount = mcpServers.filter(
  (server) => server.riskLevel === 'high' || server.riskLevel === 'critical',
).length;
const restrictedOrReviewAssets = [
  ...tools
    .filter((tool) => tool.status === 'restricted' || tool.status === 'review')
    .map((tool) => `${tool.name} (${tool.status === 'review' ? 'in review' : tool.status})`),
  ...mcpServers
    .filter((server) => server.status === 'review')
    .map((server) => `${server.name} (in review)`),
];
const connectedAssetCount = approvedToolCount + connectedMcpCount;
const registeredAssetCount = tools.length + mcpServers.length;

  const [searchParams, setSearchParams] = useSearchParams();
  const { openFocus } = useFocusParam();
  const [toolSearch, setToolSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [toolRiskFilter, setToolRiskFilter] = useState('all');
  const [toolStatusFilter, setToolStatusFilter] = useState('all');
  const [mcpSearch, setMcpSearch] = useState('');
  const [mcpStatusFilter, setMcpStatusFilter] = useState('all');
  const [mcpTrustFilter, setMcpTrustFilter] = useState('all');

  const focus = searchParams.get('focus');
  const focusedTool = focus ? tools.find((tool) => tool.id === focus) : undefined;
  const focusedMcp = focus ? mcpServers.find((server) => server.id === focus) : undefined;
  const tabParam = searchParams.get('tab');
  const activeTab: 'tools' | 'mcp' = focusedMcp ? 'mcp' : focusedTool ? 'tools' : tabParam === 'mcp' ? 'mcp' : 'tools';

  function changeTab(nextTab: string) {
    setSearchParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        next.set('tab', nextTab);
        next.delete('focus');
        return next;
      },
      { replace: true },
    );
  }

  function closeDrawer() {
    setSearchParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        next.delete('focus');
        next.set('tab', activeTab);
        return next;
      },
      { replace: true },
    );
  }

  const filteredTools = useMemo(
    () =>
      tools.filter((tool) => {
        const agentNames = tool.agentIds.map((id) => agentById.get(id)?.name);
        const matchesSearch = matchesQuery(toolSearch, [
          tool.id,
          tool.name,
          tool.description,
          tool.type,
          tool.server,
          tool.riskLevel,
          tool.status,
          tool.authMode,
          tool.owner,
          tool.scope,
          ...agentNames,
        ]);
        return (
          matchesSearch &&
          (typeFilter === 'all' || tool.type === typeFilter) &&
          (toolRiskFilter === 'all' || tool.riskLevel === toolRiskFilter) &&
          (toolStatusFilter === 'all' || tool.status === toolStatusFilter)
        );
      }),
    [toolSearch, typeFilter, toolRiskFilter, toolStatusFilter],
  );

  const filteredMcp = useMemo(
    () =>
      mcpServers.filter((server) => {
        const agentNames = server.agentIds.map((id) => agentById.get(id)?.name);
        const matchesSearch = matchesQuery(mcpSearch, [
          server.id,
          server.name,
          server.description,
          server.endpoint,
          server.transport,
          server.authMode,
          server.version,
          server.riskLevel,
          server.status,
          server.trust,
          ...server.capabilities,
          ...agentNames,
        ]);
        return (
          matchesSearch &&
          (mcpStatusFilter === 'all' || server.status === mcpStatusFilter) &&
          (mcpTrustFilter === 'all' || server.trust === mcpTrustFilter)
        );
      }),
    [mcpSearch, mcpStatusFilter, mcpTrustFilter],
  );

  const hasToolFilters =
    toolSearch.trim() !== '' || typeFilter !== 'all' || toolRiskFilter !== 'all' || toolStatusFilter !== 'all';
  const hasMcpFilters = mcpSearch.trim() !== '' || mcpStatusFilter !== 'all' || mcpTrustFilter !== 'all';

  function clearToolFilters() {
    setToolSearch('');
    setTypeFilter('all');
    setToolRiskFilter('all');
    setToolStatusFilter('all');
  }

  function clearMcpFilters() {
    setMcpSearch('');
    setMcpStatusFilter('all');
    setMcpTrustFilter('all');
  }

  const focusedMcpTools = focusedMcp
    ? focusedMcp.toolIds.map((id) => tools.find((tool) => tool.id === id)).filter((tool): tool is Tool => Boolean(tool))
    : [];
  const firstMcpTool = focusedMcpTools[0];
  const focusedToolShare =
    focusedTool && totalToolCalls > 0 ? formatPercent((focusedTool.calls24h / totalToolCalls) * 100, 1) : '0.0%';
  const focusedToolAverage = focusedTool
    ? Math.round(focusedTool.calls24h / Math.max(1, focusedTool.agentIds.length))
    : 0;
  const focusedToolAgentNames = focusedTool
    ? focusedTool.agentIds.map((id) => agentById.get(id)?.name).filter((name): name is string => Boolean(name))
    : [];

  const summaryItems: SummaryItem[] = [
    {
      key: 'tools',
      label: 'Registered tools',
      value: tools.length,
      note: `${toolTypeCounts.Read} read · ${toolTypeCounts.Write} write · ${toolTypeCounts.Execute} execute`,
      icon: <Wrench size={14} />,
      tone: 'accent',
    },
    {
      key: 'mcp',
      label: 'MCP servers',
      value: mcpServers.length,
      note: `${connectedMcpCount} connected · ${degradedMcpCount} degraded`,
      icon: <Server size={14} />,
      tone: 'info',
    },
    {
      key: 'connected',
      label: 'Connected assets',
      value: connectedAssetCount,
      note: `${approvedToolCount} tools + ${connectedMcpCount} MCP servers`,
      icon: <PlugZap size={14} />,
      tone: 'success',
    },
    {
      key: 'restricted',
      label: 'Restricted / review',
      value: restrictedOrReviewAssets.length,
      note:
        restrictedOrReviewAssets.length > 0
          ? restrictedOrReviewAssets.slice(0, 2).join(' · ')
          : 'No restricted or review assets',
      icon: <Lock size={14} />,
      tone: 'warning',
    },
    {
      key: 'high-risk',
      label: 'High-risk assets',
      value: highRiskToolCount + highRiskMcpCount,
      note: `${highRiskToolCount} tools · ${highRiskMcpCount} MCP servers`,
      icon: <ShieldAlert size={14} />,
      tone: 'danger',
    },
    {
      key: 'calls',
      label: 'Tool calls · 24h',
      value: formatNumber(totalToolCalls),
      note: `Across ${tools.length} tools · real gateway records`,
      icon: <Activity size={14} />,
      tone: 'default',
    },
  ];

  const toolColumns: Column<Tool>[] = [
    {
      key: 'name',
      header: 'Tool / server',
      sortable: true,
      sortValue: (tool) => tool.name,
      width: '238px',
      render: (tool) => (
        <span className="asset-name-cell">
          <span className="asset-name-cell__title">{tool.name}</span>
          <span className="asset-name-cell__sub">
            {tool.server}
            <span className="asset-sep" aria-hidden="true">
              ·
            </span>
            <span className="id-text">{tool.id}</span>
          </span>
        </span>
      ),
    },
    {
      key: 'type',
      header: 'Type',
      sortable: true,
      sortValue: (tool) => tool.type,
      width: '82px',
      render: (tool) => <ToolTypeBadge type={tool.type} />,
    },
    {
      key: 'risk',
      header: 'Risk',
      sortable: true,
      sortValue: (tool) => severityRank(tool.riskLevel),
      width: '102px',
      render: (tool) => <RiskBadge level={tool.riskLevel} size="sm" />,
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      sortValue: (tool) => ({ approved: 3, restricted: 2, review: 1 })[tool.status],
      width: '96px',
      render: (tool) => <ToolStatusBadge status={tool.status} />,
    },
    {
      key: 'auth',
      header: 'Auth mode',
      sortable: true,
      sortValue: (tool) => tool.authMode,
      width: '152px',
      render: (tool) => (
        <span className="asset-auth-cell">
          <KeyRound size={11} aria-hidden="true" />
          <span>{tool.authMode}</span>
        </span>
      ),
    },
    {
      key: 'agents',
      header: 'Agents',
      sortable: true,
      sortValue: (tool) => tool.agentIds.length,
      width: '76px',
      render: (tool) => <AgentStack ids={tool.agentIds} />,
    },
    {
      key: 'calls',
      header: 'Calls · 24h',
      sortable: true,
      align: 'right',
      sortValue: (tool) => tool.calls24h,
      width: '92px',
      render: (tool) => <span className="asset-num tabular">{formatNumber(tool.calls24h)}</span>,
    },
    {
      key: 'lastInvoked',
      header: 'Last invoked',
      sortable: true,
      sortValue: (tool) => byIso(tool.lastInvoked),
      width: '100px',
      render: (tool) => (
        <span className="asset-time-cell">
          <span className="asset-time-cell__time tabular">{formatTimeSeconds(tool.lastInvoked)}</span>
          <span className="asset-time-cell__sub">{formatRelative(tool.lastInvoked)}</span>
        </span>
      ),
    },
  ];

  const showMcpDegradedNote = degradedMcpCount > 0 && (mcpStatusFilter === 'all' || mcpStatusFilter === 'degraded');

  return (
    <div className="page asset-page">
      <PageHeader
        eyebrow="Asset management · Tooling & connectors"
        title="Tools & MCP Servers"
        description="Inventory of callable tools and Model Context Protocol servers that agents can reach, with access scope, credential posture and the policies that gate invocation."
        actions={
          <>
            <Link to="/agents" className="btn btn--secondary btn--sm">
              <Bot size={13} aria-hidden="true" />
              Agent inventory
            </Link>
            <Link to="/policies?focus=pol-tool-01" className="btn btn--outline btn--sm">
              <ShieldCheck size={13} aria-hidden="true" />
              Tool access policy
            </Link>
          </>
        }
      />

      <div className="notice asset-notice">
        <Info size={15} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">Tool &amp; MCP registry — DEMO REGISTRY configuration, LIVE LOCAL execution</span>
          Allowed tools really execute through the local gateway&apos;s Streamable HTTP MCP endpoint at <span className="mono">/mcp</span>{' '}
          using built-in local handlers; no external connector host is dialed. Registry entries (endpoints, auth modes, risk tiers)
          are seeded demo configuration. Calls in the last 24h and last-invocation timestamps are real execution records — 0 means no
          recorded calls. Credential descriptors are labels only; no secret is stored, displayed or used.
        </div>
      </div>

      {focus && !focusedTool && !focusedMcp && <FocusNotFound focus={focus} onClear={closeDrawer} />}

      <SummaryStrip items={summaryItems} columns={6} label="Tool and MCP summary" />

      <div className="asset-tabs-row">
        <Tabs
          ariaLabel="Tool and MCP inventory views"
          active={activeTab}
          onChange={changeTab}
          items={[
            { id: 'tools', label: 'Tools', count: tools.length, icon: <Wrench size={13} aria-hidden="true" /> },
            { id: 'mcp', label: 'MCP Servers', count: mcpServers.length, icon: <Server size={13} aria-hidden="true" /> },
          ]}
        />
        <span className="asset-tabs-row__meta">
          {registeredAssetCount} registered assets · {connectedAssetCount} connected · DEMO REGISTRY
        </span>
      </div>

      {activeTab === 'tools' ? (
        <section className="panel asset-panel" aria-labelledby="tools-registry-title">
          <header className="asset-panel__head">
            <div>
              <h2 id="tools-registry-title" className="asset-panel__title">
                Tool registry
                <Badge tone="neutral" size="sm">
                  {tools.length} tools
                </Badge>
              </h2>
              <p className="asset-panel__sub">
                Callable functions exposed to agents, with type, risk, approval state and 24h invocation counters. Select
                a row for scope, policy binding and activity hints.
              </p>
            </div>
            <div className="asset-panel__meta">
              {typeFilter !== 'all' && (
                <span className="asset-filter-chip">
                  Type <b>{typeFilter}</b>
                  <button type="button" aria-label={`Clear ${typeFilter} type filter`} onClick={() => setTypeFilter('all')}>
                    <X size={10} aria-hidden="true" />
                  </button>
                </span>
              )}
              {toolStatusFilter !== 'all' && (
                <span className="asset-filter-chip">
                  Status <b>{toolStatusFilter === 'review' ? 'In review' : toolStatusFilter}</b>
                  <button
                    type="button"
                    aria-label="Clear tool status filter"
                    onClick={() => setToolStatusFilter('all')}
                  >
                    <X size={10} aria-hidden="true" />
                  </button>
                </span>
              )}
              <span className="asset-result-count">
                Showing <b>{filteredTools.length}</b> of {tools.length}
              </span>
            </div>
          </header>

          <div className="asset-toolbar" role="search" aria-label="Filter tools">
            <SearchInput
              value={toolSearch}
              onChange={setToolSearch}
              ariaLabel="Search tools by name, server, owner, scope or ID"
              placeholder="Search tools, servers, owners, scopes, IDs…"
              className="asset-toolbar__search"
            />
            <div className="asset-toolbar__filters">
              <FilterSelect
                value={typeFilter}
                onChange={setTypeFilter}
                options={TOOL_TYPE_OPTIONS}
                ariaLabel="Filter tools by type"
                prefix="Type"
              />
              <FilterSelect
                value={toolRiskFilter}
                onChange={setToolRiskFilter}
                options={TOOL_RISK_OPTIONS}
                ariaLabel="Filter tools by risk"
                prefix="Risk"
              />
              <FilterSelect
                value={toolStatusFilter}
                onChange={setToolStatusFilter}
                options={TOOL_STATUS_OPTIONS}
                ariaLabel="Filter tools by status"
                prefix="Status"
              />
            </div>
            {hasToolFilters && (
              <Button variant="ghost" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearToolFilters}>
                Clear filters
              </Button>
            )}
          </div>

          <DataTable
            ariaLabel="Tool registry"
            caption="Registered agent tools with server, type, risk, status, auth mode, linked agents, calls and last invocation"
            columns={toolColumns}
            rows={filteredTools}
            rowKey={(tool) => tool.id}
            onRowClick={(tool) => openFocus(tool.id)}
            rowAriaLabel={(tool) =>
              `Open tool ${tool.name} on ${tool.server}, ${tool.type}, ${tool.riskLevel} risk, ${tool.status}, ${formatNumber(tool.calls24h)} calls in 24 hours`
            }
            initialSort={{ key: 'calls', direction: 'desc' }}
            highlightedRowKey={focusedTool?.id ?? null}
            emptyTitle="No tools match these filters"
            emptyDescription="Try a different type, risk level or status, or clear the current search. Tool records are configured demo-registry data."
            emptyAction={
              <Button variant="outline" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearToolFilters}>
                Clear filters
              </Button>
            }
          />
        </section>
      ) : (
        <section className="panel asset-panel" aria-labelledby="mcp-registry-title">
          <header className="asset-panel__head">
            <div>
              <h2 id="mcp-registry-title" className="asset-panel__title">
                MCP server registry
                <Badge tone="neutral" size="sm">
                  {mcpServers.length} servers
                </Badge>
              </h2>
              <p className="asset-panel__sub">
                Model Context Protocol servers bound to agent workloads. Review transport, trust, exposed tools and
                server health before granting access.
              </p>
            </div>
            <div className="asset-panel__meta">
              {mcpStatusFilter !== 'all' && (
                <span className="asset-filter-chip">
                  Status <b>{mcpStatusFilter}</b>
                  <button type="button" aria-label="Clear MCP status filter" onClick={() => setMcpStatusFilter('all')}>
                    <X size={10} aria-hidden="true" />
                  </button>
                </span>
              )}
              <span className="asset-result-count">
                Showing <b>{filteredMcp.length}</b> of {mcpServers.length}
              </span>
            </div>
          </header>

          <div className="asset-toolbar" role="search" aria-label="Filter MCP servers">
            <SearchInput
              value={mcpSearch}
              onChange={setMcpSearch}
              ariaLabel="Search MCP servers by name, endpoint, transport, capability or ID"
              placeholder="Search servers, endpoints, auth modes, capabilities…"
              className="asset-toolbar__search"
            />
            <div className="asset-toolbar__filters">
              <FilterSelect
                value={mcpStatusFilter}
                onChange={setMcpStatusFilter}
                options={MCP_STATUS_OPTIONS}
                ariaLabel="Filter MCP servers by status"
                prefix="Status"
              />
              <FilterSelect
                value={mcpTrustFilter}
                onChange={setMcpTrustFilter}
                options={MCP_TRUST_OPTIONS}
                ariaLabel="Filter MCP servers by trust"
                prefix="Trust"
              />
            </div>
            {hasMcpFilters && (
              <Button variant="ghost" size="sm" icon={<RotateCcw size={12} aria-hidden="true" />} onClick={clearMcpFilters}>
                Clear filters
              </Button>
            )}
          </div>

          <div className="asset-inline-notices">
            <div className="asset-inline-note">
              <ShieldAlert size={13} aria-hidden="true" />
              <span>
                <strong>Configured endpoints &amp; auth descriptors.</strong> MCP server endpoints are connector identifiers for the
                local mock MCP gateway; the gateway does not dial these hosts. Tool calls execute locally through <span className="mono">/mcp</span>{' '}
                when policy allows. No OAuth token or secret value is stored or displayed.
              </span>
            </div>
            {showMcpDegradedNote && (
              <div className="asset-inline-note asset-inline-note--warning">
                <Activity size={13} aria-hidden="true" />
                <span>
                  <strong>{degradedMcpCount} server reporting degraded status.</strong> Workday MCP remains verified and
                  readable; review its record before changing trust.
                </span>
              </div>
            )}
          </div>

          {filteredMcp.length > 0 ? (
            <div className="asset-mcp-grid" role="group" aria-label="MCP server cards">
              {filteredMcp.map((server, index) => (
                <button
                  key={server.id}
                  type="button"
                  className={cx(
                    'asset-mcp-card',
                    focusedMcp?.id === server.id && 'is-selected',
                    server.status === 'degraded' && 'is-degraded',
                  )}
                  aria-label={`Open MCP server ${server.name} details, ${server.status}, ${server.trust === 'verified' ? 'verified trust' : 'trust pending'}, ${server.toolIds.length} tools, ${server.agentIds.length} agents`}
                  onClick={() => openFocus(server.id)}
                >
                  <span className="asset-mcp-card__top">
                    <span className={cx('asset-mcp-card__mark', `asset-mcp-card__mark--${index % 4}`)} aria-hidden="true">
                      <Server size={15} />
                    </span>
                    <span className="asset-mcp-card__ident">
                      <span className="asset-mcp-card__name">{server.name}</span>
                      <span className="asset-mcp-card__id id-text">{server.id}</span>
                    </span>
                    <McpStatusBadge status={server.status} />
                  </span>
                  <span className="asset-mcp-card__endpoint">
                    <Link2 size={11} aria-hidden="true" />
                    <span className="asset-mcp-card__endpoint-text">{server.endpoint}</span>
                  </span>
                  <span className="asset-mcp-card__desc">{server.description}</span>
                  <span className="asset-mcp-card__facts">
                    <span className="asset-fact">
                      <span className="asset-fact__label">Transport</span>
                      <span className="asset-fact__value">{server.transport}</span>
                    </span>
                    <span className="asset-fact">
                      <span className="asset-fact__label">Auth</span>
                      <span className="asset-fact__value">{server.authMode}</span>
                    </span>
                    <span className="asset-fact">
                      <span className="asset-fact__label">Trust</span>
                      <span className="asset-fact__value">
                        <TrustBadge trust={server.trust} />
                      </span>
                    </span>
                  </span>
                  <span className="asset-mcp-card__foot">
                    <span className="asset-mcp-card__counts">
                      <span>
                        <Wrench size={11} aria-hidden="true" /> {server.toolIds.length}{' '}
                        {server.toolIds.length === 1 ? 'tool' : 'tools'}
                      </span>
                      <span>
                        <Bot size={11} aria-hidden="true" /> {server.agentIds.length}{' '}
                        {server.agentIds.length === 1 ? 'agent' : 'agents'}
                      </span>
                    </span>
                    <span className="asset-mcp-card__seen">
                      v{server.version} · seen {formatTime(server.lastSeen)}
                    </span>
                  </span>
                </button>
              ))}
              {!hasMcpFilters && (
                <aside className="asset-mcp-aside" aria-label="MCP access boundary">
                  <div className="asset-mcp-aside__head">
                    <span className="asset-mcp-aside__icon" aria-hidden="true">
                      <ShieldAlert size={15} />
                    </span>
                    <div>
                      <span className="asset-mcp-aside__eyebrow">DEMO REGISTRY · local execution</span>
                      <span className="asset-mcp-aside__title">MCP access boundary</span>
                    </div>
                  </div>
                  <p className="asset-mcp-aside__text">
                    MCP server entries are configured connector patterns. The gateway exposes one Streamable HTTP MCP endpoint at
                    /mcp and runs registered tool handlers locally; it does not dial the listed connector hosts.
                  </p>
                  <ul className="asset-mcp-aside__list">
                    <li>
                      <Check size={11} aria-hidden="true" />
                      Endpoints are registry connector identifiers, not dialed hosts
                    </li>
                    <li>
                      <Check size={11} aria-hidden="true" />
                      Auth modes describe intent; no secrets are stored
                    </li>
                    <li>
                      <Check size={11} aria-hidden="true" />
                      Tool calls execute locally only when policy allows
                    </li>
                  </ul>
                </aside>
              )}
            </div>
          ) : (
            <div className="asset-empty-wrap">
              <EmptyState
                icon={<Server size={22} />}
                title="No MCP servers match these filters"
                description="Try a different status or trust state, or clear the current search. Server records are configured demo-registry data."
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    icon={<RotateCcw size={12} aria-hidden="true" />}
                    onClick={clearMcpFilters}
                  >
                    Clear filters
                  </Button>
                }
              />
            </div>
          )}
        </section>
      )}

      {/* ------------------------------------------------------------------ */}
      {/*  Tool detail drawer                                                 */}
      {/* ------------------------------------------------------------------ */}
      <Drawer
        open={Boolean(focusedTool)}
        onClose={closeDrawer}
        size="lg"
        eyebrow="Tool registry · DEMO REGISTRY"
        title={
          focusedTool ? (
            <>
              {focusedTool.name}
              <ToolStatusBadge status={focusedTool.status} size="md" />
              <ToolTypeBadge type={focusedTool.type} size="md" />
            </>
          ) : (
            'Tool details'
          )
        }
        subtitle={focusedTool?.description}
        meta={focusedTool ? <RiskBadge level={focusedTool.riskLevel} /> : undefined}
        footer={
          focusedTool ? (
            <>
              <Button variant="ghost" size="sm" onClick={closeDrawer}>
                Close
              </Button>
              <Link to="/agents" className="btn btn--secondary btn--sm">
                <Bot size={13} aria-hidden="true" />
                Agent inventory
              </Link>
              <Link to={`/policies?focus=${focusedTool.policyId}`} className="btn btn--outline btn--sm">
                <ShieldCheck size={13} aria-hidden="true" />
                Open policy
              </Link>
            </>
          ) : undefined
        }
      >
        {focusedTool && (
          <>
            <DetailSection
              title="Tool profile"
              icon={<Wrench size={14} />}
              subtitle="Invocation surface, ownership and credential posture. Registry fields are configured demo data; calls and last invocation are real gateway records."
            >
              <div className="meta-grid">
                <div className="meta-item">
                  <div className="meta-label">Tool ID</div>
                  <div className="meta-value asset-id-line">
                    <span className="id-text id-text--accent">{focusedTool.id}</span>
                    <CopyButton value={focusedTool.id} label="tool ID" />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Server</div>
                  <div className="meta-value">{focusedTool.server}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Type / risk</div>
                  <div className="meta-value asset-inline-badges">
                    <ToolTypeBadge type={focusedTool.type} />
                    <RiskBadge level={focusedTool.riskLevel} size="sm" />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Status / owner</div>
                  <div className="meta-value">
                    <ToolStatusBadge status={focusedTool.status} />
                    <span className="asset-meta-faint"> · {focusedTool.owner}</span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Auth mode</div>
                  <div className="meta-value">{focusedTool.authMode}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Scope</div>
                  <div className="meta-value">{focusedTool.scope}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Calls · 24h</div>
                  <div className="meta-value tabular">{formatNumber(focusedTool.calls24h)}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Last invoked</div>
                  <div className="meta-value">
                    {formatTimeSeconds(focusedTool.lastInvoked)}
                    <span className="asset-meta-faint"> · {formatRelative(focusedTool.lastInvoked)}</span>
                  </div>
                </div>
              </div>
              <div className="asset-inline-note asset-inline-note--muted">
                <KeyRound size={13} aria-hidden="true" />
                <span>
                  Auth mode is a registry descriptor. No credential, token or secret value is stored or displayed in this
                  console; the gateway validates short-lived agent API keys issued from Identity &amp; Access.
                </span>
              </div>
            </DetailSection>

            <DetailSection
              title="Linked agents"
              icon={<Bot size={14} />}
              subtitle={`${focusedTool.agentIds.length} ${focusedTool.agentIds.length === 1 ? 'agent is' : 'agents are'} authorised to request this tool.`}
              action={
                <Link to="/agents" className="link">
                  Agent inventory <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
              }
            >
              {focusedTool.agentIds.length > 0 ? (
                <div className="asset-linked-list">
                  {focusedTool.agentIds.map((agentId) => (
                    <AgentLinkRow key={agentId} agentId={agentId} note="tool access" />
                  ))}
                </div>
              ) : (
                <div className="asset-inline-empty">
                  <Bot size={14} aria-hidden="true" />
                  <span>No agents are currently authorised for this tool.</span>
                </div>
              )}
            </DetailSection>

            <DetailSection
              title="Policy binding"
              icon={<ShieldCheck size={14} />}
              subtitle="The policy gate evaluated before this tool can be invoked."
            >
              <PolicyLinkList ids={[focusedTool.policyId]} emptyText="No policy is bound to this tool." />
              <div className="asset-inline-note asset-inline-note--muted">
                <ShieldCheck size={13} aria-hidden="true" />
                <span>
                  Tool calls are evaluated against the live policy chain before execution. Approval-gated tools pause for a bound,
                  single-use human approval; blocked, approved and executed outcomes are recorded in the audit chain.
                </span>
              </div>
            </DetailSection>

            <DetailSection
              title="Recent activity hint"
              icon={<Activity size={14} />}
              subtitle="Derived from real 24h gateway execution counters — 0 means no recorded calls."
            >
              <div className="asset-mini-stats">
                <div className="asset-mini-stat">
                  <span className="asset-mini-stat__label">Calls · 24h</span>
                  <span className="asset-mini-stat__value tabular">{formatNumber(focusedTool.calls24h)}</span>
                </div>
                <div className="asset-mini-stat">
                  <span className="asset-mini-stat__label">Share of tool calls</span>
                  <span className="asset-mini-stat__value tabular">{focusedToolShare}</span>
                </div>
                <div className="asset-mini-stat">
                  <span className="asset-mini-stat__label">Avg calls / linked agent</span>
                  <span className="asset-mini-stat__value tabular">{formatNumber(focusedToolAverage)}</span>
                </div>
              </div>
              <p className="asset-hint-text">
                Last invocation recorded at <strong className="tabular">{formatTimeSeconds(focusedTool.lastInvoked)}</strong>{' '}
                ({formatRelative(focusedTool.lastInvoked)}).
                {focusedToolAgentNames.length > 0
                  ? ` Linked workload${focusedToolAgentNames.length === 1 ? '' : 's'}: ${focusedToolAgentNames.join(', ')}.`
                  : ' No workload is currently linked.'}{' '}
                Per-call execution outcomes are recorded in the audit trail; open an audit trace for the full 8-stage evidence.
              </p>
              <div className="asset-inline-note asset-inline-note--muted">
                <Clock3 size={13} aria-hidden="true" />
                <span>
                  Activity hints are computed from the real <span className="mono">calls24h</span> and{' '}
                  <span className="mono">lastInvoked</span> counters recorded by the local gateway.
                </span>
              </div>
            </DetailSection>
          </>
        )}
      </Drawer>

      {/* ------------------------------------------------------------------ */}
      {/*  MCP server detail drawer                                           */}
      {/* ------------------------------------------------------------------ */}
      <Drawer
        open={Boolean(focusedMcp)}
        onClose={closeDrawer}
        size="lg"
        eyebrow="MCP server · DEMO REGISTRY"
        title={
          focusedMcp ? (
            <>
              {focusedMcp.name}
              <McpStatusBadge status={focusedMcp.status} size="md" />
              <TrustBadge trust={focusedMcp.trust} size="md" />
            </>
          ) : (
            'MCP server details'
          )
        }
        subtitle={focusedMcp?.description}
        meta={focusedMcp ? <RiskBadge level={focusedMcp.riskLevel} /> : undefined}
        footer={
          focusedMcp ? (
            <>
              <Button variant="ghost" size="sm" onClick={closeDrawer}>
                Close
              </Button>
              {firstMcpTool && (
                <Link to={`/tools?focus=${firstMcpTool.id}`} className="btn btn--outline btn--sm">
                  <Wrench size={13} aria-hidden="true" />
                  Open {firstMcpTool.name}
                </Link>
              )}
              <Link to="/tools?tab=tools" className="btn btn--secondary btn--sm">
                <Wrench size={13} aria-hidden="true" />
                Tools tab
              </Link>
            </>
          ) : undefined
        }
      >
        {focusedMcp && (
          <>
            <div className="asset-endpoint-card">
              <span className="asset-endpoint-card__icon" aria-hidden="true">
                <Link2 size={16} />
              </span>
              <div className="asset-endpoint-card__body">
                <span className="asset-endpoint-card__label">Configured connector endpoint · registry identifier</span>
                <span className="asset-endpoint-card__value">{focusedMcp.endpoint}</span>
              </div>
              <CopyButton value={focusedMcp.endpoint} label="MCP endpoint" />
            </div>
            <div className="asset-inline-note asset-inline-note--warning">
              <ShieldAlert size={13} aria-hidden="true" />
              <span>
                <strong>Configured connector endpoint.</strong> The gateway executes registered tool handlers locally through its
                single Streamable HTTP endpoint at <span className="mono">/mcp</span>; it does not dial this connector host. Auth modes
                describe the integration pattern; no credential is stored.
              </span>
            </div>

            <DetailSection
              title="Server profile"
              icon={<Server size={14} />}
              subtitle="Transport, trust and identity posture for the MCP connector."
            >
              <div className="meta-grid">
                <div className="meta-item">
                  <div className="meta-label">Server ID</div>
                  <div className="meta-value asset-id-line">
                    <span className="id-text id-text--accent">{focusedMcp.id}</span>
                    <CopyButton value={focusedMcp.id} label="MCP server ID" />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Version</div>
                  <div className="meta-value tabular">{focusedMcp.version}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Transport</div>
                  <div className="meta-value">{focusedMcp.transport}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Auth mode</div>
                  <div className="meta-value">{focusedMcp.authMode}</div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Status / trust</div>
                  <div className="meta-value asset-inline-badges">
                    <McpStatusBadge status={focusedMcp.status} />
                    <TrustBadge trust={focusedMcp.trust} />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Risk level</div>
                  <div className="meta-value">
                    <RiskBadge level={focusedMcp.riskLevel} size="sm" />
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Last seen</div>
                  <div className="meta-value">
                    {formatTimeSeconds(focusedMcp.lastSeen)}
                    <span className="asset-meta-faint"> · {formatRelative(focusedMcp.lastSeen)}</span>
                  </div>
                </div>
                <div className="meta-item">
                  <div className="meta-label">Exposure</div>
                  <div className="meta-value">
                    {focusedMcp.toolIds.length} {focusedMcp.toolIds.length === 1 ? 'tool' : 'tools'} ·{' '}
                    {focusedMcp.agentIds.length} {focusedMcp.agentIds.length === 1 ? 'agent' : 'agents'}
                  </div>
                </div>
              </div>
            </DetailSection>

            <DetailSection
              title="Declared capabilities"
              icon={<Database size={14} />}
              subtitle="MCP capability surfaces declared by the configured demo server manifest."
            >
              {focusedMcp.capabilities.length > 0 ? (
                <div className="chip-row">
                  {focusedMcp.capabilities.map((capability) => {
                    const Icon = CAPABILITY_ICON[capability] ?? Database;
                    return (
                      <span key={capability} className="chip asset-capability-chip">
                        <Icon size={12} aria-hidden="true" />
                        {CAPABILITY_LABEL[capability] ?? capability}
                      </span>
                    );
                  })}
                </div>
              ) : (
                <div className="asset-inline-empty">
                  <Database size={14} aria-hidden="true" />
                  <span>No capabilities declared in the configured manifest.</span>
                </div>
              )}
            </DetailSection>

            <DetailSection
              title="Exposed tools"
              icon={<Wrench size={14} />}
              subtitle={`${focusedMcpTools.length} ${focusedMcpTools.length === 1 ? 'tool is' : 'tools are'} reachable through this server.`}
              action={
                focusedMcpTools.length > 1 ? (
                  <Link to="/tools?tab=tools" className="link">
                    All tools <ArrowUpRight size={11} aria-hidden="true" />
                  </Link>
                ) : undefined
              }
            >
              {focusedMcpTools.length > 0 ? (
                <div className="asset-linked-list">
                  {focusedMcpTools.map((tool) => (
                    <Link
                      key={tool.id}
                      to={`/tools?focus=${tool.id}`}
                      className="asset-linked-row asset-linked-row--tool"
                      aria-label={`Open tool ${tool.name}`}
                    >
                      <span className="asset-mcp-tool-mark" aria-hidden="true">
                        <Wrench size={13} />
                      </span>
                      <span className="asset-linked-row__main">
                        <span className="asset-linked-row__title">{tool.name}</span>
                        <span className="asset-linked-row__sub">
                          <span className="id-text">{tool.id}</span> · {tool.server}
                        </span>
                      </span>
                      <ToolTypeBadge type={tool.type} />
                      <RiskBadge level={tool.riskLevel} size="sm" />
                      <ArrowUpRight size={13} className="asset-linked-row__arrow" aria-hidden="true" />
                    </Link>
                  ))}
                </div>
              ) : (
                <div className="asset-inline-empty">
                  <Wrench size={14} aria-hidden="true" />
                  <span>This server does not expose any registered tools.</span>
                </div>
              )}
            </DetailSection>

            <DetailSection
              title="Linked agents"
              icon={<Bot size={14} />}
              subtitle={`${focusedMcp.agentIds.length} ${focusedMcp.agentIds.length === 1 ? 'agent is' : 'agents are'} bound to this server.`}
              action={
                <Link to="/agents" className="link">
                  Agent inventory <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
              }
            >
              {focusedMcp.agentIds.length > 0 ? (
                <div className="asset-linked-list">
                  {focusedMcp.agentIds.map((agentId) => (
                    <AgentLinkRow key={agentId} agentId={agentId} note="MCP access" />
                  ))}
                </div>
              ) : (
                <div className="asset-inline-empty">
                  <Bot size={14} aria-hidden="true" />
                  <span>No agents are currently bound to this server.</span>
                </div>
              )}
            </DetailSection>
          </>
        )}
      </Drawer>
    </div>
  );
}
