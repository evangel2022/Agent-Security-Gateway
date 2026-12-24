import { useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  Activity,
  ArrowLeft,
  ArrowUpRight,
  Bot,
  Boxes,
  ChevronRight,
  Clock,
  Cpu,
  Database,
  Download,
  FlaskConical,
  Fingerprint,
  KeyRound,
  MapPin,
  Network,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  UserRound,
  Wrench,
} from 'lucide-react';
import {
  agents,
  auditLogs,
  dataSources,
  gatewayRoutes,
  identities,
  mcpServers,
  models,
  threats,
  tools,
} from '../data';
import {
  cx,
  downloadJson,
  formatDateTime,
  formatFullDateTime,
  formatNumber,
  formatRelative,
  formatTime,
  titleCase,
} from '../lib/format';
import type { Agent, DataSource, GatewayRoute, Identity, McpServer, Model, Tool } from '../types';
import { useConsole } from '../state/ConsoleContext';
import {
  AgentStatusBadge,
  Badge,
  Button,
  CopyButton,
  EmptyState,
  OutcomeBadge,
  PolicyActionBadge,
  RiskBadge,
  SeverityBadge,
  Tabs,
} from '../components/ui';
import '../styles/agents.css';

type AccessTab = 'models' | 'tools' | 'mcp' | 'data';

interface MapGroupItem {
  id: string;
  name: string;
  meta: string;
  href: string;
}

function RelationshipMap({
  agent,
  modelItems,
  toolItems,
  mcpItems,
  dataItems,
}: {
  agent: Agent;
  modelItems: MapGroupItem[];
  toolItems: MapGroupItem[];
  mcpItems: MapGroupItem[];
  dataItems: MapGroupItem[];
}) {
  const groups = [
    { key: 'models', label: 'Models', icon: <Cpu size={13} />, items: modelItems, allHref: '/models', allLabel: 'models' },
    { key: 'tools', label: 'Tools', icon: <Wrench size={13} />, items: toolItems, allHref: '/tools', allLabel: 'tools' },
    { key: 'mcp', label: 'MCP servers', icon: <Network size={13} />, items: mcpItems, allHref: '/tools?tab=mcp', allLabel: 'MCP servers' },
    { key: 'data', label: 'Data sources', icon: <Database size={13} />, items: dataItems, allHref: '/data-sources', allLabel: 'data sources' },
  ];

  return (
    <div className="ag-map" aria-label={`Relationship map for ${agent.name}`}>
      <svg className="ag-map__lines" viewBox="0 0 800 372" preserveAspectRatio="none" aria-hidden="true">
        <path className="ag-map__line ag-map__line--models" d="M 386 158 C 386 106, 330 82, 280 82" />
        <path className="ag-map__line ag-map__line--tools" d="M 414 158 C 414 106, 470 82, 520 82" />
        <path className="ag-map__line ag-map__line--mcp" d="M 386 214 C 386 266, 330 290, 280 290" />
        <path className="ag-map__line ag-map__line--data" d="M 414 214 C 414 266, 470 290, 520 290" />
        <circle cx="280" cy="82" r="3" className="ag-map__endpoint ag-map__endpoint--models" />
        <circle cx="520" cy="82" r="3" className="ag-map__endpoint ag-map__endpoint--tools" />
        <circle cx="280" cy="290" r="3" className="ag-map__endpoint ag-map__endpoint--mcp" />
        <circle cx="520" cy="290" r="3" className="ag-map__endpoint ag-map__endpoint--data" />
      </svg>

      <div className="ag-map__center">
        <div className="ag-agent-node">
          <span className="ag-agent-node__avatar" aria-hidden="true">
            <Bot size={20} />
          </span>
          <span className="ag-agent-node__eyebrow">Protected agent</span>
          <span className="ag-agent-node__name">{agent.name}</span>
          <span className="ag-agent-node__id mono">{agent.id}</span>
          <div className="ag-agent-node__badges">
            <RiskBadge level={agent.riskLevel} size="sm" />
            <AgentStatusBadge status={agent.status} />
          </div>
        </div>
      </div>

      {groups.map((group) => (
        <div key={group.key} className={`ag-map-group ag-map-group--${group.key}`}>
          <div className="ag-map-group__head">
            <span className="ag-map-group__label">
              <span className="ag-map-group__icon" aria-hidden="true">
                {group.icon}
              </span>
              {group.label}
              <span className="ag-map-group__count mono">{group.items.length}</span>
            </span>
            <Link to={group.allHref} className="ag-map-group__all" aria-label={`View all ${group.allLabel}`}>
              View all <ArrowUpRight size={10} aria-hidden="true" />
            </Link>
          </div>
          {group.items.length > 0 ? (
            <ul className="ag-map-group__items">
              {group.items.map((item) => (
                <li key={item.id}>
                  <Link to={item.href} className="ag-map-item" title={`${item.name} · ${item.meta}`}>
                    <span className="ag-map-item__dot" aria-hidden="true" />
                    <span className="ag-map-item__name">{item.name}</span>
                    <span className="ag-map-item__meta">{item.meta}</span>
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="ag-map-group__empty">No {group.label.toLowerCase()} bound to this agent.</p>
          )}
        </div>
      ))}
    </div>
  );
}

function AccessTable({
  tab,
  modelsList,
  toolsList,
  mcpList,
  dataList,
}: {
  tab: AccessTab;
  modelsList: Model[];
  toolsList: Tool[];
  mcpList: McpServer[];
  dataList: DataSource[];
}) {
  if (tab === 'models') {
    return (
      <div className="table-scroll">
        <table className="data-table data-table--hover ag-table" aria-label="Registered models">
          <thead>
            <tr>
              <th>Model</th>
              <th>Provider</th>
              <th>Context</th>
              <th>Modality</th>
              <th>Status</th>
              <th>Risk</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {modelsList.map((model) => (
              <tr key={model.id}>
                <td>
                  <Link to={`/models?focus=${model.id}`} className="ag-table__name">
                    <span className="ag-table__mono-icon" aria-hidden="true">
                      {model.name.slice(0, 1)}
                    </span>
                    <span>
                      <span className="ag-table__title">{model.name}</span>
                      <span className="ag-table__sub mono">{model.id}</span>
                    </span>
                  </Link>
                </td>
                <td>{model.provider}</td>
                <td className="mono">{model.contextWindow}</td>
                <td>{model.modality}</td>
                <td>
                  <Badge tone={model.status === 'approved' ? 'success' : model.status === 'restricted' ? 'warning' : 'neutral'} size="sm">
                    {titleCase(model.status)}
                  </Badge>
                </td>
                <td>
                  <RiskBadge level={model.riskLevel} size="sm" />
                </td>
                <td className="ag-table__open">
                  <Link to={`/models?focus=${model.id}`} aria-label={`Open model ${model.name}`}>
                    <ArrowUpRight size={13} />
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  if (tab === 'tools') {
    return (
      <div className="table-scroll">
        <table className="data-table data-table--hover ag-table" aria-label="Associated tools">
          <thead>
            <tr>
              <th>Tool</th>
              <th>Type</th>
              <th>Server</th>
              <th>Status</th>
              <th>Risk</th>
              <th>Calls / 24h</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {toolsList.map((tool) => (
              <tr key={tool.id}>
                <td>
                  <Link to={`/tools?focus=${tool.id}`} className="ag-table__name">
                    <span className="ag-table__mono-icon" aria-hidden="true">
                      <Wrench size={12} />
                    </span>
                    <span>
                      <span className="ag-table__title">{tool.name}</span>
                      <span className="ag-table__sub mono">{tool.id}</span>
                    </span>
                  </Link>
                </td>
                <td>{tool.type}</td>
                <td>{tool.server}</td>
                <td>
                  <Badge tone={tool.status === 'approved' ? 'success' : tool.status === 'restricted' ? 'warning' : 'neutral'} size="sm">
                    {titleCase(tool.status)}
                  </Badge>
                </td>
                <td>
                  <RiskBadge level={tool.riskLevel} size="sm" />
                </td>
                <td className="mono">{formatNumber(tool.calls24h)}</td>
                <td className="ag-table__open">
                  <Link to={`/tools?focus=${tool.id}`} aria-label={`Open tool ${tool.name}`}>
                    <ArrowUpRight size={13} />
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  if (tab === 'mcp') {
    return (
      <div className="table-scroll">
        <table className="data-table data-table--hover ag-table" aria-label="MCP servers">
          <thead>
            <tr>
              <th>MCP server</th>
              <th>Transport</th>
              <th>Auth mode</th>
              <th>Trust</th>
              <th>Status</th>
              <th>Risk</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {mcpList.map((server) => (
              <tr key={server.id}>
                <td>
                  <Link to={`/tools?tab=mcp&focus=${server.id}`} className="ag-table__name">
                    <span className="ag-table__mono-icon" aria-hidden="true">
                      <Network size={12} />
                    </span>
                    <span>
                      <span className="ag-table__title">{server.name}</span>
                      <span className="ag-table__sub mono">{server.endpoint}</span>
                    </span>
                  </Link>
                </td>
                <td>{server.transport}</td>
                <td>{server.authMode}</td>
                <td>
                  <Badge tone={server.trust === 'verified' ? 'success' : 'warning'} size="sm">
                    {titleCase(server.trust)}
                  </Badge>
                </td>
                <td>
                  <Badge tone={server.status === 'connected' ? 'success' : server.status === 'degraded' ? 'warning' : 'neutral'} size="sm" dot>
                    {titleCase(server.status)}
                  </Badge>
                </td>
                <td>
                  <RiskBadge level={server.riskLevel} size="sm" />
                </td>
                <td className="ag-table__open">
                  <Link to={`/tools?tab=mcp&focus=${server.id}`} aria-label={`Open MCP server ${server.name}`}>
                    <ArrowUpRight size={13} />
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  return (
    <div className="table-scroll">
      <table className="data-table data-table--hover ag-table" aria-label="Data sources">
        <thead>
          <tr>
            <th>Data source</th>
            <th>Classification</th>
            <th>Sensitivity</th>
            <th>Records</th>
            <th>Retention</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {dataList.map((source) => (
            <tr key={source.id}>
              <td>
                <Link to={`/data-sources?focus=${source.id}`} className="ag-table__name">
                  <span className="ag-table__mono-icon" aria-hidden="true">
                    <Database size={12} />
                  </span>
                  <span>
                    <span className="ag-table__title">{source.name}</span>
                    <span className="ag-table__sub">
                      {source.connector} · {source.owner}
                    </span>
                  </span>
                </Link>
              </td>
              <td>
                <Badge tone={source.classificationLevel === 'Restricted' ? 'critical' : source.classificationLevel === 'Confidential' ? 'warning' : 'neutral'} size="sm">
                  {source.classification}
                </Badge>
              </td>
              <td>
                <RiskBadge level={source.sensitivity} size="sm" />
              </td>
              <td>{source.records}</td>
              <td className="mono">{source.retentionDays}d</td>
              <td className="ag-table__open">
                <Link to={`/data-sources?focus=${source.id}`} aria-label={`Open data source ${source.name}`}>
                  <ArrowUpRight size={13} />
                </Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function AuditOutcome({ outcome }: { outcome: 'success' | 'blocked' | 'redacted' | 'pending' | 'flagged' | 'failed' }) {
  const tone = outcome === 'success' ? 'success' : outcome === 'blocked' ? 'danger' : outcome === 'redacted' ? 'warning' : outcome === 'pending' ? 'violet' : 'warning';
  return (
    <Badge tone={tone} size="sm" dot>
      {titleCase(outcome === 'success' ? 'sealed' : outcome)}
    </Badge>
  );
}

function AgentProfile({ agent }: { agent: Agent }) {
  const { policies, pushToast } = useConsole();
  const [accessTab, setAccessTab] = useState<AccessTab>('models');

  const agentModels = useMemo(() => models.filter((model) => agent.modelIds.includes(model.id)), [agent]);
  const agentTools = useMemo(() => tools.filter((tool) => agent.toolIds.includes(tool.id)), [agent]);
  const agentMcps = useMemo(() => mcpServers.filter((server) => agent.mcpServerIds.includes(server.id)), [agent]);
  const agentSources = useMemo(() => dataSources.filter((source) => agent.dataSourceIds.includes(source.id)), [agent]);
  const agentPolicies = useMemo(
    () => policies.filter((policy) => agent.policyIds.includes(policy.id)).sort((a, b) => a.priority - b.priority),
    [agent, policies],
  );
  const identity: Identity | undefined = identities.find((item) => item.id === agent.identityId);
  const route: GatewayRoute | undefined = gatewayRoutes.find((item) => item.agentId === agent.id);
  const agentThreats = useMemo(
    () => threats.filter((threat) => threat.agentId === agent.id).sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()),
    [agent],
  );
  const recentLogs = useMemo(
    () => auditLogs.filter((log) => log.agentId === agent.id).sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime()).slice(0, 4),
    [agent],
  );

  const accessCounts: Record<AccessTab, number> = {
    models: agentModels.length,
    tools: agentTools.length,
    mcp: agentMcps.length,
    data: agentSources.length,
  };

  const modelItems: MapGroupItem[] = agentModels.map((model) => ({
    id: model.id,
    name: model.name,
    meta: model.provider,
    href: `/models?focus=${model.id}`,
  }));
  const toolItems: MapGroupItem[] = agentTools.map((tool) => ({
    id: tool.id,
    name: tool.name,
    meta: tool.type,
    href: `/tools?focus=${tool.id}`,
  }));
  const mcpItems: MapGroupItem[] = agentMcps.map((server) => ({
    id: server.id,
    name: server.name,
    meta: server.transport,
    href: `/tools?tab=mcp&focus=${server.id}`,
  }));
  const dataItems: MapGroupItem[] = agentSources.map((source) => ({
    id: source.id,
    name: source.name,
    meta: source.classificationLevel,
    href: `/data-sources?focus=${source.id}`,
  }));

  const accessTabs = [
    { id: 'models', label: 'Models', count: accessCounts.models },
    { id: 'tools', label: 'Associated tools', count: accessCounts.tools },
    { id: 'mcp', label: 'MCP servers', count: accessCounts.mcp },
    { id: 'data', label: 'Data sources', count: accessCounts.data },
  ];

  const highestThreat = agentThreats[0];
  const activeRisk = highestThreat && ['critical', 'high'].includes(highestThreat.severity);

  const riskTone = agent.riskLevel === 'critical' || agent.riskLevel === 'high' ? 'red' : agent.riskLevel === 'medium' ? 'amber' : 'green';

  function exportProfile() {
    downloadJson(`asg-agent-${agent.id}.json`, {
      notice: 'DEMO REGISTRY agent profile from the local Agent Security Gateway V1.0 RC backend. Registry fields are configured demo data; requests24h / blocked24h / findings and linked threats/audit are live gateway records.',
      exportedAt: new Date().toISOString(),
      agent,
      identity,
      models: agentModels,
      tools: agentTools,
      mcpServers: agentMcps,
      dataSources: agentSources,
      policies: agentPolicies,
      route,
    });
    pushToast('Agent profile exported with linked assets and DEMO REGISTRY provenance.', 'info', 'Profile exported');
  }

  return (
    <div className="page ag-page">
      <div className="ag-breadcrumb">
        <Link to="/agents" className="ag-back-link">
          <ArrowLeft size={13} aria-hidden="true" /> Agent Inventory
        </Link>
        <span className="ag-breadcrumb__sep" aria-hidden="true">
          /
        </span>
        <span className="ag-breadcrumb__current">Agent profile</span>
        <span className="ag-breadcrumb__id mono">{agent.id}</span>
      </div>

      <section className="panel ag-hero">
        <div className="ag-hero__main">
          <div className={cx('ag-hero__avatar', `ag-hero__avatar--${agent.riskLevel}`)} aria-hidden="true">
            <Bot size={24} />
          </div>
          <div className="ag-hero__copy">
            <div className="ag-hero__eyebrow-row">
              <span className="ag-hero__eyebrow">
                <FlaskConical size={11} aria-hidden="true" /> Configured demo agent · live activity counts
              </span>
              <span className="ag-hero__eyebrow-sep" aria-hidden="true" />
              <span className="id-text">{agent.id}</span>
              <CopyButton value={agent.id} label="agent ID" />
            </div>
            <div className="ag-hero__title-row">
              <h1 className="ag-hero__title">{agent.name}</h1>
              <AgentStatusBadge status={agent.status} />
              <RiskBadge level={agent.riskLevel} />
            </div>
            <p className="ag-hero__description">{agent.description}</p>
            <div className="ag-hero__chips">
              <span className="ag-chip">
                <UserRound size={12} aria-hidden="true" />
                {agent.owner.name} · {agent.owner.team}
              </span>
              <span className="ag-chip">
                <Boxes size={12} aria-hidden="true" />
                {agent.framework} · {agent.runtime} · {agent.version}
              </span>
              <span className="ag-chip">
                <Cpu size={12} aria-hidden="true" />
                {agent.modelProvider}
              </span>
              <span className="ag-chip">
                <MapPin size={12} aria-hidden="true" />
                {agent.environment} · {agent.deployment}
              </span>
              <span className="ag-chip">
                <Clock size={12} aria-hidden="true" />
                Last activity {formatRelative(agent.lastActivity)} · {formatTime(agent.lastActivity)} CST
              </span>
              <span className="ag-chip">
                <Activity size={12} aria-hidden="true" />
                {formatNumber(agent.requests24h)} requests / 24h · {formatNumber(agent.blocked24h)} blocked · {formatNumber(agent.findings)} findings
              </span>
            </div>
          </div>
        </div>
        <div className="ag-hero__side">
          <div className="ag-risk-block">
            <div className="ag-risk-block__top">
              <span className="eyebrow">Composite risk</span>
              <span className="ag-risk-block__score mono">
                {agent.riskScore}
                <span>/100</span>
              </span>
            </div>
            <div className="meter ag-risk-block__meter" aria-hidden="true">
              <div className={cx('meter__fill', `meter__fill--${riskTone}`)} style={{ width: `${agent.riskScore}%` }} />
            </div>
            <p className="ag-risk-block__note">
              {activeRisk
                ? `${agentThreats.length} detections linked · ${agent.blocked24h} requests blocked in the last 24h`
                : `${agentThreats.length} low/medium signals · ${agent.blocked24h} requests blocked in the last 24h`}
            </p>
          </div>
          <div className="ag-hero__actions">
            <Link to={`/audit?agent=${agent.id}`} className="btn btn--secondary">
              <ScrollText size={14} aria-hidden="true" /> View audit trail
            </Link>
            <Button variant="primary" icon={<Download size={14} />} onClick={exportProfile}>
              Export profile
            </Button>
          </div>
        </div>
      </section>

      <div className="ag-layout">
        <div className="ag-main">
          <section className="panel ag-panel ag-map-panel" aria-label="Agent relationships">
            <div className="panel__header">
              <div>
                <h2 className="panel__title">
                  Relationship map
                  <span className="ag-demo-inline">
                    <FlaskConical size={10} aria-hidden="true" /> DEMO GRAPH
                  </span>
                </h2>
                <p className="panel__subtitle">
                  How this agent connects to registered models, tools, MCP servers and data sources. Select any asset to inspect its
                  registry record.
                </p>
              </div>
              <div className="ag-map-legend" aria-hidden="true">
                <span><i className="ag-map-legend__dot ag-map-legend__dot--models" /> Models</span>
                <span><i className="ag-map-legend__dot ag-map-legend__dot--tools" /> Tools</span>
                <span><i className="ag-map-legend__dot ag-map-legend__dot--mcp" /> MCP</span>
                <span><i className="ag-map-legend__dot ag-map-legend__dot--data" /> Data</span>
              </div>
            </div>
            <div className="panel__body">
              <RelationshipMap
                agent={agent}
                modelItems={modelItems}
                toolItems={toolItems}
                mcpItems={mcpItems}
                dataItems={dataItems}
              />
            </div>
          </section>

          <section className="panel ag-panel ag-access-panel" aria-label="Registered access footprint">
            <div className="panel__header">
              <div>
                <h2 className="panel__title">Access footprint</h2>
                <p className="panel__subtitle">
                  Structured view of the agent’s registered relationships. Every asset is a DEMO REGISTRY record; traffic and detections are live gateway data.
                </p>
              </div>
              <span className="ag-footprint-total">
                <span className="mono">{accessCounts.models + accessCounts.tools + accessCounts.mcp + accessCounts.data}</span> linked assets
              </span>
            </div>
            <div className="ag-tabs-row">
              <Tabs
                items={accessTabs}
                active={accessTab}
                onChange={(id) => setAccessTab(id as AccessTab)}
                ariaLabel="Access footprint categories"
              />
            </div>
            {accessTabs.find((tab) => tab.id === accessTab)?.count === 0 ? (
              <EmptyState
                compact
                icon={accessTab === 'mcp' ? <Network size={20} /> : <Boxes size={20} />}
                title={`No ${accessTab === 'mcp' ? 'MCP servers' : 'assets'} bound`}
                description="This agent has no registered records in this category in the configured demo registry."
              />
            ) : (
              <AccessTable
                tab={accessTab}
                modelsList={agentModels}
                toolsList={agentTools}
                mcpList={agentMcps}
                dataList={agentSources}
              />
            )}
          </section>

          <section className="panel ag-panel ag-policies-panel" aria-label="Applied security policies">
            <div className="panel__header">
              <div>
                <h2 className="panel__title">
                  Applied security policies
                  <span className="ag-demo-inline">{agentPolicies.length} policies</span>
                </h2>
                <p className="panel__subtitle">Policies evaluate requests from this agent in priority order. Default-deny guards the fallback path.</p>
              </div>
              <Link to="/policies" className="link ag-header-link">
                Policy console <ArrowUpRight size={12} aria-hidden="true" />
              </Link>
            </div>
            <ul className="ag-policy-list">
              {agentPolicies.map((policy) => (
                <li key={policy.id}>
                  <Link to={`/policies?focus=${policy.id}`} className="ag-policy-row">
                    <span className="ag-policy-row__priority mono" title={`Rule priority ${policy.priority}`}>
                      {policy.priority}
                    </span>
                    <span className="ag-policy-row__main">
                      <span className="ag-policy-row__name">{policy.name}</span>
                      <span className="ag-policy-row__meta">
                        {policy.category} · {policy.version}
                        {policy.defaultDeny ? ' · default-deny fallback' : ''}
                      </span>
                    </span>
                    <PolicyActionBadge action={policy.action} size="sm" />
                    <span className={cx('ag-policy-row__state', policy.enabled ? 'is-on' : 'is-off')}>
                      <span className={cx('status-dot', policy.enabled ? 'status-dot--green' : '')} aria-hidden="true" />
                      {policy.enabled ? 'Enabled' : 'Disabled'}
                    </span>
                    <ChevronRight size={14} className="ag-policy-row__chevron" aria-hidden="true" />
                  </Link>
                </li>
              ))}
            </ul>
            <div className="ag-policy-foot">
              <ShieldCheck size={13} aria-hidden="true" />
              <span>
                Policy state mirrors the live policy registry. Toggling or publishing a policy in the Policy console updates this view
                and affects new gateway evaluations.
              </span>
            </div>
          </section>
        </div>

        <aside className="ag-side">
          <section className="panel ag-panel" aria-label="Agent profile details">
            <div className="panel__header">
              <div>
                <h2 className="panel__title">Agent profile</h2>
                <p className="panel__subtitle">Manifest-backed metadata for this workload.</p>
              </div>
              <span className="ag-panel-icon" aria-hidden="true">
                <Bot size={14} />
              </span>
            </div>
            <dl className="ag-fields">
              <div className="ag-field">
                <dt>Agent ID</dt>
                <dd className="ag-field__copy">
                  <span className="mono">{agent.id}</span>
                  <CopyButton value={agent.id} label="agent ID" />
                </dd>
              </div>
              <div className="ag-field">
                <dt>Owner</dt>
                <dd>{agent.owner.name}</dd>
              </div>
              <div className="ag-field">
                <dt>Team</dt>
                <dd>{agent.owner.team}</dd>
              </div>
              <div className="ag-field">
                <dt>Framework</dt>
                <dd>{agent.framework}</dd>
              </div>
              <div className="ag-field">
                <dt>Runtime</dt>
                <dd>{agent.runtime}</dd>
              </div>
              <div className="ag-field">
                <dt>Version</dt>
                <dd className="mono">{agent.version}</dd>
              </div>
              <div className="ag-field">
                <dt>Model provider</dt>
                <dd>{agent.modelProvider}</dd>
              </div>
              <div className="ag-field">
                <dt>Risk level</dt>
                <dd>
                  <RiskBadge level={agent.riskLevel} size="sm" />
                </dd>
              </div>
              <div className="ag-field">
                <dt>Last activity</dt>
                <dd>
                  {formatDateTime(agent.lastActivity)}
                  <span className="ag-field__sub"> ({formatRelative(agent.lastActivity)})</span>
                </dd>
              </div>
              <div className="ag-field">
                <dt>Ingress route</dt>
                <dd>
                  {route ? (
                    <Link to={`/gateway-routes?focus=${route.id}`} className="link ag-inline-link">
                      <span className="mono">{route.path}</span>
                      <ArrowUpRight size={11} aria-hidden="true" />
                    </Link>
                  ) : (
                    '—'
                  )}
                </dd>
              </div>
              <div className="ag-field ag-field--wide">
                <dt>Deployment</dt>
                <dd>{agent.deployment}</dd>
              </div>
              <div className="ag-field ag-field--wide">
                <dt>Tags</dt>
                <dd>
                  <div className="chip-row">
                    {agent.tags.map((tag) => (
                      <span key={tag} className="chip">
                        {tag}
                      </span>
                    ))}
                  </div>
                </dd>
              </div>
            </dl>
            <div className="ag-profile-note">
              <MapPin size={11} aria-hidden="true" />
              Configured demo manifest — seeded registry metadata; not discovered from live networks or hosts.
            </div>
          </section>

          {identity && (
            <section className="panel ag-panel" aria-label="Agent identity and attestation">
              <div className="panel__header">
                <div>
                  <h2 className="panel__title">Identity &amp; attestation</h2>
                  <p className="panel__subtitle">Workload identity bound to this agent runtime.</p>
                </div>
                <Link to={`/identity?focus=${identity.id}`} className="link ag-header-link">
                  Registry <ArrowUpRight size={12} aria-hidden="true" />
                </Link>
              </div>
              <div className="ag-identity">
                <div className="ag-identity__head">
                  <span className="ag-identity__icon" aria-hidden="true">
                    <Fingerprint size={16} />
                  </span>
                  <div className="ag-identity__name-wrap">
                    <p className="ag-identity__name">{identity.displayName}</p>
                    <p className="ag-identity__principal mono">{identity.principal}</p>
                  </div>
                </div>
                <div className="ag-identity__badges">
                  <Badge tone={identity.attestation === 'verified' ? 'success' : 'warning'} size="sm" dot>
                    Attestation {identity.attestation}
                  </Badge>
                  <Badge tone={identity.status === 'active' ? 'success' : 'warning'} size="sm">
                    {titleCase(identity.status)}
                  </Badge>
                  <Badge tone="neutral" size="sm">
                    {identity.role}
                  </Badge>
                </div>
                <dl className="ag-identity__fields">
                  <div>
                    <dt>Auth method</dt>
                    <dd>{identity.authMethod}</dd>
                  </div>
                  <div>
                    <dt>Credential posture</dt>
                    <dd>{identity.credentialHint}</dd>
                  </div>
                  <div>
                    <dt>Last authenticated</dt>
                    <dd>{formatFullDateTime(identity.lastAuthenticated)}</dd>
                  </div>
                  <div>
                    <dt>Identity ID</dt>
                    <dd className="ag-field__copy">
                      <span className="mono">{identity.id}</span>
                      <CopyButton value={identity.id} label="identity ID" />
                    </dd>
                  </div>
                </dl>
                <div className="ag-scope-block">
                  <p className="ag-scope-block__label">
                    <KeyRound size={11} aria-hidden="true" /> Granted scopes ({identity.scopes.length})
                  </p>
                  <div className="chip-row">
                    {identity.scopes.map((scope) => (
                      <span key={scope} className="chip ag-scope-chip mono">
                        {scope}
                      </span>
                    ))}
                  </div>
                </div>
                <p className="ag-identity__note">
                  <FlaskConical size={11} aria-hidden="true" /> Seeded identity record. No secret, token or credential value is stored in
                  the console; only a redacted credential hint and key metadata are shown.
                </p>
              </div>
            </section>
          )}

          <section className="panel ag-panel" aria-label="Recent detections">
            <div className="panel__header">
              <div>
                <h2 className="panel__title">
                  Recent detections
                  <Badge tone="neutral" size="sm" mono>
                    {agentThreats.length}
                  </Badge>
                </h2>
                <p className="panel__subtitle">Live gateway detections tied to this agent, newest first.</p>
              </div>
              <Link to="/threats" className="link ag-header-link">
                Threat queue <ArrowUpRight size={12} aria-hidden="true" />
              </Link>
            </div>
            <ul className="ag-threat-list">
              {agentThreats.slice(0, 4).map((threat) => (
                <li key={threat.id}>
                  <Link to={`/threats?focus=${threat.id}`} className="ag-threat-row">
                    <span className={cx('ag-threat-row__rail', `ag-threat-row__rail--${threat.severity}`)} aria-hidden="true" />
                    <span className="ag-threat-row__main">
                      <span className="ag-threat-row__title">{threat.title}</span>
                      <span className="ag-threat-row__meta">
                        <span className="mono">{threat.id}</span> · {threat.attackType} · {formatRelative(threat.timestamp)}
                      </span>
                    </span>
                    <span className="ag-threat-row__outcome">
                      <SeverityBadge level={threat.severity} size="sm" />
                      <OutcomeBadge result={threat.enforcementResult} />
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
            {agentThreats.length === 0 && (
              <p className="ag-profile-note">
                <ShieldCheck size={11} aria-hidden="true" /> No threat detections have been recorded for this agent yet. Zero is real
                activity — not missing data.
              </p>
            )}
            <div className="ag-policy-foot">
              <ShieldAlert size={13} aria-hidden="true" />
              <span>Detection and enforcement records are real gateway outcomes recorded in the local audit chain.</span>
            </div>
          </section>

          <section className="panel ag-panel ag-audit-panel" aria-label="Recent audit events">
            <div className="panel__header">
              <div>
                <h2 className="panel__title">Recent audit events</h2>
                <p className="panel__subtitle">Latest metadata-only events for this agent.</p>
              </div>
              <Link to={`/audit?agent=${agent.id}`} className="link ag-header-link">
                View all <ArrowUpRight size={12} aria-hidden="true" />
              </Link>
            </div>
            <ul className="ag-audit-list">
              {recentLogs.map((log) => (
                <li key={log.id}>
                  <Link to={`/audit?agent=${agent.id}&focus=${log.id}`} className="ag-audit-row">
                    <span className="ag-audit-row__time mono">{formatTime(log.timestamp)}</span>
                    <span className="ag-audit-row__main">
                      <span className="ag-audit-row__action">{log.action}</span>
                      <span className="ag-audit-row__meta mono">{log.traceId}</span>
                    </span>
                    <AuditOutcome outcome={log.outcome} />
                  </Link>
                </li>
              ))}
            </ul>
            {recentLogs.length === 0 && (
              <p className="ag-profile-note">
                <ScrollText size={11} aria-hidden="true" /> No audit events have been recorded for this agent yet.
              </p>
            )}
          </section>
        </aside>
      </div>

      <div className="ag-disclaimer">
        <Activity size={12} aria-hidden="true" />
        <p>
          <strong>Data provenance.</strong> The agent manifest, identity, policy bindings, tools, data sources and route are seeded
          registry configuration (DEMO REGISTRY). Requests, blocked counts, findings, detections and audit events are real records
          from local gateway activity on this node; 0 means no recorded activity in the last 24 hours.
        </p>
      </div>
    </div>
  );
}

export default function AgentDetail() {
  const { agentId } = useParams<{ agentId: string }>();
  const agent = agents.find((item) => item.id === agentId);

  if (!agent) {
    return (
      <div className="page ag-page">
        <div className="ag-breadcrumb">
          <Link to="/agents" className="ag-back-link">
            <ArrowLeft size={13} aria-hidden="true" /> Agent Inventory
          </Link>
        </div>
        <div className="panel">
          <EmptyState
            icon={<Bot size={24} />}
            title="Agent record not found"
            description={`No agent exists for “${agentId ?? 'unknown'}” in the configured demo registry. The inventory contains ${agents.length} configured workloads; try one from the list.`}
            action={
              <Link to="/agents" className="btn btn--primary btn--sm">
                <ArrowLeft size={13} aria-hidden="true" /> Back to Agent Inventory
              </Link>
            }
          />
        </div>
      </div>
    );
  }

  return <AgentProfile key={agent.id} agent={agent} />;
}
