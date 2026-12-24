import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  Bot,
  ChevronRight,
  Cpu,
  Database,
  Download,
  Fingerprint,
  FlaskConical,
  Network,
  RotateCcw,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import {
  agents,
  dataSources,
  mcpServers,
  meta,
  models,
  tools,
  formatDate,
  formatNumber,
  formatRelative,
  formatTime,
} from '../data';
import type { Agent, RiskLevel } from '../types';
import { useConsole } from '../state/ConsoleContext';
import { downloadJson, cx } from '../lib/format';
import {
  AgentStatusBadge,
  Button,
  CopyButton,
  DataTable,
  DemoTag,
  FilterSelect,
  PageHeader,
  RiskBadge,
  SearchInput,
  type Column,
} from '../components/ui';
import '../styles/agents.css';

const RISK_OPTIONS = [
  { value: 'all', label: 'All risk levels' },
  { value: 'critical', label: 'Critical risk' },
  { value: 'high', label: 'High risk' },
  { value: 'medium', label: 'Medium risk' },
  { value: 'low', label: 'Low risk' },
];

const STATUS_OPTIONS = [
  { value: 'all', label: 'All statuses' },
  { value: 'active', label: 'Active' },
  { value: 'idle', label: 'Idle' },
  { value: 'review', label: 'Review' },
];

function modelNames(agent: Agent): string {
  return models
    .filter((model) => agent.modelIds.includes(model.id))
    .map((model) => `${model.name} ${model.provider}`)
    .join(' ');
}

function toolNames(agent: Agent): string {
  return [
    ...tools.filter((tool) => agent.toolIds.includes(tool.id)).map((tool) => `${tool.name} ${tool.server}`),
    ...mcpServers.filter((server) => agent.mcpServerIds.includes(server.id)).map((server) => `${server.name} ${server.description}`),
    ...dataSources.filter((source) => agent.dataSourceIds.includes(source.id)).map((source) => `${source.name} ${source.owner}`),
  ].join(' ');
}

function riskMeterTone(level: RiskLevel): string {
  return level === 'critical' || level === 'high' ? 'red' : level === 'medium' ? 'amber' : 'green';
}

export default function AgentInventory() {
  const navigate = useNavigate();
  const { pushToast } = useConsole();
  const [query, setQuery] = useState('');
  const [risk, setRisk] = useState('all');
  const [provider, setProvider] = useState('all');
  const [team, setTeam] = useState('all');
  const [status, setStatus] = useState('all');

  const providerOptions = useMemo(
    () => [{ value: 'all', label: 'All providers' }, ...Array.from(new Set(agents.map((agent) => agent.modelProvider))).sort().map((value) => ({ value, label: value }))],
    [],
  );
  const teamOptions = useMemo(
    () => [{ value: 'all', label: 'All teams' }, ...Array.from(new Set(agents.map((agent) => agent.owner.team))).sort().map((value) => ({ value, label: value }))],
    [],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return agents.filter((agent) => {
      if (risk !== 'all' && agent.riskLevel !== risk) return false;
      if (provider !== 'all' && agent.modelProvider !== provider) return false;
      if (team !== 'all' && agent.owner.team !== team) return false;
      if (status !== 'all' && agent.status !== status) return false;
      if (!q) return true;
      const haystack = [
        agent.name,
        agent.id,
        agent.description,
        agent.owner.name,
        agent.owner.team,
        agent.framework,
        agent.runtime,
        agent.version,
        agent.modelProvider,
        agent.environment,
        agent.deployment,
        ...agent.tags,
        ...agent.policyIds,
        modelNames(agent),
        toolNames(agent),
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [provider, query, risk, status, team]);

  const filtersActive = Boolean(query.trim()) || risk !== 'all' || provider !== 'all' || team !== 'all' || status !== 'all';

  function clearFilters() {
    setQuery('');
    setRisk('all');
    setProvider('all');
    setTeam('all');
    setStatus('all');
  }

  function exportInventory() {
    downloadJson('asg-agent-inventory.json', {
      notice: 'DEMO REGISTRY — configured synthetic agent inventory from the local Agent Security Gateway V1.0 RC backend. requests24h / blocked24h / findings are real gateway counts.',
      exportedAt: new Date().toISOString(),
      provenance: meta?.provenance ?? null,
      agents,
    });
    pushToast(`${agents.length} configured agent records exported with DEMO REGISTRY provenance.`, 'info', 'Inventory exported');
  }

  const columns: Column<Agent>[] = [
    {
      key: 'agent',
      header: 'Agent',
      sortable: true,
      sortValue: (agent) => agent.name,
      width: '27%',
      render: (agent) => (
        <div className="ai-agent-cell">
          <span className={cx('ai-avatar', `ai-avatar--${agent.riskLevel}`)} aria-hidden="true">
            <Bot size={16} />
          </span>
          <span className="ai-agent-cell__copy">
            <span className="ai-agent-cell__name">{agent.name}</span>
            <span className="ai-agent-cell__id">
              <span className="mono">{agent.id}</span>
              <CopyButton value={agent.id} label={`agent ID ${agent.id}`} />
            </span>
          </span>
        </div>
      ),
    },
    {
      key: 'owner',
      header: 'Owner / team',
      sortable: true,
      sortValue: (agent) => `${agent.owner.team} ${agent.owner.name}`,
      render: (agent) => (
        <div className="ai-stack-cell">
          <span className="ai-cell-primary">{agent.owner.name}</span>
          <span className="ai-cell-secondary">{agent.owner.team}</span>
        </div>
      ),
    },
    {
      key: 'stack',
      header: 'Framework & runtime',
      sortable: true,
      sortValue: (agent) => `${agent.framework} ${agent.runtime}`,
      render: (agent) => (
        <div className="ai-stack-cell">
          <span className="ai-cell-primary">{agent.framework}</span>
          <span className="ai-cell-secondary">
            {agent.runtime} · {agent.version} · {agent.modelProvider}
          </span>
        </div>
      ),
    },
    {
      key: 'access',
      header: 'Registered access',
      render: (agent) => (
        <div className="ai-access-cell">
          <span className="ai-count-chip" title={`${agent.modelIds.length} registered models`}>
            <Cpu size={11} aria-hidden="true" /> {agent.modelIds.length}
            <span className="sr-only"> models</span>
          </span>
          <span className="ai-count-chip" title={`${agent.toolIds.length} associated tools`}>
            <Wrench size={11} aria-hidden="true" /> {agent.toolIds.length}
            <span className="sr-only"> tools</span>
          </span>
          <span className="ai-count-chip" title={`${agent.mcpServerIds.length} MCP servers`}>
            <Network size={11} aria-hidden="true" /> {agent.mcpServerIds.length}
            <span className="sr-only"> MCP servers</span>
          </span>
          <span className="ai-count-chip" title={`${agent.dataSourceIds.length} data sources`}>
            <Database size={11} aria-hidden="true" /> {agent.dataSourceIds.length}
            <span className="sr-only"> data sources</span>
          </span>
        </div>
      ),
    },
    {
      key: 'policies',
      header: 'Policies',
      sortable: true,
      sortValue: (agent) => agent.policyIds.length,
      align: 'center',
      render: (agent) => (
        <div className="ai-policy-count" title={`${agent.policyIds.length} security policies applied`}>
          <span className="mono">{agent.policyIds.length}</span>
          <span>applied</span>
        </div>
      ),
    },
    {
      key: 'risk',
      header: 'Risk',
      sortable: true,
      sortValue: (agent) => agent.riskScore,
      render: (agent) => (
        <div className="ai-risk-cell">
          <div className="ai-risk-cell__top">
            <RiskBadge level={agent.riskLevel} size="sm" />
            <span className="ai-risk-cell__score mono">{agent.riskScore}</span>
          </div>
          <div className="meter ai-risk-cell__meter" aria-hidden="true">
            <div
              className={cx('meter__fill', `meter__fill--${riskMeterTone(agent.riskLevel)}`)}
              style={{ width: `${agent.riskScore}%` }}
            />
          </div>
        </div>
      ),
    },
    {
      key: 'lastActivity',
      header: 'Last activity',
      sortable: true,
      sortValue: (agent) => new Date(agent.lastActivity).getTime(),
      render: (agent) => (
        <div className="ai-stack-cell">
          <span className="ai-cell-primary">{formatRelative(agent.lastActivity)}</span>
          <span className="ai-cell-secondary mono">
            {formatDate(agent.lastActivity)} · {formatTime(agent.lastActivity)}
          </span>
        </div>
      ),
    },
    {
      key: 'traffic',
      header: '24h traffic',
      sortable: true,
      sortValue: (agent) => agent.requests24h,
      render: (agent) => (
        <div className="ai-stack-cell">
          <span className="ai-cell-primary tabular">{formatNumber(agent.requests24h)} requests</span>
          <span className="ai-cell-secondary">
            {formatNumber(agent.blocked24h)} blocked · {formatNumber(agent.findings)} findings
          </span>
        </div>
      ),
    },
    {
      key: 'status',
      header: 'Status',
      sortable: true,
      sortValue: (agent) => agent.status,
      render: (agent) => <AgentStatusBadge status={agent.status} />,
    },
    {
      key: 'open',
      header: '',
      align: 'right',
      width: '36px',
      render: () => <ChevronRight size={15} className="ai-row-chevron" aria-hidden="true" />,
    },
  ];

  const highRisk = agents.filter((agent) => agent.riskLevel === 'high' || agent.riskLevel === 'critical').length;
  const activeCount = agents.filter((agent) => agent.status === 'active').length;
  const idleCount = agents.filter((agent) => agent.status === 'idle').length;
  const teamCount = new Set(agents.map((agent) => agent.owner.team)).size;
  const attested = agents.filter((agent) => agent.identityId).length;
  const totalRequests = agents.reduce((sum, agent) => sum + agent.requests24h, 0);

  const summaryCards = [
    {
      label: 'Managed agents',
      value: formatNumber(agents.length),
      meta: `Across ${teamCount} owning teams · ${formatNumber(totalRequests)} requests / 24h`,
      icon: <Bot size={16} />,
      tone: 'cyan',
    },
    {
      label: 'High / critical risk',
      value: formatNumber(highRisk),
      meta: 'Seeded risk tier · configured, not live risk scoring',
      icon: <ShieldAlert size={16} />,
      tone: 'amber',
    },
    {
      label: 'Active agents',
      value: formatNumber(activeCount),
      meta: `${idleCount} idle · configured status in the demo registry`,
      icon: <Activity size={16} />,
      tone: 'green',
    },
    {
      label: 'Agent identities attested',
      value: `${attested}/${agents.length}`,
      meta: 'SPIFFE workload identity · short-lived SVIDs',
      icon: <Fingerprint size={16} />,
      tone: 'violet',
    },
  ];

  return (
    <div className="page ai-page">
      <PageHeader
        eyebrow="Asset Management"
        title="Agent Inventory"
        description="Discover and review the configured AI agent inventory — ownership, runtime, registered access and seeded risk tier. Registry records are synthetic demo configuration; the 24h requests, blocked and findings values are real gateway counts for each agent."
        meta={
          <>
            <span>Configured registry snapshot · {meta?.generatedAt ? formatRelative(meta.generatedAt) : 'loaded from gateway'}</span>
            <span className="ai-meta-sep" aria-hidden="true" />
            <span className="ai-meta-sim">
              <FlaskConical size={11} aria-hidden="true" /> {meta?.labels.registry ?? 'DEMO REGISTRY'} · configured inventory
            </span>
          </>
        }
        actions={
          <Button variant="secondary" icon={<Download size={14} />} onClick={exportInventory}>
            Export inventory
          </Button>
        }
      />

      <section className="ai-summary" aria-label="Agent inventory summary">
        {summaryCards.map((card) => (
          <article key={card.label} className={cx('panel ai-summary-card', `ai-summary-card--${card.tone}`)}>
            <div className="ai-summary-card__head">
              <span className="ai-summary-card__label">{card.label}</span>
              <span className="ai-summary-card__icon" aria-hidden="true">
                {card.icon}
              </span>
            </div>
            <p className="ai-summary-card__value">{card.value}</p>
            <p className="ai-summary-card__meta">{card.meta}</p>
          </article>
        ))}
      </section>

      <section className="panel ai-panel" aria-label="Managed agents">
        <div className="panel__header ai-panel__header">
          <div>
            <h2 className="panel__title">
              Agent fleet
              <DemoTag label={meta?.labels.registry ?? 'Demo registry'} />
            </h2>
            <p className="panel__subtitle">
              Select an agent to open its profile, relationship graph and policy bindings. Risk scores are a seeded heuristic; traffic
              counts come from real gateway records.
            </p>
          </div>
          <span className="ai-count-pill">
            <span className="ai-count-pill__value mono">{filtered.length}</span> of {agents.length} agents
          </span>
        </div>

        <div className="ai-toolbar" role="search" aria-label="Filter agent inventory">
          <SearchInput
            value={query}
            onChange={setQuery}
            placeholder="Search agents, owners, frameworks, models, tools…"
            ariaLabel="Search agents"
            className="ai-toolbar__search"
          />
          <div className="ai-toolbar__filters">
            <FilterSelect value={risk} onChange={setRisk} options={RISK_OPTIONS} ariaLabel="Risk level" />
            <FilterSelect value={provider} onChange={setProvider} options={providerOptions} ariaLabel="Model provider" />
            <FilterSelect value={team} onChange={setTeam} options={teamOptions} ariaLabel="Owner team" />
            <FilterSelect value={status} onChange={setStatus} options={STATUS_OPTIONS} ariaLabel="Agent status" />
            {filtersActive && (
              <Button variant="ghost" size="sm" icon={<RotateCcw size={12} />} onClick={clearFilters}>
                Clear filters
              </Button>
            )}
          </div>
        </div>

        <DataTable
          columns={columns}
          rows={filtered}
          rowKey={(agent) => agent.id}
          onRowClick={(agent) => navigate(`/agents/${agent.id}`)}
          rowAriaLabel={(agent) => `Open agent profile: ${agent.name}`}
          initialSort={{ key: 'risk', direction: 'desc' }}
          pageSize={25}
          ariaLabel="AI agents"
          emptyTitle="No agents match these filters"
          emptyDescription="Try a different search term, risk level or owning team. All registry records in this inventory are configured demo data."
          emptyAction={
            <Button variant="secondary" size="sm" icon={<RotateCcw size={12} />} onClick={clearFilters}>
              Clear filters
            </Button>
          }
        />

        <div className="ai-footnote">
          <FlaskConical size={12} aria-hidden="true" />
          <p>
            <strong>How to read this inventory.</strong> Agents, identities, models, tools, MCP servers and data sources are
            <strong> DEMO REGISTRY</strong> configuration seeded for this RC. Registered access reflects the seeded manifests; nothing
            on this page is discovered from live networks. Requests, blocked counts and findings in the 24h traffic column are real
            counts from local gateway records — 0 means no recorded activity, not missing data.
          </p>
        </div>
      </section>
    </div>
  );
}
