import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  Bot,
  ChevronRight,
  ClipboardCheck,
  Clock,
  Cpu,
  Database,
  Download,
  KeyRound,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Wrench,
} from 'lucide-react';
import {
  agents,
  approvals,
  dashboardRangeOrder,
  dashboardRanges,
  gatewayNodes,
  gatewayRoutes,
  incidents,
  mcpServers,
  models,
  policies,
  providers,
  securityActivity,
  threats,
  tools,
} from '../data';
import {
  cx,
  downloadJson,
  formatFullDateTime,
  formatNumber,
  formatPercent,
  formatRelative,
  severityRank,
} from '../lib/format';
import type { ActivityKind, Severity, TimeRangeId } from '../types';
import { useConsole } from '../state/ConsoleContext';
import { useData } from '../state/DataContext';
import { meta } from '../data';
import { PageHeader } from '../components/ui/PageHeader';
import { SegmentedControl } from '../components/ui/SegmentedControl';
import { Button } from '../components/ui/Button';
import { Badge, IncidentStatusBadge, SeverityBadge } from '../components/ui/Badge';
import { Sparkline } from '../components/ui/Sparkline';
import { SignalChart } from '../components/charts/SignalChart';
import { DecisionDonut } from '../components/charts/DecisionDonut';
import '../styles/command-center.css';

/* -------------------------------------------------------------------------- */
/*  Small local pieces                                                         */
/* -------------------------------------------------------------------------- */

function DeltaPill({ value, goodWhenUp = true }: { value: string; goodWhenUp?: boolean }) {
  if (!value || value === '—') return <span className="cc-delta cc-delta--flat">No change</span>;
  const up = value.startsWith('+');
  const good = up === goodWhenUp;
  return (
    <span className={cx('cc-delta', good ? 'is-good' : 'is-bad')}>
      {up ? <ArrowUpRight size={11} aria-hidden="true" /> : <ArrowDownRight size={11} aria-hidden="true" />}
      {value.replace(/^[+-]/, '')}
    </span>
  );
}

function PostureGauge({ score, label }: { score: number; label: string }) {
  const radius = 61;
  const circumference = 2 * Math.PI * radius;
  const arc = circumference * 0.75;
  const filled = arc * (score / 100);
  return (
    <div className="posture-gauge" role="img" aria-label={`Overall security posture ${score} out of 100, ${label}`}>
      <svg viewBox="0 0 160 160" aria-hidden="true">
        <defs>
          <linearGradient id="posture-gauge-gradient" x1="16" y1="20" x2="144" y2="140" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#8ceaf5" />
            <stop offset="55%" stopColor="#53c8dc" />
            <stop offset="100%" stopColor="#9b8cff" />
          </linearGradient>
        </defs>
        <circle cx="80" cy="80" r="68" fill="none" stroke="rgba(137,163,204,0.07)" strokeWidth="1" strokeDasharray="2 5" />
        <circle
          cx="80"
          cy="80"
          r={radius}
          fill="none"
          stroke="rgba(137,163,204,0.12)"
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${arc} ${circumference}`}
          transform="rotate(135 80 80)"
        />
        <circle
          cx="80"
          cy="80"
          r={radius}
          fill="none"
          stroke="url(#posture-gauge-gradient)"
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${filled} ${circumference}`}
          transform="rotate(135 80 80)"
        />
      </svg>
      <div className="posture-gauge__center">
        <div className="posture-gauge__score-row">
          <span className="posture-gauge__score">{score}</span>
          <span className="posture-gauge__denom">/100</span>
        </div>
        <span className="posture-gauge__label">{label}</span>
      </div>
    </div>
  );
}

function ChartSkeleton() {
  const bars = [38, 52, 44, 63, 49, 72, 58, 84, 66, 76, 61, 70];
  return (
    <div className="cc-chart-skeleton" role="status" aria-label="Updating dashboard for selected time range">
      <div className="cc-chart-skeleton__legend">
        {[76, 62, 102, 126].map((width, index) => (
          <span key={index} className="skeleton" style={{ width, height: 12 }} />
        ))}
      </div>
      <div className="cc-chart-skeleton__bars" aria-hidden="true">
        {bars.map((height, index) => (
          <span key={index} className="skeleton" style={{ height: `${height}%` }} />
        ))}
      </div>
      <span className="sr-only">Updating the time window…</span>
    </div>
  );
}

function DonutSkeleton() {
  return (
    <div className="cc-donut-skeleton" role="status" aria-label="Updating decision outcomes">
      <span className="skeleton cc-donut-skeleton__ring" aria-hidden="true" />
      <div className="cc-donut-skeleton__lines" aria-hidden="true">
        {[90, 72, 84, 64].map((width, index) => (
          <span key={index} className="skeleton" style={{ width, height: 12 }} />
        ))}
      </div>
      <span className="sr-only">Updating decision outcomes…</span>
    </div>
  );
}

const ACTIVITY_ICONS: Record<ActivityKind, ReactNode> = {
  detection: <ShieldAlert size={12} />,
  policy: <ShieldCheck size={12} />,
  approval: <ClipboardCheck size={12} />,
  identity: <KeyRound size={12} />,
  system: <Settings size={12} />,
};

const ACTIVITY_LABELS: Record<ActivityKind, string> = {
  detection: 'Detection',
  policy: 'Policy',
  approval: 'Approval',
  identity: 'Identity',
  system: 'System',
};

const SEVERITY_RAIL: Record<Severity, string> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
};

/* -------------------------------------------------------------------------- */
/*  Command Center                                                             */
/* -------------------------------------------------------------------------- */

export default function CommandCenter() {
  const { pendingApprovalCount, pushToast } = useConsole();
  const { dashboardLoadingRange, dashboardError, loadDashboard } = useData();
  const [rangeId, setRangeId] = useState<TimeRangeId>('24h');
  const range = dashboardRanges[rangeId];
  const isLoading = dashboardLoadingRange === rangeId;
  const runtimeLabel = meta?.labels.liveRuntime ?? 'LIVE LOCAL';

  function changeRange(next: TimeRangeId) {
    if (next === rangeId) return;
    setRangeId(next);
    void loadDashboard(next);
  }

  const highRiskAgents = agents.filter((agent) => agent.riskLevel === 'high' || agent.riskLevel === 'critical').length;
  const activeAgents = agents.filter((agent) => agent.status === 'active').length;
  const healthyNodes = gatewayNodes.filter((node) => node.status === 'healthy').length;
  const approvedModels = models.filter((model) => model.status === 'approved').length;
  const connectedTools =
    tools.filter((tool) => tool.status === 'approved').length + mcpServers.filter((server) => server.status === 'connected').length;
  const highPriorityPending = approvals.filter(
    (approval) => approval.status === 'pending' && (approval.riskLevel === 'high' || approval.riskLevel === 'critical'),
  ).length;

  // Derived on each render from the live binding so refreshed incidents are reflected immediately.
  const recentIncidents = [...incidents]
    .sort(
      (a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime(),
    )
    .slice(0, 4);

  const metricCards: Array<{
    label: string;
    value: string;
    icon: ReactNode;
    href: string;
    tone: string;
    foot: ReactNode;
  }> = [
    {
      label: 'Protected agents',
      value: formatNumber(agents.length),
      icon: <Bot size={15} />,
      href: '/agents',
      tone: 'cyan',
      foot: (
        <span className="cc-metric__foot-text">
          {activeAgents} active · {highRiskAgents} high risk
        </span>
      ),
    },
    {
      label: 'Inspected requests',
      value: formatNumber(range.metrics.inspected),
      icon: <Activity size={15} />,
      href: '/audit',
      tone: 'blue',
      foot: (
        <>
          <DeltaPill value={range.deltas.inspected} />
          <span className="cc-metric__foot-text">vs prior period</span>
        </>
      ),
    },
    {
      label: 'Threats detected',
      value: formatNumber(range.metrics.threats),
      icon: <ShieldAlert size={15} />,
      href: '/threats',
      tone: 'amber',
      foot: (
        <>
          <DeltaPill value={range.deltas.threats} goodWhenUp={false} />
          <span className="cc-metric__foot-text">across {agents.length} agents</span>
        </>
      ),
    },
    {
      label: 'Requests blocked',
      value: formatNumber(range.metrics.blocked),
      icon: <ShieldX size={15} />,
      href: '/threats',
      tone: 'red',
      foot: (
        <>
          <DeltaPill value={range.deltas.blocked} goodWhenUp={false} />
          <span className="cc-metric__foot-text">policy-enforced stops</span>
        </>
      ),
    },
    {
      label: 'Registered models',
      value: formatNumber(models.length),
      icon: <Cpu size={15} />,
      href: '/models',
      tone: 'violet',
      foot: (
        <span className="cc-metric__foot-text">
          {providers.length} providers · {approvedModels} approved
        </span>
      ),
    },
    {
      label: 'Connected tools',
      value: formatNumber(connectedTools),
      icon: <Wrench size={15} />,
      href: '/tools',
      tone: 'blue',
      foot: (
        <span className="cc-metric__foot-text">
          {tools.filter((tool) => tool.status === 'approved').length} tools · {mcpServers.filter((server) => server.status === 'connected').length} MCP online
        </span>
      ),
    },
    {
      label: 'Active gateway nodes',
      value: formatNumber(gatewayNodes.length),
      icon: <Server size={15} />,
      href: '/gateway-nodes',
      tone: 'cyan',
      foot: (
        <span className="cc-metric__foot-text">
          {healthyNodes} healthy · {gatewayNodes.length - healthyNodes} degraded
        </span>
      ),
    },
    {
      label: 'Pending approvals',
      value: formatNumber(pendingApprovalCount),
      icon: <ClipboardCheck size={15} />,
      href: '/approvals',
      tone: 'amber',
      foot: (
        <span className="cc-metric__foot-text">
          {highPriorityPending} high priority · awaiting decision
        </span>
      ),
    },
  ];

  function exportSnapshot() {
    const snapshot = {
      notice: 'LIVE LOCAL runtime records from the local Agent Security Gateway V1.0 RC backend. Registry inventory is synthetic demo configuration.',
      generatedFor: 'Command Center',
      snapshotAt: new Date().toISOString(),
      provenance: meta?.provenance ?? null,
      range: { id: range.id, descriptor: range.descriptor, generatedAt: range.generatedAt, source: range.source },
      posture: range.posture,
      metrics: {
        ...range.metrics,
        protectedAgents: agents.length,
        registeredModels: models.length,
        connectedTools,
        activeGatewayNodes: gatewayNodes.length,
        pendingApprovals: pendingApprovalCount,
        policyEnforcementHealth: range.policyHealth,
      },
      decisionMix: range.decisionMix,
      series: range.series,
      recentIncidents: recentIncidents.map((incident) => ({
        id: incident.id,
        title: incident.title,
        severity: incident.severity,
        status: incident.status,
      })),
      securityActivity,
    };
    downloadJson(`asg-command-center-${range.id}.json`, snapshot);
    pushToast('Dashboard snapshot exported with live-runtime provenance.', 'info', 'Snapshot exported');
  }

  const rangeMeta = (
    <>
      <span className="row gap-6">
        <Clock size={12} aria-hidden="true" /> Generated {range.generatedAt ? formatFullDateTime(range.generatedAt) : '—'}
      </span>
      <span className="cc-meta-sep" aria-hidden="true" />
      <span>{range.descriptor}</span>
      <span className="cc-meta-sep" aria-hidden="true" />
      <span className="cc-meta-sim">
        <Activity size={11} aria-hidden="true" /> {runtimeLabel} runtime
      </span>
    </>
  );

  return (
    <div className="page cc-page" aria-busy={isLoading}>
      <PageHeader
        eyebrow="Security Operations"
        title="Command Center"
        description="A unified view of AI agent risk, inspected traffic and response readiness across the enterprise."
        meta={rangeMeta}
        actions={
          <>
            <SegmentedControl
              options={dashboardRangeOrder.map((id) => ({
                value: id,
                label: dashboardRanges[id].label,
                ariaLabel: `Show last ${dashboardRanges[id].label}`,
              }))}
              value={rangeId}
              onChange={changeRange}
              ariaLabel="Dashboard time range"
            />
            <Button variant="secondary" size="md" icon={<Download size={14} />} onClick={exportSnapshot}>
              Export snapshot
            </Button>
          </>
        }
      />

      {dashboardError && (
        <div className="notice notice--warning" role="alert" style={{ marginBottom: 14 }}>
          <ShieldAlert size={16} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">Dashboard range could not be refreshed</span>
            {dashboardError}{' '}
            <button type="button" className="link" onClick={() => void loadDashboard(rangeId)}>
              Retry {rangeId}
            </button>
          </div>
        </div>
      )}

      {range.metrics.inspected === 0 && range.metrics.threats === 0 && (
        <div className="notice" role="note" style={{ marginBottom: 14 }}>
          <Activity size={16} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">No gateway traffic in this window yet</span>
            {range.note ??
              'No gateway requests, decisions or detections have been recorded in this range. Counts are real fields from the local gateway — no demo figures are substituted.'}{' '}
            Registry inventory (agents, models, tools) is still shown as configured demo data. Send a request through{' '}
            <span className="mono">/v1/chat/completions</span> or <span className="mono">/mcp</span> with an agent API key, or widen the
            time range.
          </div>
        </div>
      )}

      {/* 1 · Posture + core metrics ------------------------------------------------ */}
      <section className="cc-overview" aria-label="Security posture and core metrics">
        <article className="panel cc-posture">
          <div className="cc-posture__head">
            <div>
              <p className="eyebrow">Overall security posture</p>
              <h2 className="cc-posture__heading">Control confidence</h2>
            </div>
            <Badge tone="neutral" size="sm" mono>
              HEURISTIC · LIVE RECORDS
            </Badge>
          </div>

          <div className="cc-posture__body">
            <PostureGauge score={range.posture.score} label={range.posture.label} />
            <div className="cc-posture__side">
              <div className="cc-posture__status-row">
                <Badge tone={range.posture.score >= 82 ? 'success' : 'warning'} dot size="lg">
                  {range.posture.label}
                </Badge>
                <span className={cx('cc-trend', range.posture.trend >= 0 ? 'is-up' : 'is-down')}>
                  {range.posture.trend >= 0 ? <ArrowUpRight size={12} aria-hidden="true" /> : <ArrowDownRight size={12} aria-hidden="true" />}
                  {range.posture.trend >= 0 ? '+' : ''}
                  {range.posture.trend} pts
                  <span className="cc-trend__muted">vs prior period</span>
                </span>
              </div>
              <p className="cc-posture__copy">
                {range.note
                  ? range.note
                  : range.posture.score >= 82
                    ? 'Open incident severity, expired approvals, policy enablement and audit integrity are within the controlled range for this window. Review the subscores and open incidents for detail.'
                    : 'Open incident severity or approval hygiene is weighing on the posture score for this window. Review the subscores and the oldest open incidents.'}
              </p>
              <div className="cc-posture__formula">
                <span>4 control domains</span>
                <span className="cc-posture__formula-dot" aria-hidden="true" />
                <span>weighted heuristic</span>
                <span className="cc-posture__formula-dot" aria-hidden="true" />
                <span>0–100</span>
              </div>
            </div>
          </div>

          <div className="cc-posture__scores">
            {range.posture.subscores.map((subscore) => (
              <div className="cc-subscore" key={subscore.label} title={subscore.note}>
                <div className="cc-subscore__top">
                  <span className="cc-subscore__label">{subscore.label}</span>
                  <span className="cc-subscore__value mono">{subscore.value}</span>
                </div>
                <div className="meter" aria-hidden="true">
                  <div
                    className={cx('meter__fill', subscore.value < 80 ? 'meter__fill--amber' : '')}
                    style={{ width: `${subscore.value}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </article>

        <div className="cc-metrics" aria-label="Core console metrics">
          {metricCards.map((metric) => (
            <Link
              key={metric.label}
              to={metric.href}
              className={cx('cc-metric', `cc-metric--${metric.tone}`, isLoading && 'is-refreshing')}
              aria-label={`${metric.label}: ${metric.value}`}
            >
              <div className="cc-metric__head">
                <span className="cc-metric__label">{metric.label}</span>
                <span className="cc-metric__icon" aria-hidden="true">
                  {metric.icon}
                </span>
              </div>
              <div className="cc-metric__value">{metric.value}</div>
              <div className="cc-metric__foot">{metric.foot}</div>
            </Link>
          ))}
        </div>
      </section>

      {/* 2 · Risk signals ---------------------------------------------------------- */}
      <section className="cc-risk-grid" aria-label="Risk signals">
        <Link to="/threats" className="panel cc-risk cc-risk--amber" aria-label="Sensitive data violations: see threat signals">
          <div className="cc-risk__top">
            <span className="cc-risk__label">
              <span className="cc-risk__icon" aria-hidden="true">
                <Database size={15} />
              </span>
              Sensitive data violations
            </span>
            <Sparkline values={range.series.map((point) => point.sensitive)} tone="amber" ariaLabel="Sensitive data violation trend" />
          </div>
          <div className="cc-risk__value-row">
            <span className="cc-risk__value">{formatNumber(range.metrics.sensitive)}</span>
            <DeltaPill value={range.deltas.sensitive} goodWhenUp={false} />
            <span className="cc-risk__delta-note">vs prior period</span>
          </div>
          <p className="cc-risk__caption">DLP matches across outbound content, tool output and sensitive fields.</p>
          <span className="cc-risk__link">
            Review DLP signals <ArrowUpRight size={12} aria-hidden="true" />
          </span>
        </Link>

        <Link to="/threats" className="panel cc-risk cc-risk--violet" aria-label="Unauthorized tool calls: see threat signals">
          <div className="cc-risk__top">
            <span className="cc-risk__label">
              <span className="cc-risk__icon" aria-hidden="true">
                <Wrench size={15} />
              </span>
              Unauthorized tool calls
            </span>
            <Sparkline values={range.series.map((point) => point.unauthorized)} tone="violet" ariaLabel="Unauthorized tool call trend" />
          </div>
          <div className="cc-risk__value-row">
            <span className="cc-risk__value">{formatNumber(range.metrics.unauthorized)}</span>
            <DeltaPill value={range.deltas.unauthorized} goodWhenUp={false} />
            <span className="cc-risk__delta-note">vs prior period</span>
          </div>
          <p className="cc-risk__caption">Tool misuse and undeclared invocations blocked or gated for approval.</p>
          <span className="cc-risk__link">
            Review tool signals <ArrowUpRight size={12} aria-hidden="true" />
          </span>
        </Link>

        <Link to="/policies" className="panel cc-risk cc-risk--green" aria-label="Policy chain enablement: review policies">
          <div className="cc-risk__top">
            <span className="cc-risk__label">
              <span className="cc-risk__icon" aria-hidden="true">
                <ShieldCheck size={15} />
              </span>
              Policy chain enablement
            </span>
            <Sparkline
              values={[range.policyHealth - 0.5, range.policyHealth - 0.3, range.policyHealth - 0.4, range.policyHealth - 0.1, range.policyHealth]}
              tone="green"
              ariaLabel="Policy enforcement health trend"
            />
          </div>
          <div className="cc-risk__value-row">
            <span className="cc-risk__value">{formatPercent(range.policyHealth, 1)}</span>
            <span className="cc-risk__status">
              <span className="status-dot status-dot--green" aria-hidden="true" /> {policies.filter((policy) => policy.enabled).length} of {policies.length} enabled
            </span>
          </div>
          <p className="cc-risk__caption">Share of registered policies enabled in the live evaluation chain. The default-deny fallback is enforced.</p>
          <span className="cc-risk__link">
            Inspect enforcement posture <ArrowUpRight size={12} aria-hidden="true" />
          </span>
        </Link>
      </section>

      {/* 3 · Chart + decisions ----------------------------------------------------- */}
      <section className="cc-analytics" aria-label="Security analytics">
        <article className="panel cc-chart-card">
          <div className="panel__header">
            <div>
              <h2 className="panel__title">
                Security signal activity
                <span className="cc-demo-inline">
                  <Activity size={11} aria-hidden="true" /> {runtimeLabel} records
                </span>
              </h2>
              <p className="panel__subtitle">
                {range.descriptor} · switch between signals and inspected request volume; hover or focus to inspect a bucket.
              </p>
            </div>
          </div>
          <div className="panel__body">
            {isLoading ? <ChartSkeleton /> : <SignalChart key={rangeId} series={range.series} />}
          </div>
        </article>

        <article className="panel cc-decision-card">
          <div className="panel__header">
            <div>
              <h2 className="panel__title">Decision outcomes</h2>
              <p className="panel__subtitle">Gateway response mix after policy and detection evaluation.</p>
            </div>
            <Badge tone="success" size="sm" mono>
              LIVE
            </Badge>
          </div>
          <div className="panel__body">{isLoading ? <DonutSkeleton /> : <DecisionDonut mix={range.decisionMix} />}</div>
        </article>
      </section>

      {/* 4 · Incidents + timeline -------------------------------------------------- */}
      <section className="cc-operations" aria-label="Operational follow-up">
        <article className="panel cc-incidents">
          <div className="panel__header">
            <div>
              <h2 className="panel__title">
                Recent critical incidents
                <Badge tone="critical" size="sm" dot>
                  {incidents.filter((incident) => incident.severity === 'critical').length} critical
                </Badge>
              </h2>
              <p className="panel__subtitle">Critical and high-severity cases that need an owner decision or investigation step.</p>
            </div>
            <Link to="/incidents" className="link cc-view-all">
              View all incidents <ArrowUpRight size={13} aria-hidden="true" />
            </Link>
          </div>
          <div className="cc-incident-list">
            {recentIncidents.map((incident) => {
              const agent = agents.find((item) => item.id === incident.agentId);
              return (
                <Link
                  key={incident.id}
                  to={`/incidents/${incident.id}`}
                  className="cc-incident"
                  aria-label={`Open incident ${incident.id.toUpperCase()}: ${incident.title}`}
                >
                  <span className={cx('cc-incident__rail', `cc-incident__rail--${SEVERITY_RAIL[incident.severity]}`)} aria-hidden="true" />
                  <span className="cc-incident__main">
                    <span className="cc-incident__topline">
                      <span className="id-text">{incident.id.toUpperCase()}</span>
                      <SeverityBadge level={incident.severity} />
                      <span className="cc-incident__agent">
                        <Bot size={11} aria-hidden="true" /> {agent?.name ?? incident.agentId}
                      </span>
                    </span>
                    <span className="cc-incident__title">{incident.title}</span>
                    <span className="cc-incident__meta">
                      <span>Owner · {incident.owner}</span>
                      <span className="cc-incident__meta-sep" aria-hidden="true" />
                      <span>Updated {formatRelative(incident.updatedAt)}</span>
                      <span className="cc-incident__meta-sep" aria-hidden="true" />
                      <span>{incident.threatIds.length} linked detection{incident.threatIds.length === 1 ? '' : 's'}</span>
                    </span>
                  </span>
                  <span className="cc-incident__side">
                    <IncidentStatusBadge status={incident.status} />
                    <ChevronRight size={15} className="cc-incident__chevron" aria-hidden="true" />
                  </span>
                </Link>
              );
            })}
          </div>
          <div className="cc-incidents__foot">
            <span>
              <ShieldAlert size={12} aria-hidden="true" /> Priority cases are correlated from real gateway detections and linked to the threat queue.
            </span>
            <Link to="/threats" className="link link--muted">
              Threat queue <ArrowUpRight size={12} aria-hidden="true" />
            </Link>
          </div>
        </article>

        <article className="panel cc-activity">
          <div className="panel__header">
            <div>
              <h2 className="panel__title">Security activity timeline</h2>
              <p className="panel__subtitle">Latest recorded policy, detection and approval events.</p>
            </div>
            <Link to="/audit" className="link cc-view-all">
              Audit trail <ArrowUpRight size={13} aria-hidden="true" />
            </Link>
          </div>
          <ol className="cc-timeline">
            {securityActivity.slice(0, 6).map((item) => (
              <li key={item.id} className={cx('cc-activity-item', `cc-activity-item--${item.kind}`)}>
                <span className="cc-activity-item__marker" aria-hidden="true">
                  {ACTIVITY_ICONS[item.kind]}
                </span>
                <Link to={item.href ?? '/audit'} className="cc-activity-item__body">
                  <span className="cc-activity-item__top">
                    <span className="cc-activity-item__kind">{ACTIVITY_LABELS[item.kind]}</span>
                    <span className="cc-activity-item__time">{formatRelative(item.timestamp)}</span>
                  </span>
                  <span className="cc-activity-item__title">{item.title}</span>
                  <span className="cc-activity-item__detail">{item.detail}</span>
                </Link>
              </li>
            ))}
          </ol>
          <div className="cc-activity__foot">
            <span>
              <Activity size={11} aria-hidden="true" /> Activity stream is derived from live audit events.
            </span>
            <Link to="/audit" className="link">
              Open audit logs <ArrowUpRight size={12} aria-hidden="true" />
            </Link>
          </div>
        </article>
      </section>

      <div className="cc-disclaimer">
        <Activity size={12} aria-hidden="true" />
        <p>
          <strong>Data provenance.</strong> Metrics, charts, decisions, incidents and activity are computed from real local gateway
          records in the last {range.label.toLowerCase().replace('last ', '')} ({gatewayRoutes.length} configured routes · {threats.length}{' '}
          recorded detections · {incidents.length} incidents in the current snapshot). Registry inventory (agents, models, tools) is
          synthetic {meta?.labels.registry ?? 'DEMO REGISTRY'} configuration seeded for this RC. No external AI services are contacted.
        </p>
      </div>
    </div>
  );
}
