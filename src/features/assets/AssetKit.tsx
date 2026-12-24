import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowUpRight,
  Eye,
  FileText,
  Lock,
  PencilLine,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  TriangleAlert,
} from 'lucide-react';
import {
  AgentStatusBadge,
  Badge,
  PolicyActionBadge,
  RiskBadge,
  type BadgeTone,
} from '../../components/ui';
import { agentById, policyById } from '../../data';
import type {
  Agent,
  DataSource,
  GatewayNode,
  GatewayRoute,
  McpServer,
  ModelStatus,
  Policy,
  Provider,
  Severity,
  Tool,
  ToolStatus,
} from '../../types';
import { cx, initials } from '../../lib/format';
import { orderedPolicies } from './assetUtils';

/* -------------------------------------------------------------------------- */
/*  Summary strip                                                              */
/* -------------------------------------------------------------------------- */

export type SummaryTone = 'default' | 'accent' | 'success' | 'warning' | 'danger' | 'violet' | 'info';

export interface SummaryItem {
  key: string;
  label: string;
  value: ReactNode;
  note?: ReactNode;
  icon?: ReactNode;
  tone?: SummaryTone;
}

export function SummaryStrip({
  items,
  columns = 6,
  label = 'Summary metrics',
}: {
  items: SummaryItem[];
  columns?: 4 | 5 | 6;
  label?: string;
}) {
  return (
    <div className={cx('asset-summary', `asset-summary--${columns}`)} role="group" aria-label={label}>
      {items.map((item) => (
        <div key={item.key} className={cx('asset-stat', `asset-stat--${item.tone ?? 'default'}`)}>
          <div className="asset-stat__top">
            <span className="asset-stat__label">{item.label}</span>
            {item.icon && (
              <span className="asset-stat__icon" aria-hidden="true">
                {item.icon}
              </span>
            )}
          </div>
          <div className="asset-stat__value">{item.value}</div>
          {item.note && <div className="asset-stat__note">{item.note}</div>}
        </div>
      ))}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/*  Status badges (asset-specific tones layered on shared Badge)               */
/* -------------------------------------------------------------------------- */

type BadgeSize = 'sm' | 'md' | 'lg';

const modelStatusMeta: Record<ModelStatus, { label: string; tone: BadgeTone }> = {
  approved: { label: 'Approved', tone: 'success' },
  restricted: { label: 'Restricted', tone: 'warning' },
  review: { label: 'In review', tone: 'violet' },
};

export function ModelStatusBadge({ status, size = 'sm' }: { status: ModelStatus; size?: BadgeSize }) {
  const meta = modelStatusMeta[status];
  return (
    <Badge tone={meta.tone} dot size={size}>
      {meta.label}
    </Badge>
  );
}

export function ToolStatusBadge({ status, size = 'sm' }: { status: ToolStatus; size?: BadgeSize }) {
  const meta = modelStatusMeta[status];
  return (
    <Badge tone={meta.tone} dot size={size}>
      {meta.label}
    </Badge>
  );
}

const mcpStatusMeta: Record<McpServer['status'], { label: string; tone: BadgeTone }> = {
  connected: { label: 'Connected', tone: 'success' },
  degraded: { label: 'Degraded', tone: 'warning' },
  review: { label: 'In review', tone: 'violet' },
};

export function McpStatusBadge({ status, size = 'sm' }: { status: McpServer['status']; size?: BadgeSize }) {
  const meta = mcpStatusMeta[status];
  return (
    <Badge tone={meta.tone} dot size={size}>
      {meta.label}
    </Badge>
  );
}

export function TrustBadge({ trust, size = 'sm' }: { trust: McpServer['trust']; size?: BadgeSize }) {
  return (
    <Badge
      tone={trust === 'verified' ? 'success' : 'warning'}
      size={size}
      icon={trust === 'verified' ? <ShieldCheck size={10} /> : <ShieldAlert size={10} />}
    >
      {trust === 'verified' ? 'Verified' : 'Trust pending'}
    </Badge>
  );
}

export function SourceStatusBadge({ status, size = 'sm' }: { status: DataSource['status']; size?: BadgeSize }) {
  const meta = mcpStatusMeta[status];
  return (
    <Badge tone={meta.tone} dot size={size}>
      {meta.label}
    </Badge>
  );
}

const nodeStatusMeta: Record<GatewayNode['status'], { label: string; tone: BadgeTone }> = {
  healthy: { label: 'Healthy', tone: 'success' },
  degraded: { label: 'Degraded', tone: 'warning' },
  offline: { label: 'Offline', tone: 'danger' },
};

export function NodeStatusBadge({ status, size = 'sm' }: { status: GatewayNode['status']; size?: BadgeSize }) {
  const meta = nodeStatusMeta[status];
  return (
    <Badge tone={meta.tone} dot size={size}>
      {meta.label}
    </Badge>
  );
}

const routeStatusMeta: Record<GatewayRoute['status'], { label: string; tone: BadgeTone }> = {
  active: { label: 'Active', tone: 'success' },
  paused: { label: 'Paused', tone: 'warning' },
  draft: { label: 'Draft', tone: 'neutral' },
};

export function RouteStatusBadge({ status, size = 'sm' }: { status: GatewayRoute['status']; size?: BadgeSize }) {
  const meta = routeStatusMeta[status];
  return (
    <Badge tone={meta.tone} dot size={size}>
      {meta.label}
    </Badge>
  );
}

export function ProviderStatusBadge({ status, size = 'sm' }: { status: Provider['status']; size?: BadgeSize }) {
  return (
    <Badge tone={status === 'connected' ? 'success' : 'warning'} dot size={size}>
      {status === 'connected' ? 'Connected' : 'Degraded'}
    </Badge>
  );
}

const classificationMeta: Record<DataSource['classificationLevel'], { tone: BadgeTone; icon: ReactNode }> = {
  Internal: { tone: 'neutral', icon: <FileText size={10} /> },
  Confidential: { tone: 'warning', icon: <ShieldAlert size={10} /> },
  Restricted: { tone: 'danger', icon: <Lock size={10} /> },
};

export function ClassificationBadge({
  level,
  label,
  size = 'sm',
}: {
  level: DataSource['classificationLevel'];
  label?: string;
  size?: BadgeSize;
}) {
  const meta = classificationMeta[level];
  return (
    <Badge tone={meta.tone} size={size} icon={meta.icon} title={`Classification: ${label ?? level}`}>
      {label ?? level}
    </Badge>
  );
}

const sensitivityText: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

const sensitivityTone: Record<Severity, BadgeTone> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
};

export function SensitivityBadge({ level, size = 'sm' }: { level: Severity; size?: BadgeSize }) {
  return (
    <Badge tone={sensitivityTone[level]} size={size} dot title={`Data sensitivity: ${sensitivityText[level]}`}>
      {sensitivityText[level]} sensitivity
    </Badge>
  );
}

const toolTypeMeta: Record<Tool['type'], { tone: BadgeTone; icon: ReactNode }> = {
  Read: { tone: 'info', icon: <Eye size={10} /> },
  Write: { tone: 'accent', icon: <PencilLine size={10} /> },
  Execute: { tone: 'violet', icon: <Terminal size={10} /> },
};

export function ToolTypeBadge({ type, size = 'sm' }: { type: Tool['type']; size?: BadgeSize }) {
  const meta = toolTypeMeta[type];
  return (
    <Badge tone={meta.tone} size={size} icon={meta.icon}>
      {type}
    </Badge>
  );
}

export function MethodBadge({ method }: { method: GatewayRoute['method'] }) {
  return (
    <Badge tone={method === 'POST' ? 'accent' : 'info'} size="sm" mono>
      {method}
    </Badge>
  );
}

export function FocusNotFound({ focus, onClear }: { focus: string; onClear: () => void }) {
  return (
    <div className="notice notice--warning asset-focus-missing" role="status">
      <TriangleAlert size={15} className="notice__icon" aria-hidden="true" />
      <div>
        <span className="notice__title">No inventory record matches this focus link</span>
        <span className="id-text">{focus}</span> is not part of the configured demo registry. The record may have been
        removed, or the link may be mistyped.{' '}
        <button type="button" className="link" onClick={onClear}>
          Clear focus
        </button>
      </div>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/*  Avatars, agent stacks and linked-record rows                              */
/* -------------------------------------------------------------------------- */

const AVATAR_TONES = ['cyan', 'violet', 'blue', 'green', 'amber', 'pink'] as const;

function avatarTone(seed: string): (typeof AVATAR_TONES)[number] {
  let value = 0;
  for (const char of seed) value = (value * 31 + char.charCodeAt(0)) % 9973;
  return AVATAR_TONES[value % AVATAR_TONES.length];
}

export function AssetAvatar({
  name,
  size = 'sm',
}: {
  name: string;
  size?: 'xs' | 'sm' | 'md' | 'lg';
}) {
  return (
    <span
      className={cx('asset-avatar', `asset-avatar--${size}`, `asset-avatar--${avatarTone(name)}`)}
      aria-hidden="true"
    >
      {initials(name)}
    </span>
  );
}

export function AgentStack({ ids, max = 2 }: { ids: string[]; max?: number }) {
  const list = ids.map((id) => agentById.get(id)).filter((agent): agent is Agent => Boolean(agent));
  if (list.length === 0) {
    return (
      <span className="asset-unassigned" title="No agents are currently bound">
        None
      </span>
    );
  }
  const visible = list.slice(0, max);
  return (
    <span
      className="asset-agent-stack"
      title={`Used by ${list.length} agent${list.length === 1 ? '' : 's'}: ${list.map((agent) => agent.name).join(', ')}`}
    >
      <span className="asset-agent-stack__avatars" aria-hidden="true">
        {visible.map((agent) => (
          <AssetAvatar key={agent.id} name={agent.name} size="xs" />
        ))}
      </span>
      <span className="asset-agent-stack__count">{list.length}</span>
      <span className="sr-only">
        {list.length} linked agent{list.length === 1 ? '' : 's'}: {list.map((agent) => agent.name).join(', ')}
      </span>
    </span>
  );
}

export function AgentLinkRow({ agentId, note }: { agentId: string; note?: ReactNode }) {
  const agent = agentById.get(agentId);
  if (!agent) return null;
  return (
    <Link to={`/agents/${agent.id}`} className="asset-linked-row" aria-label={`Open agent ${agent.name}`}>
      <AssetAvatar name={agent.name} size="md" />
      <span className="asset-linked-row__main">
        <span className="asset-linked-row__title">{agent.name}</span>
        <span className="asset-linked-row__sub">
          <span className="id-text">{agent.id}</span> · {agent.owner.team}
          {note ? <> · {note}</> : null}
        </span>
      </span>
      <AgentStatusBadge status={agent.status} />
      <RiskBadge level={agent.riskLevel} size="sm" />
      <ArrowUpRight size={13} className="asset-linked-row__arrow" aria-hidden="true" />
    </Link>
  );
}

/* -------------------------------------------------------------------------- */
/*  Linked policy list                                                         */
/* -------------------------------------------------------------------------- */

export function PolicyLinkList({
  ids,
  ordered = false,
  emptyText = 'No policies are linked to this asset.',
}: {
  ids: string[];
  ordered?: boolean;
  emptyText?: string;
}) {
  const list = ordered
    ? orderedPolicies(ids)
    : ids.map((id) => policyById.get(id)).filter((policy): policy is Policy => Boolean(policy));
  if (list.length === 0) {
    return (
      <div className="asset-inline-empty">
        <ShieldAlert size={14} aria-hidden="true" />
        <span>{emptyText}</span>
      </div>
    );
  }
  return (
    <ol className="asset-policy-list">
      {list.map((policy, index) => (
        <li key={policy.id}>
          <Link
            to={`/policies?focus=${policy.id}`}
            className="asset-policy-row"
            aria-label={`Open policy ${policy.name}`}
          >
            <span className="asset-policy-row__index" aria-hidden="true">
              {String(index + 1).padStart(2, '0')}
            </span>
            <span className="asset-policy-row__main">
              <span className="asset-policy-row__name">{policy.name}</span>
              <span className="asset-policy-row__meta">
                <span className="id-text">{policy.id}</span> · {policy.category} · priority {policy.priority}
              </span>
            </span>
            <PolicyActionBadge action={policy.action} size="sm" />
            <ArrowUpRight size={12} className="asset-linked-row__arrow" aria-hidden="true" />
          </Link>
        </li>
      ))}
    </ol>
  );
}

/* -------------------------------------------------------------------------- */
/*  Drawer building blocks                                                     */
/* -------------------------------------------------------------------------- */

export function DetailSection({
  title,
  subtitle,
  icon,
  action,
  children,
  className,
}: {
  title: string;
  subtitle?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cx('asset-detail-section', className)}>
      <header className="asset-detail-section__head">
        <div className="asset-detail-section__heading">
          <h3 className="asset-detail-section__title">
            {icon && (
              <span className="asset-detail-section__icon" aria-hidden="true">
                {icon}
              </span>
            )}
            {title}
          </h3>
          {subtitle && <p className="asset-detail-section__sub">{subtitle}</p>}
        </div>
        {action && <div className="asset-detail-section__action">{action}</div>}
      </header>
      {children}
    </section>
  );
}

export function LoadBar({
  value,
  label,
  tone = 'auto',
  compact = false,
  ariaLabel,
}: {
  value: number;
  label?: string;
  tone?: 'auto' | 'cyan' | 'green' | 'amber' | 'red';
  compact?: boolean;
  ariaLabel?: string;
}) {
  const resolved = tone === 'auto' ? (value >= 85 ? 'red' : value >= 70 ? 'amber' : 'cyan') : tone;
  const safe = Math.min(100, Math.max(0, value));
  return (
    <span
      className={cx('asset-load', compact && 'asset-load--compact')}
      role="meter"
      aria-label={ariaLabel ?? (label ? `${label} utilization` : 'Utilization')}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={value}
      aria-valuetext={`${value}%`}
    >
      {label && <span className="asset-load__label">{label}</span>}
      <span className="asset-load__track" aria-hidden="true">
        <span className={cx('asset-load__fill', `asset-load__fill--${resolved}`)} style={{ width: `${safe}%` }} />
      </span>
      <span className="asset-load__value tabular">{value}%</span>
    </span>
  );
}
