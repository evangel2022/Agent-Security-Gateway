import type { ReactNode } from 'react';
import type {
  AgentStatus,
  ApprovalStatus,
  DetectionResult,
  EnforcementResult,
  IncidentStatus,
  PolicyAction,
  PolicyStatus,
  Severity,
} from '../../types';
import {
  approvalStatusLabels,
  enforcementLabels,
  incidentStatusLabels,
  policyActionLabels,
  severityLabels,
} from '../../lib/format';

export type BadgeTone =
  | 'neutral'
  | 'info'
  | 'accent'
  | 'success'
  | 'warning'
  | 'danger'
  | 'violet'
  | 'critical'
  | 'high'
  | 'medium'
  | 'low';

export interface BadgeProps {
  tone?: BadgeTone;
  size?: 'sm' | 'md' | 'lg';
  mono?: boolean;
  dot?: boolean;
  icon?: ReactNode;
  children: ReactNode;
  className?: string;
  title?: string;
}

export function Badge({ tone = 'neutral', size = 'md', mono, dot, icon, children, className, title }: BadgeProps) {
  return (
    <span
      className={[
        'badge',
        `badge--${tone}`,
        size === 'sm' ? 'badge--sm' : size === 'lg' ? 'badge--lg' : '',
        mono ? 'badge--mono' : '',
        className ?? '',
      ]
        .filter(Boolean)
        .join(' ')}
      title={title}
    >
      {dot && <span className="badge__dot" aria-hidden="true" />}
      {icon && (
        <span className="badge__icon" aria-hidden="true">
          {icon}
        </span>
      )}
      {children}
    </span>
  );
}

export function SeverityBadge({
  level,
  prefix,
  dot = true,
  size = 'md',
}: {
  level: Severity;
  prefix?: string;
  dot?: boolean;
  size?: 'sm' | 'md' | 'lg';
}) {
  return (
    <Badge tone={level} dot={dot} size={size}>
      {prefix ? `${prefix} ${severityLabels[level]}` : severityLabels[level]}
    </Badge>
  );
}

export function RiskBadge({ level, size = 'md' }: { level: Severity; size?: 'sm' | 'md' | 'lg' }) {
  return (
    <Badge tone={level} dot size={size} title={`Risk level: ${severityLabels[level]}`}>
      {severityLabels[level]} risk
    </Badge>
  );
}

const detectionTone: Record<DetectionResult, BadgeTone> = {
  detected: 'accent',
  inconclusive: 'warning',
  missed: 'danger',
};

export function DetectionBadge({ result }: { result: DetectionResult }) {
  const label = result === 'detected' ? 'Detected' : result === 'inconclusive' ? 'Inconclusive' : 'Missed';
  return (
    <Badge tone={detectionTone[result]} dot size="sm">
      {label}
    </Badge>
  );
}

const enforcementTone: Record<EnforcementResult, BadgeTone> = {
  blocked: 'danger',
  redacted: 'warning',
  pending_approval: 'violet',
  allowed: 'success',
  logged: 'neutral',
  approved_executed: 'success',
  approval_revalidation_failed: 'danger',
};

export function OutcomeBadge({ result, size = 'sm' }: { result: EnforcementResult; size?: 'sm' | 'md' | 'lg' }) {
  return (
    <Badge tone={enforcementTone[result]} dot size={size}>
      {enforcementLabels[result]}
    </Badge>
  );
}

const actionTone: Record<PolicyAction, BadgeTone> = {
  allow: 'success',
  deny: 'danger',
  redact: 'warning',
  approval: 'violet',
};

export function PolicyActionBadge({ action, size = 'md' }: { action: PolicyAction; size?: 'sm' | 'md' | 'lg' }) {
  return (
    <Badge tone={actionTone[action]} size={size}>
      {policyActionLabels[action]}
    </Badge>
  );
}

const incidentTone: Record<IncidentStatus, BadgeTone> = {
  open: 'danger',
  investigating: 'warning',
  contained: 'accent',
  resolved: 'success',
};

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  return (
    <Badge tone={incidentTone[status]} dot>
      {incidentStatusLabels[status]}
    </Badge>
  );
}

const approvalTone: Record<ApprovalStatus, BadgeTone> = {
  pending: 'warning',
  approved: 'success',
  denied: 'danger',
  expired: 'neutral',
};

export function ApprovalStatusBadge({ status }: { status: ApprovalStatus }) {
  return (
    <Badge tone={approvalTone[status]} dot>
      {approvalStatusLabels[status]}
    </Badge>
  );
}

const policyStatusTone: Record<PolicyStatus, BadgeTone> = {
  enforced: 'success',
  monitoring: 'warning',
  draft: 'neutral',
};

export function PolicyStatusBadge({ status }: { status: PolicyStatus }) {
  return (
    <Badge tone={policyStatusTone[status]} dot size="sm">
      {status === 'enforced' ? 'Enforced' : status === 'monitoring' ? 'Monitoring' : 'Draft'}
    </Badge>
  );
}

const agentTone: Record<AgentStatus, BadgeTone> = {
  active: 'success',
  idle: 'neutral',
  review: 'warning',
};

export function AgentStatusBadge({ status }: { status: AgentStatus }) {
  return (
    <Badge tone={agentTone[status]} dot size="sm">
      {status === 'active' ? 'Active' : status === 'idle' ? 'Idle' : 'Review'}
    </Badge>
  );
}

export function DemoTag({ label = 'Demo registry' }: { label?: string }) {
  return (
    <span className="demo-tag" title="Provenance tag — see the data provenance ribbon for whether this view is live local runtime or seeded demo registry">
      <span className="demo-tag__dot" aria-hidden="true" />
      {label}
    </span>
  );
}

