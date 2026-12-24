import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { UserRound } from 'lucide-react';
import { Badge, CopyButton } from '../../components/ui';
import type { BadgeTone } from '../../components/ui';
import type { AuditOutcome, TimelineStep, TimelineStepStatus } from '../../types';
import { formatFullDateTime, formatTimeSeconds } from '../../lib/format';

/* -------------------------------------------------------------------------- */
/*  Investigation-specific primitives (shared by the four investigation pages) */
/* -------------------------------------------------------------------------- */

export type InvTone = 'neutral' | 'accent' | 'danger' | 'warning' | 'violet' | 'success' | 'info';

export interface InvStatProps {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: InvTone;
  icon?: ReactNode;
}

/** One compact cell of a summary strip. Kept dense — label, value, one hint line. */
export function InvStat({ label, value, hint, tone = 'neutral', icon }: InvStatProps) {
  return (
    <div className={`inv-stat inv-stat--${tone}`}>
      <span className="inv-stat__label">
        {icon && (
          <span className="inv-stat__icon" aria-hidden="true">
            {icon}
          </span>
        )}
        {label}
      </span>
      <span className="inv-stat__value tabular">{value}</span>
      {hint && <span className="inv-stat__hint">{hint}</span>}
    </div>
  );
}

const TIMELINE_META: Record<TimelineStepStatus, { label: string; tone: BadgeTone }> = {
  completed: { label: 'Completed', tone: 'success' },
  flagged: { label: 'Flagged', tone: 'warning' },
  blocked: { label: 'Blocked', tone: 'danger' },
  redacted: { label: 'Redacted', tone: 'warning' },
  pending: { label: 'Pending', tone: 'violet' },
  failed: { label: 'Failed', tone: 'danger' },
};

export function TimelineStatusBadge({ status }: { status: TimelineStepStatus }) {
  const meta = TIMELINE_META[status];
  return (
    <Badge tone={meta.tone} dot size="sm">
      {meta.label}
    </Badge>
  );
}

const OUTCOME_META: Record<AuditOutcome, { label: string; tone: BadgeTone }> = {
  success: { label: 'Success', tone: 'success' },
  blocked: { label: 'Blocked', tone: 'danger' },
  redacted: { label: 'Redacted', tone: 'warning' },
  pending: { label: 'Pending', tone: 'violet' },
  flagged: { label: 'Flagged', tone: 'warning' },
  failed: { label: 'Failed', tone: 'danger' },
};

export function AuditOutcomeBadge({ outcome }: { outcome: AuditOutcome }) {
  const meta = OUTCOME_META[outcome];
  return (
    <Badge tone={meta.tone} dot size="sm">
      {meta.label}
    </Badge>
  );
}

const REDACTION_META: Record<'none' | 'applied' | 'metadata_only', { label: string; tone: BadgeTone }> = {
  applied: { label: 'Applied', tone: 'info' },
  metadata_only: { label: 'Metadata only', tone: 'neutral' },
  none: { label: 'None', tone: 'neutral' },
};

export function RedactionBadge({ redaction }: { redaction: 'none' | 'applied' | 'metadata_only' }) {
  const meta = REDACTION_META[redaction];
  return (
    <Badge tone={meta.tone} size="sm">
      {meta.label}
    </Badge>
  );
}

export interface IdValueProps {
  value: string;
  /** Human label used for copy + link accessible names, e.g. "Trace ID". */
  label?: string;
  to?: string;
  copy?: boolean;
  tone?: 'default' | 'accent';
}

/** Monospace identifier with CopyButton and an optional internal link. */
export function IdValue({ value, label, to, copy = true, tone = 'default' }: IdValueProps) {
  const display = value && value.trim() ? value : '—';
  const text = (
    <span className={tone === 'accent' ? 'id-text id-text--accent' : 'id-text'}>{display}</span>
  );
  return (
    <span className="inv-idval">
      {to ? (
        <Link
          to={to}
          className="inv-idval__link"
          aria-label={`Open ${label ?? 'record'} ${value}`}
          onClick={(event) => event.stopPropagation()}
        >
          {text}
        </Link>
      ) : (
        text
      )}
      {copy && value && value !== '—' && <CopyButton value={value} label={label ?? value} />}
    </span>
  );
}

export interface RequestTimelineProps {
  steps: TimelineStep[];
  variant?: 'full' | 'compact';
  testId?: string;
  /** Show inline CopyButton controls for reference IDs (defaults to on for the full variant). */
  copyRefs?: boolean;
}

/** Trace clock with millisecond precision so sub-second ordering is visible. */
function formatTraceTime(iso: string): string {
  return `${formatTimeSeconds(iso)}.${String(new Date(iso).getUTCMilliseconds()).padStart(3, '0')}`;
}

/**
 * The eight-step request trace, rendered strictly in step order. Shared by the incident
 * cockpit (full) and the audit request drawer (compact).
 */
export function RequestTimeline({ steps, variant = 'full', testId, copyRefs }: RequestTimelineProps) {
  const ordered = [...steps].sort((a, b) => a.step - b.step);
  const showCopy = copyRefs ?? variant === 'full';

  return (
    <ol className={`inv-timeline inv-timeline--${variant}`} data-testid={testId} aria-label="Request timeline">
      {ordered.map((step) => {
        const hasRef = step.refId.trim() !== '' && step.refId !== '—';
        return (
          <li
            key={step.step}
            className={`inv-timeline__step inv-timeline__step--${step.status}`}
            data-step={step.step}
            data-step-key={step.key}
            data-status={step.status}
          >
            <div className="inv-timeline__rail" aria-hidden="true">
              <span className="inv-timeline__node">{String(step.step).padStart(2, '0')}</span>
            </div>
            <div className="inv-timeline__body">
              <div className="inv-timeline__head">
                <span className="inv-timeline__label">{step.label}</span>
                <TimelineStatusBadge status={step.status} />
                <time
                  className="inv-timeline__time mono"
                  dateTime={step.timestamp}
                  title={formatFullDateTime(step.timestamp)}
                >
                  {formatTraceTime(step.timestamp)}
                </time>
              </div>
              <div className="inv-timeline__meta">
                <span className="inv-timeline__actor">
                  <UserRound size={11} aria-hidden="true" />
                  {step.actor}
                </span>
                <span className="inv-timeline__ref">
                  <span className="inv-timeline__ref-label">{step.refLabel}</span>
                  {hasRef ? (
                    <>
                      <span className="id-text">{step.refId}</span>
                      {showCopy && <CopyButton value={step.refId} label={step.refLabel} />}
                    </>
                  ) : (
                    <span className="inv-timeline__ref-none">Not applicable</span>
                  )}
                </span>
              </div>
              <p className="inv-timeline__detail">{step.detail}</p>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

