import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowUpRight,
  Bot,
  FlaskConical,
  Link2,
  ListFilter,
  ScrollText,
  Siren,
} from 'lucide-react';
import { Badge, Drawer } from '../../components/ui';
import {
  agentById,
  auditLogs,
  identityById,
  incidentById,
  policyById,
  threatById,
  traceIncidentMap,
  traceTimelines,
} from '../../data';
import type { AuditLog } from '../../types';
import { formatFullDateTime, formatLatency, formatTimeSeconds } from '../../lib/format';
import { AuditOutcomeBadge, IdValue, RedactionBadge, RequestTimeline } from './ui';

export interface AuditDrawerProps {
  log: AuditLog;
  onSelectLog: (id: string) => void;
  onClose: () => void;
}

/**
 * Request investigation drawer for an audit event: event brief, all bound identifiers, the
 * eight-step trace timeline and every audit event on the same trace (clicked row highlighted).
 */
export default function AuditDrawer({ log, onSelectLog, onClose }: AuditDrawerProps) {
  const agent = agentById.get(log.agentId);
  const identity = identityById.get(log.identityId);
  const policy = log.policyId ? policyById.get(log.policyId) : undefined;
  const threat = log.threatId ? threatById.get(log.threatId) : undefined;
  const incidentId = log.incidentId ?? (log.traceId ? (traceIncidentMap[log.traceId] ?? null) : null);
  const incident = incidentId ? incidentById.get(incidentId) : undefined;
  const timeline = log.traceId ? traceTimelines[log.traceId] : undefined;
  const traceLogs = log.traceId
    ? auditLogs
        .filter((item) => item.traceId === log.traceId)
        .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime())
    : [];
  const traceHref = `/audit?trace=${encodeURIComponent(log.traceId)}`;
  const isSystemEvent = log.stage === 'system' || !log.traceId;

  return (
    <Drawer
      open
      onClose={onClose}
      size="xl"
      ariaLabel={`Audit event investigation ${log.id}: ${log.action}`}
      eyebrow={`Request investigation · audit event ${log.id}`}
      title={log.action}
      subtitle={
        <span className="inv-drawer-subline">
          {isSystemEvent ? (
            <>
              System event · not tied to a gateway trace · {formatFullDateTime(log.timestamp)}
            </>
          ) : (
            <>
              Trace <span className="mono">{log.traceId}</span> · Request <span className="mono">{log.requestId}</span> ·{' '}
              {formatFullDateTime(log.timestamp)}
            </>
          )}
        </span>
      }
      meta={
        <div className="inv-drawer-meta">
          <AuditOutcomeBadge outcome={log.outcome} />
          <Badge tone="neutral" mono size="sm">
            {log.eventType}
          </Badge>
        </div>
      }
      footer={
        <>
          <span className="inv-drawer-note">
            {isSystemEvent
              ? 'Live system audit event · hash-chained'
              : incidentId
                ? 'Live audit event · metadata-only evidence'
                : 'Clean trace · no incident linked'}
          </span>
          {!isSystemEvent && (
            <Link to={traceHref} className="btn btn--secondary btn--sm">
              <ScrollText size={13} aria-hidden="true" /> View full trace
            </Link>
          )}
          {agent && (
            <Link to={`/agents/${log.agentId}`} className="btn btn--ghost btn--sm">
              <Bot size={13} aria-hidden="true" /> Open agent
            </Link>
          )}
          {incidentId && (
            <Link to={`/incidents/${incidentId}`} className="btn btn--primary btn--sm">
              <Siren size={13} aria-hidden="true" /> Open incident
            </Link>
          )}
        </>
      }
    >
      <div className="inv-drawer-stack">
        <section className="inv-event-brief" aria-label="Selected audit event">
          <div className="inv-event-brief__top">
            <div>
              <p className="eyebrow">Selected audit event</p>
              <p className="inv-event-brief__action">{log.action}</p>
            </div>
            <AuditOutcomeBadge outcome={log.outcome} />
          </div>
          <p className="inv-event-brief__summary">{log.summary}</p>
          <dl className="inv-kv inv-kv--4">
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Log ID</dt>
              <dd className="inv-kv__value">
                <IdValue value={log.id} label="Audit log ID" tone="accent" />
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Timestamp</dt>
              <dd className="inv-kv__value">
                <time dateTime={log.timestamp}>{formatFullDateTime(log.timestamp)}</time>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Actor</dt>
              <dd className="inv-kv__value">{log.actor}</dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Latency</dt>
              <dd className="inv-kv__value">
                <span className="mono">{formatLatency(log.latencyMs)}</span>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Event Type</dt>
              <dd className="inv-kv__value">
                <Badge tone="neutral" mono size="sm">
                  {log.eventType}
                </Badge>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Source IP</dt>
              <dd className="inv-kv__value">
                <span className="mono">{log.sourceIp}</span>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Route</dt>
              <dd className="inv-kv__value">
                <span className="mono inv-kv__route">{log.route}</span>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Redaction</dt>
              <dd className="inv-kv__value">
                <RedactionBadge redaction={log.redaction} />
              </dd>
            </div>
          </dl>
        </section>

        {log.eventHash && (
          <section className="inv-dsec" aria-label="Audit chain integrity">
            <div className="inv-dsec__head">
              <h3 className="inv-dsec__title">
                <ScrollText size={13} aria-hidden="true" /> Audit chain integrity
              </h3>
              <span className="inv-dsec__meta">Each event commits to the previous hash (SHA-256)</span>
            </div>
            <dl className="inv-kv inv-kv--3">
              <div className="inv-kv__item">
                <dt className="inv-kv__label">Event hash</dt>
                <dd className="inv-kv__value">
                  <IdValue value={log.eventHash} label="Event hash" />
                </dd>
              </div>
              <div className="inv-kv__item">
                <dt className="inv-kv__label">Previous hash</dt>
                <dd className="inv-kv__value">
                  <IdValue value={log.prevHash || 'GENESIS'} label="Previous hash" />
                </dd>
              </div>
              {log.errorCode && (
                <div className="inv-kv__item">
                  <dt className="inv-kv__label">Error code</dt>
                  <dd className="inv-kv__value">
                    <Badge tone="warning" size="sm" mono>
                      {log.errorCode}
                    </Badge>
                  </dd>
                </div>
              )}
            </dl>
          </section>
        )}

        <section className="inv-dsec">
          <div className="inv-dsec__head">
            <h3 className="inv-dsec__title">
              <Link2 size={13} aria-hidden="true" /> Request context
            </h3>
            <span className="inv-dsec__meta">Every identifier bound to this request and trace</span>
          </div>
          <dl className="inv-kv inv-kv--3">
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Trace ID</dt>
              <dd className="inv-kv__value">
                <IdValue value={log.traceId} label="Trace ID" to={traceHref} />
                <span className="inv-kv__sub">Opens the audit trail scoped to this trace</span>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Request ID</dt>
              <dd className="inv-kv__value">
                <IdValue value={log.requestId} label="Request ID" />
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Decision ID</dt>
              <dd className="inv-kv__value">
                <IdValue value={log.decisionId} label="Decision ID" />
              </dd>
            </div>
            {agent && (
              <div className="inv-kv__item">
                <dt className="inv-kv__label">Agent</dt>
                <dd className="inv-kv__value">
                  <Link to={`/agents/${log.agentId}`} className="inv-kv__link">
                    {agent?.name ?? log.agentId} <ArrowUpRight size={11} aria-hidden="true" />
                  </Link>
                  <span className="inv-kv__sub mono">{log.agentId}</span>
                </dd>
              </div>
            )}
            {log.identityId && (
              <div className="inv-kv__item">
                <dt className="inv-kv__label">Identity</dt>
                <dd className="inv-kv__value">
                  <Link
                    to={`/identity?focus=${encodeURIComponent(log.identityId)}`}
                    className="inv-kv__link"
                    aria-label={`Open identity ${log.identityId}`}
                  >
                    {identity?.displayName ?? log.identityId} <ArrowUpRight size={11} aria-hidden="true" />
                  </Link>
                  <span className="inv-kv__sub mono">{log.identityId}</span>
                </dd>
              </div>
            )}
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Incident</dt>
              <dd className="inv-kv__value">
                {isSystemEvent ? (
                  <>
                    <span className="inv-kv__none">System event — no gateway trace</span>
                    <span className="inv-kv__sub">Operator and system actions are recorded outside the 8-stage request trace.</span>
                  </>
                ) : incidentId ? (
                  <>
                    <Link to={`/incidents/${incidentId}`} className="inv-kv__link">
                      {incidentId.toUpperCase()} <ArrowUpRight size={11} aria-hidden="true" />
                    </Link>
                    <span className="inv-kv__sub">{incident?.title ?? 'Linked case file'}</span>
                  </>
                ) : (
                  <>
                    <span className="inv-kv__none">Clean trace — no incident</span>
                    <span className="inv-kv__sub">Request completed without a correlated threat signal.</span>
                  </>
                )}
              </dd>
            </div>
            {log.policyId && (
              <div className="inv-kv__item">
                <dt className="inv-kv__label">Policy</dt>
                <dd className="inv-kv__value">
                  <Link to={`/policies?focus=${encodeURIComponent(log.policyId)}`} className="inv-kv__link">
                    {policy?.name ?? log.policyId} <ArrowUpRight size={11} aria-hidden="true" />
                  </Link>
                  <span className="inv-kv__sub mono">{log.policyId}</span>
                </dd>
              </div>
            )}
            {log.threatId && (
              <div className="inv-kv__item">
                <dt className="inv-kv__label">Threat</dt>
                <dd className="inv-kv__value">
                  <Link to={`/threats?focus=${encodeURIComponent(log.threatId)}`} className="inv-kv__link">
                    {threat ? threat.attackType : 'View threat'} · {log.threatId}{' '}
                    <ArrowUpRight size={11} aria-hidden="true" />
                  </Link>
                  <span className="inv-kv__sub">{threat?.title ?? 'Linked threat signal'}</span>
                </dd>
              </div>
            )}
          </dl>
        </section>

        {!isSystemEvent && (
          <section className="inv-dsec">
            <div className="inv-dsec__head">
              <h3 className="inv-dsec__title">
                <Activity size={13} aria-hidden="true" /> Request timeline
              </h3>
              <span className="inv-dsec__meta">
                {timeline ? `8 stages · ${log.traceId}` : log.traceId}
              </span>
            </div>
            {timeline ? (
              <RequestTimeline steps={timeline} variant="compact" testId="audit-trace-timeline" />
            ) : (
              <p className="inv-dsec__empty">
                No eight-step request timeline is recorded for trace <span className="mono">{log.traceId}</span> in this
                local database. The audit event itself is still available above.
              </p>
            )}
          </section>
        )}

        {!isSystemEvent && (
        <section className="inv-dsec">
          <div className="inv-dsec__head">
            <h3 className="inv-dsec__title">
              <ListFilter size={13} aria-hidden="true" /> Audit events on this trace
              <Badge tone="neutral" size="sm">
                {traceLogs.length} events
              </Badge>
            </h3>
            <span className="inv-dsec__meta">Selected event highlighted · select another to inspect it</span>
          </div>
          <ul className="inv-trace-events" aria-label="All audit events on this trace">
            {traceLogs.map((item, index) => {
              const current = item.id === log.id;
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    className={`inv-trace-events__row${current ? ' is-current' : ''}`}
                    aria-current={current ? 'true' : undefined}
                    aria-label={`Inspect audit event ${item.id}: ${item.action}`}
                    onClick={() => onSelectLog(item.id)}
                  >
                    <span className="inv-trace-events__idx" aria-hidden="true">
                      {String(index + 1).padStart(2, '0')}
                    </span>
                    <span className="inv-trace-events__time mono">{formatTimeSeconds(item.timestamp)}</span>
                    <span className="inv-trace-events__action">{item.action}</span>
                    <span className="inv-trace-events__outcome">
                      <AuditOutcomeBadge outcome={item.outcome} />
                    </span>
                    <span className="inv-trace-events__id mono">{item.id}</span>
                  </button>
                </li>
              );
            })}
          </ul>
          <p className="inv-evidence-note">
            <FlaskConical size={12} aria-hidden="true" />
            Live audit trail — metadata-only by default. Raw prompts, responses, credentials and tool parameters are not persisted;
            evidence excerpts are redacted at ingestion. This drawer is a read-only investigation view.
          </p>
        </section>
        )}
      </div>
    </Drawer>
  );
}
