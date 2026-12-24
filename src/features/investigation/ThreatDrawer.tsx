import { Link } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  Bot,
  FileText,
  FlaskConical,
  Link2,
  ScanSearch,
  ScrollText,
  ShieldCheck,
  Siren,
  Unlink,
} from 'lucide-react';
import { Badge, DetectionBadge, Drawer, OutcomeBadge, SeverityBadge } from '../../components/ui';
import { agentById, identityById, policyById } from '../../data';
import type { ThreatEvent } from '../../types';
import { formatConfidence, formatFullDateTime } from '../../lib/format';
import { ENFORCEMENT_NOTES } from './helpers';
import { IdValue } from './ui';

export interface ThreatDrawerProps {
  threat: ThreatEvent;
  onClose: () => void;
}

/**
 * Wide threat inspector. Makes the Detection Result vs Enforcement Result distinction the
 * first thing an analyst reads, then lays out every linked identifier and the redacted
 * evidence bundle (metadata-only, redacted at ingestion).
 */
export default function ThreatDrawer({ threat, onClose }: ThreatDrawerProps) {
  const agent = agentById.get(threat.agentId);
  const identity = identityById.get(threat.identityId);
  const policy = policyById.get(threat.policyId);
  const auditHref = `/audit?trace=${encodeURIComponent(threat.traceId)}`;
  const incidentHref = threat.incidentId ? `/incidents/${threat.incidentId}` : null;

  return (
    <Drawer
      open
      onClose={onClose}
      size="xl"
      ariaLabel={`Threat investigation ${threat.id}: ${threat.title}`}
      eyebrow={`Threat investigation · ${threat.id}`}
      title={threat.title}
      subtitle={`${threat.attackType} signal from ${agent?.name ?? threat.agentId} · ${formatFullDateTime(threat.timestamp)}`}
      meta={
        <div className="inv-drawer-meta">
          <SeverityBadge level={threat.severity} size="lg" />
        </div>
      }
      footer={
        <>
          <span className="inv-drawer-note">
            {threat.incidentId ? 'Investigation view · live enforcement record' : 'Standalone signal · no incident linked'}
          </span>
          <Link
            to={auditHref}
            className={threat.incidentId ? 'btn btn--secondary btn--sm' : 'btn btn--primary btn--sm'}
          >
            <ScrollText size={13} aria-hidden="true" /> View related audit logs
          </Link>
          <Link to={`/agents/${threat.agentId}`} className="btn btn--ghost btn--sm">
            <Bot size={13} aria-hidden="true" /> Open agent
          </Link>
          {incidentHref && (
            <Link to={incidentHref} className="btn btn--primary btn--sm">
              <Siren size={13} aria-hidden="true" /> Open incident
            </Link>
          )}
        </>
      }
    >
      <div className="inv-drawer-stack">
        {/* Detection and enforcement are deliberately shown as two different things. */}
        <div className="inv-verdict" role="group" aria-label="Detection result versus enforcement result">
          <div className="inv-verdict__cell inv-verdict__cell--detect">
            <div className="inv-verdict__top">
              <span className="inv-verdict__label">
                <ScanSearch size={13} aria-hidden="true" /> Detection Result
              </span>
              <DetectionBadge result={threat.detectionResult} />
            </div>
            <div className="inv-verdict__metric">
              <strong>{formatConfidence(threat.confidence)}</strong>
              <span>confidence</span>
            </div>
            <p className="inv-verdict__text">
              What the {threat.detector} detector observed: a {threat.attackType} signal. Detection records the
              observation and does not by itself change the request.
            </p>
          </div>
          <div className="inv-verdict__join" aria-hidden="true">
            <ArrowRight size={15} />
          </div>
          <div className="inv-verdict__cell inv-verdict__cell--enforce">
            <div className="inv-verdict__top">
              <span className="inv-verdict__label">
                <ShieldCheck size={13} aria-hidden="true" /> Enforcement Result
              </span>
              <OutcomeBadge result={threat.enforcementResult} size="md" />
            </div>
            <div className="inv-verdict__metric">
              <strong>{policy?.name ?? threat.policyId}</strong>
              <span>policy action</span>
            </div>
            <p className="inv-verdict__text">{ENFORCEMENT_NOTES[threat.enforcementResult]}</p>
          </div>
        </div>

        <section className="inv-dsec">
          <h3 className="inv-dsec__title">
            <FileText size={13} aria-hidden="true" /> Summary
          </h3>
          <p className="inv-summary-text">{threat.summary}</p>
        </section>

        <section className="inv-dsec">
          <h3 className="inv-dsec__title">Signal details</h3>
          <dl className="inv-kv">
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Threat ID</dt>
              <dd className="inv-kv__value">
                <IdValue value={threat.id} label="Threat ID" tone="accent" />
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Attack Type</dt>
              <dd className="inv-kv__value">
                <Badge tone="neutral" size="sm">
                  {threat.attackType}
                </Badge>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Severity</dt>
              <dd className="inv-kv__value">
                <SeverityBadge level={threat.severity} />
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Confidence</dt>
              <dd className="inv-kv__value">
                <span className="inv-conf inv-conf--lg">
                  <span className="inv-conf__num tabular">{formatConfidence(threat.confidence)}</span>
                  <span className="inv-conf__bar" aria-hidden="true">
                    <span style={{ width: `${Math.round(threat.confidence * 100)}%` }} />
                  </span>
                </span>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Detector</dt>
              <dd className="inv-kv__value">{threat.detector}</dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Policy</dt>
              <dd className="inv-kv__value">
                <Link to={`/policies?focus=${encodeURIComponent(threat.policyId)}`} className="inv-kv__link">
                  {policy?.name ?? threat.policyId} <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
                <span className="inv-kv__sub mono">{threat.policyId}</span>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Route</dt>
              <dd className="inv-kv__value">
                <span className="mono inv-kv__route">{threat.route}</span>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Timestamp</dt>
              <dd className="inv-kv__value">
                <time dateTime={threat.timestamp}>{formatFullDateTime(threat.timestamp)}</time>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Evidence Reference</dt>
              <dd className="inv-kv__value">
                <IdValue value={threat.evidenceRef} label="Evidence reference" />
              </dd>
            </div>
          </dl>
        </section>

        <section className="inv-dsec">
          <h3 className="inv-dsec__title">
            <Link2 size={13} aria-hidden="true" /> Request &amp; case links
          </h3>
          <dl className="inv-kv">
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Agent</dt>
              <dd className="inv-kv__value">
                <Link to={`/agents/${threat.agentId}`} className="inv-kv__link">
                  {agent?.name ?? threat.agentId} <ArrowUpRight size={11} aria-hidden="true" />
                </Link>
                <span className="inv-kv__sub mono">{threat.agentId}</span>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Identity ID</dt>
              <dd className="inv-kv__value">
                <IdValue value={threat.identityId} label="Identity ID" />
                {identity && <span className="inv-kv__sub">{identity.displayName}</span>}
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Trace ID</dt>
              <dd className="inv-kv__value">
                <IdValue value={threat.traceId} label="Trace ID" to={auditHref} />
                <span className="inv-kv__sub">Opens the audit trail scoped to this trace</span>
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Request ID</dt>
              <dd className="inv-kv__value">
                <IdValue value={threat.requestId} label="Request ID" />
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Decision ID</dt>
              <dd className="inv-kv__value">
                <IdValue value={threat.decisionId ?? '—'} label="Decision ID" />
              </dd>
            </div>
            <div className="inv-kv__item">
              <dt className="inv-kv__label">Incident</dt>
              <dd className="inv-kv__value">
                {threat.incidentId ? (
                  <>
                    <Link to={`/incidents/${threat.incidentId}`} className="inv-kv__link">
                      {threat.incidentId.toUpperCase()} <ArrowUpRight size={11} aria-hidden="true" />
                    </Link>
                    <span className="inv-kv__sub">Linked case file</span>
                  </>
                ) : (
                  <>
                    <span className="inv-kv__none">
                      <Unlink size={12} aria-hidden="true" /> No incident linked
                    </span>
                    <span className="inv-kv__sub">Standalone signal — no case opened.</span>
                  </>
                )}
              </dd>
            </div>
          </dl>
        </section>

        <section className="inv-dsec">
          <div className="inv-dsec__head">
            <h3 className="inv-dsec__title">
              <ShieldCheck size={13} aria-hidden="true" /> Redacted evidence
            </h3>
            <span className="inv-dsec__meta">
              Bundle <span className="id-text">{threat.evidenceRef}</span>
            </span>
          </div>
          <div className="inv-evidence-list">
            {threat.evidence.map((item) => (
              <article key={item.id} className="inv-evidence">
                <div className="inv-evidence__head">
                  <span className="inv-evidence__label">{item.label}</span>
                  <span className="inv-evidence__badges">
                    <Badge tone="neutral" mono size="sm">
                      {item.type}
                    </Badge>
                    {item.redacted && (
                      <Badge tone="warning" size="sm" dot>
                        Redacted
                      </Badge>
                    )}
                  </span>
                </div>
                <code className="inv-evidence__excerpt">{item.excerpt}</code>
                <div className="inv-evidence__foot">
                  <span className="id-text">{item.id}</span>
                  <span>live record · masked at ingestion</span>
                </div>
              </article>
            ))}
          </div>
          <p className="inv-evidence-note">
            <FlaskConical size={12} aria-hidden="true" />
            Redacted evidence — excerpts are masked metadata recorded by the gateway and contain no raw prompts, responses,
            credentials, customer records or tool parameters. Detection and enforcement are real gateway outcomes.
          </p>
        </section>
      </div>
    </Drawer>
  );
}

