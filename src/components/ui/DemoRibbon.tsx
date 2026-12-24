import { Activity, FlaskConical, LockKeyhole } from 'lucide-react';
import { meta } from '../../data';

/**
 * Provenance ribbon. It is deliberately explicit about what is live and what is seeded:
 * runtime records are real local gateway activity; the asset registry is demo inventory.
 */
export function DemoRibbon() {
  const runtimeLabel = meta?.labels.liveRuntime ?? 'LIVE LOCAL';
  const registryLabel = meta?.labels.registry ?? 'DEMO REGISTRY';

  return (
    <div className="demo-ribbon" role="note" aria-label="Data provenance notice">
      <div className="demo-ribbon__left">
        <span className="demo-ribbon__chip">
          <Activity size={12} aria-hidden="true" />
          {runtimeLabel} RUNTIME
        </span>
        <p className="demo-ribbon__text">
          Requests, decisions, threats, incidents, approvals and audit events are <strong>real local gateway records</strong> from
          this single-node backend. Agent, model, tool and data-source inventory is <strong>{registryLabel.toLowerCase()}</strong>{' '}
          configuration. No external AI services are contacted; evidence is metadata-only.
        </p>
      </div>
      <span className="demo-ribbon__right">
        <FlaskConical size={12} aria-hidden="true" /> {registryLabel}
        <span className="demo-ribbon__sep" aria-hidden="true">·</span>
        <LockKeyhole size={12} aria-hidden="true" /> Loopback only
      </span>
    </div>
  );
}
