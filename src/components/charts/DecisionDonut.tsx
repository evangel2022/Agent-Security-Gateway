import { useState } from 'react';
import type { DashboardRange } from '../../types';
import { formatCompact, formatNumber, formatPercent } from '../../lib/format';

type OutcomeKey = 'redacted' | 'approval' | 'blocked';

const OUTCOMES: { key: OutcomeKey; label: string; color: string }[] = [
  { key: 'redacted', label: 'Redacted', color: '#f3ba5b' },
  { key: 'approval', label: 'Approval required', color: '#b8a3ff' },
  { key: 'blocked', label: 'Blocked', color: '#ff7c7c' },
];

const RADIUS = 51;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;
const GAP = 3;

export function DecisionDonut({ mix }: { mix: DashboardRange['decisionMix'] }) {
  const [active, setActive] = useState<OutcomeKey | null>(null);
  const total = mix.allowed + mix.redacted + mix.approval + mix.blocked;
  const interventions = mix.redacted + mix.approval + mix.blocked;
  const interventionRate = total > 0 ? (interventions / total) * 100 : 0;
  const values: Record<OutcomeKey, number> = {
    redacted: mix.redacted,
    approval: mix.approval,
    blocked: mix.blocked,
  };
  const fractions = OUTCOMES.map((outcome) => (interventions > 0 ? values[outcome.key] / interventions : 0));
  const segments = OUTCOMES.map((outcome, index) => {
    const fraction = fractions[index];
    const length = Math.max(CIRCUMFERENCE * fraction - GAP, 0.8);
    const offset = CIRCUMFERENCE * fractions.slice(0, index).reduce((sum, item) => sum + item, 0);
    return { ...outcome, fraction, length, offset };
  });
  const activeOutcome = active ? OUTCOMES.find((outcome) => outcome.key === active) : null;
  const centerValue = active ? values[active] : interventions;
  const centerLabel = activeOutcome ? activeOutcome.label : 'interventions';
  const centerSub = active ? `${formatPercent((values[active] / interventions) * 100, 1)} of interventions` : `${formatPercent(interventionRate, 1)} of requests`;

  return (
    <div className="decision-mix">
      <div className="decision-mix__chart">
        <div className="decision-mix__donut">
          <svg viewBox="0 0 140 140" role="img" aria-label={`Gateway interventions: ${formatNumber(interventions)} of ${formatNumber(total)} requests. Redacted ${formatNumber(mix.redacted)}, approval required ${formatNumber(mix.approval)}, blocked ${formatNumber(mix.blocked)}.`}>
            <circle cx="70" cy="70" r={RADIUS} fill="none" stroke="rgba(137,163,204,0.1)" strokeWidth="13" />
            <g transform="rotate(-90 70 70)">
              {segments.map((segment) => (
                <circle
                  key={segment.key}
                  cx="70"
                  cy="70"
                  r={RADIUS}
                  fill="none"
                  stroke={segment.color}
                  strokeWidth={active === segment.key ? 16 : 13}
                  strokeDasharray={`${segment.length} ${CIRCUMFERENCE}`}
                  strokeDashoffset={-segment.offset}
                  className="decision-mix__segment"
                  opacity={active && active !== segment.key ? 0.34 : 1}
                />
              ))}
            </g>
          </svg>
          <div className="decision-mix__center" aria-live="polite">
            <span className="decision-mix__value">{formatCompact(centerValue)}</span>
            <span className="decision-mix__label">{centerLabel}</span>
            <span className="decision-mix__sub">{centerSub}</span>
          </div>
        </div>
      </div>

      <div className="decision-mix__legend">
        <div className="decision-mix__allowed">
          <span className="decision-mix__allowed-label">
            <span className="decision-mix__dot" style={{ background: '#4ad8a3' }} aria-hidden="true" />
            Allowed
          </span>
          <span className="decision-mix__allowed-value">
            {formatNumber(mix.allowed)}
            <em>{formatPercent((mix.allowed / total) * 100, 1)}</em>
          </span>
        </div>
        <div className="decision-mix__interventions">
          {OUTCOMES.map((outcome) => {
            const share = interventions > 0 ? (values[outcome.key] / interventions) * 100 : 0;
            return (
              <button
                key={outcome.key}
                type="button"
                className={`decision-mix__row${active === outcome.key ? ' is-active' : ''}`}
                onMouseEnter={() => setActive(outcome.key)}
                onMouseLeave={() => setActive(null)}
                onFocus={() => setActive(outcome.key)}
                onBlur={() => setActive(null)}
                aria-pressed={active === outcome.key}
              >
                <span className="decision-mix__row-label">
                  <span className="decision-mix__dot" style={{ background: outcome.color }} aria-hidden="true" />
                  {outcome.label}
                </span>
                <span className="decision-mix__row-value">
                  {formatNumber(values[outcome.key])}
                  <em>{formatPercent(share, 1)}</em>
                </span>
              </button>
            );
          })}
        </div>
      </div>
      <p className="decision-mix__note">
        Hover or focus an intervention to inspect it. {formatPercent(interventionRate, 1)} of inspected requests required a gateway
        action; the rest were allowed.
      </p>
    </div>
  );
}
