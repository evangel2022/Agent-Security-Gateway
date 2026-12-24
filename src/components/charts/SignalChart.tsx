import { useId, useMemo, useState, type KeyboardEvent, type MouseEvent as ReactMouseEvent } from 'react';
import type { DashboardSeriesPoint } from '../../types';
import { formatCompact, formatNumber } from '../../lib/format';
import { SegmentedControl } from '../ui/SegmentedControl';

type SignalKey = 'threats' | 'blocked' | 'sensitive' | 'unauthorized';
type ChartMode = 'signals' | 'traffic';

const SIGNALS: { key: SignalKey; label: string; color: string }[] = [
  { key: 'threats', label: 'Threats detected', color: '#5bd7eb' },
  { key: 'blocked', label: 'Blocked', color: '#ff7c7c' },
  { key: 'sensitive', label: 'Sensitive data', color: '#f3ba5b' },
  { key: 'unauthorized', label: 'Unauthorized tool calls', color: '#b8a3ff' },
];

const W = 800;
const H = 220;
const PAD_X = 8;
const PAD_TOP = 12;
const PAD_BOTTOM = 10;
const BASELINE = H - PAD_BOTTOM;

function niceMax(value: number): number {
  if (value <= 0) return 1;
  const exponent = Math.floor(Math.log10(value));
  const fraction = value / 10 ** exponent;
  const niceFraction = fraction <= 1 ? 1 : fraction <= 1.5 ? 1.5 : fraction <= 2 ? 2 : fraction <= 2.5 ? 2.5 : fraction <= 3 ? 3 : fraction <= 4 ? 4 : fraction <= 5 ? 5 : fraction <= 6 ? 6 : fraction <= 8 ? 8 : 10;
  return niceFraction * 10 ** exponent;
}

function smoothPath(points: Array<{ x: number; y: number }>): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  return points.reduce((path, point, index) => {
    if (index === 0) return `M ${point.x.toFixed(2)} ${point.y.toFixed(2)}`;
    const previous = points[index - 1];
    const controlX = ((previous.x + point.x) / 2).toFixed(2);
    return `${path} C ${controlX} ${previous.y.toFixed(2)}, ${controlX} ${point.y.toFixed(2)}, ${point.x.toFixed(2)} ${point.y.toFixed(2)}`;
  }, '');
}

function linearPath(points: Array<{ x: number; y: number }>): string {
  return points.map((point, index) => `${index === 0 ? 'M' : 'L'} ${point.x.toFixed(2)} ${point.y.toFixed(2)}`).join(' ');
}

export function SignalChart({ series }: { series: DashboardSeriesPoint[] }) {
  const uid = useId().replace(/:/g, '');
  const [mode, setMode] = useState<ChartMode>('signals');
  const [visible, setVisible] = useState<Set<SignalKey>>(() => new Set(['threats', 'blocked']));
  const [hover, setHover] = useState<number | null>(null);

  const count = series.length;
  const xFor = (index: number) => PAD_X + (count <= 1 ? 0 : index / (count - 1)) * (W - PAD_X * 2);

  const { max, chartSeries } = useMemo(() => {
    if (mode === 'traffic') {
      const maxValue = niceMax(Math.max(1, ...series.map((point) => point.inspected)));
      return {
        max: maxValue,
        chartSeries: [
          {
            key: 'inspected' as const,
            label: 'Inspected requests',
            color: '#5bd7eb',
            values: series.map((point) => point.inspected),
          },
        ],
      };
    }
    const active = SIGNALS.filter((signal) => visible.has(signal.key));
    const maxValue = niceMax(Math.max(1, ...series.flatMap((point) => active.map((signal) => point[signal.key]))));
    return {
      max: maxValue,
      chartSeries: active.map((signal) => ({
        key: signal.key,
        label: signal.label,
        color: signal.color,
        values: series.map((point) => point[signal.key]),
      })),
    };
  }, [mode, series, visible]);

  const yFor = (value: number) => BASELINE - (value / max) * (BASELINE - PAD_TOP);
  const ticks = [max, max / 2, 0];

  function toggleSignal(key: SignalKey) {
    setVisible((current) => {
      const next = new Set(current);
      if (next.has(key)) {
        if (next.size === 1) return current;
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  }

  function handleMouseMove(event: ReactMouseEvent<HTMLDivElement>) {
    if (count === 0) return;
    const rect = event.currentTarget.getBoundingClientRect();
    const x = ((event.clientX - rect.left) / rect.width) * W;
    const ratio = (x - PAD_X) / (W - PAD_X * 2);
    const index = Math.max(0, Math.min(count - 1, Math.round(ratio * (count - 1))));
    setHover(index);
  }

  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (count === 0) return;
    if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
      event.preventDefault();
      setHover((current) => {
        const base = current ?? 0;
        return event.key === 'ArrowRight' ? Math.min(count - 1, base + 1) : Math.max(0, base - 1);
      });
    }
  }

  const hoverPoint = hover !== null ? series[hover] : null;
  const hoverX = hover !== null ? xFor(hover) : 0;
  const labelStep = count <= 7 ? 1 : Math.ceil(count / 6);

  return (
    <div className="signal-chart">
      <div className="signal-chart__toolbar">
        <div className="signal-chart__legend" aria-label="Chart series">
          {mode === 'signals' ? (
            SIGNALS.map((signal) => {
              const active = visible.has(signal.key);
              return (
                <button
                  key={signal.key}
                  type="button"
                  className={`signal-legend${active ? ' is-active' : ''}`}
                  aria-pressed={active}
                  title={active ? `Hide ${signal.label}` : `Show ${signal.label}`}
                  onClick={() => toggleSignal(signal.key)}
                >
                  <span className="signal-legend__dot" style={{ background: signal.color }} aria-hidden="true" />
                  {signal.label}
                </button>
              );
            })
          ) : (
            <span className="signal-legend is-active is-static">
              <span className="signal-legend__dot" style={{ background: '#5bd7eb' }} aria-hidden="true" />
              Inspected requests
            </span>
          )}
        </div>
        <SegmentedControl
          options={[
            { value: 'signals', label: 'Signals' },
            { value: 'traffic', label: 'Traffic' },
          ]}
          value={mode}
          onChange={(next) => {
            setMode(next);
            setHover(null);
          }}
          ariaLabel="Chart measure"
          size="sm"
        />
      </div>

      <div className="signal-chart__body">
        <div className="signal-chart__y-axis" aria-hidden="true">
          {ticks.map((tick, index) => (
            <span key={index}>{mode === 'traffic' ? formatCompact(tick) : Number.isInteger(tick) ? tick : tick.toFixed(1)}</span>
          ))}
        </div>
        <div className="signal-chart__main">
          <div
            className="signal-chart__plot"
            role="img"
            tabIndex={0}
            aria-label={`${mode === 'traffic' ? 'Inspected requests' : 'Security signals'} over time. Use left and right arrow keys to inspect each point.`}
            onMouseMove={handleMouseMove}
            onMouseLeave={() => setHover(null)}
            onFocus={() => setHover((current) => current ?? count - 1)}
            onBlur={() => setHover(null)}
            onKeyDown={handleKeyDown}
          >
            <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-hidden="true">
              <defs>
                {chartSeries.map((line) => (
                  <linearGradient key={line.key} id={`${uid}-${line.key}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={line.color} stopOpacity="0.22" />
                    <stop offset="100%" stopColor={line.color} stopOpacity="0" />
                  </linearGradient>
                ))}
              </defs>
              {ticks.map((tick) => (
                <line
                  key={tick}
                  x1={0}
                  x2={W}
                  y1={yFor(tick)}
                  y2={yFor(tick)}
                  stroke="rgba(137,163,204,0.12)"
                  strokeDasharray={tick === 0 ? undefined : '3 5'}
                  strokeWidth="1"
                  vectorEffect="non-scaling-stroke"
                />
              ))}
              {chartSeries.map((line) => {
                const points = line.values.map((value, index) => ({ x: xFor(index), y: yFor(value) }));
                const linePath = mode === 'traffic' ? smoothPath(points) : linearPath(points);
                const areaPath = `${linePath} L ${points[points.length - 1]?.x ?? 0} ${BASELINE} L ${points[0]?.x ?? 0} ${BASELINE} Z`;
                return (
                  <g key={line.key}>
                    <path d={areaPath} fill={`url(#${uid}-${line.key})`} />
                    <path
                      d={linePath}
                      fill="none"
                      stroke={line.color}
                      strokeWidth="1.9"
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      vectorEffect="non-scaling-stroke"
                    />
                  </g>
                );
              })}
              {hover !== null && (
                <line
                  x1={hoverX}
                  x2={hoverX}
                  y1={PAD_TOP}
                  y2={BASELINE}
                  stroke="rgba(210,231,255,0.36)"
                  strokeWidth="1"
                  strokeDasharray="3 4"
                  vectorEffect="non-scaling-stroke"
                />
              )}
            </svg>

            {hover !== null &&
              chartSeries.map((line) => {
                const value = line.values[hover];
                return (
                  <span
                    key={line.key}
                    className="signal-chart__dot"
                    aria-hidden="true"
                    style={{
                      left: `${(hoverX / W) * 100}%`,
                      top: `${(yFor(value) / H) * 100}%`,
                      background: line.color,
                    }}
                  />
                );
              })}

            {hoverPoint && hover !== null && (
              <div
                className={`chart-tooltip${hover > count * 0.62 ? ' chart-tooltip--left' : ''}`}
                style={{ left: `${(hoverX / W) * 100}%` }}
                role="status"
              >
                <p className="chart-tooltip__label">{hoverPoint.label}</p>
                <div className="chart-tooltip__rows">
                  {chartSeries.map((line) => (
                    <div className="chart-tooltip__row" key={line.key}>
                      <span>
                        <span className="chart-tooltip__dot" style={{ background: line.color }} aria-hidden="true" />
                        {line.label}
                      </span>
                      <strong>{formatNumber(line.values[hover])}</strong>
                    </div>
                  ))}
                </div>
                {mode === 'signals' && (
                  <div className="chart-tooltip__extra">
                    <span>Inspected requests</span>
                    <strong>{formatNumber(hoverPoint.inspected)}</strong>
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="signal-chart__x-axis" aria-hidden="true">
            {series.map((point, index) => {
              if (index % labelStep !== 0 && index !== count - 1) return null;
              if (index === count - 1 && index % labelStep !== 0 && index - (index % labelStep) > count - 3) {
                // Avoid a near-duplicate final label.
                const previousShown = Math.floor(index / labelStep) * labelStep;
                if (index - previousShown < Math.max(2, Math.floor(count / 8))) return null;
              }
              const position = (xFor(index) / W) * 100;
              const transform = index === 0 ? 'translateX(0)' : index === count - 1 ? 'translateX(-100%)' : 'translateX(-50%)';
              return (
                <span key={point.label} style={{ left: `${position}%`, transform }}>
                  {point.label}
                </span>
              );
            })}
          </div>
        </div>
      </div>
      <p className="signal-chart__hint">
        Hover or focus the plot to inspect a bucket · use ← → to step through points · toggle a series in the legend
      </p>
    </div>
  );
}
