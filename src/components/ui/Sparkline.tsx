import { useId } from 'react';

export function Sparkline({
  values,
  tone = 'cyan',
  width = 88,
  height = 28,
  ariaLabel,
}: {
  values: number[];
  tone?: 'cyan' | 'green' | 'amber' | 'red' | 'violet';
  width?: number;
  height?: number;
  ariaLabel?: string;
}) {
  const gradientId = useId().replace(/:/g, '');
  const palette: Record<string, string> = {
    cyan: '#5bd7eb',
    green: '#4ad8a3',
    amber: '#f3ba5b',
    red: '#ff7c7c',
    violet: '#b8a3ff',
  };
  const color = palette[tone];
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const range = max - min || 1;
  const points = values.map((value, index) => {
    const x = values.length === 1 ? width / 2 : (index / (values.length - 1)) * (width - 2) + 1;
    const y = height - 3 - ((value - min) / range) * (height - 7);
    return { x, y };
  });
  const linePath = points.map((point, index) => `${index === 0 ? 'M' : 'L'} ${point.x.toFixed(1)} ${point.y.toFixed(1)}`).join(' ');
  const areaPath = `${linePath} L ${points[points.length - 1]?.x ?? width} ${height} L ${points[0]?.x ?? 0} ${height} Z`;

  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      role={ariaLabel ? 'img' : undefined}
      aria-label={ariaLabel}
      aria-hidden={ariaLabel ? undefined : true}
      className="sparkline"
    >
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.28" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={areaPath} fill={`url(#${gradientId})`} />
      <path d={linePath} fill="none" stroke={color} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      {points.length > 0 && <circle cx={points[points.length - 1].x} cy={points[points.length - 1].y} r="2.2" fill={color} />}
    </svg>
  );
}
