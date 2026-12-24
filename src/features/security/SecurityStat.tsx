import type { ReactNode } from 'react';
import { cx } from '../../lib/format';

export type SecurityStatTone = 'default' | 'accent' | 'success' | 'warning' | 'danger' | 'violet' | 'info';

export interface SecurityStatItem {
  key: string;
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: SecurityStatTone;
}

/** Shared compact metric strip used by the three security-control pages. */
export function SecurityStatStrip({
  items,
  ariaLabel,
}: {
  items: SecurityStatItem[];
  ariaLabel: string;
}) {
  return (
    <div className="sec-stats" role="group" aria-label={ariaLabel}>
      {items.map((item) => (
        <div key={item.key} className={cx('sec-stat', `sec-stat--${item.tone ?? 'default'}`)}>
          <div className="sec-stat__top">
            <span className="sec-stat__label">{item.label}</span>
            {item.icon && (
              <span className="sec-stat__icon" aria-hidden="true">
                {item.icon}
              </span>
            )}
          </div>
          <div className="sec-stat__value">{item.value}</div>
          {item.hint && <div className="sec-stat__hint">{item.hint}</div>}
        </div>
      ))}
    </div>
  );
}
