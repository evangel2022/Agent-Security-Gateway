import type { ReactNode } from 'react';
import { cx } from '../../lib/format';

export interface TabItem {
  id: string;
  label: string;
  count?: number;
  icon?: ReactNode;
}

export interface TabsProps {
  items: TabItem[];
  active: string;
  onChange: (id: string) => void;
  ariaLabel: string;
  variant?: 'underline' | 'soft';
  className?: string;
}

export function Tabs({ items, active, onChange, ariaLabel, variant = 'underline', className }: TabsProps) {
  return (
    <div className={cx('tabs', variant === 'soft' ? 'tabs--soft' : '', className)} role="tablist" aria-label={ariaLabel}>
      {items.map((item) => {
        const selected = item.id === active;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={selected}
            className={cx('tabs__tab', selected && 'is-active')}
            onClick={() => onChange(item.id)}
          >
            {item.icon}
            <span>{item.label}</span>
            {typeof item.count === 'number' && <span className="tabs__count">{item.count}</span>}
          </button>
        );
      })}
    </div>
  );
}
