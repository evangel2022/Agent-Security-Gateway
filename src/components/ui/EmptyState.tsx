import type { ReactNode } from 'react';
import { Inbox } from 'lucide-react';
import { cx } from '../../lib/format';

export interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
  compact?: boolean;
  className?: string;
}

export function EmptyState({ icon, title, description, action, compact = false, className }: EmptyStateProps) {
  return (
    <div className={cx('empty-state', compact && 'empty-state--compact', className)} role="status">
      <div className="empty-state__icon" aria-hidden="true">
        {icon ?? <Inbox size={22} />}
      </div>
      <h3 className="empty-state__title">{title}</h3>
      {description && <p className="empty-state__description">{description}</p>}
      {action && <div className="empty-state__action">{action}</div>}
    </div>
  );
}
