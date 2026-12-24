import type { ReactNode } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import { cx } from '../../lib/format';
import { Button } from './Button';

export interface ErrorStateProps {
  title?: string;
  description?: string;
  onRetry?: () => void;
  retryLabel?: string;
  action?: ReactNode;
  compact?: boolean;
  className?: string;
}

export function ErrorState({
  title = 'Unable to load this view',
  description = 'The local gateway did not return the requested data. Check that the backend is running and that your session is still valid.',
  onRetry,
  retryLabel = 'Try again',
  action,
  compact = false,
  className,
}: ErrorStateProps) {
  return (
    <div className={cx('empty-state', 'error-state', compact && 'empty-state--compact', className)} role="alert">
      <div className="empty-state__icon empty-state__icon--danger" aria-hidden="true">
        <AlertTriangle size={22} />
      </div>
      <h3 className="empty-state__title">{title}</h3>
      <p className="empty-state__description">{description}</p>
      <div className="empty-state__action">
        {onRetry && (
          <Button variant="secondary" size="sm" icon={<RefreshCw size={13} />} onClick={onRetry}>
            {retryLabel}
          </Button>
        )}
        {action}
      </div>
    </div>
  );
}
