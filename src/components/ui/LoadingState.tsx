import { Loader2 } from 'lucide-react';
import { cx } from '../../lib/format';

export function LoadingState({
  label = 'Loading secure workspace…',
  description,
  compact = false,
  className,
}: {
  label?: string;
  description?: string;
  compact?: boolean;
  className?: string;
}) {
  return (
    <div className={cx('loading-state', compact && 'loading-state--compact', className)} role="status" aria-live="polite">
      <Loader2 size={compact ? 16 : 22} className="spin loading-state__spinner" aria-hidden="true" />
      <div>
        <p className="loading-state__label">{label}</p>
        {description && <p className="loading-state__description">{description}</p>}
      </div>
    </div>
  );
}
