import { cx } from '../../lib/format';

export interface ToggleProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  description?: string;
  ariaLabel?: string;
  compact?: boolean;
  disabled?: boolean;
  id?: string;
  className?: string;
}

export function Toggle({
  checked,
  onChange,
  label,
  description,
  ariaLabel,
  compact = false,
  disabled = false,
  id,
  className,
}: ToggleProps) {
  const accessibleLabel = ariaLabel ?? label ?? 'Toggle setting';
  const switchButton = (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={accessibleLabel}
      className={cx('switch', checked && 'is-on')}
      onClick={() => onChange(!checked)}
      disabled={disabled}
    >
      <span className="switch__thumb" aria-hidden="true" />
    </button>
  );

  if (compact) {
    return <span className={cx('toggle-inline', className)}>{switchButton}</span>;
  }

  return (
    <div className={cx('toggle-row', disabled && 'is-disabled', className)}>
      <div className="toggle-row__copy">
        {label && <span className="toggle-row__label">{label}</span>}
        {description && <span className="toggle-row__description">{description}</span>}
      </div>
      {switchButton}
    </div>
  );
}
