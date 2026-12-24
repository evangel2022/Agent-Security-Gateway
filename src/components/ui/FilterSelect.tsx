import { ChevronDown } from 'lucide-react';
import { cx } from '../../lib/format';

export interface SelectOption {
  value: string;
  label: string;
}

export interface FilterSelectProps {
  value: string;
  onChange: (value: string) => void;
  options: SelectOption[];
  ariaLabel: string;
  className?: string;
  id?: string;
  prefix?: string;
}

export function FilterSelect({ value, onChange, options, ariaLabel, className, id, prefix }: FilterSelectProps) {
  return (
    <div className={cx('filter-select', className)}>
      {prefix && <span className="filter-select__prefix">{prefix}</span>}
      <select
        id={id}
        className="filter-select__control"
        aria-label={ariaLabel}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
      <ChevronDown size={12} className="filter-select__chevron" aria-hidden="true" />
    </div>
  );
}
