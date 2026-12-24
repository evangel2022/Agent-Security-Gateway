import { Search, X } from 'lucide-react';
import { cx } from '../../lib/format';

export interface SearchInputProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  className?: string;
  id?: string;
}

export function SearchInput({
  value,
  onChange,
  placeholder = 'Search…',
  ariaLabel = 'Search',
  className,
  id,
}: SearchInputProps) {
  return (
    <div className={cx('search-field', className)}>
      <Search size={14} className="search-field__icon" aria-hidden="true" />
      <input
        id={id}
        className="search-field__input"
        type="search"
        role="searchbox"
        aria-label={ariaLabel}
        placeholder={placeholder}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        autoComplete="off"
        spellCheck={false}
      />
      {value && (
        <button
          type="button"
          className="search-field__clear"
          aria-label="Clear search"
          onClick={() => onChange('')}
        >
          <X size={12} />
        </button>
      )}
    </div>
  );
}
