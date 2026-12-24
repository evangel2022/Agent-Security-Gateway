import { useMemo, useState, type ReactNode } from 'react';
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, ChevronsUpDown } from 'lucide-react';
import { cx, formatNumber } from '../../lib/format';
import { EmptyState } from './EmptyState';

export interface Column<T> {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
  sortValue?: (row: T) => string | number;
  sortable?: boolean;
  align?: 'left' | 'right' | 'center';
  width?: string;
  className?: string;
  headerClassName?: string;
}

export type SortDirection = 'asc' | 'desc';

export interface SortState {
  key: string;
  direction: SortDirection;
}

export interface DataTableProps<T> {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  rowAriaLabel?: (row: T) => string;
  initialSort?: SortState;
  pageSize?: number;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyAction?: ReactNode;
  emptyState?: ReactNode;
  caption?: string;
  dense?: boolean;
  className?: string;
  highlightedRowKey?: string | null;
  ariaLabel?: string;
}

function pageNumbers(current: number, total: number): Array<number | 'gap'> {
  if (total <= 7) return Array.from({ length: total }, (_, index) => index + 1);
  const pages: Array<number | 'gap'> = [1];
  const start = Math.max(2, current - 1);
  const end = Math.min(total - 1, current + 1);
  if (start > 2) pages.push('gap');
  for (let page = start; page <= end; page += 1) pages.push(page);
  if (end < total - 1) pages.push('gap');
  pages.push(total);
  return pages;
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
  rowAriaLabel,
  initialSort,
  pageSize = 25,
  emptyTitle = 'No matching records',
  emptyDescription = 'Try adjusting your search or filters. Records come from the live local gateway and the configured demo registry.',
  emptyAction,
  emptyState,
  caption,
  dense = false,
  className,
  highlightedRowKey,
  ariaLabel,
}: DataTableProps<T>) {
  const [sort, setSort] = useState<SortState | null>(initialSort ?? null);
  const signature = rows.map((row) => rowKey(row)).join('|');
  const [pageState, setPageState] = useState<{ signature: string; page: number }>({ signature, page: 1 });
  const currentPage = pageState.signature === signature ? pageState.page : 1;

  const sortedRows = useMemo(() => {
    if (!sort) return rows;
    const column = columns.find((item) => item.key === sort.key);
    if (!column?.sortValue) return rows;
    return [...rows].sort((a, b) => {
      const aValue = column.sortValue?.(a);
      const bValue = column.sortValue?.(b);
      if (typeof aValue === 'number' && typeof bValue === 'number') {
        return sort.direction === 'asc' ? aValue - bValue : bValue - aValue;
      }
      const textA = String(aValue ?? '');
      const textB = String(bValue ?? '');
      const comparison = textA.localeCompare(textB, 'en', { numeric: true, sensitivity: 'base' });
      return sort.direction === 'asc' ? comparison : -comparison;
    });
  }, [columns, rows, sort]);

  const total = sortedRows.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(currentPage, totalPages);
  const startIndex = (safePage - 1) * pageSize;
  const pageRows = sortedRows.slice(startIndex, startIndex + pageSize);

  function updateSort(key: string) {
    setPageState({ signature, page: 1 });
    setSort((current) => {
      if (current?.key === key) {
        return { key, direction: current.direction === 'asc' ? 'desc' : 'asc' };
      }
      return { key, direction: 'asc' };
    });
  }

  function goToPage(page: number) {
    const next = Math.max(1, Math.min(totalPages, page));
    setPageState({ signature, page: next });
  }

  const showFooter = total > 0;
  const from = total === 0 ? 0 : startIndex + 1;
  const to = Math.min(startIndex + pageSize, total);

  return (
    <div className={cx('data-table-wrap', className)}>
      <div className="table-scroll">
        <table
          className={cx(
            'data-table',
            onRowClick ? 'data-table--clickable' : 'data-table--hover',
            dense && 'data-table--dense',
          )}
          aria-label={ariaLabel}
        >
          {caption && <caption className="sr-only">{caption}</caption>}
          <thead>
            <tr>
              {columns.map((column) => {
                const active = sort?.key === column.key;
                const canSort = Boolean(column.sortable && column.sortValue);
                return (
                  <th
                    key={column.key}
                    scope="col"
                    style={column.width ? { width: column.width } : undefined}
                    className={cx(
                      column.align === 'right' ? 'data-table__cell--right' : column.align === 'center' ? 'data-table__cell--center' : '',
                      column.headerClassName,
                    )}
                    aria-sort={active ? (sort?.direction === 'asc' ? 'ascending' : 'descending') : canSort ? 'none' : undefined}
                  >
                    {canSort ? (
                      <button
                        type="button"
                        className={cx('data-table__sort', active && 'is-active')}
                        onClick={() => updateSort(column.key)}
                        aria-label={`Sort by ${column.header}${active ? `, currently ${sort?.direction === 'asc' ? 'ascending' : 'descending'}` : ''}`}
                      >
                        {column.header}
                        {active ? (
                          sort?.direction === 'asc' ? (
                            <ArrowUp size={11} aria-hidden="true" />
                          ) : (
                            <ArrowDown size={11} aria-hidden="true" />
                          )
                        ) : (
                          <ChevronsUpDown size={11} aria-hidden="true" />
                        )}
                      </button>
                    ) : (
                      column.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {pageRows.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className="data-table__empty">
                  {emptyState ?? (
                    <EmptyState
                      compact
                      title={emptyTitle}
                      description={emptyDescription}
                      action={emptyAction}
                    />
                  )}
                </td>
              </tr>
            ) : (
              pageRows.map((row) => {
                const key = rowKey(row);
                return (
                  <tr
                    key={key}
                    className={cx(highlightedRowKey === key && 'is-selected')}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                    onKeyDown={
                      onRowClick
                        ? (event) => {
                            if (event.key === 'Enter' || event.key === ' ') {
                              if (event.target !== event.currentTarget) return;
                              event.preventDefault();
                              onRowClick(row);
                            }
                          }
                        : undefined
                    }
                    tabIndex={onRowClick ? 0 : undefined}
                    aria-label={onRowClick ? (rowAriaLabel ? rowAriaLabel(row) : `Open ${key}`) : undefined}
                  >
                    {columns.map((column) => (
                      <td
                        key={column.key}
                        className={cx(
                          column.align === 'right' ? 'data-table__cell--right' : column.align === 'center' ? 'data-table__cell--center' : '',
                          column.className,
                        )}
                      >
                        {column.render(row)}
                      </td>
                    ))}
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
      {showFooter && (
        <div className="table-footer">
          <span>
            Showing <strong className="tabular">{formatNumber(from)}–{formatNumber(to)}</strong> of{' '}
            <strong className="tabular">{formatNumber(total)}</strong>
            {totalPages > 1 ? ` · Page ${safePage} of ${totalPages}` : ''}
          </span>
          {totalPages > 1 && (
            <div className="pagination" aria-label="Pagination">
              <button
                type="button"
                className="pagination__btn"
                aria-label="Previous page"
                disabled={safePage <= 1}
                onClick={() => goToPage(safePage - 1)}
              >
                <ChevronLeft size={13} />
              </button>
              {pageNumbers(safePage, totalPages).map((item, index) =>
                item === 'gap' ? (
                  <span key={`gap-${index}`} className="pagination__btn" aria-hidden="true">
                    …
                  </span>
                ) : (
                  <button
                    key={item}
                    type="button"
                    className={cx('pagination__btn', item === safePage && 'is-active')}
                    aria-label={`Page ${item}`}
                    aria-current={item === safePage ? 'page' : undefined}
                    onClick={() => goToPage(item)}
                  >
                    {item}
                  </button>
                ),
              )}
              <button
                type="button"
                className="pagination__btn"
                aria-label="Next page"
                disabled={safePage >= totalPages}
                onClick={() => goToPage(safePage + 1)}
              >
                <ChevronRight size={13} />
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
