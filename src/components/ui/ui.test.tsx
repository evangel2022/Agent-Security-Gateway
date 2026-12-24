import { useState } from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import {
  DataTable,
  DetectionBadge,
  EmptyState,
  ErrorState,
  IncidentStatusBadge,
  LoadingState,
  OutcomeBadge,
  SeverityBadge,
  Toggle,
  type Column,
} from './index';

interface Row {
  id: string;
  name: string;
  score: number;
}

const rows: Row[] = [
  { id: 'r1', name: 'Atlas', score: 84 },
  { id: 'r2', name: 'Ledger', score: 72 },
  { id: 'r3', name: 'Triage', score: 91 },
  { id: 'r4', name: 'Code Review', score: 31 },
  { id: 'r5', name: 'Contract', score: 82 },
];

const columns: Column<Row>[] = [
  { key: 'name', header: 'Name', render: (row) => row.name, sortable: true, sortValue: (row) => row.name },
  { key: 'score', header: 'Score', render: (row) => row.score, sortable: true, sortValue: (row) => row.score, align: 'right' },
];

describe('shared UI primitives', () => {
  it('renders consistent severity, detection, outcome and incident status badges', () => {
    render(
      <div>
        <SeverityBadge level="critical" />
        <DetectionBadge result="detected" />
        <OutcomeBadge result="blocked" />
        <IncidentStatusBadge status="investigating" />
      </div>,
    );
    expect(screen.getByText('Critical')).toHaveClass('badge--critical');
    expect(screen.getByText('Detected')).toHaveClass('badge--accent');
    expect(screen.getByText('Blocked')).toHaveClass('badge--danger');
    expect(screen.getByText('Investigating')).toHaveClass('badge--warning');
  });

  it('sorts and paginates rows in DataTable and activates rows from the keyboard', () => {
    const onRowClick = vi.fn();
    render(
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(row) => row.id}
        onRowClick={onRowClick}
        initialSort={{ key: 'score', direction: 'desc' }}
        pageSize={2}
        ariaLabel="Test table"
      />,
    );
    const bodyRows = () => screen.getAllByRole('row').slice(1);
    expect(bodyRows()[0]).toHaveTextContent('Triage');
    expect(bodyRows()[1]).toHaveTextContent('Atlas');
    expect(screen.getByText(/Showing/)).toHaveTextContent('Showing 1–2 of 5');

    fireEvent.click(screen.getByRole('button', { name: /Sort by Score/ }));
    expect(bodyRows()[0]).toHaveTextContent('Code Review');

    fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
    expect(bodyRows()[0]).toHaveTextContent('Contract');

    fireEvent.click(bodyRows()[0]);
    expect(onRowClick).toHaveBeenCalledWith(rows[4]);

    fireEvent.keyDown(bodyRows()[0], { key: 'Enter' });
    expect(onRowClick).toHaveBeenCalledTimes(2);
  });

  it('shows an empty state when no rows match', () => {
    const onClear = vi.fn();
    render(
      <DataTable
        columns={columns}
        rows={[]}
        rowKey={(row) => row.id}
        emptyTitle="Nothing here"
        emptyDescription="Adjust the filters."
        emptyAction={<button onClick={onClear}>Clear filters</button>}
      />,
    );
    expect(screen.getByText('Nothing here')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(onClear).toHaveBeenCalledTimes(1);
  });

  it('renders empty, error and loading states with accessible semantics', () => {
    const retry = vi.fn();
    render(
      <div>
        <EmptyState title="No records" description="Nothing matched." />
        <ErrorState title="Feed unavailable" description="Try again." onRetry={retry} />
        <LoadingState label="Loading secure workspace…" />
      </div>,
    );
    expect(screen.getByText('Nothing matched.')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Feed unavailable');
    expect(screen.getByText('Loading secure workspace…').closest('[role="status"]')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(retry).toHaveBeenCalledTimes(1);
  });

  it('uses a real switch control for toggles', () => {
    function Harness() {
      const [checked, setChecked] = useState(false);
      return (
        <Toggle
          checked={checked}
          onChange={setChecked}
          label="Credential redaction"
          description="Mask secret-like patterns."
        />
      );
    }
    render(<Harness />);
    const toggle = screen.getByRole('switch', { name: 'Credential redaction' });
    expect(toggle).toHaveAttribute('aria-checked', 'false');
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-checked', 'true');
    expect(screen.getByText('Mask secret-like patterns.')).toBeInTheDocument();
  });
});
