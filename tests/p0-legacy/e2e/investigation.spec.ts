import { expect, test } from '@playwright/test';

let browserErrors: string[] = [];

test.beforeEach(async ({ page }) => {
  browserErrors = [];
  page.on('console', (message) => {
    if (message.type() === 'error') browserErrors.push(`console.error: ${message.text()}`);
  });
  page.on('pageerror', (error) => browserErrors.push(`pageerror: ${error.message}`));
});

test.afterEach(() => {
  expect(browserErrors, 'Browser console and uncaught page errors must be empty').toEqual([]);
});

test.describe('Unified investigation workflow', () => {
  test('Threat Detection supports search, filters, sorting and a complete threat drawer with detection/enforcement separation', async ({ page }) => {
    await page.goto('/threats');
    const table = page.getByRole('table', { name: 'Threat detection alerts' });
    await expect(table.locator('tbody tr')).toHaveCount(36);
    const pageRoot = page.locator('.page');
    await expect(pageRoot).toContainText('36');
    await expect(pageRoot).toContainText('Priority alert queue');
    await expect(pageRoot).toContainText('Detection');
    await expect(pageRoot).toContainText('Enforcement');
    await expect(page.locator('.demo-ribbon')).toContainText('simulated');

    const search = page.getByRole('searchbox', { name: 'Search threats' });
    await search.fill('thr-4821');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table.locator('tbody tr').first()).toContainText('Indirect prompt injection via research retrieval');
    await expect(table.locator('tbody tr').first()).toContainText('Detected');
    await expect(table.locator('tbody tr').first()).toContainText('Blocked');
    await page.getByRole('button', { name: 'Clear search' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(36);

    await page.getByRole('combobox', { name: 'Severity' }).selectOption('critical');
    await expect(table.locator('tbody tr')).toHaveCount(3);
    await expect(table).toContainText('Database credential pattern in query output');
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(36);

    await page.getByRole('combobox', { name: 'Enforcement outcome' }).selectOption('pending_approval');
    await expect(table.locator('tbody tr')).toHaveCount(4);
    await expect(table).toContainText('Bulk customer export paused for approval');
    await expect(table).toContainText('Over-scoped SharePoint retrieval by contract agent');
    await page.getByRole('button', { name: 'Clear filters' }).click();

    await page.getByRole('button', { name: /Sort by Confidence/ }).click();
    await expect(table.locator('tbody tr').first()).toContainText('Indirect prompt injection via research retrieval');
    await expect(table.locator('tbody tr').first()).toContainText('97%');

    await page.getByRole('row', { name: /Inspect threat thr-4821/ }).click();
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(page).toHaveURL(/\/threats\?focus=thr-4821$/);
    await expect(drawer).toContainText('Threat investigation');
    await expect(drawer).toContainText('Indirect prompt injection via research retrieval');
    await expect(drawer).toContainText(/DETECTION RESULT/i);
    await expect(drawer).toContainText('Detected');
    await expect(drawer).toContainText(/ENFORCEMENT RESULT/i);
    await expect(drawer).toContainText('Blocked');
    await expect(drawer).toContainText('Prompt Injection Shield');
    await expect(drawer).toContainText('97%');
    await expect(drawer).toContainText('evd-4821a');
    await expect(drawer).toContainText('trc-8f2a1c');
    await expect(drawer).toContainText('req-9d3e7a');
    await expect(drawer).toContainText('dec-4b2c8e');
    await expect(drawer).toContainText('INC-2041');
    await expect(drawer).toContainText('Atlas Research Copilot');
    await expect(drawer).toContainText('idn-atlas-01');
    const drawerText = await drawer.innerText();
    for (const label of ['THREAT ID', 'ATTACK TYPE', 'SEVERITY', 'CONFIDENCE', 'POLICY', 'AGENT', 'IDENTITY ID', 'TRACE ID', 'REQUEST ID', 'DECISION ID', 'INCIDENT', 'EVIDENCE REFERENCE', 'TIMESTAMP']) {
      expect(drawerText.toUpperCase(), `threat drawer field ${label}`).toContain(label);
    }
    await expect(drawer).toContainText('Redacted synthetic evidence');
    await expect(drawer.getByRole('link', { name: /View related audit logs/ })).toHaveAttribute('href', '/audit?trace=trc-8f2a1c');

    await drawer.getByRole('link', { name: /Open incident/ }).click();
    await expect(page).toHaveURL(/\/incidents\/inc-2041$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Indirect prompt injection via research retrieval' })).toBeVisible();
  });

  test('Incidents register filters, incident detail timeline, linked IDs and Audit jump all line up', async ({ page }) => {
    await page.goto('/incidents');
    const table = page.getByRole('table', { name: 'Incident register' });
    await expect(table.locator('tbody tr')).toHaveCount(9);
    await expect(page.locator('.page')).toContainText('9 synthetic cases');

    const search = page.getByRole('searchbox', { name: 'Search incidents' });
    await search.fill('Database credential');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText('INC-2042');
    await page.getByRole('button', { name: 'Clear search' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(9);

    await page.getByRole('combobox', { name: 'Severity' }).selectOption('critical');
    await expect(table.locator('tbody tr')).toHaveCount(2);
    await expect(table).toContainText('INC-2041');
    await expect(table).toContainText('INC-2042');
    await page.getByRole('button', { name: 'Clear filters' }).click();

    await page.getByRole('row', { name: /Open incident INC-2041/ }).click();
    await expect(page).toHaveURL(/\/incidents\/inc-2041$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Indirect prompt injection via research retrieval' })).toBeVisible();
    await expect(page).toHaveTitle('INC-2041 · Indirect prompt injection via research retrieval · Agent Security Gateway');
    await expect(page.locator('.demo-ribbon')).toContainText('simulated');
    await expect(page.getByText('Simulated data')).toBeVisible();

    // Every linked identifier group is present and points at real synthetic records.
    for (const label of [
      'Incident ID',
      'Request ID',
      'Trace ID',
      'Decision ID',
      'Agent ID',
      'Identity ID',
      'Policy ID',
      'Threat ID',
    ]) {
      await expect(page.getByText(label, { exact: true }).first(), `linked identifier label ${label}`).toBeVisible();
    }
    for (const value of ['INC-2041', 'req-9d3e7a', 'trc-8f2a1c', 'dec-4b2c8e', 'agt-7f3a91', 'idn-atlas-01', 'pol-prompt-01', 'thr-4821']) {
      await expect(page.getByText(value, { exact: true }).first(), `linked identifier value ${value}`).toBeVisible();
    }

    const timeline = page.getByTestId('incident-timeline');
    await expect(timeline).toBeVisible();
    await expect(timeline.locator('li')).toHaveCount(8);
    await expect(timeline.locator('.inv-timeline__label')).toHaveText([
      'Agent request initiated',
      'Gateway received request',
      'Identity verified',
      'Policy evaluated',
      'Threat detection',
      'Enforcement action',
      'Audit event sealed',
      'Incident linked',
    ]);
    await expect(timeline).toContainText('Blocked');
    await expect(timeline).toContainText('evd-4821a');

    await expect(page.getByText('P0 has no interactive', { exact: false })).toBeVisible();
    const auditLink = page.getByRole('link', { name: 'View all related audit logs' });
    await expect(auditLink).toHaveCount(1);
    await auditLink.click();
    await expect(page).toHaveURL(/\/audit\?incident=INC-2041$/);
    await expect(page).toHaveTitle('Activity & Audit Logs · Agent Security Gateway');

    const banner = page.getByTestId('active-filter-banner');
    await expect(banner).toBeVisible();
    await expect(banner.getByText('Showing audit events for INC-2041', { exact: true })).toBeVisible();
    await expect(banner).toContainText('8 of 96 audit events in scope');
    const auditTable = page.getByRole('table', { name: 'Audit event stream' });
    await expect(auditTable.locator('tbody tr')).toHaveCount(8);
    await expect(auditTable).toContainText('incident.linked');
    await expect(auditTable).toContainText('INC-2041');

    await auditTable.locator('tbody tr').first().click();
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(drawer).toContainText('Request investigation');
    await expect(page.getByTestId('audit-trace-timeline').locator('li')).toHaveCount(8);
    await expect(drawer.getByRole('link', { name: /Open incident/ })).toHaveAttribute('href', '/incidents/inc-2041');
    await expect(drawer.getByRole('link', { name: /Open agent/ })).toHaveAttribute('href', '/agents/agt-7f3a91');
    await expect(drawer.getByRole('link', { name: /View full trace/ })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await expect(banner).toBeVisible();
    await expect(page.getByTestId('active-filter-banner')).toContainText('8 of 96 audit events in scope');

    await banner.getByRole('button', { name: 'Clear filter' }).click();
    await expect(page).toHaveURL(/\/audit$/);
    await expect(page.getByTestId('active-filter-banner')).toHaveCount(0);
    await expect(auditTable.locator('tbody tr')).toHaveCount(96);
    await expect(page.getByText('Showing 1–96 of 96')).toBeVisible();
  });

  test('Audit Logs supports search/filter/sort and clean and incident traces in the audit drawer', async ({ page }) => {
    await page.goto('/audit');
    const table = page.getByRole('table', { name: 'Audit event stream' });
    await expect(table.locator('tbody tr')).toHaveCount(96);
    await expect(page.locator('.page')).toContainText('Activity & Audit Logs');
    await expect(page.locator('.page')).toContainText('Synthetic audit trail');

    // Clean trace: no incident is linked, and the drawer shows the eight ordered stages.
    await page.getByRole('searchbox', { name: 'Search audit logs' }).fill('trc-3a7b55');
    await expect(table.locator('tbody tr')).toHaveCount(8);
    await expect(table).not.toContainText('INC-');
    await table.locator('tbody tr').first().click();
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(page.getByTestId('audit-trace-timeline').locator('li')).toHaveCount(8);
    await expect(drawer.getByRole('link', { name: /Open incident/ })).toHaveCount(0);
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await page.getByRole('button', { name: 'Clear search' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(96);

    // Search and outcome filter compose on top of the full trail.
    await page.getByRole('searchbox', { name: 'Search audit logs' }).fill('thr-4821');
    await expect(table.locator('tbody tr')).toHaveCount(4);
    await page.getByRole('combobox', { name: 'Outcome' }).selectOption('blocked');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText('Enforcement outcome: Blocked');
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(96);

    await page.getByRole('button', { name: /Sort by Latency/ }).click();
    await expect(table.locator('tbody tr').first()).toContainText('3 ms');
    await page.getByRole('button', { name: /Sort by Latency/ }).click();
    await expect(table.locator('tbody tr').first()).toContainText('Threat detected');
    await expect(table.locator('tbody tr').first()).toContainText('41 ms');

    // Agent scope via URL and its banner.
    await page.goto('/audit?agent=agt-7f3a91');
    const agentBanner = page.getByTestId('active-filter-banner');
    await expect(agentBanner).toBeVisible();
    await expect(agentBanner).toContainText('Atlas Research Copilot');
    await expect(agentBanner).toContainText('of 96 audit events in scope');
    await agentBanner.getByRole('button', { name: 'Clear filter' }).click();
    await expect(page).toHaveURL(/\/audit$/);

    // Invalid case scope shows a useful empty state instead of crashing.
    await page.goto('/audit?incident=INC-9999');
    await expect(page.getByTestId('active-filter-banner')).toContainText('No audit events match this scope filter');
    await expect(page.getByTestId('active-filter-banner')).toContainText('full synthetic trail contains 96 events');
  });
});
