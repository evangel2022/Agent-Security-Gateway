import { expect, test } from '@playwright/test';

let browserErrors: string[] = [];

test.beforeEach(async ({ page }) => {
  browserErrors = [];
  page.on('console', (message) => {
    if (message.type() === 'error') browserErrors.push(`console.error: ${message.text()}`);
  });
  page.on('pageerror', (error) => {
    browserErrors.push(`pageerror: ${error.message}`);
  });
});

test.afterEach(() => {
  expect(browserErrors, 'Browser console and uncaught page errors must be empty').toEqual([]);
});

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const ROUTES = [
  { name: 'Command Center', path: '/', heading: 'Command Center' },
  { name: 'Threat Detection', path: '/threats', heading: 'Threat Detection' },
  { name: 'Incidents', path: '/incidents', heading: 'Incidents' },
  { name: 'Activity & Audit Logs', path: '/audit', heading: 'Activity & Audit Logs' },
  { name: 'Agent Inventory', path: '/agents', heading: 'Agent Inventory' },
  { name: 'Models & Providers', path: '/models', heading: 'Models & Providers' },
  { name: 'Tools & MCP Servers', path: '/tools', heading: 'Tools & MCP Servers' },
  { name: 'Data Sources', path: '/data-sources', heading: 'Data Sources' },
  { name: 'Security Policies', path: '/policies', heading: 'Security Policies' },
  { name: 'Gateway & Routes', path: '/gateway-routes', heading: 'Gateway & Routes' },
  { name: 'Identity & Access', path: '/identity', heading: 'Identity & Access' },
  { name: 'Approvals', path: '/approvals', heading: 'Approvals' },
  { name: 'Gateway Nodes', path: '/gateway-nodes', heading: 'Gateway Nodes' },
  { name: 'System Settings', path: '/settings', heading: 'System Settings' },
] as const;

test.describe('Navigation, demo labeling and Command Center', () => {
  test('every one of the 14 pages is reachable from the fixed navigation with DEMO labeling', async ({ page }) => {
    await page.goto('/');
    await expect(page).toHaveTitle('Command Center · Agent Security Gateway');
    const nav = page.getByRole('navigation', { name: 'Console sections' });
    await expect(nav.getByRole('link')).toHaveCount(14);
    await expect(page.locator('.demo-ribbon')).toContainText('DEMO ENVIRONMENT');
    await expect(page.locator('.demo-ribbon')).toContainText('simulated');

    for (const route of ROUTES) {
      const link = nav.getByRole('link', { name: new RegExp(`^${escapeRegex(route.name)}`) });
      await link.click();
      await expect(page).toHaveURL(new RegExp(`${escapeRegex(route.path === '/' ? '/' : route.path)}/?$`));
      await expect(page.getByRole('heading', { level: 1, name: route.heading, exact: true })).toBeVisible();
      await expect(page.locator('.demo-ribbon')).toBeVisible();
      await expect(page.locator('.page-header .demo-tag').first()).toContainText('Simulated data');
      await expect(page.locator('.demo-tag').first()).toBeVisible();
      await expect(page.locator('.app-footer')).toContainText('All telemetry simulated');
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${route.name} horizontal overflow`).toBeLessThanOrEqual(0);
    }
  });

  test('Command Center covers all required metrics, time-range filter, chart interactions and snapshot export', async ({ page }) => {
    await page.goto('/');
    const dash = page.locator('.cc-page');

    const requiredLabels = [
      'Overall security posture',
      'Protected agents',
      'Registered models',
      'Connected tools',
      'Active gateway nodes',
      'Inspected requests',
      'Threats detected',
      'Requests blocked',
      'Sensitive data violations',
      'Unauthorized tool calls',
      'Pending approvals',
      'Policy enforcement health',
      'Recent critical incidents',
      'Security activity timeline',
    ];
    for (const label of requiredLabels) {
      await expect(dash.getByText(label).first(), `required Command Center metric: ${label}`).toBeVisible();
    }

    await expect(dash.getByRole('link', { name: 'Protected agents: 8' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Registered models: 12' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Connected tools: 18' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Active gateway nodes: 6' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Inspected requests: 128,430' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Threats detected: 36' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Requests blocked: 19' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Pending approvals: 4' })).toBeVisible();
    await expect(dash.getByText('+3 pts')).toBeVisible();

    const rangeGroup = page.getByRole('group', { name: 'Dashboard time range' });
    await rangeGroup.getByRole('button', { name: 'Show last 7D' }).click();
    await expect(dash.getByRole('link', { name: 'Inspected requests: 781,226' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Threats detected: 214' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Requests blocked: 118' })).toBeVisible();
    await expect(dash.getByRole('link', { name: 'Pending approvals: 4' })).toBeVisible();

    const plot = dash.locator('.signal-chart__plot');
    await expect(plot).toBeVisible();
    await plot.scrollIntoViewIfNeeded();
    const box = await plot.boundingBox();
    expect(box).not.toBeNull();
    await page.mouse.move(box!.x + box!.width * 0.45, box!.y + box!.height * 0.5);
    await expect(dash.locator('.chart-tooltip')).toBeVisible();
    await expect(dash.locator('.chart-tooltip')).toContainText('Threats detected');
    await expect(dash.locator('.chart-tooltip')).toContainText('Blocked');

    const sensitiveLegend = dash.getByRole('button', { name: 'Sensitive data', exact: true });
    await expect(sensitiveLegend).toHaveAttribute('aria-pressed', 'false');
    await sensitiveLegend.click();
    await expect(sensitiveLegend).toHaveAttribute('aria-pressed', 'true');

    await dash.getByRole('button', { name: 'Traffic', exact: true }).click();
    await expect(dash.locator('.signal-legend.is-static')).toContainText('Inspected requests');
    await plot.scrollIntoViewIfNeeded();
    const trafficBox = await plot.boundingBox();
    expect(trafficBox).not.toBeNull();
    await page.mouse.move(trafficBox!.x + trafficBox!.width * 0.55, trafficBox!.y + trafficBox!.height * 0.45);
    await expect(dash.locator('.chart-tooltip')).toContainText('Inspected requests');

    const [download] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: 'Export snapshot' }).click(),
    ]);
    expect(download.suggestedFilename()).toBe('asg-command-center-7d-simulated.json');
    await expect(page.getByText('Snapshot exported', { exact: true })).toBeVisible();

    await expect(dash.locator('.cc-incident')).toHaveCount(4);
    await expect(dash.locator('.cc-activity-item')).toHaveCount(6);
    await expect(dash).toContainText('Simulated data notice');
    await expect(dash.getByRole('link', { name: /Open incident INC-2041/ })).toBeVisible();
  });

  test('global search opens with Ctrl+K and routes into the Agent relationship view', async ({ page }) => {
    await page.goto('/');
    await page.keyboard.press('Control+K');
    const dialog = page.getByRole('dialog', { name: 'Global search' });
    await expect(dialog).toBeVisible();
    const search = dialog.getByRole('combobox');
    await search.fill('Atlas');
    await expect(dialog.getByRole('option', { name: /Atlas Research Copilot/ })).toBeVisible();
    await dialog.getByRole('option', { name: /Atlas Research Copilot/ }).click();
    await expect(page).toHaveURL(/\/agents\/agt-7f3a91$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Atlas Research Copilot' })).toBeVisible();
    await expect(page).toHaveTitle('Atlas Research Copilot · Agent Security Gateway');

    const map = page.locator('.ag-map');
    await expect(map).toBeVisible();
    const mapText = await map.innerText();
    for (const text of ['Models', 'Tools', 'MCP servers', 'Data sources', 'GPT-5.2', 'Web Search', 'Atlassian MCP', 'Confluence Knowledge Base']) {
      expect(mapText, `relationship map includes ${text}`).toContain(text);
    }
    await expect(map.getByText('GPT-5.2', { exact: true })).toBeVisible();
    await expect(map.getByText('Web Search', { exact: true })).toBeVisible();
    await expect(map.getByText('Atlassian MCP', { exact: true })).toBeVisible();
    await expect(map.getByText('Confluence Knowledge Base', { exact: true })).toBeVisible();
    await expect(map.getByText('Protected agent', { exact: true })).toBeVisible();
    await expect(page.getByText('Owner', { exact: true }).first()).toBeVisible();
    await expect(page.getByText('Framework', { exact: true })).toBeVisible();
    await expect(page.getByText('Runtime', { exact: true })).toBeVisible();
    await expect(page.getByText('Model provider', { exact: true })).toBeVisible();
    await expect(page.getByText('Identity & attestation', { exact: true })).toBeVisible();

    await page.getByRole('tab', { name: /Associated tools/ }).click();
    const toolTable = page.getByRole('table', { name: 'Associated tools' });
    await expect(toolTable.getByText('Web Search', { exact: true })).toBeVisible();
    await expect(toolTable.getByText('Document Reader', { exact: true })).toBeVisible();
    await expect(toolTable.locator('tbody tr')).toHaveCount(2);

    await page.getByRole('tab', { name: /MCP servers/ }).click();
    const mcpTable = page.getByRole('table', { name: 'MCP servers' });
    await expect(mcpTable.getByText('Atlassian MCP', { exact: true })).toBeVisible();
    await expect(mcpTable.locator('tbody tr')).toHaveCount(1);

    await page.getByRole('tab', { name: /Data sources/ }).click();
    const dsTable = page.getByRole('table', { name: 'Data sources' });
    await expect(dsTable.getByText('Confluence Knowledge Base', { exact: true })).toBeVisible();
    await expect(dsTable.getByText('Internal', { exact: false }).first()).toBeVisible();
  });

  test('Agent Inventory search, filters, sorting and row navigation work', async ({ page }) => {
    await page.goto('/agents');
    const table = page.getByRole('table', { name: 'AI agents' });
    await expect(table.locator('tbody tr')).toHaveCount(8);

    const search = page.getByRole('searchbox', { name: 'Search agents' });
    await search.fill('Ledger');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText('Ledger Analysis Agent');
    await expect(page.getByText('Showing 1–1 of 1')).toBeVisible();
    await page.getByRole('button', { name: 'Clear search' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(8);

    await page.getByRole('combobox', { name: 'Risk level' }).selectOption('high');
    await expect(table.locator('tbody tr')).toHaveCount(3);
    await expect(table).toContainText('Atlas Research Copilot');
    await expect(table).toContainText('Contract Intelligence');
    await expect(table).toContainText('SOC Triage Copilot');

    await page.getByRole('combobox', { name: 'Risk level' }).selectOption('all');
    await page.getByRole('combobox', { name: 'Owner team' }).selectOption('Finance Operations');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(8);

    await page.getByRole('button', { name: /Sort by Risk/ }).click();
    await expect(table.locator('tbody tr').first()).toContainText('Marketing Content Studio');
    await page.getByRole('button', { name: /Sort by Risk/ }).click();
    await expect(table.locator('tbody tr').first()).toContainText('Atlas Research Copilot');

    await page.getByRole('row', { name: /Open agent profile: Atlas Research Copilot/ }).click();
    await expect(page).toHaveURL(/\/agents\/agt-7f3a91$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Atlas Research Copilot' })).toBeVisible();

    await page.goto('/agents/agt-does-not-exist');
    await expect(page.getByText('Agent record not found', { exact: true })).toBeVisible();
    await page.getByRole('link', { name: 'Back to Agent Inventory' }).click();
    await expect(page).toHaveURL(/\/agents$/);
  });

  test('System Settings privacy controls, audit verification loading state and demo reset work', async ({ page }) => {
    await page.goto('/settings');
    for (const label of [
      'Prompt / response logging',
      'Credential redaction',
      'PII detection',
      'Sensitive data masking',
      'Log retention',
      'Audit access control',
      'Audit integrity status',
    ]) {
      await expect(page.getByText(label).first()).toBeVisible();
    }
    await expect(page.getByText('Local-only prototype.', { exact: false }).first()).toBeVisible();
    await expect(page.getByText('Not enforced — navigation only')).toBeVisible();

    const redaction = page.getByRole('switch', { name: 'Credential redaction' });
    await expect(redaction).toHaveAttribute('aria-checked', 'true');
    await redaction.click();
    await expect(redaction).toHaveAttribute('aria-checked', 'false');
    await expect(page.getByText('Setting saved', { exact: true })).toBeVisible();
    await expect(page.locator('.settings-preview')).toContainText('Redaction preference off');

    await page.getByRole('combobox', { name: 'Prompt / response logging' }).selectOption('off');
    await expect(page.locator('.settings-inline-notice')).toContainText('not stored in this mode');
    await page.getByRole('combobox', { name: 'Prompt / response logging' }).selectOption('full');
    await expect(page.locator('.settings-inline-notice')).toContainText('Prototype-only preference');
    await expect(page.locator('.settings-preview')).toContainText('never renders live prompts');

    await page.getByRole('combobox', { name: 'Audit access control' }).selectOption('all_admins');
    await expect(page.locator('.settings-inline-notice--warning').last()).toContainText('Broad audit access selected');
    await page.getByRole('combobox', { name: 'Log retention' }).selectOption('180');
    await expect(page.locator('.settings-state')).toContainText('180');

    await page.getByRole('button', { name: 'Verify audit chain' }).click();
    await expect(page.getByRole('button', { name: 'Verifying chain…' })).toBeVisible();
    await expect(page.getByText('Audit integrity verified', { exact: true })).toBeVisible();
    await expect(page.locator('.settings-integrity__stat').first()).toContainText('just now');

    await page.locator('.page-header').getByRole('button', { name: 'Reset demo state' }).click();
    const modal = page.getByTestId('modal');
    await expect(modal.getByText('Reset demo state?', { exact: true })).toBeVisible();
    await expect(modal).toContainText('In-memory changes only');
    await modal.getByRole('button', { name: 'Reset demo state' }).click();
    await expect(page.getByText('Demo state reset', { exact: true })).toBeVisible();
    await expect(page.getByRole('switch', { name: 'Credential redaction' })).toHaveAttribute('aria-checked', 'true');
    await expect(page.getByRole('combobox', { name: 'Prompt / response logging' })).toHaveValue('metadata');
    await expect(page.getByRole('combobox', { name: 'Log retention' })).toHaveValue('30');
    await expect(page.getByRole('combobox', { name: 'Audit access control' })).toHaveValue('least_privilege');
  });
});
