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

test.describe('Security control workflows', () => {
  test('Security Policies: search/filter, inline toggle and simulated policy evaluation are interactive', async ({ page }) => {
    await page.goto('/policies');
    const table = page.getByRole('table', { name: 'Security policies' });
    await expect(table.locator('tbody tr')).toHaveCount(11);
    await expect(table.locator('tbody tr').first()).toContainText('Prompt Injection Shield');
    await expect(table.locator('tbody tr').first()).toContainText('#10');
    await expect(page.locator('.sec-page')).toContainText('Policy management prototype');
    await expect(page.locator('.demo-ribbon')).toContainText('simulated');

    const search = page.getByRole('searchbox', { name: 'Search policies' });
    await search.fill('Unregistered');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText('Unregistered Tool Default Deny');
    await page.getByRole('button', { name: 'Clear search' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(11);

    await page.getByRole('combobox', { name: 'Filter by category' }).selectOption({ label: 'Prompt Security Policy' });
    await expect(table.locator('tbody tr')).toHaveCount(2);
    await expect(table).toContainText('Jailbreak & Persona Guard');
    await page.getByRole('button', { name: 'Clear filters' }).click();

    await page.getByRole('combobox', { name: 'Filter by action' }).selectOption('approval');
    await expect(table.locator('tbody tr')).toHaveCount(2);
    await expect(table).toContainText('Privileged Tool Approval');
    await expect(table).toContainText('Privileged Execution Approval');
    await page.getByRole('button', { name: 'Clear filters' }).click();

    const toggle = page.getByRole('switch', { name: 'Enable Prompt Injection Shield' });
    await expect(toggle).toHaveAttribute('aria-checked', 'true');
    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-checked', 'false');
    await expect(page.getByText('Policy disabled', { exact: true })).toBeVisible();
    await expect(page.getByTestId('drawer')).toHaveCount(0);
    await expect(table.locator('tbody tr').first()).toContainText('Prompt Injection Shield');
    await toggle.click();
    await expect(toggle).toHaveAttribute('aria-checked', 'true');
    await expect(page.getByText('Policy enabled', { exact: true })).toBeVisible();

    await page.getByRole('row', { name: 'Open policy Prompt Injection Shield, pol-prompt-01' }).click();
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(page).toHaveURL(/\/policies\?focus=pol-prompt-01$/);
    await expect(drawer).toContainText('Policy inspector');
    await expect(drawer).toContainText('Prompt Injection Shield');
    await expect(drawer).toContainText('direction = inbound');
    await expect(drawer).toContainText('Default-deny posture');

    await drawer.getByRole('tab', { name: 'Simulation' }).click();
    await expect(drawer.getByRole('tabpanel', { name: 'Policy simulation' })).toBeVisible();
    await expect(drawer).toContainText('Simulated — no live traffic or real enforcement');
    await drawer.getByRole('button', { name: /Indirect injection/ }).click();
    await drawer.getByRole('button', { name: 'Run simulation' }).click();
    await expect(drawer.getByText('Blocked', { exact: true }).first()).toBeVisible();
    await expect(drawer).toContainText('Prompt Injection Shield was decisive');
    await expect(drawer).toContainText(/matched conditions/i);
    await expect(drawer).toContainText(/evaluation trace/i);
    await expect(drawer).toContainText(/simulated decision/i);

    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await expect(page).toHaveURL(/\/policies$/);
  });

  test('Policy rollback requires confirmation and records a new simulated revision', async ({ page }) => {
    await page.goto('/policies?focus=pol-prompt-01');
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await drawer.getByRole('tab', { name: 'Versions & Publish' }).click();
    await expect(drawer.getByRole('tabpanel', { name: 'Versions and publish' })).toBeVisible();
    await expect(drawer).toContainText('Next proposed');
    await expect(drawer).toContainText('v3.3');

    await drawer.getByRole('button', { name: 'Rollback to v3.1' }).click();
    const modal = page.getByTestId('modal');
    await expect(modal).toBeVisible();
    await expect(modal.getByText('Roll back to v3.1?', { exact: true })).toBeVisible();
    await expect(modal).toContainText('Version history is preserved');
    await modal.getByRole('button', { name: 'Roll back to v3.1' }).click();
    await expect(modal).toHaveCount(0);
    await expect(page.getByText('Policy rolled back', { exact: true })).toBeVisible();
    await expect(drawer).toContainText('v3.3');
    await expect(drawer).toContainText('Rollback to v3.1 snapshot');

    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    const row = page.getByRole('row', { name: 'Open policy Prompt Injection Shield, pol-prompt-01' });
    await expect(row).toContainText('v3.3');
  });

  test('policy publish approval closes the loop: submit note → approve in Approvals → new policy version', async ({ page }) => {
    await page.goto('/policies?focus=pol-prompt-01');
    let drawer = page.getByTestId('drawer');
    await drawer.getByRole('tab', { name: 'Versions & Publish' }).click();
    const note = drawer.getByRole('textbox', { name: /Change note/ });
    await expect(note).toBeVisible();
    await note.fill('Add indirect injection taint signal; reviewed synthetic regression cases.');
    await drawer.getByRole('button', { name: 'Submit for publish approval' }).click();
    await expect(page.getByText('Submitted for publish approval', { exact: true })).toBeVisible();
    await expect(drawer.getByRole('region', { name: 'Pending publish approval' })).toContainText('Pending');
    await expect(drawer.getByRole('link', { name: /Review in Approvals/ })).toBeVisible();
    await expect(drawer.getByRole('button', { name: 'Submit for publish approval' })).toBeDisabled();

    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await page.getByRole('navigation', { name: 'Console sections' }).getByRole('link', { name: /^Approvals/ }).click();
    await expect(page).toHaveURL(/\/approvals$/);
    await expect(page.getByRole('heading', { level: 1, name: 'Approvals' })).toBeVisible();

    const approvalsTable = page.getByRole('table', { name: 'Approval requests' });
    await page.getByRole('searchbox', { name: 'Search approvals' }).fill('Publish Prompt Injection Shield');
    await expect(approvalsTable.locator('tbody tr')).toHaveCount(1);
    const row = approvalsTable.locator('tbody tr').first();
    await expect(row).toContainText('Publish Prompt Injection Shield v3.3');
    await expect(row).toContainText('Pending');
    await row.click();
    drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(drawer).toContainText('Policy publishing');
    await expect(drawer).toContainText('Publish Prompt Injection Shield v3.3');
    await expect(drawer).toContainText('Policy Registry');
    await drawer.getByRole('button', { name: 'Preview binding checks' }).click();
    await expect(drawer).toContainText('All 5 checks pass in this simulation');

    await drawer.getByRole('button', { name: 'Approve request' }).click();
    const modal = page.getByTestId('modal');
    await expect(modal).toBeVisible();
    await expect(modal.getByText('Approve policy publish request?', { exact: true })).toBeVisible();
    await expect(modal.getByText('Simulated decision — no real tool will execute', { exact: true })).toBeVisible();
    await modal.getByRole('textbox', { name: /Decision note/ }).fill('Reviewed change note and rollback path. Approved for simulated publish.');
    await modal.getByRole('button', { name: 'Confirm approve' }).click();
    await expect(modal).toHaveCount(0);
    await expect(page.getByText('Publish approval recorded', { exact: true })).toBeVisible();
    await expect(drawer).toContainText('Approved by Avery Morgan');
    await expect(drawer).toContainText('Reviewed change note and rollback path');

    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await page.getByRole('navigation', { name: 'Console sections' }).getByRole('link', { name: 'Security Policies', exact: true }).click();
    await expect(page).toHaveURL(/\/policies$/);
    const policyRow = page.getByRole('row', { name: 'Open policy Prompt Injection Shield, pol-prompt-01' });
    await expect(policyRow).toContainText('v3.3');
    await page.getByRole('searchbox', { name: 'Search policies' }).fill('Prompt Injection Shield');
    await expect(page.getByRole('table', { name: 'Security policies' }).locator('tbody tr')).toHaveCount(1);
    await expect(page.getByRole('table', { name: 'Security policies' }).locator('tbody tr').first()).toContainText('v3.3');
  });

  test('Approvals: full request detail, binding preview, confirmation modal and recorded decision', async ({ page }) => {
    await page.goto('/approvals?focus=apr-5012');
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(drawer).toContainText('Bulk CRM export for triage summary');
    const approvalDrawerText = (await drawer.innerText()).toUpperCase();
    for (const label of ['REQUESTER', 'AGENT IDENTITY', 'TOOL', 'ACTION', 'TARGET RESOURCE', 'RISK LEVEL', 'EXPIRATION', 'APPROVAL STATUS', 'APPROVER']) {
      expect(approvalDrawerText, `approval field ${label}`).toContain(label);
    }
    await expect(drawer).toContainText('Parameter summary');
    await expect(drawer).toContainText('Synthetic parameters · no live secrets');
    await expect(drawer).toContainText('region = APAC');
    await expect(drawer).toContainText('Execution binding');
    await expect(drawer).toContainText('Reserved for P1/P2');
    await expect(drawer).toContainText('revalidationRequired: true');
    await expect(drawer).toContainText('sha256:9c1f…7e2a');
    await expect(drawer).toContainText('apn-6f2a91');

    await expect(drawer).not.toContainText('All 6 checks pass');
    await drawer.getByRole('button', { name: 'Preview binding checks' }).click();
    await expect(drawer).toContainText('All 6 checks pass in this simulation');
    await expect(drawer).toContainText('not enforced in P0');

    await drawer.getByRole('button', { name: 'Approve request' }).click();
    const modal = page.getByTestId('modal');
    await expect(modal.getByText('Approve this request?', { exact: true })).toBeVisible();
    await expect(modal).toContainText('Simulated decision — no real tool will execute');
    await modal.getByRole('textbox', { name: /Decision note/ }).fill('Scoped to 25 accounts and approved for a one-time export.');
    await modal.getByRole('button', { name: 'Confirm approve' }).click();
    await expect(modal).toHaveCount(0);
    await expect(page.getByText('Approval recorded', { exact: true })).toBeVisible();
    await expect(drawer).toContainText('Approved by Avery Morgan');
    await expect(drawer).toContainText('Scoped to 25 accounts');
    await expect(drawer.getByRole('button', { name: 'Approve request' })).toHaveCount(0);
    await expect(drawer.getByRole('button', { name: 'Deny request' })).toHaveCount(0);

    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await page.getByRole('tab', { name: /^Expired/ }).click();
    await expect(page.getByRole('table', { name: 'Approval requests' }).locator('tbody tr')).toHaveCount(1);
    await page.getByRole('row', { name: /Review approval apr-4998/ }).click();
    const expiredDrawer = page.getByTestId('drawer');
    await expect(expiredDrawer).toContainText('Expired before a decision');
    await expect(expiredDrawer.getByRole('button', { name: 'Approve request' })).toHaveCount(0);
    await expect(expiredDrawer.getByRole('button', { name: 'Deny request' })).toHaveCount(0);
  });

  test('Identity & Access: identity filters, role bindings and scoped drawers work', async ({ page }) => {
    await page.goto('/identity');
    const identities = page.getByRole('table', { name: 'Identities' });
    await expect(identities.locator('tbody tr')).toHaveCount(11);
    await expect(page.locator('.sec-page')).toContainText('Synthetic identity boundary');
    await expect(page.locator('.sec-page')).toContainText('marketing-studio-prod');

    const search = page.getByRole('searchbox', { name: 'Search identities' });
    await search.fill('Avery');
    await expect(identities.locator('tbody tr')).toHaveCount(1);
    await expect(identities).toContainText('Avery Morgan');
    await page.getByRole('button', { name: 'Clear search' }).click();
    await page.getByRole('combobox', { name: 'Filter by identity type' }).selectOption('human');
    await expect(identities.locator('tbody tr')).toHaveCount(3);
    await expect(identities).toContainText('Maya Chen');
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(identities.locator('tbody tr')).toHaveCount(11);

    await identities.getByRole('row', { name: /Review identity atlas-research-prod/ }).click();
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toContainText('atlas-research-prod');
    await expect(drawer).toContainText('SPIFFE');
    await expect(drawer).toContainText('tool:invoke:web.search');
    await expect(drawer.getByRole('link', { name: /Open agent/ })).toHaveAttribute('href', '/agents/agt-7f3a91');
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);

    await page.getByRole('tab', { name: /Role Bindings/ }).click();
    const bindings = page.getByRole('table', { name: 'Role bindings' });
    await expect(bindings.locator('tbody tr')).toHaveCount(10);
    await page.getByRole('searchbox', { name: 'Search role bindings' }).fill('Research Reader');
    await expect(bindings.locator('tbody tr')).toHaveCount(1);
    await bindings.getByRole('row', { name: /Review role binding rb-0101/ }).click();
    await expect(drawer).toContainText('Research Reader');
    await expect(drawer).toContainText('atlas-research-prod');
    await expect(drawer).toContainText('tool:web.search');
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);

    await page.goto('/identity?focus=idn-marketing-studio-01');
    await expect(page.getByTestId('drawer')).toContainText('marketing-studio-prod');
    await expect(page.getByTestId('drawer')).toContainText('SPIFFE');
  });
});

test.describe('Asset inventory and gateway fleet', () => {
  test('Models & Providers: provider filtering, model search, sorting and model drawer with linked agents', async ({ page }) => {
    await page.goto('/models');
    const table = page.getByRole('table', { name: 'Model registry' });
    await expect(table.locator('tbody tr')).toHaveCount(12);
    await expect(page.locator('.asset-provider-grid')).toContainText('OpenAI');
    await expect(page.locator('.asset-provider-grid')).toContainText('Google Vertex AI');

    await page.getByRole('button', { name: /^Google Vertex AI:/ }).click();
    await expect(table.locator('tbody tr')).toHaveCount(2);
    await expect(table).toContainText('Gemini 2.5 Pro');
    await expect(table).toContainText('Gemini 2.5 Flash');
    await page.getByRole('button', { name: 'Clear provider filter Google Vertex AI' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(12);

    const search = page.getByRole('searchbox', { name: 'Search models by name, provider, family, ID or region' });
    await search.fill('Claude');
    await expect(table.locator('tbody tr')).toHaveCount(3);
    await expect(table).toContainText('Claude Opus 4.5');
    await expect(table).toContainText('Claude Sonnet 4.5');
    await expect(table).toContainText('Claude Haiku 4.5');
    await page.getByRole('button', { name: 'Clear search' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(12);

    await page.getByRole('combobox', { name: 'Filter by status' }).selectOption('restricted');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText('Gemini 2.5 Pro');
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(12);

    await page.getByRole('button', { name: /Sort by Model/ }).click();
    await expect(table.locator('tbody tr').first()).toContainText('Amazon Nova Pro 2');
    await page.getByRole('button', { name: /Sort by Model/ }).click();
    await expect(table.locator('tbody tr').first()).toContainText('o4-mini');

    await search.fill('Claude Sonnet 4.5');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await table.locator('tbody tr').first().click();
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(page).toHaveURL(/\/models\?focus=mdl-sonnet45$/);
    await expect(drawer).toContainText('Claude Sonnet 4.5');
    await expect(drawer).toContainText('Anthropic');
    await expect(drawer).toContainText('Customer Triage Assistant');
    await expect(drawer).toContainText('Code Review Sentinel');
    await expect(drawer.getByRole('link', { name: /Open agent Code Review Sentinel/ })).toHaveAttribute('href', '/agents/agt-4c6f77');
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await expect(page).toHaveURL(/\/models$/);
  });

  test('Tools & MCP Servers: tool search/filter, MCP tab, deep-linked drawers and policy links', async ({ page }) => {
    await page.goto('/tools');
    const toolTable = page.getByRole('table', { name: 'Tool registry' });
    await expect(toolTable.locator('tbody tr')).toHaveCount(13);
    await expect(page.locator('.asset-page')).toContainText('Synthetic tool & MCP inventory');

    const search = page.getByRole('searchbox', { name: 'Search tools by name, server, owner, scope or ID' });
    await search.fill('SQL');
    await expect(toolTable.locator('tbody tr')).toHaveCount(1);
    await expect(toolTable).toContainText('SQL Query');
    await page.getByRole('button', { name: 'Clear search' }).click();
    await page.getByRole('combobox', { name: 'Filter tools by type' }).selectOption('Write');
    await expect(toolTable.locator('tbody tr')).toHaveCount(3);
    await expect(toolTable).toContainText('Ledger Reconcile');
    await expect(toolTable).toContainText('CMS Publish');
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(toolTable.locator('tbody tr')).toHaveCount(13);

    await page.getByRole('tab', { name: /MCP Servers/ }).click();
    await expect(page).toHaveURL(/\/tools\?tab=mcp$/);
    const mcpCards = page.getByRole('group', { name: 'MCP server cards' });
    await expect(mcpCards.locator('button, a').filter({ hasText: 'Atlassian MCP' }).first()).toBeVisible();
    await mcpCards.getByRole('button', { name: /Open MCP server Atlassian MCP details/ }).click();
    let drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(drawer).toContainText('Atlassian MCP');
    await expect(drawer).toContainText('Streamable HTTP');
    await expect(drawer).toContainText('Document Reader');
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);

    await page.goto('/tools?focus=tls-web-search');
    drawer = page.getByTestId('drawer');
    await expect(drawer).toContainText('Web Search');
    await expect(drawer).toContainText('Tavily API');
    await expect(drawer.getByRole('link', { name: /External Egress Allowlist/ }).first()).toBeVisible();
    await page.keyboard.press('Escape');

    await page.goto('/tools?tab=mcp&focus=mcp-workday');
    drawer = page.getByTestId('drawer');
    await expect(drawer).toContainText('Workday MCP');
    await expect(drawer).toContainText('OAuth 2.0 + mTLS');
    await expect(drawer.getByRole('link', { name: /Open agent/ })).toHaveAttribute('href', '/agents/agt-1f9a63');
  });

  test('Data Sources: classification filters, search and source drawer with policies', async ({ page }) => {
    await page.goto('/data-sources');
    const table = page.getByRole('table', { name: 'Data source inventory' });
    await expect(table.locator('tbody tr')).toHaveCount(9);
    await expect(page.locator('.asset-page')).toContainText('Synthetic data inventory');
    await expect(page.locator('.asset-page')).toContainText('Classification posture');

    const search = page.getByRole('searchbox', { name: 'Search data sources by name, connector, owner, classification or ID' });
    await search.fill('Workday');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText('Workday HR Records');
    await page.getByRole('button', { name: 'Clear search' }).click();
    await page.getByRole('combobox', { name: 'Filter by classification' }).selectOption('Restricted');
    await expect(table.locator('tbody tr')).toHaveCount(2);
    await expect(table).toContainText('Contract Vault');
    await expect(table).toContainText('Workday HR Records');
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(9);

    await page.getByRole('row', { name: /Open data source Snowflake Financial Warehouse/ }).click();
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(drawer).toContainText('Snowflake Financial Warehouse');
    await expect(drawer).toContainText('Confidential');
    await expect(drawer).toContainText('Ledger Analysis Agent');
    await expect(drawer.getByRole('link', { name: /Open agent Ledger Analysis Agent/ })).toHaveAttribute('href', '/agents/agt-2b8c44');
    await expect(drawer.getByRole('link', { name: /Open policy/ }).first()).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await expect(page).toHaveURL(/\/data-sources$/);
  });

  test('Gateway & Routes: route preview selector, search/filter/sort, request path drawer and deep links', async ({ page }) => {
    await page.goto('/gateway-routes');
    await expect(page.locator('.asset-page')).toContainText('Prototype routing table — no live traffic is proxied or inspected');
    await expect(page.locator('.demo-ribbon')).toContainText('simulated');
    const table = page.getByRole('table', { name: 'Gateway routing table' });
    await expect(table.locator('tbody tr')).toHaveCount(8);
    await expect(page.getByRole('group', { name: 'Choose a route to preview its request path' })).toBeVisible();
    await expect(page.locator('.asset-flow')).toContainText('Atlas Research Copilot');
    await expect(page.getByRole('button', { name: /Atlas Research Chat/ }).first()).toBeVisible();

    const search = page.getByRole('searchbox', { name: 'Search routes by name, path, upstream, provider, agent or node' });
    await search.fill('Ledger');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText('Ledger Analysis Completion');
    await page.getByRole('button', { name: 'Clear search' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(8);

    await page.getByRole('combobox', { name: 'Filter by provider' }).selectOption('prv-azure');
    await expect(table.locator('tbody tr')).toHaveCount(2);
    await expect(table).toContainText('Ledger Analysis Completion');
    await expect(table).toContainText('Contract Review');
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(8);

    await page.getByRole('combobox', { name: 'Filter by gateway node' }).selectOption('node-fra-02');
    await expect(table.locator('tbody tr')).toHaveCount(2);
    await page.getByRole('button', { name: 'Clear filters' }).click();

    await page.getByRole('button', { name: /Sort by p95/i }).click();
    await expect(table.locator('tbody tr').first()).toContainText('HR Benefits Concierge');
    await page.getByRole('button', { name: /Sort by p95/i }).click();
    await expect(table.locator('tbody tr').first()).toContainText('Marketing Content Studio');

    await search.fill('Atlas Research Chat');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await table.locator('tbody tr').first().click();
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(page).toHaveURL(/\/gateway-routes\?focus=rte-atlas-research$/);
    await expect(drawer).toContainText('Request flow');
    await expect(drawer).toContainText('Atlas Research Copilot');
    await expect(drawer).toContainText('idn-atlas-01');
    await expect(drawer).toContainText('Prompt Injection Shield');
    await expect(drawer).toContainText('sin-01');
    await expect(drawer).toContainText('GPT-5.2');
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
    await expect(page).toHaveURL(/\/gateway-routes$/);
  });

  test('Gateway Nodes: fleet overview, degraded-node filter, health note and hosted-route links', async ({ page }) => {
    await page.goto('/gateway-nodes');
    await expect(page.locator('.asset-page')).toContainText('Simulated fleet telemetry');
    await expect(page.locator('.asset-page')).toContainText('syd-04');
    const table = page.getByRole('table', { name: 'Gateway node inventory' });
    await expect(table.locator('tbody tr')).toHaveCount(6);

    await page.getByRole('combobox', { name: 'Filter by status' }).selectOption('degraded');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText('syd-04');
    await expect(table).toContainText('Within SLO');
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await expect(table.locator('tbody tr')).toHaveCount(6);

    await page.getByRole('combobox', { name: 'Filter by region' }).selectOption('EU Central');
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText('fra-02');
    await page.getByRole('button', { name: 'Clear filters' }).click();

    await page.getByRole('row', { name: /Open gateway node syd-04/ }).click();
    const drawer = page.getByTestId('drawer');
    await expect(drawer).toBeVisible();
    await expect(page).toHaveURL(/\/gateway-nodes\?focus=node-syd-04$/);
    await expect(drawer).toContainText('Elevated p95 latency after a connector retry burst');
    await expect(drawer).toContainText('10.42.16.9');
    await expect(drawer).toContainText('Customer Triage');
    await expect(drawer.getByRole('link', { name: /Open route Customer Triage/ })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(drawer).toHaveCount(0);
  });
});
