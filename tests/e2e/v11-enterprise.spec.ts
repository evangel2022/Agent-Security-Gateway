import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { expect, test, type Page } from '@playwright/test';
import { generateTotp } from '../../server/security/totp';

/**
 * V1.1 Enterprise RC E2E: drives the real built gateway on 127.0.0.1:8790 with
 * isolated aux servers (MCP :8096, mock OIDC IdP :8097, mock detector :8098).
 * All data comes from public APIs; seed-demo performs the real workflows.
 */
const BASE = 'http://127.0.0.1:8790';
const ADMIN_USERNAME = 'admin';
const ADMIN_PASSWORD = 'E2E-Local-Admin-Password-2026!';
const EVIDENCE_DIR = path.resolve('test-results/v1.1-e2e');
const CRED_FILE = path.resolve('test-results/v1-e2e/data/demo-credentials.json');

interface OperatorCredential {
  key: string;
  username: string;
  password: string;
  displayName: string;
  role: string;
  id: string;
  identityId: string;
}
interface ApiSession {
  cookie: string;
  csrf: string;
  user: { id: string; identityId: string; username: string; role: string };
}

let operators: Record<string, OperatorCredential> = {};

async function apiLogin(username: string, password: string): Promise<ApiSession> {
  const res = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  if (res.status !== 200) throw new Error(`API login failed for ${username}: HTTP ${res.status}`);
  const json = await res.json();
  const setCookie = res.headers.get('set-cookie') ?? '';
  return { cookie: setCookie.split(';')[0], csrf: json.csrfToken, user: json.user };
}

async function apiCall(session: ApiSession, pathname: string, options: { method?: string; body?: unknown } = {}): Promise<{ status: number; body: any }> {
  const method = options.method ?? 'GET';
  const res = await fetch(`${BASE}${pathname}`, {
    method,
    headers: { cookie: session.cookie, ...(method !== 'GET' ? { 'x-asg-csrf': session.csrf, 'content-type': 'application/json' } : {}) },
    ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
  const text = await res.text();
  let body: any = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text }; }
  return { status: res.status, body };
}

async function signIn(page: Page, username: string, password: string): Promise<void> {
  await page.goto('/login');
  await page.locator('input[name="username"]').fill(username);
  await page.locator('input[name="password"]').fill(password);
  await page.getByRole('button', { name: /Sign in to the console/i }).click();
  await expect(page.getByRole('heading', { name: 'Command Center', level: 1 })).toBeVisible({ timeout: 15_000 });
}

test.beforeAll(async () => {
  test.setTimeout(240_000);
  mkdirSync(EVIDENCE_DIR, { recursive: true });
  const output = execFileSync(process.execPath, ['scripts/seed-demo.mjs'], {
    cwd: process.cwd(),
    env: { ...process.env, ASG_BASE_URL: BASE, ASG_ADMIN_USERNAME: ADMIN_USERNAME, ASG_ADMIN_PASSWORD: ADMIN_PASSWORD },
    encoding: 'utf8',
    timeout: 200_000,
  });
  writeFileSync(path.join(EVIDENCE_DIR, 'seed-demo.log'), output, 'utf8');
  if (!existsSync(CRED_FILE)) throw new Error('seed-demo did not write demo credentials for the isolated E2E data directory.');
  const parsed = JSON.parse(readFileSync(CRED_FILE, 'utf8')) as { operators: OperatorCredential[] };
  operators = Object.fromEntries(parsed.operators.map((operator) => [operator.key, operator]));
  expect(Object.keys(operators).sort()).toEqual(['analyst', 'approver', 'auditor', 'policy', 'readonly', 'secadmin']);
});

test('V1.1 enterprise pages render real backend data without runtime errors', async ({ page }) => {
  const pageErrors: string[] = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));
  await signIn(page, ADMIN_USERNAME, ADMIN_PASSWORD);
  const routes: Array<[string, RegExp]> = [
    ['/admin/users', /Admins & Roles/],
    ['/admin/sso', /SSO & MFA/],
    ['/policy-changes', /Policy Changes/],
    ['/providers', /Model Providers/],
    ['/mcp-servers', /MCP Servers/],
    ['/detection', /Detection Engine/],
    ['/audit-archive', /Audit Archive & Retention/],
    ['/operations', /Operations & Health/],
  ];
  for (const [route, heading] of routes) {
    await page.goto(route);
    await expect(page.getByRole('heading', { level: 1 }).filter({ hasText: heading }).first(), route).toBeVisible({ timeout: 15_000 });
    await expect(page.locator('body')).not.toContainText('Something went wrong');
    await expect(page.locator('body')).not.toContainText('This page could not be loaded');
  }
  // New sidebar navigation is present and discoverable.
  await page.goto('/');
  for (const label of ['Admins & Roles', 'SSO & MFA', 'Policy Changes', 'Model Providers', 'MCP Registry', 'Detection Engine', 'Audit Archive', 'Operations & Health']) {
    await expect(page.getByRole('link', { name: new RegExp(label, 'i') }).first(), label).toBeVisible();
  }
  expect(pageErrors, pageErrors.join(' | ')).toEqual([]);
});

test('RBAC is enforced by the real backend: read-only can view but cannot mutate; Policy Admin cannot decide; Auditor can export but not write', async () => {
  const admin = await apiLogin(ADMIN_USERNAME, ADMIN_PASSWORD);
  const users = await apiCall(admin, '/api/admin/users');
  expect(users.status).toBe(200);
  expect(users.body.users.map((user: any) => user.username)).toContain('policy.admin');
  expect(users.body.users.map((user: any) => user.username)).toContain('approver.one');
  expect(JSON.stringify(users.body)).not.toMatch(/password_hash|mfa_secret|mfa_pending/);

  const viewer = await apiLogin(operators.readonly.username, operators.readonly.password);
  expect(viewer.user.role).toBe('read_only');
  const viewerRead = await apiCall(viewer, '/api/bootstrap');
  expect(viewerRead.status).toBe(200);
  expect(viewerRead.body.user.permissions).not.toContain('users.write');
  const createDenied = await apiCall(viewer, '/api/admin/users', { method: 'POST', body: { username: 'viewer.created', displayName: 'Denied', role: 'read_only', password: 'Viewer-Created-Password-2026!' } });
  expect(createDenied.status).toBe(403);
  const incidentDenied = await apiCall(viewer, '/api/incidents', { method: 'POST', body: { title: 'Viewer attempt', summary: 'Read only must not create an incident.', severity: 'high', owner: 'Viewer', impact: 'None' } });
  expect(incidentDenied.status).toBe(403);
  const exportDenied = await apiCall(viewer, '/api/incidents/inc-does-not-exist/evidence-export');
  expect(exportDenied.status).toBe(403);

  const policy = await apiLogin(operators.policy.username, operators.policy.password);
  const policyDecide = await apiCall(policy, '/api/policy-change-requests/does-not-exist/decision', { method: 'POST', body: { decision: 'approved', note: 'policy admin attempt' } });
  expect(policyDecide.status).toBe(403);
  const audit = await apiLogin(operators.auditor.username, operators.auditor.password);
  const auditDecide = await apiCall(audit, '/api/policy-change-requests/does-not-exist/decision', { method: 'POST', body: { decision: 'approved', note: 'auditor attempt' } });
  expect(auditDecide.status).toBe(403);
  const auditVerify = await apiCall(audit, '/api/audit/verify', { method: 'POST', body: {} });
  expect(auditVerify.status).toBe(200);
  expect(auditVerify.body.verified).toBe(true);

  // Security Admin can create a lower-privileged operator but cannot grant super_admin.
  const sec = await apiLogin(operators.secadmin.username, operators.secadmin.password);
  const grantSuper = await apiCall(sec, '/api/admin/users', { method: 'POST', body: { username: 'rogue.super', displayName: 'Rogue Super', role: 'super_admin', password: 'Rogue-Super-Password-2026!' } });
  expect(grantSuper.status).toBe(403);
});

test('Maker-checker policy change: an Approver decides a pending request through the console; the policy version is applied', async ({ page }) => {
  const admin = await apiLogin(ADMIN_USERNAME, ADMIN_PASSWORD);
  const before = await apiCall(admin, '/api/policies/pol-prompt-02');
  expect(before.status).toBe(200);
  const pendingBefore = await apiCall(admin, '/api/policy-change-requests');
  const target = pendingBefore.body.changeRequests.find((request: any) => request.policyId === 'pol-prompt-02' && request.status === 'pending');
  expect(target, 'seed-demo should leave one pending policy change request for review').toBeTruthy();

  const approver = operators.approver;
  await signIn(page, approver.username, approver.password);
  await page.goto('/policy-changes');
  await expect(page.getByRole('heading', { name: 'Policy Changes', level: 1 })).toBeVisible();
  await expect(page.getByRole('heading', { name: /Pending change requests/ })).toBeVisible();
  const review = page.locator('[aria-label^="Review change request"]').first();
  await expect(review).toBeVisible({ timeout: 15_000 });
  await review.click();
  await expect(page.getByText(/Maker-checker|requester and approver/i).first()).toBeVisible();
  await page.getByRole('button', { name: 'Approve & apply', exact: true }).click();
  const note = page.locator('#adm-decision-note');
  await expect(note).toBeVisible();
  await note.fill('E2E independent approver: reviewed the bound proposal, base version and change note.');
  const [decisionResponse] = await Promise.all([
    page.waitForResponse((response) => response.url().includes('/api/policy-change-requests/') && response.url().endsWith('/decision') && response.request().method() === 'POST', { timeout: 20_000 }),
    page.getByRole('button', { name: 'Confirm approve & apply' }).click(),
  ]);
  expect(decisionResponse.status()).toBe(200);
  // State is verified against the real backend below; the decision itself returned 200 and was audited.

  const after = await apiCall(admin, '/api/policies/pol-prompt-02');
  expect(after.body.policy.version).not.toBe(before.body.policy.version);
  expect(after.body.policy.priority).toBe(21);
  const changed = (await apiCall(admin, '/api/policy-change-requests')).body.changeRequests.find((request: any) => request.id === target.id);
  expect(changed.status).toBe('approved');
  expect(changed.approverAdminId).toBe(approver.id);
  expect(changed.requestedByAdminId).not.toBe(changed.approverAdminId);
  const audit = (await apiCall(admin, '/api/audit/verify', { method: 'POST', body: {} })).body;
  expect(audit.verified).toBe(true);
});

test('MFA challenge and OIDC SSO work end to end in the browser; SSO auto-provisioned read-only cannot mutate', async ({ page, browser }) => {
  // Enroll TOTP for the demo analyst via the real API, then sign in through the UI's MFA challenge step.
  const analyst = operators.analyst;
  const session = await apiLogin(analyst.username, analyst.password);
  const setup = await apiCall(session, '/api/account/mfa/setup', { method: 'POST', body: {} });
  expect(setup.status).toBe(200);
  expect(setup.body.secret).toBeTruthy();
  expect(JSON.stringify(setup.body)).not.toContain('mfa_secret_enc');
  const enabled = await apiCall(session, '/api/account/mfa/enable', { method: 'POST', body: { code: generateTotp(setup.body.secret) } });
  expect(enabled.status).toBe(200);
  expect(enabled.body.mfaEnabled).toBe(true);
  expect(enabled.body.recoveryCodes?.length).toBeGreaterThanOrEqual(6);
  expect(JSON.stringify(enabled.body)).not.toContain(analyst.password);
  const { totpTimeStep } = await import('../../server/security/totp');
  const beforeStep = totpTimeStep();
  await page.goto('/login');
  await page.locator('input[name="username"]').fill(analyst.username);
  await page.locator('input[name="password"]').fill(analyst.password);
  await page.getByRole('button', { name: /Sign in to the console/i }).click();
  await expect(page.getByRole('heading', { name: 'Two-factor verification' })).toBeVisible({ timeout: 15_000 });
  // Wait for a fresh TOTP step if the enrollment step is about to expire.
  if (totpTimeStep() !== beforeStep) await page.waitForTimeout(1500);
  await page.locator('input[name="mfaCode"]').fill(generateTotp(setup.body.secret));
  await page.getByRole('button', { name: /Verify and sign in/ }).click();
  await expect(page.getByRole('heading', { name: 'Command Center', level: 1 })).toBeVisible({ timeout: 15_000 });

  // OIDC SSO via the isolated mock IdP: click the SSO button and complete the real authorization-code flow.
  const ssoContext = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: 'dark' });
  const ssoPage = await ssoContext.newPage();
  await ssoPage.goto('/login');
  const ssoButton = ssoPage.getByRole('link', { name: /Sign in with Local Mock IdP/i });
  await expect(ssoButton).toBeVisible({ timeout: 15_000 });
  await ssoButton.click();
  await expect(ssoPage).toHaveURL(new RegExp(`${BASE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/?$`), { timeout: 20_000 });
  await expect(ssoPage.getByRole('heading', { name: 'Command Center', level: 1 })).toBeVisible({ timeout: 15_000 });
  // The JIT SSO user is read_only: backend denies a write even when called from the browser with its CSRF token.
  const deniedStatus = await ssoPage.evaluate(async () => {
    const me = await (await fetch('/api/auth/me')).json();
    const res = await fetch('/api/incidents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-ASG-CSRF': me.csrfToken },
      body: JSON.stringify({ title: 'SSO read-only attempt', summary: 'Read-only SSO operator must not create an incident.', severity: 'high', owner: 'SSO User', impact: 'None' }),
    });
    return { status: res.status, role: me.user?.role, email: me.user?.email };
  });
  expect(deniedStatus.role).toBe('read_only');
  expect(deniedStatus.email).toBe('oidc.user@example.test');
  expect(deniedStatus.status).toBe(403);
  await ssoContext.close();
});

test('Providers, MCP registry, detection, audit archive and operations pages exercise real backend state', async ({ page }) => {
  await signIn(page, ADMIN_USERNAME, ADMIN_PASSWORD);

  await page.goto('/providers');
  await expect(page.getByRole('heading', { name: 'Model Providers', level: 1 })).toBeVisible();
  await expect(page.getByTestId('provider-prv-openai')).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText(/Recent provider calls/i)).toBeVisible();

  await page.goto('/mcp-servers');
  await expect(page.getByRole('heading', { name: 'MCP Servers', level: 1 })).toBeVisible();
  const localCard = page.getByTestId('mcp-server-mcp-local-notes');
  await expect(localCard).toBeVisible({ timeout: 15_000 });
  await expect(localCard).toContainText('Local Notes MCP');
  await localCard.getByRole('button', { name: 'Discover & sync tools' }).click();
  await expect(page.getByText(/real initialize → tools\/list handshake completed/i).first()).toBeVisible({ timeout: 20_000 });
  // Discovery auto-selects the server so the discovered tools table is already visible.
  await expect(localCard.getByText('tls-notes-create').first()).toBeVisible();
  await expect(localCard).toContainText('tls-notes-delete');

  await page.goto('/detection');
  await expect(page.getByRole('heading', { name: 'Detection Engine', level: 1 })).toBeVisible();
  await expect(page.getByText(/Deterministic detectors/i).first()).toBeVisible();
  await expect(page.getByText(/Model-assisted classifier/i).first()).toBeVisible();
  await page.getByRole('button', { name: 'Run detection test' }).click();
  await expect(page.getByText(/Recommended action:/)).toBeVisible({ timeout: 20_000 });
  const evalButton = page.getByRole('button', { name: 'Run corpus evaluation' });
  await expect(evalButton).toBeEnabled();
  await evalButton.click();
  await expect(page.getByText(/Precision \/ Recall \/ F1/)).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(/Total cases/).first()).toBeVisible();
  await expect(page.getByText(/False positives \(curated benign cases blocked\)|Missed attacks:/).first()).toBeVisible();

  await page.goto('/audit-archive');
  await expect(page.getByRole('heading', { name: 'Audit Archive & Retention', level: 1 })).toBeVisible();
  await page.getByRole('button', { name: 'Verify chain', exact: true }).click();
  await expect(page.getByText(/Verified ·/).first()).toBeVisible({ timeout: 20_000 });
  const firstArchiveVerify = page.getByRole('button', { name: 'Verify archive', exact: true }).first();
  await expect(firstArchiveVerify).toBeVisible();
  await firstArchiveVerify.click();
  await expect(page.getByText(/archive verification passed/i).first()).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText(/audit_events/).first()).toBeVisible();
  await expect(page.getByText(/protected · never purged/).first()).toBeVisible();

  await page.goto('/operations');
  await expect(page.getByRole('heading', { name: 'Operations & Health', level: 1 })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Configuration validation' })).toBeVisible({ timeout: 15_000 });
  const verifyBackup = page.getByRole('button', { name: 'Verify', exact: true }).first();
  await expect(verifyBackup).toBeVisible({ timeout: 15_000 });
  await verifyBackup.click();
  await expect(page.getByText(/integrity OK · audit chain verified/i)).toBeVisible({ timeout: 20_000 });
});

test('Incident triage UI: false-positive classification and redacted evidence export with manifest', async ({ page }) => {
  const admin = await apiLogin(ADMIN_USERNAME, ADMIN_PASSWORD);
  const created = await apiCall(admin, '/api/incidents', {
    method: 'POST',
    body: { title: 'E2E false-positive classification case', summary: 'Manually opened case used by the V1.1 E2E to verify triage enrichment controls.', severity: 'high', owner: 'Avery Morgan', impact: 'Review whether the alert was a benign documentation quotation.' },
  });
  expect(created.status).toBe(201);
  const incidentId = created.body.incident.id;
  await signIn(page, ADMIN_USERNAME, ADMIN_PASSWORD);
  await page.goto(`/incidents/${incidentId}`);
  await expect(page.getByRole('heading', { name: 'E2E false-positive classification case' })).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText('Triage & evidence')).toBeVisible();
  await page.getByRole('button', { name: 'Flag false positive', exact: true }).click();
  await page.getByLabel(/Why is this incident a false positive/i).fill('E2E: benign documentation quotation, no adversarial instruction or data egress.');
  await page.getByRole('button', { name: 'Mark false positive', exact: true }).click();
  await expect(page.getByText(/Incident marked as a false positive/).first()).toBeVisible({ timeout: 15_000 });
  await expect(page.getByText('False positive').first()).toBeVisible();
  await expect(page.getByText(/E2E: benign documentation quotation/).first()).toBeVisible();
  await page.getByRole('button', { name: 'Clear false-positive flag', exact: true }).first().click();
  await expect(page.getByText(/False-positive flag cleared/).first()).toBeVisible({ timeout: 15_000 });

  const [download] = await Promise.all([
    page.waitForEvent('download', { timeout: 20_000 }),
    page.getByRole('button', { name: /Export evidence|Export redacted evidence/ }).first().click(),
  ]);
  const suggested = download.suggestedFilename();
  expect(suggested).toMatch(new RegExp(`incident-${incidentId}-evidence.*\\.json`));
  const saved = path.join(EVIDENCE_DIR, suggested);
  await download.saveAs(saved);
  const evidence = JSON.parse(readFileSync(saved, 'utf8'));
  expect(evidence.manifest.sha256).toMatch(/^[a-f0-9]{64}$/);
  expect(evidence.manifest.incidentId).toBe(incidentId);
  expect(evidence.incident.id).toBe(incidentId);
  expect(Array.isArray(evidence.audits)).toBe(true);
});
