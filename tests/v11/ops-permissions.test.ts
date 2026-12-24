import { afterEach, describe, expect, it } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import path from 'node:path';
import { createHarness, type Harness, type Session } from '../helpers/v1-harness';
import { hashPassword } from '../../server/security/crypto';

const ROOT = process.cwd();
const OPS_TEST_ROOT = path.join(ROOT, 'test-results', 'ops');
const harnesses: Harness[] = [];
const workspaces: string[] = [];

function makeBackupDir(label: string): string {
  mkdirSync(OPS_TEST_ROOT, { recursive: true });
  const root = mkdtempSync(path.join(OPS_TEST_ROOT, `${label}-`));
  workspaces.push(root);
  return path.join(root, 'backups');
}

afterEach(async () => {
  for (const harness of harnesses.splice(0)) {
    try {
      await harness.close();
    } catch {
      // best-effort scratch cleanup
    }
  }
  for (const dir of workspaces.splice(0)) {
    try {
      if (path.resolve(dir).startsWith(path.resolve(OPS_TEST_ROOT))) rmSync(dir, { recursive: true, force: true });
    } catch {
      // best-effort scratch cleanup
    }
  }
});

interface LocalSession {
  cookie: string;
  csrf: string;
  user: any;
}

/** Insert a V1.1 admin user with the given role directly (works even before identity admin APIs are wired). */
async function createRoleSession(harness: Harness, role: string, username: string, password: string): Promise<LocalSession> {
  const identity = harness.one<{ id: string }>('SELECT id FROM identities ORDER BY id LIMIT 1');
  expect(identity).toBeTruthy();
  const now = new Date().toISOString();
  harness.db.run(
    'INSERT INTO admin_users (id, username, display_name, password_hash, role, identity_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    `adm-${username}`,
    username,
    `${role} test operator`,
    hashPassword(password),
    role,
    identity!.id,
    'active',
    now,
    now,
  );
  const login = await harness.api('/api/auth/login', { method: 'POST', body: { username, password } });
  expect(login.status, login.text.slice(0, 300)).toBe(200);
  const setCookie = login.headers.getSetCookie?.()[0] ?? login.headers.get('set-cookie') ?? '';
  return { cookie: setCookie.split(';')[0], csrf: login.body.csrfToken, user: login.body.user };
}

async function setup(label: string): Promise<Harness> {
  const backupDir = makeBackupDir(label);
  const harness = await createHarness({ tempDb: true, tempLabel: 'ops', backupDir });
  harnesses.push(harness);
  return harness;
}

describe('ops permission gates', () => {
  it('the V1.0 bootstrap admin is a super_admin and passes every ops permission gate', async () => {
    const harness = await setup('perm-super');
    const session: Session = await harness.login();
    expect(session.user.role).toBe('super_admin');
    const rbac = harness.started.app.services.rbac;
    expect(rbac.hasPermission('super_admin', 'ops.read')).toBe(true);
    expect(rbac.hasPermission('super_admin', 'ops.backup')).toBe(true);
    expect(rbac.hasPermission('super_admin', 'ops.maintenance')).toBe(true);

    expect((await harness.adminApi('/api/ops/status')).status).toBe(200);
    expect((await harness.adminApi('/api/ops/config-check')).status).toBe(200);
    expect((await harness.adminApi('/api/ops/backups')).status).toBe(200);
    expect((await harness.adminApi('/api/ops/metrics')).status).toBe(200);

    const backup = await harness.adminApi('/api/ops/backups', { method: 'POST' });
    expect(backup.status, backup.text.slice(0, 300)).toBe(201);
    expect(backup.body.ok).toBe(true);

    const verify = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: backup.body.file } });
    expect(verify.status).toBe(200);
    expect(verify.body.verified).toBe(true);

    const maintenance = await harness.adminApi('/api/ops/maintenance', { method: 'POST', body: { action: 'checkpoint' } });
    expect(maintenance.status).toBe(200);
    expect(maintenance.body.ok).toBe(true);

    expect((await harness.adminApi('/api/ops/status')).body.audit.verified).toBe(true);
  });

  it('unauthenticated requests are rejected with 401 before any permission or CSRF check', async () => {
    const harness = await setup('perm-unauth');
    // No login: harness.session is null.
    for (const [method, url, body] of [
      ['GET', '/api/ops/status', undefined],
      ['GET', '/api/ops/config-check', undefined],
      ['GET', '/api/ops/backups', undefined],
      ['GET', '/api/ops/metrics', undefined],
      ['POST', '/api/ops/backups', undefined],
      ['POST', '/api/ops/backups/verify', { file: 'x.sqlite' }],
      ['POST', '/api/ops/maintenance', { action: 'checkpoint' }],
    ] as const) {
      const response = await harness.api(url, { method, ...(body ? { body } : {}) });
      expect(response.status, `${method} ${url}`).toBe(401);
      expect(response.body.error.code).toBe('UNAUTHENTICATED');
    }
    expect(harness.count('audit_events', "event_type LIKE 'backup.%' OR event_type = 'ops.maintenance'")).toBe(0);
  });

  it('read_only can read all ops resources; cannot create backups or run maintenance; verify requires CSRF', async () => {
    const harness = await setup('perm-readonly');
    await harness.login();
    const backup = await harness.adminApi('/api/ops/backups', { method: 'POST' });
    expect(backup.status).toBe(201);
    const backupCountBefore = harness.count('audit_events', "event_type = 'backup.created'");

    const rbac = harness.started.app.services.rbac;
    expect(rbac.hasPermission('read_only', 'ops.read')).toBe(true);
    expect(rbac.hasPermission('read_only', 'ops.backup')).toBe(false);
    expect(rbac.hasPermission('read_only', 'ops.maintenance')).toBe(false);

    const reader = await createRoleSession(harness, 'read_only', 'ops-reader', 'Read-Only-Ops-Password-2026!');
    expect(reader.user.role).toBe('read_only');

    // Reads allowed.
    for (const url of ['/api/ops/status', '/api/ops/config-check', '/api/ops/backups', '/api/ops/metrics']) {
      const response = await harness.adminApi(url, { cookie: reader.cookie });
      expect(response.status, `GET ${url}`).toBe(200);
    }

    // Backup creation: 403 FORBIDDEN with the missing permission, both with and without CSRF
    // (permission is checked before CSRF), and no backup/audit side effect occurs.
    for (const csrf of [reader.csrf, null]) {
      const denied = await harness.adminApi('/api/ops/backups', { method: 'POST', cookie: reader.cookie, csrf });
      expect(denied.status).toBe(403);
      expect(denied.body.error.code).toBe('FORBIDDEN');
      expect(denied.body.error.details.permission).toBe('ops.backup');
    }
    expect(harness.count('audit_events', "event_type = 'backup.created'")).toBe(backupCountBefore);
    expect((await harness.adminApi('/api/ops/backups', { cookie: reader.cookie })).body.count).toBe(1);

    // Maintenance: 403 FORBIDDEN ops.maintenance, no audit event.
    const maintenanceBefore = harness.count('audit_events', "event_type = 'ops.maintenance'");
    const deniedMaintenance = await harness.adminApi('/api/ops/maintenance', { method: 'POST', cookie: reader.cookie, csrf: reader.csrf, body: { action: 'quick-check' } });
    expect(deniedMaintenance.status).toBe(403);
    expect(deniedMaintenance.body.error.code).toBe('FORBIDDEN');
    expect(deniedMaintenance.body.error.details.permission).toBe('ops.maintenance');
    expect(harness.count('audit_events', "event_type = 'ops.maintenance'")).toBe(maintenanceBefore);

    // Verification is ops.read + CSRF: allowed for read_only with CSRF, forbidden without it.
    const verify = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', cookie: reader.cookie, csrf: reader.csrf, body: { file: backup.body.file } });
    expect(verify.status, verify.text.slice(0, 300)).toBe(200);
    expect(verify.body.verified).toBe(true);
    expect(verify.body.auditRecorded).toBe(true);
    const verifyWithoutCsrf = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', cookie: reader.cookie, csrf: null, body: { file: backup.body.file } });
    expect(verifyWithoutCsrf.status).toBe(403);
    expect(verifyWithoutCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');

    // The failed verification (missing CSRF) did not append an audit event.
    expect(harness.count('audit_events', "event_type = 'backup.verified'")).toBe(1);
  });

  it('security_admin may create backups and verify but not run maintenance; auditor may read/verify only', async () => {
    const harness = await setup('perm-roles');
    await harness.login();
    const rbac = harness.started.app.services.rbac;
    expect(rbac.hasPermission('security_admin', 'ops.read')).toBe(true);
    expect(rbac.hasPermission('security_admin', 'ops.backup')).toBe(true);
    expect(rbac.hasPermission('security_admin', 'ops.maintenance')).toBe(false);
    expect(rbac.hasPermission('auditor', 'ops.read')).toBe(true);
    expect(rbac.hasPermission('auditor', 'ops.backup')).toBe(false);
    expect(rbac.hasPermission('auditor', 'ops.maintenance')).toBe(false);

    const secAdmin = await createRoleSession(harness, 'security_admin', 'ops-secadmin', 'Security-Admin-Ops-Password-2026!');
    const backup = await harness.adminApi('/api/ops/backups', { method: 'POST', cookie: secAdmin.cookie, csrf: secAdmin.csrf });
    expect(backup.status, backup.text.slice(0, 300)).toBe(201);
    const maintenance = await harness.adminApi('/api/ops/maintenance', { method: 'POST', cookie: secAdmin.cookie, csrf: secAdmin.csrf, body: { action: 'checkpoint' } });
    expect(maintenance.status).toBe(403);
    expect(maintenance.body.error.details.permission).toBe('ops.maintenance');

    const auditor = await createRoleSession(harness, 'auditor', 'ops-auditor', 'Auditor-Ops-Password-2026!');
    expect((await harness.adminApi('/api/ops/status', { cookie: auditor.cookie })).status).toBe(200);
    const auditorVerify = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', cookie: auditor.cookie, csrf: auditor.csrf, body: { file: backup.body.file } });
    expect(auditorVerify.status).toBe(200);
    expect(auditorVerify.body.verified).toBe(true);
    const auditorBackup = await harness.adminApi('/api/ops/backups', { method: 'POST', cookie: auditor.cookie, csrf: auditor.csrf });
    expect(auditorBackup.status).toBe(403);
    expect(auditorBackup.body.error.details.permission).toBe('ops.backup');
    const auditorMaintenance = await harness.adminApi('/api/ops/maintenance', { method: 'POST', cookie: auditor.cookie, csrf: auditor.csrf, body: { action: 'checkpoint' } });
    expect(auditorMaintenance.status).toBe(403);
    expect(auditorMaintenance.body.error.details.permission).toBe('ops.maintenance');

    expect(harness.count('audit_events', "event_type = 'backup.created'")).toBe(1);
    expect((await harness.adminApi('/api/ops/status')).body.audit.verified).toBe(true);
  });
});
