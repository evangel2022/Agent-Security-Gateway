/**
 * V1.1 RBAC enforcement matrix, multi-admin lifecycle, self/last-super-admin
 * guards, session revocation and DB account lockout.
 *
 * Every test runs against an isolated in-memory gateway; V1.0 identities/tests are untouched.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Harness } from '../helpers/v1-harness';
import { AGENTS } from '../helpers/v1-harness';
import {
  as,
  auditEvents,
  createAndLogin,
  createUser,
  freshHarness,
  loginAs,
  superAdminSession,
  USER_PASSWORD,
  type TestSession,
} from './identity-helpers';

let h: Harness;

beforeEach(async () => {
  h = await freshHarness();
});
afterEach(async () => {
  await h.close();
});

describe('V1.1 auth user shape and RBAC catalog', () => {
  it('adds permissions, roleName, mfaEnabled and email to login, me, and bootstrap without removing V1.0 fields', async () => {
    const root = await superAdminSession(h);
    expect(root.user).toMatchObject({
      username: h.config.adminUsername,
      displayName: 'Avery Morgan',
      name: 'Avery Morgan',
      role: 'super_admin',
      roleName: 'Super Admin',
      identityId: 'idn-avery-morgan',
      mfaEnabled: false,
      email: null,
    });
    expect(root.user.permissions).toContain('*');
    expect(root.user.permissions).toContain('users.write');
    expect(root.user.permissions).toContain('roles.write');
    expect(root.user.permissions).toContain('policies.approve');
    expect(JSON.stringify(root.user)).not.toMatch(/scrypt\$|password_hash|passwordHash/);

    const me = await h.api('/api/auth/me', { headers: { Cookie: root.cookie } });
    expect(me.status).toBe(200);
    expect(me.body.authenticated).toBe(true);
    expect(me.body.user.roleName).toBe('Super Admin');
    expect(me.body.user.permissions).toContain('*');
    expect(me.body.user.mfaEnabled).toBe(false);
    expect(me.body.csrfToken).toBe(root.csrf);

    const bootstrap = await as(h, root, '/api/bootstrap');
    expect(bootstrap.status).toBe(200);
    expect(bootstrap.body.user.permissions).toContain('*');
    expect(bootstrap.body.user.roleName).toBe('Super Admin');
    expect(bootstrap.body.settings.mfaPolicy).toBe('optional');
    // Additive only: V1.0 bootstrap keys are all still present.
    for (const key of ['agents', 'policies', 'approvals', 'incidents', 'identities', 'roleBindings', 'auditEvents', 'settings']) {
      expect(bootstrap.body).toHaveProperty(key);
    }
  });

  it('exposes the role catalog with validated permissions and restricts role writes to super_admin', async () => {
    const root = await superAdminSession(h);
    const roles = await as(h, root, '/api/rbac/roles');
    expect(roles.status).toBe(200);
    expect(roles.body.roles).toHaveLength(7);
    expect(roles.body.permissions).toContain('approvals.assign');
    expect(roles.body.permissions).toContain('policies.approve');
    const superRole = roles.body.roles.find((role: any) => role.key === 'super_admin');
    expect(superRole.permissions).toEqual(expect.arrayContaining(roles.body.permissions));
    for (const role of roles.body.roles) {
      expect(role).toEqual(expect.objectContaining({ key: expect.any(String), name: expect.any(String), description: expect.any(String), permissions: expect.any(Array), system: true, updatedAt: expect.any(String) }));
    }

    // read_only cannot change roles at all; security_admin lacks roles.write.
    const readOnly = await createAndLogin(h, root, { username: 'ro.role', role: 'read_only' });
    const sec = await createAndLogin(h, root, { username: 'sec.role', role: 'security_admin' });
    expect((await as(h, readOnly.session, '/api/rbac/roles/read_only', { method: 'PATCH', body: { permissions: ['incidents.write'] } })).status).toBe(403);
    expect((await as(h, sec.session, '/api/rbac/roles/read_only', { method: 'PATCH', body: { permissions: ['incidents.write'] } })).status).toBe(403);

    // Grant incidents.write to read_only and verify enforcement changes live (DB-backed, no re-login).
    const patched = await as(h, root, '/api/rbac/roles/read_only', { method: 'PATCH', body: { permissions: ['dashboard.read', 'incidents.write'], description: 'Read only + incident intake' } });
    expect(patched.status).toBe(200);
    expect(patched.body.role.permissions.sort()).toEqual(['dashboard.read', 'incidents.write']);
    const created = await as(h, readOnly.session, '/api/incidents', { method: 'POST', body: { title: 'Read-only role gained incident intake', summary: 'Role permission override should apply without re-login.' } });
    expect(created.status).toBe(201);
    const audit = auditEvents(h, 'rbac.role_updated');
    expect(audit.length).toBe(1);
    expect(audit[0].actor).toBe('Avery Morgan');
    expect(audit[0].metadata_json).toContain('incidents.write');
    expect(JSON.stringify(audit)).not.toContain('password');

    // Revoke again; the already-issued session loses the ability immediately.
    const restored = await as(h, root, '/api/rbac/roles/read_only', { method: 'PATCH', body: { permissions: ['dashboard.read'] } });
    expect(restored.status).toBe(200);
    expect((await as(h, readOnly.session, '/api/incidents', { method: 'POST', body: { title: 'Should now be forbidden', summary: 'Permission was revoked after login.' } })).status).toBe(403);

    // Validation / immutability.
    expect((await as(h, root, '/api/rbac/roles/read_only', { method: 'PATCH', body: { permissions: ['not.a.permission'] } })).body.error.code).toBe('INVALID_PERMISSION');
    expect((await as(h, root, '/api/rbac/roles/read_only', { method: 'PATCH', body: { permissions: 'dashboard.read' } })).status).toBe(400);
    expect((await as(h, root, '/api/rbac/roles/super_admin', { method: 'PATCH', body: { permissions: ['dashboard.read'] } })).status).toBe(403);
    expect((await as(h, root, '/api/rbac/roles/super_admin', { method: 'PATCH', body: { permissions: ['dashboard.read'] } })).body.error.code).toBe('ROLE_IMMUTABLE');
    expect((await as(h, root, '/api/rbac/roles/no-such-role', { method: 'PATCH', body: { permissions: [] } })).status).toBe(404);
  });

  it('requires an admin session and CSRF for all new identity endpoints', async () => {
    for (const [method, pathname] of [
      ['GET', '/api/admin/users'],
      ['POST', '/api/admin/users'],
      ['GET', '/api/rbac/roles'],
      ['GET', '/api/approvers'],
      ['GET', '/api/account/mfa'],
      ['GET', '/api/policy-change-requests'],
      ['GET', '/api/sso/providers'],
    ] as const) {
      const response = await h.api(pathname, { method, ...(method === 'POST' ? { body: {} } : {}) });
      expect(response.status, `${method} ${pathname}`).toBe(401);
      expect(response.body.error.code).toBe('UNAUTHENTICATED');
    }
    const root = await superAdminSession(h);
    // Missing CSRF is rejected even for super_admin; no state changes.
    const noCsrf = await as(h, root, '/api/rbac/roles/read_only', { method: 'PATCH', body: { permissions: ['dashboard.read'] }, csrf: null });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');
    const createNoCsrf = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'nocsrf', displayName: 'No CSRF', role: 'read_only', password: USER_PASSWORD }, csrf: null });
    expect(createNoCsrf.status).toBe(403);
    expect(h.count('admin_users')).toBe(1);
    const badOrigin = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'badorigin', displayName: 'Bad Origin', role: 'read_only', password: USER_PASSWORD }, origin: 'https://evil.example' });
    expect(badOrigin.status).toBe(403);
    expect(badOrigin.body.error.code).toBe('ORIGIN_INVALID');
    expect(h.count('admin_users')).toBe(1);
  });
});

describe('V1.1 administrator lifecycle', () => {
  it('creates users with generated one-time temp passwords, never exposes hashes, and validates input', async () => {
    const root = await superAdminSession(h);
    const created = await createUser(h, root, { username: 'temp.admin', role: 'security_admin', email: 'Temp.Admin@Example.Test', generatePassword: true });
    expect(created.response.status).toBe(201);
    expect(created.user).toMatchObject({ username: 'temp.admin', role: 'security_admin', roleName: 'Security Admin', email: 'temp.admin@example.test', status: 'active', mfaEnabled: false, mustChangePassword: true, lockedUntil: null });
    expect(typeof created.temporaryPassword).toBe('string');
    expect((created.temporaryPassword as string).length).toBeGreaterThanOrEqual(12);
    expect(created.user).not.toHaveProperty('password');
    expect(created.user).not.toHaveProperty('password_hash');
    expect(created.response.text).not.toContain('scrypt$');

    // Stored only as a scrypt hash; audit and list responses never contain the temporary password.
    const row = h.one<any>('SELECT password_hash FROM admin_users WHERE username = ?', 'temp.admin');
    expect(row.password_hash).toMatch(/^scrypt\$/);
    const list = await as(h, root, '/api/admin/users');
    expect(list.status).toBe(200);
    expect(list.body.users.length).toBe(2);
    expect(list.text).not.toContain(created.temporaryPassword);
    expect(list.text).not.toMatch(/scrypt\$|password_hash/);
    expect(h.one<any>("SELECT metadata_json FROM audit_events WHERE event_type = 'admin.user_created'")?.metadata_json ?? '').not.toContain(created.temporaryPassword);
    expect(JSON.stringify(h.all('SELECT * FROM audit_events'))).not.toContain(created.temporaryPassword);
    expect(auditEvents(h, 'admin.user_created')).toHaveLength(1);

    // A human identity is created when none is supplied.
    const identity = h.one<any>('SELECT * FROM identities WHERE id = ?', created.user.identityId);
    expect(identity).toMatchObject({ type: 'human', display_name: 'Temp Admin', status: 'active' });

    // The temporary password works and the account can sign in.
    const session = await loginAs(h, 'temp.admin', created.temporaryPassword as string);
    expect(session.user.roleName).toBe('Security Admin');
    expect(session.user.mustChangePassword).toBeUndefined();

    // Validation.
    const weak = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'weak.pass', displayName: 'Weak Pass', role: 'read_only', password: 'short' } });
    expect(weak.status).toBe(400);
    expect(weak.body.error.code).toBe('WEAK_PASSWORD');
    const noPass = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'no.pass', displayName: 'No Pass', role: 'read_only' } });
    expect(noPass.status).toBe(400);
    expect(noPass.body.error.code).toBe('PASSWORD_REQUIRED');
    const dupName = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'temp.admin', displayName: 'Duplicate', role: 'read_only', password: USER_PASSWORD } });
    expect(dupName.status).toBe(409);
    expect(dupName.body.error.code).toBe('USERNAME_TAKEN');
    const dupEmail = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'temp.admin2', displayName: 'Duplicate Email', role: 'read_only', email: 'temp.admin@example.test', password: USER_PASSWORD } });
    expect(dupEmail.status).toBe(409);
    expect(dupEmail.body.error.code).toBe('EMAIL_TAKEN');
    const badRole = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'bad.role', displayName: 'Bad Role', role: 'god_mode', password: USER_PASSWORD } });
    expect(badRole.status).toBe(400);
    expect(badRole.body.error.code).toBe('INVALID_ROLE');
    const badEmail = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'bad.email', displayName: 'Bad Email', role: 'read_only', email: 'not-an-email', password: USER_PASSWORD } });
    expect(badEmail.status).toBe(400);

    // Identity binding guards.
    const inUse = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'reuse.ident', displayName: 'Reuse Identity', role: 'read_only', password: USER_PASSWORD, identityId: 'idn-avery-morgan' } });
    expect(inUse.status).toBe(409);
    expect(inUse.body.error.code).toBe('IDENTITY_IN_USE');
    const missingIdent = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'missing.ident', displayName: 'Missing Identity', role: 'read_only', password: USER_PASSWORD, identityId: 'idn-does-not-exist' } });
    expect(missingIdent.status).toBe(400);
    const agentIdentity = h.one<{ identity_id: string }>('SELECT identity_id FROM agents WHERE id = ?', AGENTS.atlas)?.identity_id as string;
    const agentIdent = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'agent.ident', displayName: 'Agent Identity', role: 'read_only', password: USER_PASSWORD, identityId: agentIdentity } });
    expect(agentIdent.status).toBe(400);
    expect(agentIdent.body.error.code).toBe('IDENTITY_NOT_HUMAN');
  });

  it('updates profile/role/status, revokes sessions on role/status/password changes, and audits every action', async () => {
    const root = await superAdminSession(h);
    const target = await createAndLogin(h, root, { username: 'lifecycle.user', role: 'read_only' });
    const second = await loginAs(h, 'lifecycle.user', USER_PASSWORD);
    expect((await as(h, target.session, '/api/bootstrap')).status).toBe(200);

    // Profile edit does not revoke sessions.
    const profile = await as(h, root, `/api/admin/users/${target.user.id}`, { method: 'PATCH', body: { displayName: 'Lifecycle Renamed', email: 'lifecycle@example.test' } });
    expect(profile.status).toBe(200);
    expect(profile.body.user).toMatchObject({ displayName: 'Lifecycle Renamed', email: 'lifecycle@example.test', role: 'read_only' });

    // Role change revokes existing sessions.
    const promoted = await as(h, root, `/api/admin/users/${target.user.id}`, { method: 'PATCH', body: { role: 'security_analyst' } });
    expect(promoted.status).toBe(200);
    expect(promoted.body.user.roleName).toBe('Security Analyst');
    expect((await as(h, target.session, '/api/bootstrap')).status).toBe(401);
    expect((await as(h, second, '/api/bootstrap')).status).toBe(401);
    expect(auditEvents(h, 'admin.user_role_changed')).toHaveLength(1);
    const relogged = await loginAs(h, 'lifecycle.user', USER_PASSWORD);
    expect(relogged.user.role).toBe('security_analyst');
    expect(relogged.user.permissions).toContain('incidents.write');
    expect(relogged.user.permissions).not.toContain('users.write');

    // Disable revokes sessions and blocks login.
    const disabled = await as(h, root, `/api/admin/users/${target.user.id}/disable`, { method: 'POST', body: {} });
    expect(disabled.status).toBe(200);
    expect(disabled.body.user.status).toBe('disabled');
    expect((await as(h, relogged, '/api/bootstrap')).status).toBe(401);
    const blockedLogin = await h.api('/api/auth/login', { method: 'POST', body: { username: 'lifecycle.user', password: USER_PASSWORD } });
    expect(blockedLogin.status).toBe(401);
    expect(blockedLogin.body.error.code).toBe('INVALID_CREDENTIALS');
    expect(auditEvents(h, 'admin.user_disabled')).toHaveLength(1);

    // Enable restores access.
    const enabled = await as(h, root, `/api/admin/users/${target.user.id}/enable`, { method: 'POST', body: {} });
    expect(enabled.status).toBe(200);
    expect(enabled.body.user.status).toBe('active');
    const again = await loginAs(h, 'lifecycle.user', USER_PASSWORD);

    // Password reset (generated) revokes sessions and returns the temp password exactly once.
    const reset = await as(h, root, `/api/admin/users/${target.user.id}/reset-password`, { method: 'POST', body: { generatePassword: true } });
    expect(reset.status).toBe(200);
    expect(reset.body.temporaryPassword.length).toBeGreaterThanOrEqual(12);
    expect(reset.body.user.mustChangePassword).toBe(true);
    expect((await as(h, again, '/api/bootstrap')).status).toBe(401);
    const oldLogin = await h.api('/api/auth/login', { method: 'POST', body: { username: 'lifecycle.user', password: USER_PASSWORD } });
    expect(oldLogin.status).toBe(401);
    const withTemp = await loginAs(h, 'lifecycle.user', reset.body.temporaryPassword);
    expect(withTemp.user.username).toBe('lifecycle.user');
    expect(JSON.stringify(h.all('SELECT * FROM audit_events'))).not.toContain(reset.body.temporaryPassword);
    expect(auditEvents(h, 'admin.user_password_reset')).toHaveLength(1);

    // Explicit reset with requireChange.
    const reset2 = await as(h, root, `/api/admin/users/${target.user.id}/reset-password`, { method: 'POST', body: { password: 'Explicit-Reset-Pass-2026!', requireChange: true } });
    expect(reset2.status).toBe(200);
    expect(reset2.body.temporaryPassword).toBeUndefined();
    expect(reset2.body.user.mustChangePassword).toBe(true);
    expect((await as(h, withTemp, '/api/bootstrap')).status).toBe(401);
    expect((await as(h, root, `/api/admin/users/${target.user.id}/reset-password`, { method: 'POST', body: { password: 'short' } })).status).toBe(400);

    // Explicit revoke-sessions requires sessions.revoke (read_only lacks it) and works for security_admin.
    const sec = await createAndLogin(h, root, { username: 'sec.sessions', role: 'security_admin' });
    const ro = await createAndLogin(h, root, { username: 'ro.sessions', role: 'read_only' });
    const roLogin = await loginAs(h, 'ro.sessions', USER_PASSWORD);
    expect((await as(h, sec.session, `/api/admin/users/${ro.user.id}/revoke-sessions`, { method: 'POST', body: {} })).status).toBe(200);
    expect((await as(h, roLogin, '/api/bootstrap')).status).toBe(401);
    const roFreshSession = await loginAs(h, 'ro.sessions', USER_PASSWORD);
    expect((await as(h, roFreshSession, `/api/admin/users/${ro.user.id}/revoke-sessions`, { method: 'POST', body: {} })).status).toBe(403);
    expect(auditEvents(h, 'admin.sessions_revoked').length).toBeGreaterThanOrEqual(1);
    expect((await as(h, root, '/api/admin/users/no-such-admin', { method: 'PATCH', body: { displayName: 'Nope' } })).status).toBe(404);
  });

  it('enforces super_admin-only management, self-protection, and last-super-admin protection', async () => {
    const root = await superAdminSession(h);
    const sec = await createAndLogin(h, root, { username: 'sec.guard', role: 'security_admin' });
    const rootId = root.user.id;

    // security_admin cannot grant or manage super_admin.
    const grant = await as(h, sec.session, '/api/admin/users', { method: 'POST', body: { username: 'evil.root', displayName: 'Evil Root', role: 'super_admin', password: USER_PASSWORD } });
    expect(grant.status).toBe(403);
    expect(grant.body.error.code).toBe('SUPER_ADMIN_REQUIRED');
    expect((await as(h, sec.session, `/api/admin/users/${rootId}`, { method: 'PATCH', body: { displayName: 'Renamed Root' } })).body.error.code).toBe('SUPER_ADMIN_REQUIRED');
    expect((await as(h, sec.session, `/api/admin/users/${rootId}/reset-password`, { method: 'POST', body: { generatePassword: true } })).body.error.code).toBe('SUPER_ADMIN_REQUIRED');
    expect((await as(h, sec.session, `/api/admin/users/${rootId}/revoke-sessions`, { method: 'POST', body: {} })).body.error.code).toBe('SUPER_ADMIN_REQUIRED');
    expect((await as(h, sec.session, `/api/admin/users/${rootId}/disable`, { method: 'POST', body: {} })).body.error.code).toBe('SUPER_ADMIN_REQUIRED');

    // security_admin may create security_admin but not super_admin.
    const sec2 = await createUser(h, sec.session, { username: 'sec.guard.two', role: 'security_admin' });
    expect(sec2.response.status).toBe(201);
    expect((await as(h, sec.session, `/api/admin/users/${sec2.user.id}`, { method: 'PATCH', body: { displayName: 'Second Security Admin' } })).status).toBe(200);

    // Self-protection for every role.
    expect((await as(h, sec.session, `/api/admin/users/${sec.user.id}/disable`, { method: 'POST', body: {} })).body.error.code).toBe('SELF_DISABLE_FORBIDDEN');
    expect((await as(h, sec.session, `/api/admin/users/${sec.user.id}`, { method: 'PATCH', body: { status: 'disabled' } })).body.error.code).toBe('SELF_DISABLE_FORBIDDEN');
    expect((await as(h, sec.session, `/api/admin/users/${sec.user.id}`, { method: 'PATCH', body: { role: 'read_only' } })).body.error.code).toBe('SELF_DEMOTION_FORBIDDEN');
    expect((await as(h, root, `/api/admin/users/${rootId}/disable`, { method: 'POST', body: {} })).body.error.code).toBe('SELF_DISABLE_FORBIDDEN');
    expect((await as(h, root, `/api/admin/users/${rootId}`, { method: 'PATCH', body: { role: 'security_admin' } })).body.error.code).toBe('SELF_DEMOTION_FORBIDDEN');

    // A second super_admin can demote the first, but the last active super_admin is protected.
    const root2 = await createAndLogin(h, root, { username: 'root.two', role: 'super_admin' });
    const demoteRoot = await as(h, root2.session, `/api/admin/users/${rootId}`, { method: 'PATCH', body: { role: 'security_admin' } });
    expect(demoteRoot.status).toBe(200);
    expect(demoteRoot.body.user.role).toBe('security_admin');
    expect((await as(h, root, '/api/bootstrap')).status).toBe(401); // demoted: old session revoked

    // Service-level guard: with exactly one active super_admin, a *different* super_admin actor cannot remove them.
    // (Through the HTTP API this is also covered by self-protection, since only a super_admin may manage super_admins.)
    const auth = h.started.app.services.auth;
    const actor = { id: 'adm-external-super', identityId: 'idn-external', role: 'super_admin', displayName: 'External Super' };
    for (const change of [{ role: 'security_admin' }, { status: 'disabled' as const }]) {
      let caught: any;
      try {
        auth.updateAdminUser(root2.user.id, change, actor);
      } catch (error) {
        caught = error;
      }
      expect(caught, JSON.stringify(change)).toBeTruthy();
      expect(caught.code).toBe('LAST_SUPER_ADMIN');
      expect(caught.status).toBe(409);
    }
    expect(h.one<any>('SELECT role, status FROM admin_users WHERE id = ?', root2.user.id)).toMatchObject({ role: 'super_admin', status: 'active' });
    expect(auth.listAdminUsers().filter((user) => user.role === 'super_admin' && user.status === 'active')).toHaveLength(1);
  });
});

describe('V1.1 RBAC permission matrix', () => {
  it('enforces every role against the existing admin routes (401/403 before mutation)', async () => {
    const root = await superAdminSession(h);
    const ro = await createAndLogin(h, root, { username: 'matrix.ro', role: 'read_only' });
    const auditor = await createAndLogin(h, root, { username: 'matrix.auditor', role: 'auditor' });
    const analyst = await createAndLogin(h, root, { username: 'matrix.analyst', role: 'security_analyst' });
    const policyAdmin = await createAndLogin(h, root, { username: 'matrix.policy', role: 'policy_admin' });
    const approver = await createAndLogin(h, root, { username: 'matrix.approver', role: 'approver' });
    const sec = await createAndLogin(h, root, { username: 'matrix.sec', role: 'security_admin' });

    const before = await as(h, root, '/api/policies/pol-prompt-01');
    const versionBefore = before.body.policy.version;
    expect(before.body.policy.action).toBe('deny');

    // --- read_only: reads allowed, no mutations at all, no publish/change-request.
    expect((await as(h, ro.session, '/api/bootstrap')).status).toBe(200);
    expect((await as(h, ro.session, '/api/policies')).status).toBe(200);
    expect((await as(h, ro.session, '/api/audit')).status).toBe(200);
    expect((await as(h, ro.session, '/api/keys')).status).toBe(200);
    expect((await as(h, ro.session, '/api/settings')).status).toBe(200);
    expect((await as(h, ro.session, '/api/admin/users')).status).toBe(200);
    expect((await as(h, ro.session, '/api/rbac/roles')).status).toBe(200);
    expect((await as(h, ro.session, '/api/sso/providers')).status).toBe(200);
    expect((await as(h, ro.session, '/api/approvers')).status).toBe(200);
    expect((await as(h, ro.session, '/api/policy-change-requests')).status).toBe(200);
    // simulate is a non-persisting read-only computation, allowed by policies.read.
    expect((await as(h, ro.session, '/api/policies/simulate', { method: 'POST', body: { agentId: AGENTS.atlas, scenario: 'chat', prompt: 'hello' } })).status).toBe(200);

    const forbidden: Array<[string, TestSession, string, Record<string, unknown>, string]> = [
      ['PATCH policy', ro.session, '/api/policies/pol-prompt-01', { enabled: false }, 'FORBIDDEN'],
      ['POST publish', ro.session, '/api/policies/pol-prompt-01/publish', { changeNote: 'should not publish', fields: { action: 'allow' } }, 'FORBIDDEN'],
      ['POST change request', ro.session, '/api/policies/pol-prompt-01/change-requests', { changeNote: 'should not request' }, 'FORBIDDEN'],
      ['PATCH settings', ro.session, '/api/settings', { logRetentionDays: 90 }, 'FORBIDDEN'],
      ['POST incidents', ro.session, '/api/incidents', { title: 'Forbidden incident', summary: 'read_only must not create incidents.' }, 'FORBIDDEN'],
      ['POST keys', ro.session, `/api/agents/${AGENTS.atlas}/keys`, { name: 'forbidden-key' }, 'FORBIDDEN'],
      ['POST audit verify', ro.session, '/api/audit/verify', {}, 'FORBIDDEN'],
      ['PATCH roles', ro.session, '/api/rbac/roles/read_only', { permissions: ['incidents.write'] }, 'FORBIDDEN'],
      ['POST create user', ro.session, '/api/admin/users', { username: 'ro.created', displayName: 'Nope', role: 'read_only', password: USER_PASSWORD }, 'FORBIDDEN'],

      ['PATCH policy', auditor.session, '/api/policies/pol-prompt-01', { enabled: false }, 'FORBIDDEN'],
      ['POST publish', auditor.session, '/api/policies/pol-prompt-01/publish', { changeNote: 'auditor publish denied', fields: { action: 'allow' } }, 'FORBIDDEN'],
      ['POST incidents', auditor.session, '/api/incidents', { title: 'Auditor incident', summary: 'auditor must not create incidents.' }, 'FORBIDDEN'],
      ['PATCH settings', auditor.session, '/api/settings', { mfaPolicy: 'required_all' }, 'FORBIDDEN'],
      ['GET users', auditor.session, '/api/admin/users', {}, 'FORBIDDEN'],
      ['POST change request', auditor.session, '/api/policies/pol-prompt-01/change-requests', { changeNote: 'auditor cannot author' }, 'FORBIDDEN'],

      ['PATCH policy', analyst.session, '/api/policies/pol-prompt-01', { enabled: false }, 'FORBIDDEN'],
      ['POST keys', analyst.session, `/api/agents/${AGENTS.atlas}/keys`, { name: 'analyst-key' }, 'FORBIDDEN'],
      ['PATCH settings', analyst.session, '/api/settings', { logRetentionDays: 90 }, 'FORBIDDEN'],
      ['POST publish', analyst.session, '/api/policies/pol-prompt-01/publish', { changeNote: 'analyst publish denied', fields: { action: 'allow' } }, 'FORBIDDEN'],
      ['POST audit verify', analyst.session, '/api/audit/verify', {}, 'FORBIDDEN'],

      ['POST publish', policyAdmin.session, '/api/policies/pol-prompt-01/publish', { changeNote: 'policy admin direct publish denied', fields: { action: 'allow' } }, 'DIRECT_PUBLISH_FORBIDDEN'],
      ['POST decision', policyAdmin.session, '/api/policy-change-requests/pcr-does-not-exist/decision', { decision: 'approved' }, 'FORBIDDEN'],
      ['POST approval decision', policyAdmin.session, '/api/approvals/apr-does-not-exist/decision', { decision: 'approved' }, 'FORBIDDEN'],
      ['PATCH settings', policyAdmin.session, '/api/settings', { logRetentionDays: 90 }, 'FORBIDDEN'],
      ['GET users', policyAdmin.session, '/api/admin/users', {}, 'FORBIDDEN'],
      ['POST incidents', policyAdmin.session, '/api/incidents', { title: 'Policy incident', summary: 'policy_admin cannot create incidents.' }, 'FORBIDDEN'],

      ['POST publish', approver.session, '/api/policies/pol-prompt-01/publish', { changeNote: 'approver direct publish denied', fields: { action: 'allow' } }, 'DIRECT_PUBLISH_FORBIDDEN'],
      ['PATCH policy', approver.session, '/api/policies/pol-prompt-01', { enabled: false }, 'FORBIDDEN'],
      ['POST change request', approver.session, '/api/policies/pol-prompt-01/change-requests', { changeNote: 'approver cannot author' }, 'FORBIDDEN'],
      ['PATCH settings', approver.session, '/api/settings', { logRetentionDays: 90 }, 'FORBIDDEN'],
      ['POST incidents', approver.session, '/api/incidents', { title: 'Approver incident', summary: 'approver cannot create incidents.' }, 'FORBIDDEN'],
      ['POST audit verify', approver.session, '/api/audit/verify', {}, 'FORBIDDEN'],
      ['POST assign', approver.session, '/api/approvals/apr-does-not-exist/assign', { approverIdentityId: root.user.identityId }, 'FORBIDDEN'],

      ['POST publish', sec.session, '/api/policies/pol-prompt-01/publish', { changeNote: 'security admin direct publish denied', fields: { action: 'allow' } }, 'DIRECT_PUBLISH_FORBIDDEN'],
      ['PATCH roles', sec.session, '/api/rbac/roles/read_only', { permissions: ['incidents.write'] }, 'FORBIDDEN'],
    ];
    for (const [label, session, pathname, body, code] of forbidden) {
      const method = label.startsWith('PATCH') ? 'PATCH' : label.startsWith('DELETE') ? 'DELETE' : label.startsWith('POST assign') || label.startsWith('POST approval') ? 'POST' : label.startsWith('POST') ? 'POST' : label.startsWith('GET') ? 'GET' : 'PATCH';
      const response = await as(h, session, pathname, method === 'GET' ? {} : { method, body });
      expect(response.status, `${label} as ${session.user.username} (${pathname})`).toBe(403);
      expect(response.body.error.code, `${label} as ${session.user.username}`).toBe(code);
    }
    // None of the denied publish/change-request attempts changed the policy or created a change request.
    expect((await as(h, root, '/api/policies/pol-prompt-01')).body.policy.version).toBe(versionBefore);
    expect(h.count('policy_change_requests')).toBe(0);

    // --- security_admin: broad operations, but not super_admin-only or role writes.
    expect((await as(h, sec.session, '/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: false } })).status).toBe(200);
    expect((await as(h, sec.session, '/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: true } })).status).toBe(200);
    expect((await as(h, sec.session, '/api/policies/pol-prompt-01/change-requests', { method: 'POST', body: { changeNote: 'Security admin requests a change', fields: { priority: 11 } } })).status).toBe(201);
    expect((await as(h, sec.session, '/api/settings', { method: 'PATCH', body: { logRetentionDays: 90 } })).status).toBe(200);
    expect((await as(h, sec.session, '/api/admin/users', { method: 'POST', body: { username: 'sec.created', displayName: 'Sec Created', role: 'read_only', password: USER_PASSWORD } })).status).toBe(201);
    expect((await as(h, sec.session, '/api/audit/verify', { method: 'POST', body: {} })).status).toBe(200);
    const secIncident = await as(h, sec.session, '/api/incidents', { method: 'POST', body: { title: 'Security admin incident', summary: 'Security admin has incidents.write.' } });
    expect(secIncident.status).toBe(201);

    // --- security_analyst: incident writes allowed, incident reads allowed, keys read only.
    expect((await as(h, analyst.session, '/api/incidents', { method: 'POST', body: { title: 'Analyst incident', summary: 'Analyst can triage incidents.' } })).status).toBe(201);
    const incidentId = secIncident.body.incident.id;
    expect((await as(h, analyst.session, `/api/incidents/${incidentId}`, { method: 'PATCH', body: { status: 'investigating' } })).status).toBe(200);
    expect((await as(h, analyst.session, `/api/incidents/${incidentId}/notes`, { method: 'POST', body: { note: 'Analyst triage note' } })).status).toBe(200);

    // --- policy_admin: policy writes allowed, publish still super_admin-only, cannot decide.
    expect((await as(h, policyAdmin.session, '/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: false } })).status).toBe(200);
    expect((await as(h, policyAdmin.session, '/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: true } })).status).toBe(200);
    const pr = await as(h, policyAdmin.session, '/api/policies/pol-prompt-01/change-requests', { method: 'POST', body: { changeNote: 'Policy admin proposes priority change', fields: { priority: 12 } } });
    expect(pr.status).toBe(201);
    expect((await as(h, policyAdmin.session, `/api/policy-change-requests/${pr.body.changeRequest.id}/decision`, { method: 'POST', body: { decision: 'approved' } })).status).toBe(403);

    // --- approver: may decide change requests and read approvals, cannot author.
    const decided = await as(h, approver.session, `/api/policy-change-requests/${pr.body.changeRequest.id}/decision`, { method: 'POST', body: { decision: 'denied', note: 'Not needed' } });
    expect(decided.status).toBe(200);
    expect(decided.body.changeRequest.status).toBe('denied');

    // --- super_admin: direct publish works and is explicitly audited as an emergency direct publish.
    const publish = await as(h, root, '/api/policies/pol-prompt-01/publish', { method: 'POST', body: { changeNote: 'Emergency direct publish by super admin', fields: { action: 'allow' } } });
    expect(publish.status).toBe(200);
    expect(publish.body.policy.action).toBe('allow');
    const direct = auditEvents(h, 'policy.direct_published');
    expect(direct.length).toBe(1);
    expect(JSON.parse(direct[0].metadata_json)).toMatchObject({ emergency_direct_publish: true, direct_publish: true, emergency: true, actorRole: 'super_admin' });
    expect(auditEvents(h, 'policy.published').some((event) => event.summary.includes('Emergency direct publish'))).toBe(true);
  });
});

describe('V1.1 account lockout and unlock', () => {
  it('locks the DB account after five password failures while preserving the V1.0 in-memory 429 first, and unlocks it', async () => {
    const root = await superAdminSession(h);
    const target = await createUser(h, root, { username: 'lock.me', role: 'read_only' });

    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const response = await h.api('/api/auth/login', { method: 'POST', body: { username: 'lock.me', password: `wrong-password-${attempt}` } });
      expect(response.status, `attempt ${attempt}`).toBe(401);
    }
    const dbRow = h.one<any>('SELECT failed_login_count, locked_until FROM admin_users WHERE username = ?', 'lock.me');
    expect(dbRow.failed_login_count).toBe(5);
    expect(dbRow.locked_until).toBeTruthy();
    expect(dbRow.locked_until > new Date().toISOString()).toBe(true);
    expect(auditEvents(h, 'admin.account_locked').length).toBeGreaterThanOrEqual(1);
    expect(auditEvents(h, 'admin.login_failed').length).toBe(5);
    // Old V1.0 semantic: the in-memory limiter answers first with LOGIN_RATE_LIMITED (Retry-After: 60).
    const limited = await h.api('/api/auth/login', { method: 'POST', body: { username: 'lock.me', password: USER_PASSWORD } });
    expect(limited.status).toBe(429);
    expect(limited.body.error.code).toBe('LOGIN_RATE_LIMITED');
    expect(limited.headers.get('retry-after')).toBe('60');
    expect(limited.headers.getSetCookie?.() ?? []).toEqual([]);

    // Unlock clears both the DB lockout and the in-memory failure window.
    const ro = await createAndLogin(h, root, { username: 'ro.unlock', role: 'read_only' });
    expect((await as(h, ro.session, `/api/admin/users/${target.user.id}/unlock`, { method: 'POST', body: {} })).status).toBe(403);
    const unlocked = await as(h, root, `/api/admin/users/${target.user.id}/unlock`, { method: 'POST', body: {} });
    expect(unlocked.status).toBe(200);
    expect(unlocked.body.user.lockedUntil).toBeNull();
    expect(h.one<any>('SELECT failed_login_count, locked_until FROM admin_users WHERE username = ?', 'lock.me')).toMatchObject({ failed_login_count: 0, locked_until: null });
    expect(auditEvents(h, 'admin.user_unlocked')).toHaveLength(1);
    const login = await loginAs(h, 'lock.me', USER_PASSWORD);
    expect(login.user.username).toBe('lock.me');
  });

  it('returns 429 ACCOUNT_LOCKED for a DB-locked account even with a correct password, and audits it', async () => {
    const root = await superAdminSession(h);
    const target = await createUser(h, root, { username: 'db.locked', role: 'read_only' });
    const lockedUntil = new Date(Date.now() + 10 * 60_000).toISOString();
    h.db.run('UPDATE admin_users SET failed_login_count = 5, locked_until = ? WHERE id = ?', lockedUntil, target.user.id);

    // In-memory limiter has no entry (fresh username), so the DB lockout path answers.
    const blocked = await h.api('/api/auth/login', { method: 'POST', body: { username: 'db.locked', password: USER_PASSWORD } });
    expect(blocked.status).toBe(429);
    expect(blocked.body.error.code).toBe('ACCOUNT_LOCKED');
    expect(blocked.headers.get('retry-after')).toBe('900');
    expect(blocked.headers.getSetCookie?.() ?? []).toEqual([]);
    const lockedAudit = auditEvents(h, 'admin.login_locked');
    expect(lockedAudit).toHaveLength(1);
    expect(lockedAudit[0].error_code).toBe('ACCOUNT_LOCKED');
    expect(h.count('admin_sessions', 'admin_id = ?', target.user.id)).toBe(0);

    // Admin unlock works through the API; a stale lock expiry in the past also no longer blocks.
    expect((await as(h, root, `/api/admin/users/${target.user.id}/unlock`, { method: 'POST', body: {} })).status).toBe(200);
    expect((await loginAs(h, 'db.locked', USER_PASSWORD)).user.username).toBe('db.locked');

    h.db.run('UPDATE admin_users SET locked_until = ? WHERE id = ?', new Date(Date.now() - 60_000).toISOString(), target.user.id);
    const pastLock = await h.api('/api/auth/login', { method: 'POST', body: { username: 'db.locked', password: USER_PASSWORD } });
    expect(pastLock.status).toBe(200);
  });
});

describe('V1.1 self-service password change', () => {
  it('requires the current password, revokes other sessions but keeps the current one, and audits', async () => {
    const root = await superAdminSession(h);
    const user = await createAndLogin(h, root, { username: 'self.password', role: 'security_analyst' });
    const other = await loginAs(h, 'self.password', USER_PASSWORD);
    expect((await as(h, other, '/api/bootstrap')).status).toBe(200);

    const wrong = await as(h, user.session, '/api/account/password', { method: 'POST', body: { currentPassword: 'not-the-password', newPassword: 'Brand-New-Password-2026!' } });
    expect(wrong.status).toBe(400);
    expect(wrong.body.error.code).toBe('INVALID_CURRENT_PASSWORD');
    expect(auditEvents(h, 'admin.password_change_failed')).toHaveLength(1);

    const weak = await as(h, user.session, '/api/account/password', { method: 'POST', body: { currentPassword: USER_PASSWORD, newPassword: 'short' } });
    expect(weak.status).toBe(400);
    expect(weak.body.error.code).toBe('WEAK_PASSWORD');

    const changed = await as(h, user.session, '/api/account/password', { method: 'POST', body: { currentPassword: USER_PASSWORD, newPassword: 'Brand-New-Password-2026!' } });
    expect(changed.status).toBe(200);
    expect(changed.body).toMatchObject({ ok: true, otherSessionsRevoked: 1 });
    expect((await as(h, other, '/api/bootstrap')).status).toBe(401);
    expect((await as(h, user.session, '/api/bootstrap')).status).toBe(200); // current session survives
    expect((await h.api('/api/auth/login', { method: 'POST', body: { username: 'self.password', password: USER_PASSWORD } })).status).toBe(401);
    const relogged = await loginAs(h, 'self.password', 'Brand-New-Password-2026!');
    expect(relogged.user.username).toBe('self.password');
    expect(auditEvents(h, 'admin.password_changed')).toHaveLength(1);
    expect(JSON.stringify(h.all('SELECT * FROM audit_events'))).not.toContain('Brand-New-Password-2026!');
    // CSRF is required on the self-service route.
    expect((await as(h, relogged, '/api/account/password', { method: 'POST', body: { currentPassword: 'Brand-New-Password-2026!', newPassword: 'Another-New-Password-2026!' }, csrf: null })).status).toBe(403);
  });
});
