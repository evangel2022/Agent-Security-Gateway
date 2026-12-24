import net from 'node:net';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHarness, type Harness } from '../helpers/v1-harness';
import { startMockOidcIdp, type MockOidcIdp } from '../../server/oidc-mock-idp';
import { generateTotp } from '../../server/security/totp';
import { as, superAdminSession } from '../v11/identity-helpers';

let h: Harness;
const idps: MockOidcIdp[] = [];

async function startIdp(extra: Record<string, unknown> = {}): Promise<MockOidcIdp> {
  const idp = await startMockOidcIdp({ port: 0, ...extra } as Parameters<typeof startMockOidcIdp>[0]);
  idps.push(idp);
  return idp;
}
async function createProvider(idp: MockOidcIdp, extra: Record<string, unknown> = {}): Promise<any> {
  const root = h.session && h.session.user?.role === 'super_admin' ? h.session : await superAdminSession(h);
  const res = await as(h, root, '/api/sso/providers', { method: 'POST', body: { name: 'Lifecycle Mock IdP', issuer: idp.baseUrl, clientId: idp.clientId, clientSecret: idp.clientSecret, autoProvisionRole: 'read_only', allowedEmailDomains: ['example.test'], enabled: true, ...extra } });
  if (res.status !== 201) throw new Error(`provider create failed: ${res.status} ${JSON.stringify(res.body)}`);
  return res.body.provider;
}
async function completeFlow(providerId: string): Promise<{ callback: Response; cookie: string }> {
  const start = await fetch(`${h.baseUrl}/api/auth/oidc/${providerId}/start`, { redirect: 'manual' });
  expect(start.status).toBe(302);
  const auth = await fetch(start.headers.get('location')!, { redirect: 'manual' });
  expect(auth.status).toBe(302);
  const callback = await fetch(auth.headers.get('location')!, { redirect: 'manual' });
  const setCookie = callback.headers.getSetCookie?.() ?? [];
  const sessionCookie = setCookie.find((value) => value.startsWith('asg_session=')) ?? '';
  return { callback, cookie: sessionCookie.split(';')[0] ?? '' };
}
async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as net.AddressInfo).port;
      server.close(() => resolve(port));
    });
  });
}

beforeEach(async () => { h = await createHarness({ tempLabel: 'oidc-lifecycle' }); });
afterEach(async () => {
  if (h) await h.close();
  while (idps.length) await idps.pop()!.close();
});

describe('V1.1.0 OIDC lifecycle, IdP outage recovery and MFA policy mapping', () => {
  it('issues an SSO session, then logout revokes it and records an audit event; the old cookie no longer authenticates', async () => {
    const idp = await startIdp();
    const provider = await createProvider(idp);
    const { callback, cookie } = await completeFlow(provider.id);
    expect(callback.status).toBe(302);
    expect(callback.headers.get('location')).toBe('/');
    expect(cookie).toMatch(/^asg_session=/);
    const me = await (await fetch(`${h.baseUrl}/api/auth/me`, { headers: { Cookie: cookie } })).json();
    expect(me.authenticated).toBe(true);
    expect(me.user.email).toBe('oidc.user@example.test');
    expect(me.user.role).toBe('read_only');
    const logout = await fetch(`${h.baseUrl}/api/auth/logout`, { method: 'POST', headers: { Cookie: cookie, 'X-ASG-CSRF': me.csrfToken } });
    expect(logout.status).toBe(200);
    const after = await fetch(`${h.baseUrl}/api/auth/me`, { headers: { Cookie: cookie } });
    expect(after.status).toBe(200);
    const afterBody = await after.json();
    expect(afterBody.authenticated).toBe(false);
    expect(afterBody.user).toBeUndefined();
    const logoutAudit = h.all("SELECT * FROM audit_events WHERE event_type LIKE '%logout%' ORDER BY id DESC");
    expect(logoutAudit.length).toBeGreaterThan(0);
    expect(logoutAudit[0].outcome).toBe('success');
    const userRow = h.one<any>("SELECT id FROM admin_users WHERE username = 'oidc.user'");
    expect(h.count('admin_sessions', 'admin_id = ?', userRow.id)).toBe(0);
  });

  it('handles an unavailable IdP by failing closed with an audited error and no session, while local admin recovery remains available', async () => {
    const deadPort = await freePort();
    const root = await superAdminSession(h);
    const created = await as(h, root, '/api/sso/providers', { method: 'POST', body: { name: 'Unavailable IdP', issuer: `http://127.0.0.1:${deadPort}`, clientId: 'asg-mock-client', clientSecret: 'asg-mock-client-secret', autoProvisionRole: 'read_only', allowedEmailDomains: ['example.test'], enabled: true } });
    expect(created.status).toBe(201);
    const providerId = created.body.provider.id;
    const start = await fetch(`${h.baseUrl}/api/auth/oidc/${providerId}/start`, { redirect: 'manual' });
    expect(start.status).toBe(302);
    expect(start.headers.get('location')).toBe('/login?error=oidc_failed');
    expect(start.headers.getSetCookie?.().some((v) => v.startsWith('asg_session='))).toBe(false);
    const failed = h.all("SELECT * FROM audit_events WHERE event_type = 'auth.oidc_failed' ORDER BY id DESC LIMIT 1")[0];
    expect(failed).toBeTruthy();
    expect(failed.outcome).toBe('failed');
    expect(failed.error_code).toMatch(/DISCOVERY|OIDC/);
    expect(h.count('admin_users', 'username = ?', 'oidc.user')).toBe(0);
    // Controlled local recovery path: the bootstrap local admin password login still works.
    const localLogin = await h.api('/api/auth/login', { method: 'POST', body: { username: h.config.adminUsername, password: h.config.adminPassword } });
    expect(localLogin.status).toBe(200);
    expect(localLogin.body.user.role).toBe('super_admin');
    // Explicit SSO fallback is never automatic: OIDC user count stays zero.
    expect(h.count('admin_users', 'username = ?', 'oidc.user')).toBe(0);
  });

  it('maps MFA policy to SSO (privileged roles require an IdP amr MFA assertion), blocks unenrolled password login, and allows controlled policy recovery', async () => {
    const idpNoMfa = await startIdp();
    const idpMfa = await startIdp({ extraClaims: { amr: ['pwd', 'mfa'] } });
    await h.login();
    const setup = await h.adminApi('/api/account/mfa/setup', { method: 'POST', body: {} });
    expect(setup.status).toBe(200);
    expect(setup.body.secret).toBeTruthy();
    const enabled = await h.adminApi('/api/account/mfa/enable', { method: 'POST', body: { code: generateTotp(setup.body.secret) } });
    expect(enabled.status).toBe(200);
    expect(enabled.body.mfaEnabled).toBe(true);
    // super_admin now enables the privileged MFA policy using its existing authenticated session.
    const policy = await h.adminApi('/api/settings', { method: 'PATCH', body: { mfaPolicy: 'required_privileged' } });
    expect(policy.status).toBe(200);

    const approver = await h.adminApi('/api/admin/users', { method: 'POST', body: { username: 'mfa.approver', displayName: 'MFA Approver', role: 'approver', password: 'MFA-Approver-Password-2026!' } });
    expect(approver.status).toBe(201);
    // Password login: valid password, but no MFA enrolment and required policy -> 403, no cookie/session.
    const blockedLogin = await fetch(`${h.baseUrl}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'mfa.approver', password: 'MFA-Approver-Password-2026!' }) });
    expect(blockedLogin.status).toBe(403);
    expect((await blockedLogin.json()).error?.code).toBe('MFA_ENROLLMENT_REQUIRED');
    expect(blockedLogin.headers.getSetCookie?.().some((v) => v.startsWith('asg_session='))).toBe(false);
    expect(h.count('admin_sessions')).toBe(1); // only the bootstrap admin's existing session
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'admin.login_mfa_enrollment_required'").length).toBe(1);

    // OIDC JIT for a privileged role WITHOUT amr MFA must fail and must NOT provision the user.
    const providerNoMfa = await createProvider(idpNoMfa, { autoProvisionRole: 'approver' });
    const failedPriv = await completeFlow(providerNoMfa.id);
    expect(failedPriv.callback.headers.get('location')).toBe('/login?error=oidc_failed');
    expect(failedPriv.cookie).toBe('');
    const mfaFailure = h.all("SELECT * FROM audit_events WHERE event_type = 'auth.oidc_failed' AND error_code = 'OIDC_MFA_REQUIRED' ORDER BY id DESC LIMIT 1")[0];
    expect(mfaFailure).toBeTruthy();
    expect(h.count('admin_users', 'username = ?', 'oidc.user')).toBe(0);

    // Same privileged role with an IdP MFA assertion (amr mfa) succeeds and JIT-provisions approver.
    const providerMfa = await createProvider(idpMfa, { autoProvisionRole: 'approver' });
    const okPriv = await completeFlow(providerMfa.id);
    expect(okPriv.callback.headers.get('location')).toBe('/');
    expect(okPriv.cookie).toMatch(/^asg_session=/);
    const mePriv = await (await fetch(`${h.baseUrl}/api/auth/me`, { headers: { Cookie: okPriv.cookie } })).json();
    expect(mePriv.user.email).toBe('oidc.user@example.test');
    expect(mePriv.user.role).toBe('approver');
    const odicSuccess = h.all("SELECT * FROM audit_events WHERE event_type = 'auth.oidc_succeeded' ORDER BY id DESC LIMIT 1")[0];
    expect(odicSuccess).toBeTruthy();
    expect(JSON.parse(odicSuccess.metadata_json)).toMatchObject({ matchReason: 'provisioned', jitProvisioned: true });

    // Lower-privileged JIT role (read_only) is not subject to required_privileged MFA and still succeeds without amr.
    const idpReader = await startIdp({ users: [{ sub: 'mock-reader-001', email: 'oidc.reader@example.test', username: 'oidc.reader', name: 'OIDC Reader', emailVerified: true }] });
    const reader = await createProvider(idpReader, { autoProvisionRole: 'read_only' });
    const okRead = await completeFlow(reader.id);
    expect(okRead.callback.headers.get('location')).toBe('/');
    expect(okRead.cookie).toMatch(/^asg_session=/);

    // Controlled recovery: privileged MFA policy can be relaxed by the authenticated super_admin; approver password login then works without enrolment.
    const relax = await h.adminApi('/api/settings', { method: 'PATCH', body: { mfaPolicy: 'optional' } });
    expect(relax.status).toBe(200);
    const recovered = await fetch(`${h.baseUrl}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'mfa.approver', password: 'MFA-Approver-Password-2026!' }) });
    expect(recovered.status).toBe(200);
    expect((await recovered.json()).authenticated).toBe(true);
  });
});
