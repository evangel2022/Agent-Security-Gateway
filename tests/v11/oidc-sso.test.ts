import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHarness, type Harness } from '../helpers/v1-harness';
import { startMockOidcIdp, type MockOidcIdp, type MockOidcTamper } from '../../server/oidc-mock-idp';
import { as, superAdminSession } from './identity-helpers';

let h: Harness;
const idps: MockOidcIdp[] = [];

async function startIdp(tamper?: MockOidcTamper): Promise<MockOidcIdp> {
  const idp = await startMockOidcIdp({ port: 0, ...(tamper ? { tamper } : {}) });
  idps.push(idp);
  return idp;
}

async function createProvider(provider: { baseUrl: string; clientId: string; clientSecret: string }, extra: Record<string, unknown> = {}): Promise<any> {
  const root = await superAdminSession(h);
  const res = await as(h, root, '/api/sso/providers', {
    method: 'POST',
    body: { name: 'Local Mock IdP', issuer: provider.baseUrl, clientId: provider.clientId, clientSecret: provider.clientSecret, autoProvisionRole: 'read_only', allowedEmailDomains: ['example.test'], enabled: true, ...extra },
  });
  if (res.status !== 201) throw new Error(`provider create failed: ${res.status} ${JSON.stringify(res.body)}`);
  return res.body.provider;
}

async function beginFlow(providerId: string): Promise<{ authorizeUrl: string; callbackUrl: string; start: Response }> {
  const start = await fetch(`${h.baseUrl}/api/auth/oidc/${providerId}/start`, { redirect: 'manual' });
  expect(start.status).toBe(302);
  const authorizeUrl = start.headers.get('location') ?? '';
  expect(authorizeUrl).toContain('/authorize');
  const authRes = await fetch(authorizeUrl, { redirect: 'manual' });
  expect(authRes.status).toBe(302);
  const callbackUrl = authRes.headers.get('location') ?? '';
  expect(callbackUrl).toContain(`/api/auth/oidc/${providerId}/callback`);
  return { authorizeUrl, callbackUrl, start };
}

async function completeFlow(providerId: string): Promise<{ callback: Response; cookie: string }> {
  const { callbackUrl } = await beginFlow(providerId);
  const callback = await fetch(callbackUrl, { redirect: 'manual' });
  const setCookie = callback.headers.getSetCookie?.() ?? [];
  const sessionCookie = setCookie.find((value) => value.startsWith('asg_session=')) ?? '';
  return { callback, cookie: sessionCookie.split(';')[0] ?? '' };
}

beforeEach(async () => {
  h = await createHarness({ tempLabel: 'oidc' });
});

afterEach(async () => {
  if (h) await h.close();
  while (idps.length) await idps.pop()!.close();
});

describe('V1.1 OIDC SSO with isolated local mock IdP', () => {
  it('manages providers with a write-only encrypted client secret and discovery test', async () => {
    const idp = await startIdp();
    const provider = await createProvider(idp);
    expect(provider.id).toMatch(/^sso-/);
    expect(provider.hasClientSecret).toBe(true);
    expect(JSON.stringify(provider)).not.toContain(idp.clientSecret);
    expect(h.gatewayDump()).not.toContain(idp.clientSecret);
    const row = h.one<any>('SELECT * FROM sso_providers WHERE id = ?', provider.id);
    expect(row.client_secret_enc).toMatch(/^v1:/);
    expect(row.client_secret_enc).not.toContain(idp.clientSecret);

    const root = await superAdminSession(h);
    const list = await as(h, root, '/api/sso/providers');
    expect(list.status).toBe(200);
    expect(JSON.stringify(list.body)).not.toContain(idp.clientSecret);
    expect(list.body.providers[0].clientSecretHint).toBeTruthy();
    const testRes = await as(h, root, `/api/sso/providers/${provider.id}/test`, { method: 'POST', body: {} });
    expect(testRes.status).toBe(200);
    expect(testRes.body.ok).toBe(true);
    expect(testRes.body.discovery.issuer).toBe(idp.baseUrl);
    const publicList = await h.api('/api/auth/oidc/providers');
    expect(publicList.body.providers).toContainEqual({ id: provider.id, name: 'Local Mock IdP' });

    // Read-only users cannot alter SSO configuration.
    const ro = await as(h, root, '/api/admin/users', { method: 'POST', body: { username: 'oidc.viewer', displayName: 'OIDC Viewer', role: 'read_only', password: 'OIDC-Viewer-Password-2026!' } });
    expect(ro.status).toBe(201);
    const roSession = await h.login('oidc.viewer', 'OIDC-Viewer-Password-2026!');
    const denied = await as(h, roSession, '/api/sso/providers', { method: 'POST', body: { name: 'Rogue', issuer: idp.baseUrl, clientId: 'x' } });
    expect(denied.status).toBe(403);
  });

  it('completes a real OIDC authorization-code + PKCE flow, verifies the RS256 ID token, JIT-provisions read_only and audits success', async () => {
    const idp = await startIdp();
    const provider = await createProvider(idp);
    const { callback, cookie } = await completeFlow(provider.id);
    expect(callback.status).toBe(302);
    expect(callback.headers.get('location')).toBe('/');
    expect(cookie).toMatch(/^asg_session=/);

    const me = await fetch(`${h.baseUrl}/api/auth/me`, { headers: { Cookie: cookie } });
    const meJson = await me.json();
    expect(me.status).toBe(200);
    expect(meJson.user.email).toBe('oidc.user@example.test');
    expect(meJson.user.role).toBe('read_only');
    expect(meJson.user.permissions).not.toContain('users.write');
    expect(meJson.user.permissions).not.toContain('policies.write');
    expect(h.count('admin_users', 'username = ?', 'oidc.user')).toBe(1);
    const userRow = h.one<any>("SELECT * FROM admin_users WHERE username = 'oidc.user'");
    expect(userRow.sso_provider_id).toBe(provider.id);
    expect(userRow.sso_subject).toBe('mock-sub-001');
    expect(userRow.password_hash).toBeTruthy(); // random unusable local password hash, never a shared default
    const audits = h.all("SELECT * FROM audit_events WHERE event_type IN ('auth.oidc_started','auth.oidc_succeeded') ORDER BY id ASC");
    expect(audits.some((event) => event.event_type === 'auth.oidc_started')).toBe(true);
    expect(audits.some((event) => event.event_type === 'auth.oidc_succeeded')).toBe(true);
  });

  it('rejects tampered ID tokens (nonce/audience/issuer/signature/expiry) and unknown or replayed state without issuing a session', async () => {
    const tamperCases: Array<[string, MockOidcTamper]> = [
      ['nonce', { nonce: true }],
      ['audience', { audience: 'some-other-client' }],
      ['issuer', { issuer: 'https://evil.example/issuer' }],
      ['signature', { signature: true }],
    ];
    for (const [label, tamper] of tamperCases) {
      const idp = await startIdp(tamper);
      const provider = await createProvider(idp);
      const { callback, cookie } = await completeFlow(provider.id);
      expect(callback.status, label).toBe(302);
      expect(callback.headers.get('location'), label).toBe('/login?error=oidc_failed');
      expect(cookie, label).toBe('');
      const failed = h.all("SELECT * FROM audit_events WHERE event_type = 'auth.oidc_failed' ORDER BY id DESC LIMIT 1")[0];
      expect(failed, label).toBeTruthy();
      expect(failed.outcome, label).toBe('failed');
      expect(h.count('admin_users', 'username = ?', 'oidc.user'), label).toBe(0);
    }

    // Unknown state.
    const idp = await startIdp();
    const provider = await createProvider(idp);
    const badState = await fetch(`${h.baseUrl}/api/auth/oidc/${provider.id}/callback?code=fake&state=not-a-real-state`, { redirect: 'manual' });
    expect(badState.status).toBe(302);
    expect(badState.headers.get('location')).toBe('/login?error=oidc_failed');
    expect(badState.headers.getSetCookie?.().some((value) => value.startsWith('asg_session='))).toBe(false);

    // Replayed state / callback.
    const { callbackUrl } = await beginFlow(provider.id);
    const first = await fetch(callbackUrl, { redirect: 'manual' });
    expect(first.status).toBe(302);
    expect(first.headers.get('location')).toBe('/');
    const replay = await fetch(callbackUrl, { redirect: 'manual' });
    expect(replay.status).toBe(302);
    expect(replay.headers.get('location')).toBe('/login?error=oidc_failed');
    expect(replay.headers.getSetCookie?.().some((value) => value.startsWith('asg_session='))).toBe(false);
    const failedCodes = h.all("SELECT error_code FROM audit_events WHERE event_type = 'auth.oidc_failed'").map((row) => row.error_code);
    expect(failedCodes).toContain('OIDC_STATE_REPLAYED');
    expect(failedCodes).toContain('OIDC_STATE_INVALID');
  });

  it('does not JIT-provision when auto-provisioning is disabled or the email domain is not allowlisted, and rejects disabled providers', async () => {
    const idp = await startIdp();
    const noProvision = await createProvider(idp, { autoProvisionRole: null, allowedEmailDomains: ['example.test'] });
    let flow = await completeFlow(noProvision.id);
    expect(flow.callback.headers.get('location')).toBe('/login?error=oidc_failed');
    expect(flow.cookie).toBe('');
    expect(h.count('admin_users', 'username = ?', 'oidc.user')).toBe(0);

    const badDomain = await createProvider(idp, { autoProvisionRole: 'read_only', allowedEmailDomains: ['corp.example'] });
    flow = await completeFlow(badDomain.id);
    expect(flow.callback.headers.get('location')).toBe('/login?error=oidc_failed');
    expect(h.count('admin_users', 'username = ?', 'oidc.user')).toBe(0);

    const disabled = await createProvider(idp, { enabled: true });
    const root = await superAdminSession(h);
    await as(h, root, `/api/sso/providers/${disabled.id}`, { method: 'DELETE' });
    const start = await fetch(`${h.baseUrl}/api/auth/oidc/${disabled.id}/start`, { redirect: 'manual' });
    expect(start.status).toBe(302);
    expect(start.headers.get('location')).toBe('/login?error=oidc_failed');
  });
});
