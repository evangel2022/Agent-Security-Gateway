// @vitest-environment node
/**
 * Security hygiene: response headers, non-permissive CORS, no secret echo in
 * responses/audit/bootstrap, locked security baseline settings, no direct tool
 * execution bypass, and no raw upstream error leakage.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AGENTS,
  MODELS,
  chatBody,
  createHarness,
  type Harness,
} from '../helpers/v1-harness';

let h: Harness;

beforeEach(async () => {
  h = await createHarness();
});

afterEach(async () => {
  await h.close();
});

describe('security headers and CORS', () => {
  it('sets hardened security headers on HTML-less API, gateway and MCP responses and never advertises the server stack', async () => {
    const health = await h.api('/health');
    const anon = await h.api('/api/bootstrap');
    const notFound = await h.api('/api/does-not-exist');
    const mcpGet = await h.raw('/mcp', { method: 'GET' });
    for (const [label, response] of [['health', health], ['admin 401', anon], ['404', notFound], ['mcp 405', mcpGet]] as const) {
      expect(response.headers.get('x-content-type-options'), label).toBe('nosniff');
      expect(response.headers.get('x-frame-options'), label).toBe('DENY');
      expect(response.headers.get('referrer-policy'), label).toBe('no-referrer');
      expect(response.headers.get('permissions-policy'), label).toBe('camera=(), microphone=(), geolocation=()');
      expect(response.headers.get('cross-origin-opener-policy'), label).toBe('same-origin');
      const csp = response.headers.get('content-security-policy') ?? '';
      expect(csp, label).toContain("default-src 'self'");
      expect(csp, label).toContain("frame-ancestors 'none'");
      expect(csp, label).toContain("base-uri 'self'");
      expect(response.headers.get('x-powered-by'), label).toBeNull();
      expect(response.headers.get('access-control-allow-origin'), label).toBeNull();
    }
    // API/gateway/MCP responses are not cacheable.
    expect(anon.headers.get('cache-control')).toBe('no-store');
    expect(mcpGet.headers.get('cache-control')).toBe('no-store');
    expect((await h.api('/api/auth/me')).headers.get('cache-control')).toBe('no-store');
  });

  it('does not enable permissive CORS: cross-origin and preflight requests get no ACAO/credentials headers and cross-origin admin mutations are blocked', async () => {
    const origin = 'https://evil.example';
    const preflight = await h.raw('/api/auth/login', {
      method: 'OPTIONS',
      headers: { Origin: origin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type,x-asg-csrf' },
    });
    expect(preflight.headers.get('access-control-allow-origin')).toBeNull();
    expect(preflight.headers.get('access-control-allow-credentials')).toBeNull();
    expect(preflight.headers.get('access-control-allow-methods')).toBeNull();

    const crossOriginGet = await h.api('/api/auth/me', { headers: { Origin: origin } });
    expect(crossOriginGet.headers.get('access-control-allow-origin')).toBeNull();
    expect(crossOriginGet.headers.get('access-control-allow-credentials')).toBeNull();

    const crossOriginLogin = await h.api('/api/auth/login', {
      method: 'POST',
      headers: { Origin: origin },
      body: { username: h.config.adminUsername, password: h.config.adminPassword },
    });
    expect(crossOriginLogin.status).toBe(200);
    expect(crossOriginLogin.headers.get('access-control-allow-origin')).toBeNull();
    // A cross-origin page cannot read the response (no ACAO), and the session cookie is SameSite=Strict.
    expect(crossOriginLogin.headers.getSetCookie?.().join(';') ?? '').toContain('SameSite=Strict');
  });
});

describe('secret handling in responses, audit and bootstrap', () => {
  it('never echoes the admin password, agent key plaintext, key hash or Authorization header in responses, audit, bootstrap or gateway metadata', async () => {
    const password = h.config.adminPassword;
    // Wrong password attempt with a distinctive value.
    const wrongPassword = 'Wrong-Password-That-Must-Not-Be-Echoed-42!';
    const wrong = await h.api('/api/auth/login', { method: 'POST', body: { username: h.config.adminUsername, password: wrongPassword } });
    expect(wrong.status).toBe(401);
    expect(wrong.text).not.toContain(wrongPassword);
    expect(wrong.text).not.toContain(password);

    const session = await h.login();
    expect(session.setCookie).not.toContain(password);
    const bootstrapBefore = await h.adminApi('/api/bootstrap');
    expect(bootstrapBefore.status).toBe(200);
    expect(bootstrapBefore.text).not.toContain(password);
    expect(bootstrapBefore.text).not.toContain('password_hash');
    expect(bootstrapBefore.text).not.toContain('scrypt$');

    const created = await h.createAgentKey(AGENTS.atlas, { name: 'hygiene-key' });
    const keyRow = h.one<any>('SELECT key_hash FROM api_keys WHERE id = ?', created.id)!;
    // Creation response contains the plaintext once; everything else must not.
    const list = await h.adminApi('/api/keys');
    const bootstrapAfter = await h.adminApi('/api/bootstrap');
    const audit = await h.adminApi('/api/audit?limit=5000');
    const policies = await h.adminApi('/api/policies');
    for (const [label, text] of [['keys list', list.text], ['bootstrap', bootstrapAfter.text], ['audit', audit.text], ['policies', policies.text]] as const) {
      expect(text, label).not.toContain(created.plaintext);
      expect(text, label).not.toContain(keyRow.key_hash);
      expect(text, label).not.toContain(password);
    }
    // The plaintext never appears in any gateway/audit/API-key metadata table.
    expect(h.gatewayDump()).not.toContain(created.plaintext);
    expect(h.gatewayDump()).not.toContain(password);
    // But the scrypt hash is stored for the admin (expected) and the keyed hash for the API key.
    expect(h.one<any>('SELECT password_hash FROM admin_users').password_hash).toMatch(/^scrypt\$/);
    expect(keyRow.key_hash).toMatch(/^[a-f0-9]{64}$/);

    // Authorization / X-API-Key values are never echoed in 401 responses or auth-failure audit metadata.
    const fakeSecret = `asg_${'b'.repeat(16)}_${'Z'.repeat(32)}`;
    const viaBearer = await h.chat(fakeSecret, chatBody(MODELS.gpt52, 'who am I'));
    expect(viaBearer.status).toBe(401);
    expect(viaBearer.text).not.toContain(fakeSecret);
    expect(viaBearer.text).not.toContain('Z'.repeat(32));
    expect(viaBearer.headers.get('www-authenticate')).toBeNull();
    const viaHeader = await h.api('/v1/models', { headers: { 'X-API-Key': fakeSecret } });
    expect(viaHeader.status).toBe(401);
    expect(viaHeader.text).not.toContain(fakeSecret);

    const authAudit = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'agent.auth_failed'");
    expect(authAudit.length).toBeGreaterThanOrEqual(2);
    const authAuditText = JSON.stringify(authAudit);
    expect(authAuditText).not.toContain(fakeSecret);
    expect(authAuditText).not.toContain('Z'.repeat(32));
    expect(authAuditText).not.toContain('Authorization');
    // Only the non-secret key id is recorded for a well-formed unknown key.
    expect(authAudit[0].metadata_json).toContain('keyId');
    expect(authAudit[0].metadata_json).not.toContain('Bearer');

    // Raw password is also absent from the audit DB and from the raw key creation audit event.
    const allAudit = JSON.stringify(h.all('SELECT * FROM audit_events'));
    expect(allAudit).not.toContain(password);
    expect(allAudit).not.toContain(wrongPassword);
    expect(allAudit).not.toContain(created.plaintext);
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'api_key.created'")[0].metadata_json).not.toContain(created.plaintext);
  });

  it('never leaks upstream error bodies, stack traces or internal error details to gateway clients', async () => {
    await h.login();
    const key = (await h.createAgentKey(AGENTS.atlas)).plaintext;
    const upstream = await h.chat(key, chatBody(MODELS.gpt52, '[[UPSTREAM_ERROR]]'));
    expect(upstream.status).toBe(502);
    expect(upstream.body.error.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(upstream.text).not.toContain('synthetic upstream failure');
    expect(upstream.text).not.toContain('mock_upstream_error');
    expect(upstream.text).not.toContain(' at ');
    expect(upstream.body.stack).toBeUndefined();

    // Unhandled route / invalid JSON errors are generic JSON, no stack or file paths.
    const invalidJson = await h.raw('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"username":' });
    expect(invalidJson.status).toBe(400);
    expect(invalidJson.body.error.code).toBe('INVALID_JSON');
    expect(invalidJson.text).not.toContain('at JSON.parse');
    expect(invalidJson.text).not.toContain('node_modules');
    expect(invalidJson.text).not.toContain('.ts:');

    const notFound = await h.api('/api/definitely-not-a-route');
    expect(notFound.status).toBe(404);
    expect(notFound.body.error.code).toBe('NOT_FOUND');
    expect(notFound.text).not.toContain('node_modules');
    // The 401 from /v1/models does not disclose whether a key id exists or any secret material.
    const noKey = await h.api('/v1/models');
    expect(noKey.status).toBe(401);
    expect(noKey.body.error.code).toBe('UNAUTHENTICATED');
  });
});

describe('locked security baseline settings and tool-execution surface', () => {
  it('refuses to weaken locked security controls via PATCH /api/settings but allows audited benign settings', async () => {
    await h.login();
    for (const [key, value] of [
      ['credentialRedaction', false],
      ['piiDetection', false],
      ['sensitiveDataMasking', false],
      ['defaultDeny', false],
      ['auditIntegrityStatus', 'verified'],
      ['auditChainHash', 'GENESIS'],
      ['auditSealedEvents', 0],
    ] as const) {
      const response = await h.adminApi('/api/settings', { method: 'PATCH', body: { [key]: value } });
      expect(response.status, key).toBe(400);
      expect(response.body.error.code, key).toBe('SECURITY_CONTROL_LOCKED');
    }
    const fullLogging = await h.adminApi('/api/settings', { method: 'PATCH', body: { promptResponseLogging: 'full' } });
    expect(fullLogging.status).toBe(400);
    expect(fullLogging.body.error.code).toBe('FULL_CONTENT_LOGGING_UNAVAILABLE');
    const unknown = await h.adminApi('/api/settings', { method: 'PATCH', body: { disableAudit: true } });
    expect(unknown.status).toBe(400);
    expect(unknown.body.error.code).toBe('UNKNOWN_SETTING');

    // Nothing changed.
    const settings = await h.adminApi('/api/settings');
    expect(settings.body.settings).toMatchObject({ promptResponseLogging: 'metadata', credentialRedaction: true, piiDetection: true, sensitiveDataMasking: true, defaultDeny: true });
    expect(h.count('audit_events', "event_type = 'settings.updated'")).toBe(0);

    // Only an allowlisted benign setting can change, and it is audited; controls stay locked.
    const ok = await h.adminApi('/api/settings', { method: 'PATCH', body: { logRetentionDays: 90 } });
    expect(ok.status).toBe(200);
    expect(ok.body.settings.logRetentionDays).toBe(90);
    expect(ok.body.settings.credentialRedaction).toBe(true);
    expect(ok.body.settings.defaultDeny).toBe(true);
    const updated = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'settings.updated'");
    expect(updated).toHaveLength(1);
    expect(updated[0].summary).toContain('logRetentionDays=90');
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
    // Without a valid CSRF token the setting cannot be changed either.
    const noCsrf = await h.adminApi('/api/settings', { method: 'PATCH', body: { logRetentionDays: 30 }, csrf: null });
    expect(noCsrf.status).toBe(403);
    expect((await h.adminApi('/api/settings')).body.settings.logRetentionDays).toBe(90);
  });

  it('exposes no unauthenticated or admin HTTP endpoint that executes a tool directly outside the MCP policy/approval path', async () => {
    await h.login();
    const key = (await h.createAgentKey(AGENTS.customer)).plaintext;
    const attempts: Array<[string, string, Record<string, string>, unknown]> = [
      ['POST', '/v1/tools/call', { Authorization: `Bearer ${key}` }, { name: 'crm.bulk_export', arguments: {} }],
      ['POST', '/v1/tools/execute', { Authorization: `Bearer ${key}` }, { name: 'crm.bulk_export', arguments: {} }],
      ['POST', '/api/tools/call', {}, { name: 'crm.bulk_export', arguments: {} }],
      ['POST', '/api/tools/execute', {}, { name: 'crm.bulk_export', arguments: {} }],
      ['POST', '/api/tool-executions', {}, { toolName: 'crm.bulk_export', args: {} }],
      ['POST', '/api/agents/agt-9d1e02/tools/call', {}, { name: 'crm.bulk_export', arguments: {} }],
      ['POST', '/mcp/tools/call', { Authorization: `Bearer ${key}` }, { name: 'crm.bulk_export', arguments: {} }],
      ['PUT', '/api/tools/tls-crm-bulk-export', {}, { status: 'approved' }],
      ['POST', '/api/approvals/apr-forged/execute', {}, {}],
      ['POST', `/api/keys/${key.split('_')[1]}/use`, {}, { tool: 'crm.bulk_export' }],
    ];
    for (const [method, path, headers, body] of attempts) {
      const response = await h.raw(path, { method, headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
      // Either unauthenticated 401 or no-such-route 404; never 2xx and never a tool execution.
      expect([401, 404], `${method} ${path}`).toContain(response.status);
    }
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.count('approvals')).toBe(0);

    // Reading tool execution evidence is admin-only.
    expect((await h.api('/api/tool-executions')).status).toBe(401);
    expect((await h.adminApi('/api/tool-executions')).status).toBe(200);
    // The admin tool registry read endpoint is read-only: no tool can be invoked or re-enabled through it.
    const tools = await h.adminApi('/api/tools');
    expect(tools.status).toBe(200);
    expect(tools.body.items.find((tool: any) => tool.mcpName === 'cms.publish').status).toBe('restricted');
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
  });
});
