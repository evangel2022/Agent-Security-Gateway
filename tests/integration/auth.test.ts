// @vitest-environment node
/**
 * Admin session / CSRF / agent API key authentication coverage.
 * Every test starts an isolated server + :memory: database + mock upstream.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AGENTS,
  ADMIN_DISPLAY_NAME,
  ADMIN_IDENTITY_ID,
  BENIGN_REPLY,
  MODELS,
  chatBody,
  createHarness,
  getFreePort,
  type Harness,
} from '../helpers/v1-harness';

let h: Harness;

beforeEach(async () => {
  h = await createHarness();
});

afterEach(async () => {
  await h.close();
});

describe('admin authentication and session security', () => {
  it('rejects unauthenticated admin API reads with 401 and no data', async () => {
    for (const endpoint of ['/api/bootstrap', '/api/keys', '/api/audit', '/api/policies', '/api/approvals', '/api/incidents', '/api/settings', '/api/tool-executions']) {
      const response = await h.api(endpoint);
      expect(response.status, endpoint).toBe(401);
      expect(response.body.error.code, endpoint).toBe('UNAUTHENTICATED');
      expect(response.body).not.toHaveProperty('policies');
      expect(response.body).not.toHaveProperty('apiKeys');
    }
    // A forged session cookie is not accepted either.
    const forged = await h.api('/api/bootstrap', { headers: { Cookie: 'asg_session=forged-session-token' } });
    expect(forged.status).toBe(401);
  });

  it('rejects a wrong password with 401, audits the failure, and issues no session; valid login sets hardened cookie flags', async () => {
    const wrong = await h.api('/api/auth/login', { method: 'POST', body: { username: h.config.adminUsername, password: 'definitely-not-the-password' } });
    expect(wrong.status).toBe(401);
    expect(wrong.body.error.code).toBe('INVALID_CREDENTIALS');
    expect(wrong.headers.getSetCookie?.() ?? []).toEqual([]);

    const failedAudit = h.all("SELECT * FROM audit_events WHERE event_type = 'admin.login_failed'");
    expect(failedAudit.length).toBeGreaterThanOrEqual(1);
    expect(failedAudit[0].outcome).toBe('failed');
    expect(failedAudit[0].error_code).toBe('INVALID_CREDENTIALS');
    // The attempted password must never be persisted in the audit log.
    expect(h.gatewayDump()).not.toContain('definitely-not-the-password');

    const ok = await h.api('/api/auth/login', { method: 'POST', body: { username: h.config.adminUsername, password: h.config.adminPassword } });
    expect(ok.status).toBe(200);
    expect(ok.body.authenticated).toBe(true);
    expect(ok.body.user.displayName).toBe(ADMIN_DISPLAY_NAME);
    expect(ok.body.user.identityId).toBe(ADMIN_IDENTITY_ID);
    expect(typeof ok.body.csrfToken).toBe('string');
    expect(ok.body.csrfToken.length).toBeGreaterThanOrEqual(16);
    const setCookie = (ok.headers.getSetCookie?.() ?? []).find((value) => value.startsWith('asg_session=')) ?? '';
    expect(setCookie).toMatch(/^asg_session=/);
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Strict');
    expect(setCookie).toContain('Path=/');
    expect(setCookie).toMatch(/Max-Age=28800/);
    expect(setCookie).not.toMatch(/Secure/); // loopback HTTP; Secure flips on when publicOrigin is https
    // Session token itself is stored only as a SHA-256 hash in SQLite.
    const token = decodeURIComponent(setCookie.split(';')[0].slice('asg_session='.length));
    expect(h.count('admin_sessions', 'token_hash = ?', token)).toBe(0);
    expect(h.gatewayDump()).not.toContain(token);
    expect(h.all('SELECT * FROM audit_events').some((event) => event.event_type === 'admin.login_succeeded')).toBe(true);
  });

  it('rate limits admin login after five failures and audits the lockout (correct password also blocked)', async () => {
    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const response = await h.api('/api/auth/login', { method: 'POST', body: { username: h.config.adminUsername, password: `wrong-${attempt}` } });
      expect(response.status, `attempt ${attempt}`).toBe(401);
    }
    const limited = await h.api('/api/auth/login', { method: 'POST', body: { username: h.config.adminUsername, password: h.config.adminPassword } });
    expect(limited.status).toBe(429);
    expect(limited.body.error.code).toBe('LOGIN_RATE_LIMITED');
    expect(limited.headers.get('retry-after')).toBe('60');
    expect(limited.headers.getSetCookie?.() ?? []).toEqual([]);
    const rateLimitedAudit = h.all("SELECT * FROM audit_events WHERE event_type = 'admin.login_rate_limited'");
    expect(rateLimitedAudit.length).toBeGreaterThanOrEqual(1);
    expect(rateLimitedAudit[0].outcome).toBe('blocked');
    expect(rateLimitedAudit[0].error_code).toBe('LOGIN_RATE_LIMITED');
    expect(h.count('admin_sessions')).toBe(0);
  });

  it('requires a matching CSRF token on admin mutations and rejects missing or wrong tokens without changing state', async () => {
    // Bind a concrete port so the app-level same-origin allowlist (only enforced when
    // the configured port is non-zero) is exercised exactly as in a normal deployment.
    const port = await getFreePort();
    await h.close();
    h = await createHarness({ port });
    await h.login();
    const before = await h.adminApi('/api/policies/pol-prompt-01');
    expect(before.body.policy.enabled).toBe(true);

    const missing = await h.adminApi('/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: false }, csrf: null });
    expect(missing.status).toBe(403);
    expect(missing.body.error.code).toBe('CSRF_TOKEN_INVALID');

    const wrong = await h.adminApi('/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: false }, csrf: 'not-the-csrf-token' });
    expect(wrong.status).toBe(403);
    expect(wrong.body.error.code).toBe('CSRF_TOKEN_INVALID');

    // State unchanged by the rejected mutations.
    expect((await h.adminApi('/api/policies/pol-prompt-01')).body.policy.enabled).toBe(true);
    expect(h.count('audit_events', "event_type = 'policy.disabled'")).toBe(0);

    // Cross-origin mutation is rejected even with a valid CSRF token.
    const crossOrigin = await h.adminApi('/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: false }, origin: 'https://evil.example' });
    expect(crossOrigin.status).toBe(403);
    expect(crossOrigin.body.error.code).toBe('ORIGIN_INVALID');
    expect((await h.adminApi('/api/policies/pol-prompt-01')).body.policy.enabled).toBe(true);

    // Valid CSRF + allowed loopback dev origin succeeds.
    const ok = await h.adminApi('/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: false }, origin: 'http://127.0.0.1:5173' });
    expect(ok.status).toBe(200);
    expect(ok.body.policy.enabled).toBe(false);
    const audit = h.all("SELECT * FROM audit_events WHERE event_type = 'policy.disabled'");
    expect(audit.length).toBe(1);
    expect(audit[0].actor).toBe(ADMIN_DISPLAY_NAME);
  });

  it('logout invalidates the session server-side and clears the cookie; replay of the old cookie is rejected', async () => {
    const session = await h.login();
    const oldCookie = session.cookie;
    expect((await h.adminApi('/api/bootstrap')).status).toBe(200);

    const logout = await h.adminApi('/api/auth/logout', { method: 'POST', body: {} });
    expect(logout.status).toBe(200);
    expect(logout.body.ok).toBe(true);
    const cleared = (logout.headers.getSetCookie?.() ?? []).find((value) => value.startsWith('asg_session=')) ?? '';
    expect(cleared).toContain('Max-Age=0');
    const token = decodeURIComponent(oldCookie.slice('asg_session='.length));
    expect(h.count('admin_sessions', 'token_hash = ?', token)).toBe(0);

    const replay = await h.adminApi('/api/bootstrap', { cookie: oldCookie });
    expect(replay.status).toBe(401);
    const logoutAgain = await h.adminApi('/api/auth/logout', { cookie: oldCookie, method: 'POST', body: {} });
    expect(logoutAgain.status).toBe(401);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'admin.logout'").length).toBe(1);
  });

  it('reports /api/auth/me correctly for anonymous and authenticated callers', async () => {
    const anon = await h.api('/api/auth/me');
    expect(anon.status).toBe(200);
    expect(anon.body.authenticated).toBe(false);
    await h.login();
    const me = await h.adminApi('/api/auth/me');
    expect(me.body.authenticated).toBe(true);
    expect(me.body.user.displayName).toBe(ADMIN_DISPLAY_NAME);
    expect(me.body.csrfToken).toBe(h.session?.csrf);
    expect(JSON.stringify(me.body)).not.toContain('password');
  });
});

describe('agent API key authentication and lifecycle', () => {
  it('rejects missing, malformed and unknown agent keys with 401 and never echoes the presented credential', async () => {
    const missing = await h.chat('', chatBody(MODELS.gpt52, 'hello'));
    expect(missing.status).toBe(401);
    expect(missing.body.error.code).toBe('UNAUTHENTICATED');

    const malformedSecret = 'not-even-a-key-format-SECRETVALUE';
    const malformed = await h.chat(malformedSecret, chatBody(MODELS.gpt52, 'hello'));
    expect(malformed.status).toBe(401);
    expect(malformed.text).not.toContain(malformedSecret);

    const unknownKey = `asg_${'a'.repeat(16)}_${'S'.repeat(32)}`;
    const unknown = await h.chat(unknownKey, chatBody(MODELS.gpt52, 'hello'));
    expect(unknown.status).toBe(401);
    expect(unknown.text).not.toContain(unknownKey);
    expect(unknown.text).not.toContain('S'.repeat(32));
    expect(h.started.mock!.stats.callCount).toBe(0);

    // The /mcp endpoint authenticates with the same rules and returns JSON-RPC auth errors.
    const mcpMissing = await h.mcp('', 'tools/list');
    expect(mcpMissing.status).toBe(401);
    expect(mcpMissing.rpcError.code).toBe(-32001);
    const mcpUnknown = await h.mcp(unknownKey, 'tools/list');
    expect(mcpUnknown.status).toBe(401);

    const failed = h.all("SELECT * FROM audit_events WHERE event_type = 'agent.auth_failed'");
    expect(failed.length).toBeGreaterThanOrEqual(3);
    // The full secret never reaches the audit log; only the non-secret key id may appear.
    expect(h.gatewayDump()).not.toContain(unknownKey);
    expect(h.gatewayDump()).not.toContain(malformedSecret);
  });

  it('creates a key whose plaintext is returned only once, stores only a keyed hash, and accepts it via Bearer or X-API-Key', async () => {
    await h.login();
    const created = await h.createAgentKey(AGENTS.atlas, { name: 'atlas-once-only' });
    expect(created.plaintext).toMatch(/^asg_[a-f0-9]{16}_[A-Za-z0-9_-]{20,}$/);
    expect(created.plaintext.split('_')[1]).toBe(created.id);
    const row = h.one<{ key_hash: string; key_prefix: string; last_four: string; status: string; scopes_json: string }>('SELECT * FROM api_keys WHERE id = ?', created.id);
    expect(row).toBeTruthy();
    expect(row!.status).toBe('active');
    expect(row!.key_hash).toMatch(/^[a-f0-9]{64}$/);
    expect(row!.key_hash).not.toContain(created.plaintext);
    expect(created.plaintext.startsWith(row!.key_prefix)).toBe(true);
    expect(created.plaintext.endsWith(row!.last_four)).toBe(true);
    expect(JSON.parse(row!.scopes_json)).toEqual(['models:invoke', 'tools:list', 'tools:invoke']);

    // Listing keys returns metadata only and never the plaintext or the hash.
    const list = await h.adminApi('/api/keys');
    expect(list.status).toBe(200);
    const listed = list.body.keys.find((item: any) => item.id === created.id);
    expect(listed).toBeTruthy();
    expect(listed).not.toHaveProperty('plaintext');
    expect(listed).not.toHaveProperty('keyHash');
    expect(list.text).not.toContain(created.plaintext);
    expect(list.text).not.toContain(row!.key_hash);

    // Bootstrap must not leak the secret or hash either.
    const bootstrap = await h.adminApi('/api/bootstrap');
    expect(bootstrap.status).toBe(200);
    expect(bootstrap.text).not.toContain(created.plaintext);
    expect(bootstrap.text).not.toContain(row!.key_hash);

    // Plaintext never appears in audit / DB metadata tables.
    expect(h.gatewayDump()).not.toContain(created.plaintext);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'api_key.created'")[0].summary).toContain(row!.key_prefix);

    // Bearer works.
    const viaBearer = await h.chat(created.plaintext, chatBody(MODELS.gpt52, 'hello via bearer'));
    expect(viaBearer.status).toBe(200);
    // X-API-Key also works for the gateway.
    const viaHeader = await h.api('/v1/models', { headers: { 'X-API-Key': created.plaintext } });
    expect(viaHeader.status).toBe(200);
    expect(viaHeader.body.data.map((model: any) => model.id).sort()).toEqual([MODELS.gpt52, MODELS.gpt5mini].sort());
  });

  it('disable blocks the key, enable restores it, and disable/enable are audited', async () => {
    await h.login();
    const key = await h.createAgentKey(AGENTS.atlas);
    expect((await h.chat(key.plaintext, chatBody(MODELS.gpt52, 'before disable'))).status).toBe(200);

    const disabled = await h.adminApi(`/api/keys/${key.id}/disable`, { method: 'POST', body: {} });
    expect(disabled.status).toBe(200);
    expect(disabled.body.key.status).toBe('disabled');
    const blocked = await h.chat(key.plaintext, chatBody(MODELS.gpt52, 'while disabled'));
    expect(blocked.status).toBe(401);
    expect(h.started.mock!.stats.callCount).toBe(1); // no upstream call for the disabled key
    const authFailed = h.all("SELECT * FROM audit_events WHERE event_type = 'agent.auth_failed' AND error_code = 'API_KEY_INACTIVE'");
    expect(authFailed.length).toBe(1);

    const enabled = await h.adminApi(`/api/keys/${key.id}/enable`, { method: 'POST', body: {} });
    expect(enabled.status).toBe(200);
    expect(enabled.body.key.status).toBe('active');
    expect((await h.chat(key.plaintext, chatBody(MODELS.gpt52, 'after enable'))).status).toBe(200);
    expect(h.all("SELECT * FROM audit_events WHERE event_type IN ('api_key.disabled','api_key.enabled')").map((event) => event.event_type)).toEqual(
      expect.arrayContaining(['api_key.disabled', 'api_key.enabled']),
    );
  });

  it('rotation invalidates the old key immediately and the new key works', async () => {
    await h.login();
    const original = await h.createAgentKey(AGENTS.atlas);
    expect((await h.chat(original.plaintext, chatBody(MODELS.gpt52, 'old key works'))).status).toBe(200);

    const rotated = await h.adminApi(`/api/keys/${original.id}/rotate`, { method: 'POST', body: {} });
    expect(rotated.status).toBe(200);
    expect(rotated.body.rotatedFrom).toBe(original.id);
    const newPlaintext: string = rotated.body.plaintext;
    expect(newPlaintext).not.toBe(original.plaintext);
    expect(rotated.body.key.status).toBe('active');
    expect(rotated.body.key.rotatedFrom).toBe(original.id);

    const oldAttempt = await h.chat(original.plaintext, chatBody(MODELS.gpt52, 'old key after rotate'));
    expect(oldAttempt.status).toBe(401);
    const newAttempt = await h.chat(newPlaintext, chatBody(MODELS.gpt52, 'new key after rotate'));
    expect(newAttempt.status).toBe(200);
    expect(h.started.mock!.stats.callCount).toBe(2);

    const oldRow = h.one<{ status: string; rotated_to: string }>('SELECT status, rotated_to FROM api_keys WHERE id = ?', original.id);
    expect(oldRow!.status).toBe('rotated');
    expect(oldRow!.rotated_to).toBe(rotated.body.key.id);
    expect(h.gatewayDump()).not.toContain(newPlaintext);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'api_key.rotated'").length).toBe(1);

    // Rotated keys are terminal: cannot be rotated again, re-enabled or reused.
    expect((await h.adminApi(`/api/keys/${original.id}/enable`, { method: 'POST', body: {} })).status).toBe(409);
    expect((await h.adminApi(`/api/keys/${original.id}/rotate`, { method: 'POST', body: {} })).status).toBe(409);
  });

  it('revocation is permanent: key stops working and cannot be re-enabled or rotated', async () => {
    await h.login();
    const key = await h.createAgentKey(AGENTS.customer);
    expect((await h.chat(key.plaintext, chatBody(MODELS.novaPro, 'before revoke'))).status).toBe(200);
    const revoked = await h.adminApi(`/api/keys/${key.id}/revoke`, { method: 'POST', body: { reason: 'compromised during test' } });
    expect(revoked.status).toBe(200);
    expect(revoked.body.key.status).toBe('revoked');
    expect(revoked.body.key.revokedReason).toBe('compromised during test');

    expect((await h.chat(key.plaintext, chatBody(MODELS.novaPro, 'after revoke'))).status).toBe(401);
    expect((await h.adminApi(`/api/keys/${key.id}/enable`, { method: 'POST', body: {} })).status).toBe(409);
    expect((await h.adminApi(`/api/keys/${key.id}/rotate`, { method: 'POST', body: {} })).status).toBe(409);
    expect((await h.adminApi(`/api/keys/${key.id}/revoke`, { method: 'POST', body: {} })).status).toBe(409);
    expect(h.started.mock!.stats.callCount).toBe(1);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'api_key.revoked'").length).toBe(1);
  });

  it('ignores a spoofed X-Agent-Id header for both chat and MCP authorization', async () => {
    await h.login();
    const atlasKey = await h.createAgentKey(AGENTS.atlas);
    // Customer agent is allowed crm.bulk_export; Atlas is not. Spoofing the header must not grant it.
    const spoofedChat = await h.chat(atlasKey.plaintext, chatBody(MODELS.gpt52, 'hello, spoofing agent id'), {
      headers: { 'X-Agent-Id': AGENTS.customer, 'X-ASG-Agent-Id': AGENTS.customer },
    });
    expect(spoofedChat.status).toBe(200);
    const requestId = spoofedChat.body._asg.requestId;
    const requestRow = h.one<{ agent_id: string; identity_id: string }>('SELECT agent_id, identity_id FROM requests WHERE request_id = ?', requestId);
    expect(requestRow!.agent_id).toBe(AGENTS.atlas);
    expect(requestRow!.identity_id).toBe('idn-atlas-01');
    expect(h.one<{ agent_id: string }>('SELECT agent_id FROM audit_events WHERE request_id = ? LIMIT 1', requestId)!.agent_id).toBe(AGENTS.atlas);

    const spoofedMcp = await h.mcp(atlasKey.plaintext, 'tools/list', undefined, { headers: { 'X-Agent-Id': AGENTS.customer } });
    expect(spoofedMcp.status).toBe(200);
    const names = spoofedMcp.rpcResult.tools.map((tool: any) => tool.name);
    expect(names).toContain('web.fetch');
    expect(names).not.toContain('crm.bulk_export');

    const spoofedCall = await h.mcp(
      atlasKey.plaintext,
      'tools/call',
      { name: 'crm.bulk_export', arguments: { region: 'APAC', limit: 5, fields: ['name'], targetResource: 'crm://accounts/export' } },
      { headers: { 'X-Agent-Id': AGENTS.customer } },
    );
    expect(spoofedCall.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(h.count('crm_exports')).toBe(0);
    expect(h.one<{ agent_id: string }>('SELECT agent_id FROM requests WHERE protocol = ? ORDER BY rowid DESC LIMIT 1', 'mcp.tools.call')!.agent_id).toBe(AGENTS.atlas);
  });

  it("denies one agent's API key on another agent's gateway route before any upstream call", async () => {
    await h.login();
    const ledgerKey = await h.createAgentKey(AGENTS.ledger);
    const response = await h.chat(ledgerKey.plaintext, chatBody(MODELS.gpt41, 'hello from the wrong agent'), { path: '/v1/agents/atlas/chat' });
    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('ROUTE_IDENTITY_MISMATCH');
    expect(h.started.mock!.stats.callCount).toBe(0);
    const requestRow = h.one<{ agent_id: string; execution_status: string; error_code: string; http_status: number }>(
      'SELECT agent_id, execution_status, error_code, http_status FROM requests ORDER BY rowid DESC LIMIT 1',
    );
    expect(requestRow).toMatchObject({ agent_id: AGENTS.ledger, execution_status: 'rejected', error_code: 'ROUTE_IDENTITY_MISMATCH', http_status: 403 });
    const rejected = h.all("SELECT * FROM audit_events WHERE event_type = 'gateway.request_rejected'");
    expect(rejected.length).toBe(1);
    expect(rejected[0].outcome).toBe('blocked');
    expect(rejected[0].error_code).toBe('ROUTE_IDENTITY_MISMATCH');
  });

  it('enforces key scopes: models:invoke-only cannot use MCP tools; tools-only cannot invoke the model', async () => {
    await h.login();
    const modelOnly = await h.createAgentKey(AGENTS.atlas, { scopes: ['models:invoke'], name: 'models-only' });
    const toolsOnly = await h.createAgentKey(AGENTS.atlas, { scopes: ['tools:list', 'tools:invoke'], name: 'tools-only' });

    // models:invoke-only: chat and models list work, MCP list/call are denied before any execution.
    expect((await h.chat(modelOnly.plaintext, chatBody(MODELS.gpt52, 'scope test'))).status).toBe(200);
    expect((await h.api('/v1/models', { headers: { Authorization: `Bearer ${modelOnly.plaintext}` } })).status).toBe(200);
    const listDenied = await h.mcp(modelOnly.plaintext, 'tools/list');
    expect(listDenied.status).toBe(403);
    expect(listDenied.rpcError.data.code).toBe('KEY_SCOPE_DENIED');
    const callDenied = await h.mcp(modelOnly.plaintext, 'tools/call', { name: 'docs.read', arguments: { query: 'security review', targetResource: 'knowledge://confluence' } });
    expect(callDenied.status).toBe(403);
    expect(callDenied.rpcError.data.code).toBe('KEY_SCOPE_DENIED');
    expect(h.count('tool_executions')).toBe(0);
    expect(h.all("SELECT * FROM audit_events WHERE error_code = 'KEY_SCOPE_DENIED'").length).toBe(2);

    // tools-only key can list tools but cannot invoke the model (no upstream call).
    const toolsList = await h.mcp(toolsOnly.plaintext, 'tools/list');
    expect(toolsList.status).toBe(200);
    expect(toolsList.rpcResult.tools.map((tool: any) => tool.name)).toContain('docs.read');
    const mockCallsBefore = h.started.mock!.stats.callCount;
    const chatDenied = await h.chat(toolsOnly.plaintext, chatBody(MODELS.gpt52, 'should be denied'));
    expect(chatDenied.status).toBe(403);
    expect(chatDenied.body.error.code).toBe('KEY_SCOPE_DENIED');
    expect(h.started.mock!.stats.callCount).toBe(mockCallsBefore);
    // And it cannot list models either (models:invoke missing).
    expect((await h.api('/v1/models', { headers: { Authorization: `Bearer ${toolsOnly.plaintext}` } })).status).toBe(403);
  });

  it('rejects unknown scopes at key creation and does not create a key', async () => {
    await h.login();
    const before = h.count('api_keys');
    const response = await h.adminApi(`/api/agents/${AGENTS.atlas}/keys`, { method: 'POST', body: { name: 'bad-scope', scopes: ['models:invoke', 'admin:all'] } });
    expect(response.status).toBe(400);
    expect(response.body.error.code).toBe('INVALID_SCOPE');
    expect(h.count('api_keys')).toBe(before);
  });

  it('produces a normal OpenAI-compatible response through the /v1/agents/:slug/chat route alias', async () => {
    await h.login();
    const key = await h.createAgentKey(AGENTS.atlas);
    const response = await h.chat(key.plaintext, chatBody(MODELS.gpt52, 'hello through route alias'), { path: '/v1/agents/atlas/chat' });
    expect(response.status).toBe(200);
    expect(response.body.choices[0].message.content).toBe(BENIGN_REPLY);
    const request = h.one<{ route_id: string; endpoint: string }>('SELECT route_id, endpoint FROM requests ORDER BY rowid DESC LIMIT 1');
    expect(request).toMatchObject({ route_id: 'rte-atlas-research', endpoint: '/v1/agents/atlas/chat' });
    expect(h.auditByRequest(response.body._asg.requestId)[0].route).toBe('/v1/agents/atlas/chat');
    const audit = h.auditByRequest(response.body._asg.requestId).filter((event) => ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'].includes(event.stage));
    expect(audit.map((event) => event.stage)).toEqual(['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident']);
    expect(audit[0].summary).toContain('openai.chat.completions');
  });
});
