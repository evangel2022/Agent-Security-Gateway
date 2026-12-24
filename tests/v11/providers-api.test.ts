// @vitest-environment node
/**
 * V1.1 provider administration API (provider-v11): connection metadata,
 * validation, write-only/encrypted credentials, health checks, call log and
 * permission/CSRF enforcement. Loopback fixtures only; no real provider.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import { AGENTS, MODELS, chatBody, createHarness, getFreePort, type Harness } from '../helpers/v1-harness';
import { decryptSecret } from '../../server/security/secrets';
import { hashPassword } from '../../server/security/crypto';
import { startOpenAIFixture, type OpenAIFixture } from './providers-fixture';

const ALPHA_KEY = 'alpha-secret-key-0001';
const BETA_KEY = 'beta-secret-key-0002';
const ROLE_PASSWORD = 'Provider-Role-Test-Password-2026!';

let h: Harness;
let alpha: OpenAIFixture;
let beta: OpenAIFixture;
const extraFixtures: OpenAIFixture[] = [];

async function putConnection(providerId: string, body: Record<string, unknown>): Promise<any> {
  return h.adminApi(`/api/providers/${providerId}/connection`, { method: 'PUT', body });
}

async function connect(providerId: string, body: Record<string, unknown>): Promise<any> {
  const response = await putConnection(providerId, body);
  expect(response.status, response.text.slice(0, 400)).toBe(200);
  return response.body;
}

async function createRoleAdmin(username: string, role: string): Promise<void> {
  const now = new Date().toISOString();
  const identityId = `idn-${username}`;
  h.db.run(
    `INSERT INTO identities (id, display_name, principal, type, agent_id, owner, role, auth_method, credential_hint, scopes_json, risk_level, last_authenticated, status, attestation, policy_ids_json, expires_at, mfa, tenant_id, created_at, updated_at)
     VALUES (?, ?, ?, 'human', NULL, 'Provider Tests', ?, 'password', '-', '[]', 'low', NULL, 'active', 'verified', '[]', NULL, 0, 'tenant-demo', ?, ?)`,
    identityId,
    username,
    `${username}@example.test`,
    role,
    now,
    now,
  );
  h.db.run(
    `INSERT INTO admin_users (id, username, display_name, password_hash, role, identity_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'active', ?)`,
    `adm-${username}`,
    username,
    username,
    hashPassword(ROLE_PASSWORD),
    role,
    identityId,
    now,
  );
}

beforeEach(async () => {
  h = await createHarness();
  await h.login();
  alpha = await startOpenAIFixture({ id: 'alpha', apiKey: ALPHA_KEY, basePath: '/v1' });
  beta = await startOpenAIFixture({ id: 'beta', apiKey: BETA_KEY, basePath: '/proxy/v1' });
});

afterEach(async () => {
  for (const fixture of extraFixtures.splice(0)) {
    try {
      await fixture.close();
    } catch {
      // fixture may already be closed by the test
    }
  }
  await alpha.close();
  await beta.close();
  await h.close();
});

describe('GET /api/providers — providers, models and connection metadata', () => {
  it('lists all providers with models mapping and unconfigured connection metadata (no fallback secrets)', async () => {
    const response = await h.adminApi('/api/providers');
    expect(response.status).toBe(200);
    expect(response.body.providers).toHaveLength(5);
    expect(response.body.models).toHaveLength(12);
    expect(response.body.generatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);

    const openai = response.body.providers.find((provider: any) => provider.providerId === 'prv-openai');
    expect(openai).toMatchObject({ providerId: 'prv-openai', name: 'OpenAI', approved: true });
    expect(openai.connection).toEqual({
      providerId: 'prv-openai',
      configured: false,
      baseUrl: null,
      apiKeyHint: null,
      keyConfigured: false,
      timeoutMs: null,
      connectTimeoutMs: null,
      enabled: false,
      healthStatus: 'unknown',
      lastHealthAt: null,
      lastError: null,
      lastLatencyMs: null,
      updatedAt: null,
      updatedBy: null,
      createdAt: null,
      routingMode: 'config_fallback',
    });
    const gpt52 = openai.models.find((model: any) => model.id === MODELS.gpt52);
    expect(gpt52).toMatchObject({ id: MODELS.gpt52, providerId: 'prv-openai', upstreamModel: 'GPT-5.2', status: 'approved', routingMode: 'config_fallback' });
    expect(response.body.models.find((model: any) => model.id === MODELS.sonnet45)).toMatchObject({ providerId: 'prv-anthropic', upstreamModel: 'Claude Sonnet 4.5' });
    // The V1.0 config upstream key is never exposed by the provider API.
    expect(response.text).not.toContain(h.config.upstreamApiKey);
    expect(response.text).not.toContain('apiKeyEnc');
    expect(response.text).not.toContain('api_key_enc');
  });

  it('stores the API key encrypted (v1 AES-GCM), keeps it on omitted/empty apiKey, rotates it, and never returns it', async () => {
    const secret = 'sk-alpha-provider-key-0001';
    const created = await connect('prv-openai', { baseUrl: `${alpha.baseUrl}/`, apiKey: secret, timeoutMs: 3500, connectTimeoutMs: 1200 });
    expect(created.connection).toMatchObject({
      providerId: 'prv-openai',
      configured: true,
      baseUrl: alpha.baseUrl, // trailing slash normalized
      keyConfigured: true,
      apiKeyHint: '••••0001',
      timeoutMs: 3500,
      connectTimeoutMs: 1200,
      enabled: true,
      healthStatus: 'unknown',
      routingMode: 'connection',
    });
    expect(created.provider.connection).toEqual(created.connection);
    expect(created.provider.models.every((model: any) => model.routingMode === 'connection')).toBe(true);
    expect(JSON.stringify(created)).not.toContain(secret);
    expect(JSON.stringify(created)).not.toContain('apiKeyEnc');

    let row = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(row.api_key_enc).toMatch(/^v1:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/);
    expect(row.api_key_enc).not.toContain(secret);
    expect(decryptSecret(row.api_key_enc, h.config.credentialKey)).toBe(secret);
    expect(row.api_key_hint).toBe('••••0001');
    expect(row.created_by).toBe('Avery Morgan');
    expect(row.updated_by).toBe('Avery Morgan');
    expect(row.enabled).toBe(1);

    // PUT without apiKey keeps the stored credential and only changes the requested fields.
    const kept = await connect('prv-openai', { baseUrl: alpha.baseUrl, timeoutMs: 4200 });
    expect(kept.connection.keyConfigured).toBe(true);
    expect(kept.connection.apiKeyHint).toBe('••••0001');
    expect(kept.connection.timeoutMs).toBe(4200);
    row = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(decryptSecret(row.api_key_enc, h.config.credentialKey)).toBe(secret);

    // An empty string is treated as "keep existing" too (typical write-only form behaviour).
    const keptEmpty = await connect('prv-openai', { baseUrl: alpha.baseUrl, apiKey: '', connectTimeoutMs: 900 });
    expect(keptEmpty.connection.keyConfigured).toBe(true);
    expect(keptEmpty.connection.connectTimeoutMs).toBe(900);
    expect(decryptSecret(h.one<any>('SELECT api_key_enc FROM provider_connections WHERE provider_id = ?', 'prv-openai').api_key_enc, h.config.credentialKey)).toBe(secret);

    // Rotating the key changes ciphertext + hint.
    const rotatedSecret = 'sk-alpha-provider-key-rotated-9999';
    const rotated = await connect('prv-openai', { baseUrl: alpha.baseUrl, apiKey: rotatedSecret });
    expect(rotated.connection.apiKeyHint).toBe('••••9999');
    row = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(row.api_key_enc).not.toContain(secret);
    expect(decryptSecret(row.api_key_enc, h.config.credentialKey)).toBe(rotatedSecret);
    expect(JSON.stringify(rotated)).not.toContain(rotatedSecret);

    // clearApiKey removes the credential while keeping the connection enabled.
    const cleared = await connect('prv-openai', { baseUrl: alpha.baseUrl, clearApiKey: true });
    expect(cleared.connection).toMatchObject({ configured: true, keyConfigured: false, apiKeyHint: null, enabled: true });
    row = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(row.api_key_enc).toBeNull();
    expect(row.api_key_hint).toBeNull();

    // GET never returns the key or ciphertext, and audit events are metadata-only.
    const list = await h.adminApi('/api/providers');
    expect(list.status).toBe(200);
    for (const value of [secret, rotatedSecret, row.api_key_enc].filter(Boolean)) expect(list.text).not.toContain(value);
    const audit = await h.adminApi('/api/audit?limit=5000');
    expect(audit.status).toBe(200);
    for (const value of [secret, rotatedSecret]) expect(audit.text).not.toContain(value);
    const connectionAudits = h.all<any>("SELECT * FROM audit_events WHERE event_type LIKE 'provider.connection_%' ORDER BY id ASC");
    expect(connectionAudits.length).toBeGreaterThanOrEqual(5);
    expect(connectionAudits[0].event_type).toBe('provider.connection_created');
    expect(connectionAudits[0].stage).toBe('admin');
    expect(connectionAudits[0].actor).toBe('Avery Morgan');
    expect(connectionAudits.some((event) => event.event_type === 'provider.connection_updated')).toBe(true);
    for (const event of connectionAudits) {
      expect(event.metadata_json).not.toContain(secret);
      expect(event.metadata_json).not.toContain(rotatedSecret);
      expect(event.summary).not.toContain(secret);
      const metadata = JSON.parse(event.metadata_json);
      expect(metadata.providerId).toBe('prv-openai');
      expect(metadata).not.toHaveProperty('apiKey');
      expect(metadata).not.toHaveProperty('apiKeyEnc');
    }
    const createdAudit = JSON.parse(connectionAudits[0].metadata_json);
    expect(createdAudit).toMatchObject({ apiKeyHint: '••••0001', keyConfigured: true, keyUpdated: true, timeoutMs: 3500, connectTimeoutMs: 1200 });
  });
});

describe('PUT /api/providers/:providerId/connection — validation', () => {
  it('rejects insecure, credentialed, metadata, private-network and malformed base URLs without storing anything', async () => {
    const cases: Array<[string, string, string]> = [
      ['http non-loopback', 'http://example.com/v1', 'INSECURE_BASE_URL'],
      ['http public IP', 'http://203.0.113.10/v1', 'INSECURE_BASE_URL'],
      ['http localhost lookalike', 'http://localhost.evil.example/v1', 'INSECURE_BASE_URL'],
      ['http 127 lookalike', 'http://127.0.0.1.evil.example/v1', 'INSECURE_BASE_URL'],
      ['https metadata IP', 'https://169.254.169.254/latest/meta-data/', 'METADATA_TARGET_BLOCKED'],
      ['https metadata host', 'https://metadata.google.internal/computeMetadata/v1', 'METADATA_TARGET_BLOCKED'],
      ['https ipv4-mapped metadata', 'https://[::ffff:169.254.169.254]/v1', 'METADATA_TARGET_BLOCKED'],
      ['https private 10/8', 'https://10.0.0.5/v1', 'PRIVATE_TARGET_BLOCKED'],
      ['https private 192.168/16', 'https://192.168.1.20/v1', 'PRIVATE_TARGET_BLOCKED'],
      ['https private 172.16/12', 'https://172.20.1.5/v1', 'PRIVATE_TARGET_BLOCKED'],
      ['https ipv6 ULA', 'https://[fd00::1]/v1', 'PRIVATE_TARGET_BLOCKED'],
      ['https unspecified', 'https://0.0.0.0/v1', 'PRIVATE_TARGET_BLOCKED'],
      ['credentials in URL', 'https://user:pass@example.com/v1', 'CREDENTIALS_IN_URL'],
      ['empty userinfo', 'http://@localhost:9999/v1', 'CREDENTIALS_IN_URL'],
      ['query string', 'https://example.com/v1?api_key=abc', 'INVALID_BASE_URL'],
      ['fragment', 'https://example.com/v1#frag', 'INVALID_BASE_URL'],
      ['unsupported protocol', 'ftp://example.com/v1', 'INVALID_BASE_URL'],
      ['garbage', 'not a url', 'INVALID_BASE_URL'],
      ['empty', '   ', 'INVALID_BASE_URL'],
    ];
    for (const [label, baseUrl, expectedCode] of cases) {
      const response = await putConnection('prv-google', { baseUrl });
      expect(response.status, `${label}: ${response.text.slice(0, 200)}`).toBe(400);
      expect(response.body.error.code, label).toBe(expectedCode);
    }
    expect(h.count('provider_connections')).toBe(0);
    expect(h.count('audit_events', "event_type LIKE 'provider.connection_%'")).toBe(0);

    // Loopback http and https URLs are accepted and normalized (trailing slashes removed).
    for (const [baseUrl, expected] of [
      [`http://localhost:${alpha.port}/v1/`, `http://localhost:${alpha.port}/v1`],
      [`http://127.0.0.1:${alpha.port}/v1///`, `http://127.0.0.1:${alpha.port}/v1`],
      [`http://[::1]:${alpha.port}/v1/`, `http://[::1]:${alpha.port}/v1`],
      ['https://localhost:8443/v1/', 'https://localhost:8443/v1'],
      ['https://example.com/v1/', 'https://example.com/v1'],
      [`${alpha.baseUrl}/`, alpha.baseUrl],
    ]) {
      const response = await putConnection('prv-google', { baseUrl });
      expect(response.status, `${baseUrl}: ${response.text.slice(0, 200)}`).toBe(200);
      expect(response.body.connection.baseUrl).toBe(expected);
    }
  });

  it('rejects invalid timeouts, enabled values, apiKey shapes, bodies and unknown providers', async () => {
    const valid = { baseUrl: alpha.baseUrl };
    const cases: Array<[string, Record<string, unknown>, number, string]> = [
      ['timeout too small', { ...valid, timeoutMs: 50 }, 400, 'INVALID_TIMEOUT'],
      ['timeout too large', { ...valid, timeoutMs: 999_999 }, 400, 'INVALID_TIMEOUT'],
      ['timeout fractional', { ...valid, timeoutMs: 100.5 }, 400, 'INVALID_TIMEOUT'],
      ['timeout string', { ...valid, timeoutMs: '200' }, 400, 'INVALID_TIMEOUT'],
      ['connect timeout too large', { ...valid, connectTimeoutMs: 999_999 }, 400, 'INVALID_TIMEOUT'],
      ['enabled not boolean', { ...valid, enabled: 'yes' }, 400, 'INVALID_PROVIDER_CONNECTION'],
      ['clearApiKey not boolean', { ...valid, clearApiKey: 'yes' }, 400, 'INVALID_PROVIDER_CONNECTION'],
      ['apiKey non-string', { ...valid, apiKey: 12345 }, 400, 'INVALID_API_KEY'],
      ['apiKey newline', { ...valid, apiKey: 'sk-bad\nkey' }, 400, 'INVALID_API_KEY'],
      ['missing baseUrl', { timeoutMs: 1000 }, 400, 'INVALID_BASE_URL'],
      ['unknown provider', valid, 404, 'PROVIDER_NOT_FOUND'],
    ];
    for (const [label, body, status, code] of cases) {
      const providerId = label === 'unknown provider' ? 'prv-does-not-exist' : 'prv-anthropic';
      const response = await putConnection(providerId, body);
      expect(response.status, label).toBe(status);
      expect(response.body.error.code, label).toBe(code);
    }
    const arrayBody = await h.adminApi('/api/providers/prv-anthropic/connection', { method: 'PUT', body: [1, 2, 3] });
    expect(arrayBody.status).toBe(400);
    expect(arrayBody.body.error.code).toBe('INVALID_PROVIDER_CONNECTION');
    expect(h.count('provider_connections')).toBe(0);
  });
});

describe('POST /api/providers/:providerId/test — real GET /models health check', () => {
  it('performs GET {baseUrl}/models with the stored bearer key and updates health metadata + audit', async () => {
    await connect('prv-openai', { baseUrl: alpha.baseUrl, apiKey: ALPHA_KEY, timeoutMs: 1500, connectTimeoutMs: 1000 });
    const tested = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
    expect(tested.status).toBe(200);
    expect(tested.body).toMatchObject({ providerId: 'prv-openai', healthy: true, httpStatus: 200, errorCode: null, error: null });
    expect(tested.body.latencyMs).toBeGreaterThanOrEqual(0);
    expect(tested.body.checkedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(tested.body.provider.connection).toMatchObject({ healthStatus: 'healthy', lastError: null });
    expect(tested.text).not.toContain(ALPHA_KEY);
    expect(alpha.stats.modelsCalls).toBe(1);
    expect(alpha.stats.modelsAuth[0]).toBe(`Bearer ${ALPHA_KEY}`);
    expect(alpha.stats.chatCalls).toBe(0);

    const row = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(row.health_status).toBe('healthy');
    expect(row.last_health_at).toBe(tested.body.checkedAt);
    expect(row.last_error).toBeNull();
    expect(row.last_latency_ms).toBe(tested.body.latencyMs);

    const list = await h.adminApi('/api/providers');
    expect(list.body.providers.find((provider: any) => provider.providerId === 'prv-openai').connection).toMatchObject({
      healthStatus: 'healthy',
      lastHealthAt: tested.body.checkedAt,
      lastLatencyMs: tested.body.latencyMs,
      lastError: null,
    });

    const event = h.one<any>("SELECT * FROM audit_events WHERE event_type = 'provider.connection_tested' ORDER BY id DESC LIMIT 1");
    expect(event).toMatchObject({ stage: 'admin', outcome: 'success', actor: 'Avery Morgan', error_code: null });
    expect(event.summary).toContain('HTTP 200');
    expect(event.metadata_json).not.toContain(ALPHA_KEY);
    expect(JSON.parse(event.metadata_json)).toMatchObject({ providerId: 'prv-openai', healthy: true, httpStatus: 200, credentialUsed: true });

    // Health can be tested while the connection is disabled (routing stays disabled).
    await connect('prv-openai', { baseUrl: alpha.baseUrl, enabled: false });
    const disabledTest = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
    expect(disabledTest.status).toBe(200);
    expect(disabledTest.body.healthy).toBe(true);
    const disabledRow = h.one<any>('SELECT enabled, health_status FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(disabledRow).toEqual({ enabled: 0, health_status: 'healthy' });
    expect(alpha.stats.modelsAuth.at(-1)).toBe(`Bearer ${ALPHA_KEY}`); // key kept when only enabled changed
  });

  it('records auth failure (401), rate limit (429), invalid JSON and timeout as unhealthy with safe error codes', async () => {
    const save = h.session;
    // wrong key against a key-requiring fixture -> 401
    await connect('prv-openai', { baseUrl: alpha.baseUrl, apiKey: 'wrong-health-key', timeoutMs: 1500 });
    let tested = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
    expect(tested.status).toBe(200);
    expect(tested.body).toMatchObject({ healthy: false, httpStatus: 401, errorCode: 'PROVIDER_AUTH_FAILED' });
    let row = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(row.health_status).toBe('error');
    expect(row.last_error).toBe('PROVIDER_AUTH_FAILED (HTTP 401)');
    expect(row.last_error).not.toContain('wrong-health-key');
    expect(h.one<any>("SELECT outcome FROM audit_events WHERE event_type = 'provider.connection_tested' ORDER BY id DESC LIMIT 1").outcome).toBe('failed');

    // 429 -> degraded health
    const limited = await startOpenAIFixture({ id: 'limited', healthMode: '429' });
    try {
      await connect('prv-openai', { baseUrl: limited.baseUrl });
      tested = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
      expect(tested.body).toMatchObject({ healthy: false, httpStatus: 429, errorCode: 'PROVIDER_RATE_LIMITED' });
      row = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
      expect(row.health_status).toBe('degraded');
      expect(row.last_error).toBe('PROVIDER_RATE_LIMITED (HTTP 429)');
    } finally {
      await limited.close();
    }

    // 200 with non-JSON (e.g. SPA/HTML fallback page) is NOT healthy.
    const notJson = await startOpenAIFixture({ id: 'notjson', healthMode: 'invalid-json' });
    try {
      await connect('prv-openai', { baseUrl: notJson.baseUrl });
      tested = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
      expect(tested.body).toMatchObject({ healthy: false, httpStatus: 200, errorCode: 'PROVIDER_INVALID_RESPONSE' });
      expect(h.one<any>('SELECT health_status FROM provider_connections WHERE provider_id = ?', 'prv-openai').health_status).toBe('error');
    } finally {
      await notJson.close();
    }

    // 302 redirect is never followed and is reported as unhealthy.
    const redirecting = await startOpenAIFixture({ id: 'redirecting', healthMode: 'redirect' });
    try {
      await connect('prv-openai', { baseUrl: redirecting.baseUrl });
      tested = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
      expect(tested.body).toMatchObject({ healthy: false, httpStatus: 302, errorCode: 'PROVIDER_REDIRECT_BLOCKED' });
    } finally {
      await redirecting.close();
    }

    // Slow health endpoint beyond the connection timeout -> PROVIDER_TIMEOUT.
    const slow = await startOpenAIFixture({ id: 'slow', healthDelayMs: 600 });
    try {
      await connect('prv-openai', { baseUrl: slow.baseUrl, timeoutMs: 150, connectTimeoutMs: 120 });
      const startedAt = Date.now();
      tested = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
      expect(Date.now() - startedAt).toBeLessThan(600);
      expect(tested.body).toMatchObject({ healthy: false, httpStatus: null, errorCode: 'PROVIDER_TIMEOUT' });
      row = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
      expect(row.health_status).toBe('error');
      expect(row.last_error).toBe('PROVIDER_TIMEOUT');
    } finally {
      await slow.close();
    }

    // Closed loopback port -> PROVIDER_UNREACHABLE.
    const closedPort = await getFreePort();
    await connect('prv-openai', { baseUrl: `http://127.0.0.1:${closedPort}/v1`, timeoutMs: 1200, connectTimeoutMs: 600 });
    tested = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
    expect(tested.body).toMatchObject({ healthy: false, httpStatus: null, errorCode: 'PROVIDER_UNREACHABLE' });
    row = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(row.health_status).toBe('error');
    expect(row.last_error).toBe('PROVIDER_UNREACHABLE');

    // No credential value ever appears in audit or API output.
    expect((await h.adminApi('/api/providers')).text).not.toContain('wrong-health-key');
    expect((await h.adminApi('/api/audit?limit=5000')).text).not.toContain('wrong-health-key');
    expect(h.session).toBe(save);
  });

  it('rejects testing a provider without a connection (409) or an unknown provider (404)', async () => {
    const missing = await h.adminApi('/api/providers/prv-google/test', { method: 'POST' });
    expect(missing.status).toBe(409);
    expect(missing.body.error.code).toBe('PROVIDER_CONNECTION_NOT_CONFIGURED');
    const unknown = await h.adminApi('/api/providers/prv-nope/test', { method: 'POST' });
    expect(unknown.status).toBe(404);
    expect(unknown.body.error.code).toBe('PROVIDER_NOT_FOUND');
    expect(h.count('provider_connections')).toBe(0);
  });
});

describe('credential secrecy at rest and in responses, audit, logs and raw DB bytes', () => {
  it('never exposes the provider key in API responses, audit, console logs, or plaintext DB/WAL bytes', async () => {
    await h.close();
    h = await createHarness({ tempDb: true, tempLabel: 'providers-secret' });
    await h.login();
    const atlasKey = (await h.createAgentKey(AGENTS.atlas)).plaintext;
    const secret = 'sk-asg-provider-super-secret-7f3a9d0e1c2b';
    const secretFixture = await startOpenAIFixture({ id: 'secretfx', apiKey: secret, basePath: '/v1' });
    extraFixtures.push(secretFixture);
    await connect('prv-openai', { baseUrl: secretFixture.baseUrl, apiKey: secret, timeoutMs: 4000 });

    const captured: string[] = [];
    const spies = [
      vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => void captured.push(args.map(String).join(' '))),
      vi.spyOn(console, 'warn').mockImplementation((...args: unknown[]) => void captured.push(args.map(String).join(' '))),
      vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => void captured.push(args.map(String).join(' '))),
    ];
    let response: any;
    let list: any;
    let calls: any;
    let audit: any;
    let bootstrap: any;
    let database: any;
    try {
      response = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'secret hygiene probe prompt'));
      list = await h.adminApi('/api/providers');
      calls = await h.adminApi('/api/provider-calls');
      audit = await h.adminApi('/api/audit?limit=5000');
      bootstrap = await h.adminApi('/api/bootstrap');
      database = await h.adminApi('/api/health');
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
    expect(response.status).toBe(200);
    expect(secretFixture.stats.chatAuth.at(-1)).toBe(`Bearer ${secret}`);
    for (const [label, payload] of [['chat response', response.text], ['providers', list.text], ['provider-calls', calls.text], ['audit', audit.text], ['bootstrap', bootstrap.text], ['health', database.text]] as const) {
      expect(payload, label).not.toContain(secret);
    }
    expect(captured.join('\n')).not.toContain(secret);

    const stored = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(stored.api_key_enc).toMatch(/^v1:/);
    expect(stored.api_key_enc).not.toContain(secret);
    expect(stored.api_key_hint).toBe('••••1c2b');
    expect(decryptSecret(stored.api_key_enc, h.config.credentialKey)).toBe(secret);
    // Neither the key nor the ciphertext appears in any provider API response.
    for (const payload of [list.text, calls.text, audit.text, JSON.stringify(response.body)]) {
      expect(payload).not.toContain(stored.api_key_enc);
    }
    // Audit metadata is metadata-only.
    const auditRows = h.all<any>("SELECT * FROM audit_events WHERE event_type LIKE 'provider.%'");
    expect(auditRows.length).toBeGreaterThanOrEqual(1); // connection creation
    for (const event of auditRows) {
      expect(event.metadata_json).not.toContain(secret);
      expect(event.summary).not.toContain(secret);
    }
    // Raw DB bytes (after checkpointing WAL) contain only the ciphertext, never the plaintext key.
    h.db.raw.exec('PRAGMA wal_checkpoint(FULL)');
    for (const suffix of ['', '-wal', '-shm']) {
      const file = `${h.dbPath}${suffix}`;
      if (!existsSync(file)) continue;
      const bytes = readFileSync(file);
      expect(bytes.includes(Buffer.from(secret, 'utf8')), `plaintext key found in ${file}`).toBe(false);
    }
    // The encrypted blob is what is actually persisted at rest.
    expect(readFileSync(h.dbPath).includes(Buffer.from(stored.api_key_enc, 'utf8'))).toBe(true);
    // Gateway runtime tables never contain the key either.
    expect(h.gatewayDump()).not.toContain(secret);
    // The upstream prompt/response never lands in provider_calls.
    const logged = h.all<any>('SELECT * FROM provider_calls');
    expect(logged).toHaveLength(1);
    expect(JSON.stringify(logged)).not.toContain('secret hygiene probe prompt');
    expect(JSON.stringify(logged)).not.toContain('fixture completion');
    expect(JSON.stringify(logged)).not.toContain(secret);
  });
});

describe('GET /api/provider-calls — call log', () => {
  it('lists recent calls newest-first with filters/limit and no prompt, response, headers or key material', async () => {
    await connect('prv-openai', { baseUrl: alpha.baseUrl, apiKey: ALPHA_KEY, timeoutMs: 4000 });
    const key = (await h.createAgentKey(AGENTS.atlas)).plaintext;
    const promptNonce = 'CALL_LOG_PROMPT_NONCE_5a6b';
    const ok = await h.chat(key, chatBody(MODELS.gpt52, `benign call-log probe ${promptNonce}`));
    expect(ok.status).toBe(200);
    const limited = await h.chat(key, chatBody(MODELS.gpt52, '[[FIXTURE:429]] rate limited for log'));
    expect(limited.status).toBe(502);
    const malformed = await h.chat(key, chatBody(MODELS.gpt52, '[[FIXTURE:MALFORMED]] malformed for log'));
    expect(malformed.status).toBe(502);
    const sse = await h.chat(key, chatBody(MODELS.gpt52, 'streaming call log', { stream: true }));
    expect(sse.status).toBe(200);

    const all = await h.adminApi('/api/provider-calls');
    expect(all.status).toBe(200);
    expect(all.body.limit).toBe(100);
    expect(all.body.count).toBe(4);
    expect(all.body.calls).toHaveLength(4);
    expect(all.body.retention).toBe(5000);
    // Newest first.
    expect(all.body.calls.map((call: any) => call.requestId)).toEqual([
      sse.headers.get('x-asg-request-id'),
      malformed.body.error.requestId,
      limited.body.error.requestId,
      ok.body._asg.requestId,
    ]);
    const successCall = all.body.calls.find((call: any) => call.requestId === ok.body._asg.requestId);
    expect(successCall).toMatchObject({
      providerId: 'prv-openai',
      modelId: MODELS.gpt52,
      upstreamModel: 'GPT-5.2',
      status: 'succeeded',
      httpStatus: 200,
      errorCode: null,
      streaming: false,
    });
    expect(successCall.latencyMs).toBeGreaterThanOrEqual(0);
    expect(successCall.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(typeof successCall.traceId).toBe('string');
    expect(successCall.traceId).toBe(ok.headers.get('x-asg-trace-id'));
    expect(all.body.calls.find((call: any) => call.requestId === limited.body.error.requestId)).toMatchObject({ status: 'error', httpStatus: 429, errorCode: 'UPSTREAM_RATE_LIMITED' });
    expect(all.body.calls.find((call: any) => call.requestId === malformed.body.error.requestId)).toMatchObject({ status: 'error', httpStatus: null, errorCode: 'UPSTREAM_INVALID_RESPONSE' });
    expect(all.body.calls.find((call: any) => call.requestId === sse.headers.get('x-asg-request-id'))).toMatchObject({ status: 'succeeded', streaming: true });

    // No prompt, upstream response text, headers or credentials in the call log.
    for (const raw of [promptNonce, 'rate limited for log', 'malformed for log', 'fixture completion', ALPHA_KEY, 'authorization', 'messages']) {
      expect(all.text).not.toContain(raw);
    }

    // limit + filters.
    const one = await h.adminApi('/api/provider-calls?limit=1');
    expect(one.body.calls).toHaveLength(1);
    expect(one.body.calls[0].requestId).toBe(sse.headers.get('x-asg-request-id'));
    const errors = await h.adminApi('/api/provider-calls?status=error');
    expect(errors.body.calls.map((call: any) => call.errorCode).sort()).toEqual(['UPSTREAM_INVALID_RESPONSE', 'UPSTREAM_RATE_LIMITED']);
    const otherProvider = await h.adminApi('/api/provider-calls?providerId=prv-anthropic');
    expect(otherProvider.body.calls).toHaveLength(0);
    const clampedLow = await h.adminApi('/api/provider-calls?limit=0');
    expect(clampedLow.body.limit).toBe(1);
    expect(clampedLow.body.calls).toHaveLength(1);
    const clampedHigh = await h.adminApi('/api/provider-calls?limit=99999');
    expect(clampedHigh.body.limit).toBe(500);
    const badStatus = await h.adminApi('/api/provider-calls?status=bogus');
    expect(badStatus.status).toBe(400);
    expect(badStatus.body.error.code).toBe('INVALID_STATUS');
  });

  it('requires an authenticated session for both read endpoints', async () => {
    expect((await h.api('/api/providers')).status).toBe(401);
    expect((await h.api('/api/provider-calls')).status).toBe(401);
    expect((await h.api('/api/providers/prv-openai/connection', { method: 'PUT', body: { baseUrl: alpha.baseUrl } })).status).toBe(401);
    expect((await h.api('/api/providers/prv-openai/test', { method: 'POST' })).status).toBe(401);
    expect((await h.api('/api/providers/prv-openai/connection', { method: 'DELETE' })).status).toBe(401);
  });
});

describe('permissions and CSRF on provider mutations', () => {
  it('requires a valid CSRF token (and same-origin) for PUT/DELETE/POST even for super_admin', async () => {
    // The origin allowlist is only enforced when the app knows its bound port
    // (same pattern as the V1.0 origin-check test), so reserve an ephemeral port.
    await h.close();
    h = await createHarness({ port: await getFreePort() });
    await h.login();
    const body = { baseUrl: alpha.baseUrl, apiKey: ALPHA_KEY };
    const noCsrf = await h.adminApi('/api/providers/prv-openai/connection', { method: 'PUT', body, csrf: null });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');
    const wrongCsrf = await h.adminApi('/api/providers/prv-openai/connection', { method: 'PUT', body, csrf: 'wrong-token' });
    expect(wrongCsrf.status).toBe(403);
    expect(wrongCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');
    const evilOrigin = await h.adminApi('/api/providers/prv-openai/connection', { method: 'PUT', body, origin: 'https://evil.example' });
    expect(evilOrigin.status).toBe(403);
    expect(evilOrigin.body.error.code).toBe('ORIGIN_INVALID');
    expect((await h.adminApi('/api/providers/prv-openai/test', { method: 'POST', csrf: null })).status).toBe(403);
    expect((await h.adminApi('/api/providers/prv-openai/connection', { method: 'DELETE', csrf: null })).status).toBe(403);
    expect(h.count('provider_connections')).toBe(0);
    expect(h.count('audit_events', "event_type LIKE 'provider.connection_%'")).toBe(0);
  });

  it('allows read_only/auditor to read but not mutate or test; security_admin can read, write and test', async () => {
    const adminSession = h.session!;
    await createRoleAdmin('provider-reader', 'read_only');
    await createRoleAdmin('provider-auditor', 'auditor');
    await createRoleAdmin('provider-secadmin', 'security_admin');
    const body = { baseUrl: alpha.baseUrl, apiKey: ALPHA_KEY };

    try {
      await h.login('provider-reader', ROLE_PASSWORD);
      expect((await h.adminApi('/api/providers')).status).toBe(200);
      expect((await h.adminApi('/api/provider-calls')).status).toBe(200);
      const put = await h.adminApi('/api/providers/prv-openai/connection', { method: 'PUT', body });
      expect(put.status).toBe(403);
      expect(put.body.error.code).toBe('FORBIDDEN');
      const test = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
      expect(test.status).toBe(403);
      expect(test.body.error.code).toBe('FORBIDDEN');
      expect((await h.adminApi('/api/providers/prv-openai/connection', { method: 'DELETE' })).status).toBe(403);

      await h.login('provider-auditor', ROLE_PASSWORD);
      expect((await h.adminApi('/api/providers')).status).toBe(200);
      expect((await h.adminApi('/api/provider-calls')).status).toBe(200);
      expect((await h.adminApi('/api/providers/prv-openai/connection', { method: 'PUT', body })).status).toBe(403);
      expect((await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' })).status).toBe(403);

      await h.login('provider-secadmin', ROLE_PASSWORD);
      const created = await h.adminApi('/api/providers/prv-openai/connection', { method: 'PUT', body });
      expect(created.status).toBe(200);
      expect(created.body.connection).toMatchObject({ configured: true, keyConfigured: true });
      const tested = await h.adminApi('/api/providers/prv-openai/test', { method: 'POST' });
      expect(tested.status).toBe(200);
      expect(tested.body.healthy).toBe(true);
      expect((await h.adminApi('/api/providers/prv-openai/connection', { method: 'DELETE' })).status).toBe(200);
      // Audit actor is the authenticated security_admin, not the original super_admin.
      const events = h.all<any>("SELECT actor, metadata_json FROM audit_events WHERE event_type LIKE 'provider.connection_%' ORDER BY id ASC");
      expect(events.map((event) => event.actor)).toEqual(['provider-secadmin', 'provider-secadmin', 'provider-secadmin']);
    } finally {
      h.session = adminSession;
    }
  });
});
