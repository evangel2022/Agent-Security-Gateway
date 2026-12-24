// @vitest-environment node
/**
 * V1.1 multi-provider routing through the chat gateway (provider-v11).
 *
 * Two loopback OpenAI-compatible fixture servers are configured as provider
 * connections. No real provider and no external network is involved.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AGENTS, BENIGN_REPLY, MODELS, chatBody, createHarness, type Harness } from '../helpers/v1-harness';
import { fixtureContent, startOpenAIFixture, type OpenAIFixture } from './providers-fixture';

const ALPHA_KEY = 'alpha-secret-key-0001';
const BETA_KEY = 'beta-secret-key-0002';

let h: Harness;
let alpha: OpenAIFixture;
let beta: OpenAIFixture;
let atlasKey: string;
let customerKey: string;

async function connect(providerId: string, baseUrl: string, extra: Record<string, unknown> = {}, apiKey?: string): Promise<any> {
  const body: Record<string, unknown> = { baseUrl, ...extra };
  if (apiKey !== undefined) body.apiKey = apiKey;
  const response = await h.adminApi(`/api/providers/${providerId}/connection`, { method: 'PUT', body });
  expect(response.status, response.text.slice(0, 400)).toBe(200);
  return response.body;
}

function callsFor(requestId: string): any[] {
  return h.all('SELECT * FROM provider_calls WHERE request_id = ? ORDER BY id ASC', requestId);
}

function parseSse(text: string): { content: string; done: boolean; chunks: any[] } {
  let content = '';
  let done = false;
  const chunks: any[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.startsWith('data:')) continue;
    const payload = line.slice(5).trim();
    if (payload === '[DONE]') {
      done = true;
      continue;
    }
    try {
      const chunk = JSON.parse(payload);
      chunks.push(chunk);
      const delta = chunk.choices?.[0]?.delta;
      if (typeof delta?.content === 'string') content += delta.content;
    } catch {
      // ignore malformed lines
    }
  }
  return { content, done, chunks };
}

beforeEach(async () => {
  h = await createHarness();
  await h.login();
  alpha = await startOpenAIFixture({ id: 'alpha', apiKey: ALPHA_KEY, basePath: '/v1' });
  beta = await startOpenAIFixture({ id: 'beta', apiKey: BETA_KEY, basePath: '/proxy/v1' });
  atlasKey = (await h.createAgentKey(AGENTS.atlas)).plaintext;
  customerKey = (await h.createAgentKey(AGENTS.customer)).plaintext;
});

afterEach(async () => {
  await alpha.close();
  await beta.close();
  await h.close();
});

describe('multi-provider routing', () => {
  it('routes each model to the connection of its model.provider_id, honoring upstream_model and bearer key', async () => {
    await connect('prv-openai', alpha.baseUrl, { timeoutMs: 3000, connectTimeoutMs: 1000 }, ALPHA_KEY);
    await connect('prv-anthropic', beta.baseUrl, { timeoutMs: 3000, connectTimeoutMs: 1000 }, BETA_KEY);

    // GPT-5.2 belongs to prv-openai -> alpha fixture, upstream model "GPT-5.2".
    const first = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'benign alpha request'));
    expect(first.status).toBe(200);
    expect(first.body.choices[0].message.content).toBe(fixtureContent('[alpha]', 'GPT-5.2'));
    expect(first.body.model).toBe(MODELS.gpt52);
    expect(alpha.stats.chatCalls).toBe(1);
    expect(alpha.stats.lastModel).toBe('GPT-5.2');
    expect(alpha.stats.lastStream).toBe(false);
    expect(alpha.stats.chatAuth.at(-1)).toBe(`Bearer ${ALPHA_KEY}`);
    expect(beta.stats.chatCalls).toBe(0);
    expect(h.started.mock!.stats.callCount).toBe(0);

    // A second model on the same provider keeps using the same connection with its own upstream_model.
    const second = await h.chat(atlasKey, chatBody(MODELS.gpt5mini, 'benign mini request'));
    expect(second.status).toBe(200);
    expect(second.body.choices[0].message.content).toBe(fixtureContent('[alpha]', 'GPT-5 mini'));
    expect(alpha.stats.chatCalls).toBe(2);
    expect(alpha.stats.lastModel).toBe('GPT-5 mini');

    // A model on another provider goes only to that provider's connection.
    const third = await h.chat(customerKey, chatBody(MODELS.sonnet45, 'benign beta request'));
    expect(third.status).toBe(200);
    expect(third.body.choices[0].message.content).toBe(fixtureContent('[beta]', 'Claude Sonnet 4.5'));
    expect(beta.stats.chatCalls).toBe(1);
    expect(beta.stats.lastModel).toBe('Claude Sonnet 4.5');
    expect(beta.stats.chatAuth.at(-1)).toBe(`Bearer ${BETA_KEY}`);
    expect(alpha.stats.chatCalls).toBe(2);
    expect(h.started.mock!.stats.callCount).toBe(0);

    // One provider_calls row per upstream call with the routing metadata (never prompt/response content).
    const alphaCall = callsFor(first.headers.get('x-asg-request-id')!)[0];
    expect(alphaCall).toMatchObject({
      provider_id: 'prv-openai',
      model_id: MODELS.gpt52,
      upstream_model: 'GPT-5.2',
      status: 'succeeded',
      http_status: 200,
      error_code: null,
      streaming: 0,
    });
    expect(alphaCall.latency_ms).toBeGreaterThanOrEqual(0);
    expect(typeof alphaCall.timestamp).toBe('string');
    const betaCall = callsFor(third.headers.get('x-asg-request-id')!)[0];
    expect(betaCall).toMatchObject({ provider_id: 'prv-anthropic', model_id: MODELS.sonnet45, upstream_model: 'Claude Sonnet 4.5', status: 'succeeded' });
    expect(JSON.stringify(alphaCall)).not.toContain('benign alpha request');
    expect(JSON.stringify(betaCall)).not.toContain('benign beta request');
  });

  it('switches a provider to a different endpoint and key by updating its connection, without restart or failover', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);
    await connect('prv-anthropic', beta.baseUrl, {}, BETA_KEY);

    const before = await h.chat(customerKey, chatBody(MODELS.sonnet45, 'route to beta first'));
    expect(before.status).toBe(200);
    expect(before.body.choices[0].message.content).toBe(fixtureContent('[beta]', 'Claude Sonnet 4.5'));
    expect(beta.stats.chatCalls).toBe(1);
    expect(alpha.stats.chatCalls).toBe(0);

    // Point prv-anthropic at alpha's fixture and rotate its key. Keep-existing must not be used here:
    // the new key is required by the alpha fixture.
    const switched = await connect('prv-anthropic', alpha.baseUrl, {}, ALPHA_KEY);
    expect(switched.connection.baseUrl).toBe(alpha.baseUrl);
    expect(switched.connection.keyConfigured).toBe(true);

    const after = await h.chat(customerKey, chatBody(MODELS.sonnet45, 'route to alpha after switch'));
    expect(after.status).toBe(200);
    expect(after.body.choices[0].message.content).toBe(fixtureContent('[alpha]', 'Claude Sonnet 4.5'));
    expect(alpha.stats.chatCalls).toBe(1);
    expect(alpha.stats.lastModel).toBe('Claude Sonnet 4.5');
    expect(alpha.stats.chatAuth.at(-1)).toBe(`Bearer ${ALPHA_KEY}`);
    expect(beta.stats.chatCalls).toBe(1); // no extra call to the old endpoint, no retry/failover
    expect(h.started.mock!.stats.callCount).toBe(0);
  });

  it('keeps the V1.0 config fallback only for providers without a connection row, and logs those calls too', async () => {
    // prv-openai intentionally has NO connection row yet; prv-anthropic is configured.
    await connect('prv-anthropic', beta.baseUrl, {}, BETA_KEY);

    const fallback = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'fallback via config mock'));
    expect(fallback.status).toBe(200);
    expect(fallback.body.choices[0].message.content).toBe(BENIGN_REPLY);
    expect(h.started.mock!.stats.callCount).toBe(1);
    expect(h.started.mock!.stats.lastModel).toBe('GPT-5.2');
    expect(alpha.stats.chatCalls).toBe(0);
    expect(beta.stats.chatCalls).toBe(0);

    // The fallback upstream call is recorded in provider_calls keyed by the model's provider.
    const call = callsFor(fallback.headers.get('x-asg-request-id')!)[0];
    expect(call).toMatchObject({ provider_id: 'prv-openai', model_id: MODELS.gpt52, upstream_model: 'GPT-5.2', status: 'succeeded', http_status: 200, error_code: null });

    // A configured provider is not affected by the config fallback.
    const connected = await h.chat(customerKey, chatBody(MODELS.sonnet45, 'configured provider'));
    expect(connected.status).toBe(200);
    expect(connected.body.choices[0].message.content).toBe(fixtureContent('[beta]', 'Claude Sonnet 4.5'));
    expect(beta.stats.chatCalls).toBe(1);
    expect(h.started.mock!.stats.callCount).toBe(1);
  });

  it('rejects a disabled connection with 503 PROVIDER_DISABLED before any upstream call and never falls back', async () => {
    await connect('prv-anthropic', beta.baseUrl, { enabled: false }, BETA_KEY);

    const response = await h.chat(customerKey, chatBody(MODELS.sonnet45, 'disabled provider request'));
    expect(response.status).toBe(503);
    expect(response.body.error.code).toBe('PROVIDER_DISABLED');
    expect(response.body.error.providerId).toBe('prv-anthropic');
    expect(response.body.choices).toBeUndefined();
    expect(beta.stats.chatCalls).toBe(0);
    expect(h.started.mock!.stats.callCount).toBe(0);
    expect(h.count('provider_calls')).toBe(0);

    const requestId = response.body.error.requestId;
    const row = h.one<any>('SELECT execution_status, http_status, error_code, metadata_json FROM requests WHERE request_id = ?', requestId);
    expect(row).toMatchObject({ execution_status: 'failed', http_status: 503, error_code: 'PROVIDER_DISABLED' });
    expect(JSON.parse(row.metadata_json)).toMatchObject({ upstreamCalled: false, providerId: 'prv-anthropic', providerConnectionState: 'disabled' });
    const stages = h.auditByRequest(requestId).filter((event: any) => ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'].includes(event.stage));
    expect(stages.map((event: any) => event.stage)).toEqual(['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident']);
    expect(stages.find((event: any) => event.stage === 'enforcement')).toMatchObject({ outcome: 'failed', enforcement_result: 'provider_disabled', execution_result: 'not_executed', error_code: 'PROVIDER_DISABLED' });
    expect(h.count('incidents')).toBe(0);

    // Enabling the same connection makes routing work again without re-entering the key.
    await connect('prv-anthropic', beta.baseUrl, { enabled: true });
    const recovered = await h.chat(customerKey, chatBody(MODELS.sonnet45, 're-enabled provider request'));
    expect(recovered.status).toBe(200);
    expect(beta.stats.chatCalls).toBe(1);
    expect(beta.stats.chatAuth.at(-1)).toBe(`Bearer ${BETA_KEY}`);
  });

  it('DELETE disables a connection, clears the stored key and fails closed; ?purge=true explicitly removes the row (fallback)', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);
    const removed = await h.adminApi('/api/providers/prv-openai/connection', { method: 'DELETE' });
    expect(removed.status).toBe(200);
    expect(removed.body).toMatchObject({ ok: true, providerId: 'prv-openai', removed: true, purged: false });
    expect(removed.body.connection).toMatchObject({ configured: true, enabled: false, keyConfigured: false, apiKeyHint: null, routingMode: 'disabled' });
    expect(removed.text).not.toContain(ALPHA_KEY);
    const stored = h.one<any>('SELECT * FROM provider_connections WHERE provider_id = ?', 'prv-openai');
    expect(stored.api_key_enc).toBeNull();
    expect(stored.api_key_hint).toBeNull();
    expect(stored.enabled).toBe(0);

    const blocked = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'after disconnect'));
    expect(blocked.status).toBe(503);
    expect(blocked.body.error.code).toBe('PROVIDER_DISABLED');
    expect(alpha.stats.chatCalls).toBe(0);
    expect(h.started.mock!.stats.callCount).toBe(0);
    expect(h.count('provider_calls')).toBe(0);

    // Idempotent disconnect of an already-disabled connection; audit records both.
    const again = await h.adminApi('/api/providers/prv-openai/connection', { method: 'DELETE' });
    expect(again.status).toBe(200);
    expect(h.count('audit_events', "event_type = 'provider.connection_disabled'")).toBe(2);

    // Re-connecting needs a key again (the previous credential was cleared).
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);
    const works = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'after reconnect'));
    expect(works.status).toBe(200);
    expect(alpha.stats.chatCalls).toBe(1);

    // Explicit purge removes the row entirely -> V1.0 config fallback applies again.
    const purged = await h.adminApi('/api/providers/prv-openai/connection?purge=true', { method: 'DELETE' });
    expect(purged.status).toBe(200);
    expect(purged.body).toMatchObject({ ok: true, removed: true, purged: true });
    expect(purged.body.connection).toMatchObject({ configured: false, routingMode: 'config_fallback' });
    expect(h.count('provider_connections', 'provider_id = ?', 'prv-openai')).toBe(0);
    const fallback = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'after purge'));
    expect(fallback.status).toBe(200);
    expect(fallback.body.choices[0].message.content).toBe(BENIGN_REPLY);
    expect(h.started.mock!.stats.callCount).toBe(1);
    expect(h.count('audit_events', "event_type = 'provider.connection_removed'")).toBe(1);
    expect(h.count('audit_events', "event_type = 'provider.connection_removed' AND summary LIKE '%fallback%'")).toBe(1);
  });
});

describe('upstream error mapping over connections', () => {
  it('maps an invalid provider credential (upstream 401) to 502 without retry and records AUTH_FAILED in the call log', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, 'definitely-the-wrong-key');

    const failed = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'wrong credential request'));
    expect(failed.status).toBe(502);
    expect(failed.body.error.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(failed.body.error.upstreamStatus).toBe(401);
    expect(failed.body.error.upstreamErrorCode).toBe('UPSTREAM_AUTH_FAILED');
    expect(failed.body.error.message).toContain('credential');
    expect(failed.body.error.message).toContain('No retry');
    // Upstream error body text is never echoed to the client.
    expect(failed.text).not.toContain('invalid api key');
    expect(failed.text).not.toContain('definitely-the-wrong-key');
    expect(alpha.stats.chatCalls).toBe(1);
    expect(alpha.stats.chatAuth.at(-1)).toBe('Bearer definitely-the-wrong-key');
    expect(h.started.mock!.stats.callCount).toBe(0);

    const requestId = failed.body.error.requestId;
    const row = h.one<any>('SELECT execution_status, http_status, error_code, upstream_status, metadata_json FROM requests WHERE request_id = ?', requestId);
    expect(row).toMatchObject({ execution_status: 'failed', http_status: 502, error_code: 'UPSTREAM_UNAVAILABLE', upstream_status: 401 });
    expect(JSON.parse(row.metadata_json)).toMatchObject({ upstreamCalled: true, upstreamStatus: 401, upstreamErrorCode: 'UPSTREAM_AUTH_FAILED' });
    const call = callsFor(requestId)[0];
    expect(call).toMatchObject({ provider_id: 'prv-openai', status: 'error', http_status: 401, error_code: 'UPSTREAM_AUTH_FAILED' });
    expect(callsFor(requestId)).toHaveLength(1);
    const enforcement = h.auditByRequest(requestId).find((event: any) => event.stage === 'enforcement');
    expect(enforcement).toMatchObject({ outcome: 'failed', enforcement_result: 'upstream_unavailable', execution_result: 'upstream_failed', error_code: 'UPSTREAM_UNAVAILABLE' });

    // Rotating the key fixes routing; the previous attempt is not replayed.
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);
    const ok = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'after key rotation'));
    expect(ok.status).toBe(200);
    expect(ok.body.choices[0].message.content).toBe(fixtureContent('[alpha]', 'GPT-5.2'));
    expect(alpha.stats.chatCalls).toBe(2);
  });

  it('maps 429 and 500 to 502 with differentiated call-log codes and no automatic retry', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);

    const limited = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:429]] rate limited request'));
    expect(limited.status).toBe(502);
    expect(limited.body.error.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(limited.body.error.upstreamStatus).toBe(429);
    expect(limited.body.error.upstreamErrorCode).toBe('UPSTREAM_RATE_LIMITED');
    expect(limited.body.error.message).toContain('No retry');
    let call = callsFor(limited.body.error.requestId)[0];
    expect(call).toMatchObject({ status: 'error', http_status: 429, error_code: 'UPSTREAM_RATE_LIMITED' });

    const serverError = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:500]] server error request'));
    expect(serverError.status).toBe(502);
    expect(serverError.body.error.upstreamStatus).toBe(500);
    expect(serverError.body.error.upstreamErrorCode).toBe('UPSTREAM_SERVER_ERROR');
    call = callsFor(serverError.body.error.requestId)[0];
    expect(call).toMatchObject({ status: 'error', http_status: 500, error_code: 'UPSTREAM_SERVER_ERROR' });

    // Exactly one upstream POST per failed request, and no fallback to the config mock.
    expect(alpha.stats.chatCalls).toBe(2);
    expect(alpha.stats.requests).toHaveLength(2);
    expect(h.started.mock!.stats.callCount).toBe(0);
    expect(h.count('provider_calls')).toBe(2);
  });

  it('refuses upstream redirects (302) instead of following them', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);
    const response = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:302]] redirect me'));
    expect(response.status).toBe(502);
    expect(response.body.error.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(response.body.error.upstreamStatus).toBe(302);
    expect(response.body.error.upstreamErrorCode).toBe('UPSTREAM_REDIRECT_BLOCKED');
    expect(alpha.stats.chatCalls).toBe(1);
    const call = callsFor(response.body.error.requestId)[0];
    expect(call).toMatchObject({ status: 'error', http_status: 302, error_code: 'UPSTREAM_REDIRECT_BLOCKED' });
    // The redirect target (a cloud metadata address) was never contacted by the gateway.
    expect(h.count('provider_calls')).toBe(1);
  });

  it('treats malformed JSON, empty bodies, invalid choices, bad SSE and oversized responses as 502 errors, then recovers', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);
    const cases: Array<[string, Record<string, unknown>, string]> = [
      ['[[FIXTURE:MALFORMED]] malformed', {}, 'UPSTREAM_INVALID_RESPONSE'],
      ['[[FIXTURE:INVALID_CHOICES]] empty choices', {}, 'UPSTREAM_INVALID_RESPONSE'],
      ['[[FIXTURE:EMPTY_BODY]] empty body', {}, 'UPSTREAM_INVALID_RESPONSE'],
      ['[[FIXTURE:BAD_SSE]] malformed stream', { stream: true }, 'UPSTREAM_INVALID_RESPONSE'],
    ];
    let expectedCalls = 0;
    for (const [prompt, extra, detailCode] of cases) {
      const response = await h.chat(atlasKey, chatBody(MODELS.gpt52, prompt, extra));
      expectedCalls += 1;
      expect(response.status, prompt).toBe(502);
      expect(response.body.error.code, prompt).toBe('UPSTREAM_UNAVAILABLE');
      expect(response.body.error.upstreamErrorCode, prompt).toBe(detailCode);
      expect(response.body.choices, prompt).toBeUndefined();
      expect(response.text).not.toContain('choices');
      const call = callsFor(response.body.error.requestId)[0];
      expect(call, prompt).toMatchObject({ status: 'error', http_status: null, error_code: detailCode });
      expect(alpha.stats.chatCalls, prompt).toBe(expectedCalls);
    }

    // Oversized (>4 MB) response is aborted and rejected without leaking any content.
    const oversized = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:OVERSIZED]] huge response'));
    expectedCalls += 1;
    expect(oversized.status).toBe(502);
    expect(oversized.body.error.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(oversized.body.error.upstreamErrorCode).toBe('UPSTREAM_RESPONSE_TOO_LARGE');
    expect(oversized.text.length).toBeLessThan(2000);
    expect(alpha.stats.chatCalls).toBe(expectedCalls);
    const oversizedCall = callsFor(oversized.body.error.requestId)[0];
    expect(oversizedCall).toMatchObject({ status: 'error', http_status: null, error_code: 'UPSTREAM_RESPONSE_TOO_LARGE' });

    // The gateway remains usable after malformed upstream responses.
    const recovered = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'healthy after malformed upstream'));
    expect(recovered.status).toBe(200);
    expect(recovered.body.choices[0].message.content).toBe(fixtureContent('[alpha]', 'GPT-5.2'));
    expect(alpha.stats.chatCalls).toBe(expectedCalls + 1);
  }, 20_000);

  it('keeps the V1.0 "unavailable" 502 message for 5xx upstream failures', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);
    const response = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:500]] server error'));
    expect(response.status).toBe(502);
    expect(response.body.error.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(response.body.error.message).toBe('Upstream model provider is unavailable. No retry was attempted.');
    expect(h.count('incidents')).toBe(0);
  });
});

describe('timeouts and cancellation over connections', () => {
  it('uses the connection timeoutMs for the upstream deadline (504, single attempt, timeout call log)', async () => {
    await connect('prv-openai', alpha.baseUrl, { timeoutMs: 220, connectTimeoutMs: 200 }, ALPHA_KEY);
    const startedAt = Date.now();
    const response = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:DELAY:900]] slow provider'));
    const elapsed = Date.now() - startedAt;
    expect(response.status).toBe(504);
    expect(response.body.error.code).toBe('UPSTREAM_TIMEOUT');
    expect(response.body.error.providerId).toBe('prv-openai');
    expect(response.body.error.message).toContain('No retry');
    expect(elapsed).toBeGreaterThanOrEqual(150);
    expect(elapsed).toBeLessThan(900);
    expect(alpha.stats.chatCalls).toBe(1);
    expect(h.started.mock!.stats.callCount).toBe(0);

    const requestId = response.body.error.requestId;
    const row = h.one<any>('SELECT execution_status, http_status, error_code, upstream_status FROM requests WHERE request_id = ?', requestId);
    expect(row).toMatchObject({ execution_status: 'timeout', http_status: 504, error_code: 'UPSTREAM_TIMEOUT', upstream_status: null });
    const call = callsFor(requestId)[0];
    expect(call).toMatchObject({ provider_id: 'prv-openai', status: 'timeout', http_status: null, error_code: 'UPSTREAM_TIMEOUT' });
    expect(call.latency_ms).toBeGreaterThanOrEqual(150);
    expect(h.auditByRequest(requestId).find((event: any) => event.stage === 'enforcement')).toMatchObject({ outcome: 'failed', enforcement_result: 'upstream_timeout', execution_result: 'timeout', error_code: 'UPSTREAM_TIMEOUT' });
    await h.waitFor(() => (alpha.stats.aborted >= 1 ? true : undefined), 'fixture aborted after gateway timeout');
    expect(h.count('incidents')).toBe(0);
  });

  it('enforces connectTimeoutMs when the upstream does not send response headers in time', async () => {
    await connect('prv-openai', alpha.baseUrl, { timeoutMs: 3000, connectTimeoutMs: 150 }, ALPHA_KEY);
    const startedAt = Date.now();
    const response = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:DELAY:700]] slow headers'));
    const elapsed = Date.now() - startedAt;
    expect(response.status).toBe(504);
    expect(response.body.error.code).toBe('UPSTREAM_TIMEOUT');
    expect(elapsed).toBeGreaterThanOrEqual(100);
    expect(elapsed).toBeLessThan(700);
    expect(alpha.stats.chatCalls).toBe(1);
    const call = callsFor(response.body.error.requestId)[0];
    expect(call).toMatchObject({ status: 'timeout', error_code: 'UPSTREAM_TIMEOUT' });
    await h.waitFor(() => (alpha.stats.aborted >= 1 ? true : undefined), 'fixture aborted after connect timeout');
  });

  it('cancels the upstream call when the client disconnects and records a cancelled provider call', async () => {
    await connect('prv-openai', alpha.baseUrl, { timeoutMs: 5000 }, ALPHA_KEY);
    const controller = new AbortController();
    const pending = h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:DELAY:1200]] client will cancel'), { signal: controller.signal });
    await new Promise((resolve) => setTimeout(resolve, 200));
    controller.abort();
    await expect(pending).rejects.toThrow();

    const row = await h.waitFor(
      () => h.one<any>("SELECT request_id, execution_status, http_status, error_code FROM requests WHERE protocol = 'openai.chat.completions' AND execution_status IN ('cancelled','failed') LIMIT 1"),
      'cancelled request row',
      3000,
    );
    expect(row).toMatchObject({ execution_status: 'cancelled', http_status: 499, error_code: 'CLIENT_CANCELLED' });
    await h.waitFor(() => (alpha.stats.aborted >= 1 ? true : undefined), 'fixture aborted after client cancel');
    const call = callsFor(row.request_id)[0];
    expect(call).toMatchObject({ provider_id: 'prv-openai', model_id: MODELS.gpt52, upstream_model: 'GPT-5.2', status: 'cancelled', http_status: null, error_code: 'CLIENT_CANCELLED' });
    const enforcement = h.auditByRequest(row.request_id).find((event: any) => event.stage === 'enforcement');
    expect(enforcement).toMatchObject({ outcome: 'failed', enforcement_result: 'client_cancelled', execution_result: 'cancelled', error_code: 'CLIENT_CANCELLED' });
    expect(h.count('requests', "execution_status = 'succeeded'")).toBe(0);
    expect(alpha.stats.chatCalls).toBe(1);
    expect(h.started.mock!.stats.callCount).toBe(0);
  });
});

describe('streaming, redaction and relay boundary over connections', () => {
  it('streams a benign completion as SSE over a provider connection and records streaming in the call log', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);
    const response = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'stream via connection', { stream: true }));
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('text/event-stream');
    expect(response.headers.get('x-asg-enforcement')).toBe('allowed');
    const parsed = parseSse(response.text);
    expect(parsed.done).toBe(true);
    expect(parsed.content).toBe(fixtureContent('[alpha]', 'GPT-5.2'));
    expect(parsed.chunks.length).toBeGreaterThan(2);
    expect(parsed.chunks.at(-1).choices[0].finish_reason).toBe('stop');
    expect(alpha.stats.lastStream).toBe(true);
    expect(alpha.stats.chatCalls).toBe(1);
    const call = callsFor(response.headers.get('x-asg-request-id')!)[0];
    expect(call).toMatchObject({ status: 'succeeded', http_status: 200, streaming: 1, provider_id: 'prv-openai' });
    const row = h.one<any>('SELECT streaming, execution_status FROM requests WHERE request_id = ?', response.headers.get('x-asg-request-id'));
    expect(row).toMatchObject({ streaming: 1, execution_status: 'succeeded' });
  });

  it('redacts PII from a connected provider response before delivery and still logs upstream success', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);
    const response = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:LEAK_EMAIL]] customer contact'));
    expect(response.status).toBe(200);
    expect(response.headers.get('x-asg-enforcement')).toBe('redacted');
    expect(response.body.choices[0].message.content).toContain('[REDACTED:EMAIL]');
    expect(response.text).not.toContain('avery.chen@example.test');
    expect(response.text).not.toContain('+1 415 555 0134');
    expect(alpha.stats.chatCalls).toBe(1);
    const call = callsFor(response.headers.get('x-asg-request-id')!)[0];
    expect(call).toMatchObject({ status: 'succeeded', http_status: 200, error_code: null });
    expect(JSON.stringify(call)).not.toContain('[REDACTED:EMAIL]');
  });

  it('still blocks upstream tool_calls at the relay boundary for both JSON and SSE provider responses', async () => {
    await connect('prv-openai', alpha.baseUrl, {}, ALPHA_KEY);

    const json = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:TOOL_CALL]] run a tool'));
    expect(json.status).toBe(403);
    expect(json.body.error.code).toBe('TOOL_CALLS_NOT_RELAYED');
    expect(json.text).not.toContain('shell.exec');
    expect(json.text).not.toContain('whoami');
    expect(json.text).not.toContain('tool_calls"');
    expect(alpha.stats.chatCalls).toBe(1);
    const jsonCall = callsFor(json.body.error.requestId)[0];
    expect(jsonCall).toMatchObject({ status: 'succeeded', http_status: 200, streaming: 0 });
    expect(h.auditByRequest(json.body.error.requestId).find((event: any) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked_relay_boundary', execution_result: 'upstream_completed', error_code: 'TOOL_CALLS_NOT_RELAYED' });

    const sse = await h.chat(atlasKey, chatBody(MODELS.gpt52, '[[FIXTURE:TOOL_CALL]] run a tool', { stream: true }));
    expect(sse.status).toBe(403);
    expect(sse.headers.get('content-type')).toContain('application/json');
    expect(sse.body.error.code).toBe('TOOL_CALLS_NOT_RELAYED');
    expect(sse.text).not.toContain('data:');
    expect(sse.text).not.toContain('shell.exec');
    expect(sse.text).not.toContain('whoami');
    expect(alpha.stats.chatCalls).toBe(2);
    const sseCall = callsFor(sse.body.error.requestId)[0];
    expect(sseCall).toMatchObject({ status: 'succeeded', http_status: 200, streaming: 1 });
    expect(h.count('tool_executions')).toBe(0);
    expect(h.gatewayDump()).not.toContain('whoami');
  });
});
