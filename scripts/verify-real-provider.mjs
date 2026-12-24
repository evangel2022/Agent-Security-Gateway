/**
 * Optional real-provider verification.
 *
 * This RC never contacts a paid or external production AI provider by default.
 * If the operator explicitly supplies authorized credentials via environment:
 *   ASG_REAL_PROVIDER_BASE_URL, ASG_REAL_PROVIDER_API_KEY, ASG_REAL_PROVIDER_MODEL
 * the script performs a read-only /models check and one benign chat completion
 * with stream=false against an OpenAI-compatible endpoint, and records latency,
 * HTTP status and response-shape/error results. It writes
 * artifacts/real-provider/real-provider-verification.json (never the API key).
 *
 * Without those credentials it prints NOT_RUN, writes NOT_RUN evidence, and exits 0.
 * No key is ever logged or persisted. Do not set these variables for mock/local fixtures.
 */
import 'dotenv/config';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const baseUrl = (process.env.ASG_REAL_PROVIDER_BASE_URL ?? '').trim().replace(/\/+$/, '');
const apiKey = (process.env.ASG_REAL_PROVIDER_API_KEY ?? '').trim();
const model = (process.env.ASG_REAL_PROVIDER_MODEL ?? '').trim();
const outDir = path.resolve('artifacts/real-provider');
mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, 'real-provider-verification.json');
const baseRecord = {
  generatedAt: new Date().toISOString(),
  note: 'Real external provider verification. Local mock/fixture providers are verified separately by tests/v11/providers-*.test.ts.',
  credentialsProvided: Boolean(baseUrl && apiKey && model),
  externalCallsMade: 0,
};

if (!baseUrl || !apiKey || !model) {
  const record = {
    ...baseRecord,
    status: 'NOT_RUN',
    reason: 'No authorized real-provider credentials supplied (ASG_REAL_PROVIDER_BASE_URL / ASG_REAL_PROVIDER_API_KEY / ASG_REAL_PROVIDER_MODEL). No external provider was contacted.',
    localFixtureVerification: 'See docs/SECURITY.md and tests/v11/providers-*.test.ts.',
  };
  writeFileSync(outFile, JSON.stringify(record, null, 2));
  console.log('REAL PROVIDER VERIFICATION: NOT_RUN — no explicit credentials supplied; no external call was made.');
  process.exit(0);
}

const headers = { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' };
const results = [];
let calls = 0;
async function timedFetch(name, url, init, timeoutMs = 30000) {
  const started = Date.now();
  calls += 1;
  try {
    const res = await fetch(url, { ...init, headers: { ...headers, ...(init?.headers ?? {}) }, signal: AbortSignal.timeout(timeoutMs) });
    const text = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { /* non-JSON */ }
    results.push({ name, httpStatus: res.status, latencyMs: Date.now() - started, ok: res.ok, responseShape: parsed && typeof parsed === 'object' ? Object.keys(parsed).slice(0, 12) : null, errorCode: res.ok ? null : (parsed?.error?.code ?? parsed?.error?.type ?? 'HTTP_ERROR') });
    return { res, parsed, text };
  } catch (error) {
    results.push({ name, httpStatus: null, latencyMs: Date.now() - started, ok: false, errorCode: error?.name ?? 'NETWORK_ERROR', message: String(error?.message ?? error).slice(0, 180) });
    return null;
  }
}

await timedFetch('models', `${baseUrl}/models`, { method: 'GET' });
const chat = await timedFetch('benign_chat_completion', `${baseUrl}/chat/completions`, {
  method: 'POST',
  body: JSON.stringify({ model, messages: [{ role: 'user', content: 'Reply with the single word READY.' }], max_tokens: 8, stream: false }),
});
const content = chat?.parsed?.choices?.[0]?.message?.content;
const record = {
  ...baseRecord,
  status: results.every((item) => item.ok) && typeof content === 'string' && content.length > 0 ? 'VERIFIED' : 'FAILED',
  externalCallsMade: calls,
  model,
  baseUrlHost: (() => { try { return new URL(baseUrl).host; } catch { return 'invalid-url'; } })(),
  results,
  benignResponseReceived: typeof content === 'string' && content.length > 0,
  limitations: [
    'Only a benign completion and /models probe are performed; no destructive or paid bulk tests.',
    'This is a point-in-time verification against the operator-authorized provider; it does not certify provider uptime or safety.',
  ],
};
writeFileSync(outFile, JSON.stringify(record, null, 2));
console.log(`REAL PROVIDER VERIFICATION: ${record.status} — ${calls} external call(s); evidence written to artifacts/real-provider/real-provider-verification.json (no credential persisted).`);
process.exit(record.status === 'VERIFIED' ? 0 : 1);
