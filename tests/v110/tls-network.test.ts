import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import selfsigned from 'selfsigned';
import { afterEach, describe, expect, it } from 'vitest';
import { AGENTS, chatBody, createHarness, getFreePort, MODELS, type Harness } from '../helpers/v1-harness';

/**
 * V1.1.0 TLS reverse-proxy end-to-end + trusted-proxy boundary tests.
 * A real local HTTPS reverse proxy (Node TLS, self-signed test CA generated at
 * runtime, loopback only) terminates TLS on 127.0.0.2 and forwards to the
 * gateway on 127.0.0.1. The gateway trusts only 127.0.0.2 as a proxy; direct
 * clients from 127.0.0.1 cannot spoof X-Forwarded-For. No Windows certificate
 * store or global configuration is touched, and no public port is opened.
 */
let h: Harness | null = null;
let proxy: https.Server | null = null;

afterEach(async () => {
  if (h) { await h.close().catch(() => {}); h = null; }
  if (proxy) { await new Promise<void>((resolve) => proxy!.close(() => resolve())); proxy = null; }
});

interface TlsResponse { status: number; headers: http.IncomingHttpHeaders; text: string; body: any }

function makeTlsClient(ca: string, host = '127.0.0.2') {
  return (port: number, pathname: string, options: { method?: string; body?: unknown; headers?: Record<string, string> } = {}): Promise<TlsResponse> =>
    new Promise((resolve, reject) => {
      const bodyText = options.body !== undefined ? JSON.stringify(options.body) : undefined;
      const headers: Record<string, string> = { ...(options.headers ?? {}) };
      if (bodyText !== undefined) {
        headers['content-type'] = 'application/json';
        headers['content-length'] = String(Buffer.byteLength(bodyText));
      }
      const req = https.request({ host, port, path: pathname, method: options.method ?? 'GET', headers, ca, rejectUnauthorized: true }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed: any = null;
          try { parsed = text ? JSON.parse(text) : null; } catch { parsed = { raw: text }; }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, body: parsed });
        });
      });
      req.on('error', reject);
      if (bodyText !== undefined) req.write(bodyText);
      req.end();
    });
}

async function startTlsProxy(cert: { private: string; cert: string }, getGatewayPort: () => number): Promise<{ server: https.Server; port: number }> {
  const server = https.createServer({ key: cert.private, cert: cert.cert }, (req, res) => {
    const upstream = http.request(
      {
        host: '127.0.0.1',
        port: getGatewayPort(),
        path: req.url,
        method: req.method,
        headers: {
          ...req.headers,
          host: req.headers.host,
          'x-forwarded-for': req.socket.remoteAddress ?? '127.0.0.1',
          'x-forwarded-proto': 'https',
          'x-forwarded-host': req.headers.host,
        },
      },
      (upstreamRes) => {
        const headers = { ...upstreamRes.headers, 'strict-transport-security': 'max-age=31536000; includeSubDomains' };
        res.writeHead(upstreamRes.statusCode ?? 502, headers);
        upstreamRes.pipe(res);
      },
    );
    upstream.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end('upstream unavailable'); });
    req.pipe(upstream);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.2', () => resolve()));
  return { server, port: (server.address() as AddressInfo).port };
}

describe('V1.1.0 TLS reverse proxy & network boundaries', () => {
  it('terminates TLS locally, serves HSTS/health/static, enforces Secure cookie + same-origin CSRF, proxies gateway traffic and trusts only the configured proxy peer', async () => {
    const pems = await selfsigned.generate([{ name: 'commonName', value: '127.0.0.2' }], {
      days: 1,
      keySize: 2048,
      algorithm: 'sha256',
      extensions: [{ name: 'subjectAltName', altNames: [{ type: 7, ip: '127.0.0.2' }] }],
    });
    const cert = { private: pems.private, cert: pems.cert };
    let gatewayPort = 0;
    const startedProxy = await startTlsProxy(cert, () => gatewayPort);
    proxy = startedProxy.server;
    const proxyPort = startedProxy.port;
    // Bind the gateway to a concrete port so CSRF origin allowlisting uses the normal
    // deployment path (ephemeral port 0 uses a narrower loopback-host test rule).
    const fixedPort = await getFreePort();
    h = await createHarness({
      tempLabel: 'tls-proxy',
      port: fixedPort,
      trustedProxies: ['127.0.0.2', '::1'],
      publicOrigin: `https://127.0.0.2:${proxyPort}`,
      serveStatic: true,
      staticDir: path.resolve('dist'),
      maxBodyBytes: 8192,
      enableMockUpstream: true,
      mockUpstreamPort: 0,
      gatewayRatePerMin: 0,
      adminRatePerMin: 0,
    });
    gatewayPort = h.started.port;
    const tls = makeTlsClient(cert.cert);
    const origin = `https://127.0.0.2:${proxyPort}`;

    // TLS health + static console + HSTS at the proxy; the gateway itself is only on loopback HTTP.
    const health = await tls(proxyPort, '/health');
    expect(health.status).toBe(200);
    expect(health.body).toMatchObject({ status: 'ok', version: '1.1.0', auditIntegrity: 'verified' });
    expect(String(health.headers['strict-transport-security'] ?? '')).toContain('max-age=31536000');
    expect((await tls(proxyPort, '/health/ready')).status).toBe(200);
    const index = await tls(proxyPort, '/');
    expect(index.status).toBe(200);
    expect(index.text).toContain('<div id="root">');

    // Login through TLS: cookie must be Secure + HttpOnly + SameSite=Strict; Origin is the public HTTPS origin.
    const login = await tls(proxyPort, '/api/auth/login', { method: 'POST', body: { username: h.config.adminUsername, password: h.config.adminPassword }, headers: { origin } });
    expect(login.status).toBe(200);
    expect(login.body.user.role).toBe('super_admin');
    const setCookies = login.headers['set-cookie'] ?? [];
    const cookieHeader = (Array.isArray(setCookies) ? setCookies : [setCookies]).find((v) => v.startsWith('asg_session=')) ?? '';
    expect(cookieHeader).toMatch(/Secure/i);
    expect(cookieHeader).toMatch(/HttpOnly/i);
    expect(cookieHeader).toMatch(/SameSite=Strict/i);
    const cookie = cookieHeader.split(';')[0];
    const csrf = login.body.csrfToken;
    const me = await tls(proxyPort, '/api/auth/me', { headers: { cookie, origin } });
    expect(me.status).toBe(200);
    expect(me.body.user.displayName).toBe('Avery Morgan');

    // Same-origin CSRF mutation through TLS succeeds; evil Origin and missing CSRF are rejected.
    const keyRes = await tls(proxyPort, `/api/agents/${AGENTS.atlas}/keys`, { method: 'POST', body: { name: 'TLS proxy key' }, headers: { cookie, origin, 'x-asg-csrf': csrf } });
    expect(keyRes.status).toBe(201);
    expect(keyRes.body.plaintext).toMatch(/^asg_/);
    const evil = await tls(proxyPort, '/api/incidents', { method: 'POST', body: { title: 'Evil origin attempt', summary: 'Cross-origin request must be rejected.', severity: 'high', owner: 'Tester', impact: 'None' }, headers: { cookie, origin: 'https://evil.example', 'x-asg-csrf': csrf } });
    expect(evil.status).toBe(403);
    expect(evil.body.error.code).toBe('ORIGIN_INVALID');
    const noCsrf = await tls(proxyPort, '/api/incidents', { method: 'POST', body: { title: 'No CSRF attempt', summary: 'Missing CSRF must be rejected.', severity: 'high', owner: 'Tester', impact: 'None' }, headers: { cookie, origin } });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');

    // Gateway relay + MCP through the TLS proxy with the issued agent key.
    const chat = await tls(proxyPort, '/v1/chat/completions', { method: 'POST', body: chatBody(MODELS.gpt52, 'TLS reverse proxy end-to-end benign request.'), headers: { authorization: `Bearer ${keyRes.body.plaintext}` } });
    expect(chat.status).toBe(200);
    expect(chat.body.choices?.[0]?.message?.content).toBeTruthy();
    const toolList = await tls(proxyPort, '/mcp', { method: 'POST', body: { jsonrpc: '2.0', id: 1, method: 'tools/list' }, headers: { authorization: `Bearer ${keyRes.body.plaintext}` } });
    expect(toolList.status).toBe(200);
    expect(Array.isArray(toolList.body.result?.tools)).toBe(true);

    // Body size limit is enforced by the gateway behind the proxy.
    const tooBig = await tls(proxyPort, '/api/auth/login', { method: 'POST', body: { username: 'admin', password: 'x'.repeat(9000) }, headers: { origin } });
    expect(tooBig.status).toBe(413);

    // Trusted proxy peer (127.0.0.2) supplies the client IP via X-Forwarded-For -> audit source_ip = 127.0.0.1.
    const loginRow = h.one<any>("SELECT source_ip FROM audit_events WHERE event_type = 'admin.login_succeeded' ORDER BY id DESC LIMIT 1");
    expect(loginRow.source_ip).toBe('127.0.0.1');

    // Direct client from untrusted 127.0.0.1 cannot spoof X-Forwarded-For; its audit source_ip stays 127.0.0.1 (not 203.0.113.9).
    const spoof = await h.api('/api/auth/login', { method: 'POST', body: { username: h.config.adminUsername, password: h.config.adminPassword }, headers: { 'x-forwarded-for': '203.0.113.9' } });
    expect(spoof.status).toBe(200);
    const spoofRow = h.one<any>("SELECT source_ip FROM audit_events WHERE event_type = 'admin.login_succeeded' ORDER BY id DESC LIMIT 1");
    expect(spoofRow.source_ip).toBe('127.0.0.1');

    // Audit chain verified after TLS-proxied traffic.
    const verify = await tls(proxyPort, '/api/audit/verify', { method: 'POST', body: {}, headers: { cookie, origin, 'x-asg-csrf': csrf } });
    expect(verify.status).toBe(200);
    expect(verify.body.verified).toBe(true);
  }, 60_000);

  it('enforces gateway in-process rate limits end-to-end (429 + Retry-After, per hashed API key)', async () => {
    h = await createHarness({ tempLabel: 'rate-limit-e2e', gatewayRatePerMin: 4, adminRatePerMin: 0 });
    await h.login();
    const { plaintext: key } = await h.createAgentKey(AGENTS.atlas);
    const body = chatBody(MODELS.gpt52, 'Rate limit e2e benign request.');
    const statuses: number[] = [];
    let last: any = null;
    for (let i = 0; i < 5; i += 1) {
      last = await h.chat(key, body);
      statuses.push(last.status);
    }
    expect(statuses.slice(0, 4).every((status) => status === 200)).toBe(true);
    expect(statuses[4]).toBe(429);
    expect(last.body.error?.code).toBe('RATE_LIMITED');
    expect(Number(last.headers.get('retry-after'))).toBeGreaterThan(0);
    expect(last.headers.get('ratelimit-limit')).toBe('4');
    // Another credential has an independent budget.
    const key2 = (await h.createAgentKey(AGENTS.atlas, 'second key')).plaintext;
    expect((await h.chat(key2, body)).status).toBe(200);
  });
});
