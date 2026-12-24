import { describe, expect, it } from 'vitest';
import express from 'express';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Request } from 'express';
import {
  SlidingWindowLimiter,
  createAdminRateLimitMiddleware,
  createGatewayRateLimitMiddleware,
  createRateLimitMiddleware,
  rateLimitKeyByGatewayCredential,
  rateLimitKeyByIp,
  resolveRateLimitConfig,
  DEFAULT_GATEWAY_RATE_PER_MIN,
  DEFAULT_ADMIN_RATE_PER_MIN,
} from '../../server/security/rate-limiter';

function fakeReq(overrides: { ip?: string; headers?: Record<string, string>; socketAddress?: string } = {}): Request {
  return {
    ip: overrides.ip ?? '127.0.0.1',
    headers: overrides.headers ?? {},
    socket: { remoteAddress: overrides.socketAddress ?? '::ffff:127.0.0.1' },
  } as unknown as Request;
}

async function withExpress(configure: (app: express.Express) => void, run: (baseUrl: string) => Promise<void>): Promise<void> {
  const app = express();
  app.use(express.json());
  configure(app);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  try {
    await run(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

describe('SlidingWindowLimiter (unit)', () => {
  it('allows a burst up to max, rejects the next request with retry-after, and recovers after the window', () => {
    let now = 1_000_000;
    const limiter = new SlidingWindowLimiter({ max: 3, windowMs: 1000, now: () => now });

    const first = limiter.check('agent-a');
    expect(first).toMatchObject({ allowed: true, limit: 3, remaining: 2, retryAfterSeconds: 0, disabled: false });
    expect(first.resetAt).toBe(1_001_000);
    expect(limiter.check('agent-a')).toMatchObject({ allowed: true, remaining: 1 });
    expect(limiter.check('agent-a')).toMatchObject({ allowed: true, remaining: 0 });

    const rejected = limiter.check('agent-a');
    expect(rejected.allowed).toBe(false);
    expect(rejected.remaining).toBe(0);
    expect(rejected.limit).toBe(3);
    expect(rejected.retryAfterSeconds).toBe(1);
    expect(rejected.resetAt).toBe(1_001_000);

    // Rejected requests are not counted and do not move the window.
    now += 999;
    expect(limiter.check('agent-a').allowed).toBe(false);
    expect(limiter.peek('agent-a').allowed).toBe(false);

    now += 1;
    const recovered = limiter.check('agent-a');
    expect(recovered.allowed).toBe(true);
    expect(recovered.remaining).toBe(2);
    expect(recovered.retryAfterSeconds).toBe(0);
  });

  it('is a true sliding window (an old burst and a new burst cannot exceed max across the boundary)', () => {
    let now = 10_000;
    const limiter = new SlidingWindowLimiter({ max: 2, windowMs: 1000, now: () => now });
    expect(limiter.check('k').allowed).toBe(true); // t=0
    now = 10_500;
    expect(limiter.check('k').allowed).toBe(true); // t=500
    now = 10_900;
    const rejected = limiter.check('k'); // oldest (t=0) still inside window
    expect(rejected.allowed).toBe(false);
    expect(rejected.retryAfterSeconds).toBe(1);
    now = 11_000; // t=0 leaves the window exactly
    expect(limiter.check('k').allowed).toBe(true);
    now = 11_001; // both t=500 and t=1000 are still inside -> rejected
    expect(limiter.check('k').allowed).toBe(false);
    now = 11_500; // t=500 leaves; t=1000 remains -> one slot
    expect(limiter.check('k').allowed).toBe(true);
  });

  it('tracks keys independently and does not let one key consume another key budget', () => {
    const limiter = new SlidingWindowLimiter({ max: 1, windowMs: 60_000, now: () => 5_000 });
    expect(limiter.check('key-a').allowed).toBe(true);
    expect(limiter.check('key-a').allowed).toBe(false);
    expect(limiter.check('key-b').allowed).toBe(true);
    expect(limiter.check('key-b').allowed).toBe(false);
    expect(limiter.trackedKeys).toBe(2);
    expect(limiter.peek('key-c')).toMatchObject({ allowed: true, remaining: 1 });
    expect(limiter.trackedKeys).toBe(2); // peek does not create state
  });

  it('disables limiting when max is 0 (always allowed, no state kept)', () => {
    const limiter = new SlidingWindowLimiter({ max: 0, windowMs: 60_000, now: () => 1_000 });
    for (let i = 0; i < 50; i += 1) {
      const result = limiter.check('anything');
      expect(result.allowed).toBe(true);
      expect(result.disabled).toBe(true);
      expect(result.limit).toBe(0);
      expect(result.remaining).toBe(0);
      expect(result.retryAfterSeconds).toBe(0);
    }
    expect(limiter.trackedKeys).toBe(0);
  });

  it('reset clears one key or all keys and sweep drops expired buckets', () => {
    let now = 20_000;
    const limiter = new SlidingWindowLimiter({ max: 1, windowMs: 1000, now: () => now });
    limiter.check('a');
    limiter.check('b');
    expect(limiter.trackedKeys).toBe(2);
    limiter.reset('a');
    expect(limiter.peek('a').allowed).toBe(true);
    expect(limiter.peek('b').allowed).toBe(false);
    now += 1001;
    limiter.check('c'); // triggers sweep; a and b are expired
    expect(limiter.trackedKeys).toBe(1);
    limiter.reset();
    expect(limiter.trackedKeys).toBe(0);
  });

  it('validates constructor options', () => {
    expect(() => new SlidingWindowLimiter({ max: -1 })).toThrow(/max/);
    expect(() => new SlidingWindowLimiter({ max: 1.5 })).toThrow(/max/);
    expect(() => new SlidingWindowLimiter({ max: 1, windowMs: 0 })).toThrow(/windowMs/);
    expect(() => new SlidingWindowLimiter({ max: Number.NaN })).toThrow(/max/);
  });

  it('remaining and resetAt reflect the oldest counted request', () => {
    let now = 100_000;
    const limiter = new SlidingWindowLimiter({ max: 3, windowMs: 1000, now: () => now });
    now = 100_100;
    limiter.check('k');
    now = 100_400;
    const second = limiter.check('k');
    expect(second.remaining).toBe(1);
    expect(second.resetAt).toBe(101_100);
    now = 100_800;
    const third = limiter.check('k');
    expect(third.remaining).toBe(0);
    expect(third.resetAt).toBe(101_100);
    const fourth = limiter.check('k');
    expect(fourth.allowed).toBe(false);
    expect(fourth.resetAt).toBe(101_100);
    expect(fourth.retryAfterSeconds).toBe(1);
  });
});

describe('rate limit config resolution', () => {
  it('uses documented defaults when nothing is configured', () => {
    expect(resolveRateLimitConfig(undefined, {})).toEqual({
      gatewayPerMin: DEFAULT_GATEWAY_RATE_PER_MIN,
      adminPerMin: DEFAULT_ADMIN_RATE_PER_MIN,
      windowMs: 60_000,
    });
    expect(DEFAULT_GATEWAY_RATE_PER_MIN).toBe(600);
    expect(DEFAULT_ADMIN_RATE_PER_MIN).toBe(1200);
  });

  it('reads environment values, preserves 0 (disabled), and falls back on invalid values', () => {
    expect(resolveRateLimitConfig(undefined, { ASG_GATEWAY_RATE_PER_MIN: '17', ASG_ADMIN_RATE_PER_MIN: '0' })).toMatchObject({ gatewayPerMin: 17, adminPerMin: 0 });
    expect(resolveRateLimitConfig(undefined, { ASG_GATEWAY_RATE_PER_MIN: '0', ASG_ADMIN_RATE_PER_MIN: '0' })).toMatchObject({ gatewayPerMin: 0, adminPerMin: 0 });
    expect(resolveRateLimitConfig(undefined, { ASG_GATEWAY_RATE_PER_MIN: 'not-a-number', ASG_ADMIN_RATE_PER_MIN: '-5' })).toMatchObject({
      gatewayPerMin: DEFAULT_GATEWAY_RATE_PER_MIN,
      adminPerMin: DEFAULT_ADMIN_RATE_PER_MIN,
    });
    expect(resolveRateLimitConfig(undefined, { ASG_GATEWAY_RATE_PER_MIN: '1.5', ASG_ADMIN_RATE_PER_MIN: '' })).toMatchObject({
      gatewayPerMin: DEFAULT_GATEWAY_RATE_PER_MIN,
      adminPerMin: DEFAULT_ADMIN_RATE_PER_MIN,
    });
  });

  it('prefers explicit config fields over environment values', () => {
    const resolved = resolveRateLimitConfig(
      { gatewayRatePerMin: 5, adminRatePerMin: 0 },
      { ASG_GATEWAY_RATE_PER_MIN: '999', ASG_ADMIN_RATE_PER_MIN: '999' },
    );
    expect(resolved).toMatchObject({ gatewayPerMin: 5, adminPerMin: 0, windowMs: 60_000 });
  });
});

describe('rate limit key helpers', () => {
  it('keys admin requests by client IP and normalises IPv4-mapped addresses', () => {
    expect(rateLimitKeyByIp(fakeReq({ ip: '::ffff:127.0.0.1' }))).toBe('ip:127.0.0.1');
    expect(rateLimitKeyByIp(fakeReq({ ip: '10.20.30.40' }))).toBe('ip:10.20.30.40');
    expect(rateLimitKeyByIp(fakeReq({ ip: '', socketAddress: '::ffff:192.0.2.7' }))).toBe('ip:192.0.2.7');
  });

  it('hashes gateway credentials and never uses the raw key or token as a limiter key', () => {
    const raw = 'asg_0123456789abcdef_super-secret-agent-key-value';
    const key = rateLimitKeyByGatewayCredential(fakeReq({ headers: { authorization: `Bearer ${raw}` }, ip: '203.0.113.9' }));
    expect(key).toMatch(/^key:[a-f0-9]{32}$/);
    expect(key).not.toContain(raw);
    expect(key).not.toContain('super-secret');
    // Same credential from a different IP shares the per-credential budget.
    expect(rateLimitKeyByGatewayCredential(fakeReq({ headers: { authorization: `Bearer ${raw}` }, ip: '203.0.113.10' }))).toBe(key);
    // A different credential gets a different key.
    expect(rateLimitKeyByGatewayCredential(fakeReq({ headers: { authorization: 'Bearer other-key' }, ip: '203.0.113.9' }))).not.toBe(key);
    // x-api-key is supported as an alternative to Bearer.
    const viaHeader = rateLimitKeyByGatewayCredential(fakeReq({ headers: { 'x-api-key': raw }, ip: '203.0.113.9' }));
    expect(viaHeader).toBe(key);
  });

  it('falls back to the client IP for unauthenticated gateway traffic', () => {
    expect(rateLimitKeyByGatewayCredential(fakeReq({ ip: '198.51.100.4' }))).toBe('ip:198.51.100.4');
    expect(rateLimitKeyByGatewayCredential(fakeReq({ headers: { authorization: 'Basic abc' }, ip: '198.51.100.5' }))).toBe('ip:198.51.100.5');
  });
});

describe('rate limit middleware', () => {
  it('admin middleware: allows up to max, then returns 429 RATE_LIMITED with Retry-After and RateLimit headers', async () => {
    const limiter = new SlidingWindowLimiter({ max: 2, windowMs: 60_000 });
    await withExpress(
      (app) => {
        app.use('/api', createAdminRateLimitMiddleware(limiter));
        app.get('/api/ping', (_req, res) => res.json({ ok: true }));
      },
      async (baseUrl) => {
        const first = await fetch(`${baseUrl}/api/ping`);
        expect(first.status).toBe(200);
        expect(first.headers.get('ratelimit-limit')).toBe('2');
        expect(first.headers.get('ratelimit-remaining')).toBe('1');
        const second = await fetch(`${baseUrl}/api/ping`);
        expect(second.status).toBe(200);
        expect(second.headers.get('ratelimit-remaining')).toBe('0');
        const third = await fetch(`${baseUrl}/api/ping`);
        expect(third.status).toBe(429);
        expect(third.headers.get('retry-after')).toBeTruthy();
        expect(Number(third.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
        expect(third.headers.get('ratelimit-remaining')).toBe('0');
        const body = await third.json();
        expect(body.error.code).toBe('RATE_LIMITED');
        expect(body.error.details.retryAfterSeconds).toBeGreaterThanOrEqual(1);
        expect(body.error.details.limit).toBe(2);
        expect(body.error.details.windowSeconds).toBe(60);
        // Still limited afterwards; rejected requests do not extend or reset the window.
        expect((await fetch(`${baseUrl}/api/ping`)).status).toBe(429);
      },
    );
  });

  it('gateway middleware: keys by hashed credential, returns OpenAI-style 429, and isolates credentials', async () => {
    const limiter = new SlidingWindowLimiter({ max: 1, windowMs: 60_000 });
    await withExpress(
      (app) => {
        app.use('/v1', createGatewayRateLimitMiddleware(limiter));
        app.post('/v1/chat/completions', (_req, res) => res.json({ ok: true }));
      },
      async (baseUrl) => {
        const call = (key: string) =>
          fetch(`${baseUrl}/v1/chat/completions`, { method: 'POST', headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' }, body: '{}' });
        expect((await call('agent-key-one')).status).toBe(200);
        const limited = await call('agent-key-one');
        expect(limited.status).toBe(429);
        expect(limited.headers.get('retry-after')).toBeTruthy();
        const body = await limited.json();
        expect(body.error.code).toBe('RATE_LIMITED');
        expect(body.error.type).toBe('rate_limit_error');
        // Another agent key keeps its own budget.
        expect((await call('agent-key-two')).status).toBe(200);
      },
    );
  });

  it('recovers after the window elapses', async () => {
    const limiter = new SlidingWindowLimiter({ max: 1, windowMs: 60 });
    await withExpress(
      (app) => {
        app.use('/api', createAdminRateLimitMiddleware(limiter));
        app.get('/api/ping', (_req, res) => res.json({ ok: true }));
      },
      async (baseUrl) => {
        expect((await fetch(`${baseUrl}/api/ping`)).status).toBe(200);
        expect((await fetch(`${baseUrl}/api/ping`)).status).toBe(429);
        await sleep(90);
        expect((await fetch(`${baseUrl}/api/ping`)).status).toBe(200);
      },
    );
  });

  it('max 0 disables middleware limiting and reports a zero limit', async () => {
    const limiter = new SlidingWindowLimiter({ max: 0, windowMs: 60_000 });
    await withExpress(
      (app) => {
        app.use('/api', createAdminRateLimitMiddleware(limiter));
        app.use('/v1', createGatewayRateLimitMiddleware(limiter));
        app.get('/api/ping', (_req, res) => res.json({ ok: true }));
        app.get('/v1/ping', (_req, res) => res.json({ ok: true }));
      },
      async (baseUrl) => {
        for (let i = 0; i < 10; i += 1) {
          const admin = await fetch(`${baseUrl}/api/ping`);
          expect(admin.status).toBe(200);
          expect(admin.headers.get('ratelimit-limit')).toBe('0');
          const gateway = await fetch(`${baseUrl}/v1/ping`);
          expect(gateway.status).toBe(200);
        }
      },
    );
  });

  it('supports a custom onLimited handler (e.g. the lead adding an audit record) and per-request keyFn', async () => {
    const limiter = new SlidingWindowLimiter({ max: 1, windowMs: 60_000 });
    const seenKeys: string[] = [];
    const middleware = createRateLimitMiddleware({
      limiter,
      keyFn: (req) => {
        const key = String(req.headers['x-test-key'] ?? 'none');
        seenKeys.push(key);
        return key;
      },
      scope: 'admin',
      onLimited: (_req, res, result) => {
        res.status(429).json({ custom: true, retryAfterSeconds: result.retryAfterSeconds });
      },
    });
    await withExpress(
      (app) => {
        app.use('/api', middleware);
        app.get('/api/ping', (_req, res) => res.json({ ok: true }));
      },
      async (baseUrl) => {
        expect((await fetch(`${baseUrl}/api/ping`, { headers: { 'X-Test-Key': 'alpha' } })).status).toBe(200);
        const limited = await fetch(`${baseUrl}/api/ping`, { headers: { 'X-Test-Key': 'alpha' } });
        expect(limited.status).toBe(429);
        expect((await limited.json()).custom).toBe(true);
        expect((await fetch(`${baseUrl}/api/ping`, { headers: { 'X-Test-Key': 'beta' } })).status).toBe(200);
        expect(seenKeys).toContain('alpha');
        expect(seenKeys).toContain('beta');
      },
    );
  });
});
