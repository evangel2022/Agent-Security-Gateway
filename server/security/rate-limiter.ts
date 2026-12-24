/**
 * V1.1 in-process sliding-window rate limiting.
 *
 * This is deliberately a small, dependency-free, in-memory primitive: it protects
 * a single-node deployment from per-credential / per-IP request bursts and is
 * NOT a distributed quota. Multiple replicas each keep their own counters; an
 * edge proxy limit (see deploy/nginx/asg.conf.example) is the correct place for
 * a cluster-wide quota.
 *
 * Semantics:
 *  - `max` requests are allowed per key in any rolling `windowMs` window.
 *  - `max === 0` disables limiting entirely (always allowed; no state kept).
 *  - Every request consumes one slot only when it is allowed; rejected requests
 *    do not extend the window (they are not counted).
 *  - Keys are opaque strings; callers must not pass raw API keys or session
 *    tokens. Helpers below hash gateway credentials before they become keys.
 *  - The clock is injectable (`now`) for deterministic unit tests.
 *
 * Wiring (owned by the lead in server/app.ts / server/server.ts):
 *   const limits = resolveRateLimitConfig(config);
 *   const adminLimiter = new SlidingWindowLimiter({ max: limits.adminPerMin });
 *   const gatewayLimiter = new SlidingWindowLimiter({ max: limits.gatewayPerMin });
 *   app.use('/api', createAdminRateLimitMiddleware(adminLimiter));
 *   app.use(['/v1', '/mcp'], createGatewayRateLimitMiddleware(gatewayLimiter));
 *
 * Environment: ASG_GATEWAY_RATE_PER_MIN (default 600), ASG_ADMIN_RATE_PER_MIN
 * (default 1200). `0` disables. Optional AppConfig fields `gatewayRatePerMin`
 * and `adminRatePerMin` take precedence when present.
 */
import type { NextFunction, Request, Response } from 'express';
import { createHash } from 'node:crypto';

export const DEFAULT_GATEWAY_RATE_PER_MIN = 600;
export const DEFAULT_ADMIN_RATE_PER_MIN = 1200;
export const RATE_LIMIT_WINDOW_MS = 60_000;

export interface SlidingWindowOptions {
  /** Maximum allowed requests per key per window. `0` disables the limiter. */
  max: number;
  /** Rolling window size in milliseconds. Defaults to 60_000 (one minute). */
  windowMs?: number;
  /** Injectable clock for tests. Defaults to Date.now. */
  now?: () => number;
}

export interface RateLimitCheck {
  allowed: boolean;
  /** Configured maximum per window; 0 when disabled. */
  limit: number;
  /** Slots remaining in the current window after this check (0 when rejected/disabled). */
  remaining: number;
  /** Seconds until a rejected caller may retry; 0 when allowed. */
  retryAfterSeconds: number;
  /** Epoch milliseconds when the oldest counted request leaves the window. */
  resetAt: number;
  windowMs: number;
  disabled: boolean;
}

/**
 * Sliding-window log limiter: each key stores the timestamps of its allowed
 * requests, so a burst at the end of one window cannot be doubled by a burst at
 * the start of the next (unlike a fixed-window counter).
 */
export class SlidingWindowLimiter {
  readonly max: number;
  readonly windowMs: number;
  private readonly now: () => number;
  private readonly buckets = new Map<string, number[]>();
  private lastSweepAt = 0;

  constructor(options: SlidingWindowOptions) {
    const max = Number(options?.max);
    if (!Number.isFinite(max) || max < 0 || !Number.isInteger(max)) {
      throw new Error('SlidingWindowLimiter: max must be a non-negative integer');
    }
    const windowMs = Math.floor(Number(options.windowMs ?? RATE_LIMIT_WINDOW_MS));
    if (!Number.isFinite(windowMs) || windowMs <= 0) {
      throw new Error('SlidingWindowLimiter: windowMs must be a positive number');
    }
    this.max = max;
    this.windowMs = windowMs;
    this.now = options.now ?? (() => Date.now());
  }

  /** Number of distinct keys currently tracked (diagnostics/tests). */
  get trackedKeys(): number {
    return this.buckets.size;
  }

  /**
   * Record one request for `key` if the window still allows it.
   * Rejected requests are not counted and do not extend the window.
   */
  check(key: string): RateLimitCheck {
    const now = this.now();
    this.sweep(now);
    if (this.max === 0) {
      return { allowed: true, limit: 0, remaining: 0, retryAfterSeconds: 0, resetAt: now + this.windowMs, windowMs: this.windowMs, disabled: true };
    }

    const cutoff = now - this.windowMs;
    let timestamps = this.buckets.get(key);
    if (!timestamps) {
      timestamps = [];
      this.buckets.set(key, timestamps);
    }
    // Drop timestamps that have left the rolling window. `<= cutoff` means the
    // slot becomes available exactly windowMs after it was consumed.
    let expired = 0;
    while (expired < timestamps.length && timestamps[expired] <= cutoff) expired += 1;
    if (expired > 0) timestamps.splice(0, expired);

    if (timestamps.length >= this.max) {
      const oldest = timestamps[0] ?? now;
      const resetAt = oldest + this.windowMs;
      return {
        allowed: false,
        limit: this.max,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil(Math.max(0, resetAt - now) / 1000)),
        resetAt,
        windowMs: this.windowMs,
        disabled: false,
      };
    }

    timestamps.push(now);
    return {
      allowed: true,
      limit: this.max,
      remaining: this.max - timestamps.length,
      retryAfterSeconds: 0,
      resetAt: (timestamps[0] ?? now) + this.windowMs,
      windowMs: this.windowMs,
      disabled: false,
    };
  }

  /** Inspect a key's budget without consuming a slot. */
  peek(key: string): RateLimitCheck {
    const now = this.now();
    if (this.max === 0) {
      return { allowed: true, limit: 0, remaining: 0, retryAfterSeconds: 0, resetAt: now + this.windowMs, windowMs: this.windowMs, disabled: true };
    }
    const cutoff = now - this.windowMs;
    const timestamps = (this.buckets.get(key) ?? []).filter((at) => at > cutoff);
    if (timestamps.length >= this.max) {
      const oldest = timestamps[0] ?? now;
      const resetAt = oldest + this.windowMs;
      return {
        allowed: false,
        limit: this.max,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil(Math.max(0, resetAt - now) / 1000)),
        resetAt,
        windowMs: this.windowMs,
        disabled: false,
      };
    }
    return {
      allowed: true,
      limit: this.max,
      remaining: this.max - timestamps.length,
      retryAfterSeconds: 0,
      resetAt: (timestamps[0] ?? now) + this.windowMs,
      windowMs: this.windowMs,
      disabled: false,
    };
  }

  /** Clear one key, or all keys when called without arguments. */
  reset(key?: string): void {
    if (key === undefined) this.buckets.clear();
    else this.buckets.delete(key);
  }

  /** Amortised cleanup so abandoned keys do not grow memory without bound. */
  private sweep(now: number): void {
    if (now - this.lastSweepAt < this.windowMs) return;
    this.lastSweepAt = now;
    const cutoff = now - this.windowMs;
    for (const [key, timestamps] of this.buckets) {
      if (timestamps.length === 0 || timestamps[timestamps.length - 1] <= cutoff) this.buckets.delete(key);
    }
  }
}

/* ------------------------------ Key helpers ------------------------------ */

function headerString(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

/** Client address as seen by Express (respects `trust proxy` only if the lead configures it). */
export function rateLimitClientIp(req: Request): string {
  const raw = req.ip || req.socket?.remoteAddress || 'unknown';
  return raw.replace(/^::ffff:/, '');
}

/** Admin APIs: per client IP. The admin console is same-origin and session-authenticated. */
export function rateLimitKeyByIp(req: Request): string {
  return `ip:${rateLimitClientIp(req)}`;
}

/**
 * Gateway APIs: per agent credential. The raw key/token is hashed before it is
 * used as an in-memory map key so a credential never sits in a limiter bucket
 * or diagnostic dump. Falls back to the client IP for unauthenticated traffic.
 */
export function rateLimitKeyByGatewayCredential(req: Request): string {
  const authorization = headerString(req.headers.authorization);
  const bearer = authorization?.startsWith('Bearer ') ? authorization.slice('Bearer '.length).trim() : '';
  const presented = bearer || (headerString(req.headers['x-api-key']) ?? '').trim();
  if (presented) {
    return `key:${createHash('sha256').update(presented, 'utf8').digest('hex').slice(0, 32)}`;
  }
  return `ip:${rateLimitClientIp(req)}`;
}

/* ------------------------------ Middleware ------------------------------- */

export type RateLimitScope = 'admin' | 'gateway';

export interface RateLimitMiddlewareOptions {
  limiter: SlidingWindowLimiter;
  /** Defaults to per-IP for admin and per-credential for gateway. */
  keyFn?: (req: Request, res: Response) => string;
  /** Caller-supplied 429 handler (e.g. to add an audit record). Must end the response. */
  onLimited?: (req: Request, res: Response, result: RateLimitCheck) => void;
  /** Optional observer for allowed requests. */
  onAllowed?: (req: Request, res: Response, result: RateLimitCheck) => void;
  scope?: RateLimitScope;
}

/**
 * Build an Express middleware. On rejection it sets `Retry-After` and
 * `RateLimit-*` headers and replies 429 with `error.code = 'RATE_LIMITED'`.
 * `onLimited` may replace the default JSON body with a protocol-specific one.
 */
export function createRateLimitMiddleware(options: RateLimitMiddlewareOptions) {
  const { limiter, scope = 'admin', onLimited, onAllowed } = options;
  const keyFn = options.keyFn ?? (scope === 'gateway' ? rateLimitKeyByGatewayCredential : rateLimitKeyByIp);

  return (req: Request, res: Response, next: NextFunction): void => {
    let result: RateLimitCheck;
    try {
      result = limiter.check(keyFn(req, res));
    } catch {
      // Limiter faults must not take down the gateway/admin API; the limiter is
      // a best-effort in-process protection and never the only control.
      next();
      return;
    }
    res.setHeader('RateLimit-Limit', String(result.limit));
    res.setHeader('RateLimit-Remaining', String(Math.max(0, result.remaining)));
    res.setHeader('RateLimit-Reset', String(Math.max(0, Math.ceil((result.resetAt - Date.now()) / 1000))));
    if (result.allowed) {
      onAllowed?.(req, res, result);
      next();
      return;
    }
    res.setHeader('Retry-After', String(result.retryAfterSeconds));
    if (onLimited) {
      onLimited(req, res, result);
      return;
    }
    if (scope === 'gateway') {
      res.status(429).json({
        error: {
          message: 'Rate limit exceeded; request was not executed (fail closed). Retry later.',
          type: 'rate_limit_error',
          code: 'RATE_LIMITED',
          retryAfterSeconds: result.retryAfterSeconds,
        },
      });
      return;
    }
    res.status(429).json({
      error: {
        code: 'RATE_LIMITED',
        message: 'Too many requests. Retry later.',
        details: { retryAfterSeconds: result.retryAfterSeconds, limit: result.limit, windowSeconds: Math.round(result.windowMs / 1000) },
      },
    });
  };
}

/** Admin API middleware: per-IP key, admin-shaped 429 body. */
export function createAdminRateLimitMiddleware(
  limiter: SlidingWindowLimiter,
  options: Omit<RateLimitMiddlewareOptions, 'limiter' | 'keyFn' | 'scope'> = {},
) {
  return createRateLimitMiddleware({ ...options, limiter, keyFn: rateLimitKeyByIp, scope: 'admin' });
}

/** Gateway middleware: per-credential key (hashed) falling back to IP, OpenAI-style 429 body. */
export function createGatewayRateLimitMiddleware(
  limiter: SlidingWindowLimiter,
  options: Omit<RateLimitMiddlewareOptions, 'limiter' | 'keyFn' | 'scope'> = {},
) {
  return createRateLimitMiddleware({ ...options, limiter, keyFn: rateLimitKeyByGatewayCredential, scope: 'gateway' });
}

/* ------------------------------ Config ----------------------------------- */

export interface RateLimitConfig {
  gatewayPerMin: number;
  adminPerMin: number;
  windowMs: number;
}

export interface RateLimitConfigSource {
  gatewayRatePerMin?: number;
  adminRatePerMin?: number;
}

function envNonNegativeInt(env: NodeJS.ProcessEnv, key: string, fallback: number): number {
  const raw = env[key];
  if (raw === undefined || raw.trim() === '') return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 && Number.isInteger(parsed) ? parsed : fallback;
}

/**
 * Resolve the effective per-minute limits. Precedence: explicit config fields
 * (`gatewayRatePerMin`/`adminRatePerMin`) -> environment -> defaults.
 * Invalid env values fall back to defaults rather than crashing the app.
 */
export function resolveRateLimitConfig(config?: RateLimitConfigSource, env: NodeJS.ProcessEnv = process.env): RateLimitConfig {
  return {
    gatewayPerMin: config?.gatewayRatePerMin ?? envNonNegativeInt(env, 'ASG_GATEWAY_RATE_PER_MIN', DEFAULT_GATEWAY_RATE_PER_MIN),
    adminPerMin: config?.adminRatePerMin ?? envNonNegativeInt(env, 'ASG_ADMIN_RATE_PER_MIN', DEFAULT_ADMIN_RATE_PER_MIN),
    windowMs: RATE_LIMIT_WINDOW_MS,
  };
}
