/**
 * RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30s period) with RFC 4648 base32 secrets.
 * Local-only, no external service. Secrets/codes are never logged by this module.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const TOTP_DIGITS = 6;
export const TOTP_PERIOD_SECONDS = 30;
export const TOTP_ALGORITHM = 'sha1';

export function base32Encode(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

export function base32Decode(input: string): Buffer {
  const normalized = input.toUpperCase().replace(/[\s=-]/g, '');
  if (!normalized) return Buffer.alloc(0);
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of normalized) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index < 0) throw new Error('Invalid base32 character');
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/** Generate a random base32 TOTP secret (default 160 bits, the RFC 4226 recommendation). */
export function generateTotpSecret(bytes = 20): string {
  return base32Encode(randomBytes(bytes));
}

export interface TotpOptions {
  /** Unix milliseconds. Defaults to Date.now(). */
  timestamp?: number;
  digits?: number;
  periodSeconds?: number;
}

export function totpTimeStep(timestampMs: number = Date.now(), periodSeconds: number = TOTP_PERIOD_SECONDS): number {
  return Math.floor(timestampMs / 1000 / periodSeconds);
}

function hotp(secret: Buffer, counter: number, digits: number): string {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', secret).update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary = ((digest[offset] & 0x7f) << 24) | (digest[offset + 1] << 16) | (digest[offset + 2] << 8) | digest[offset + 3];
  return String(binary % 10 ** digits).padStart(digits, '0');
}

export function generateTotp(secret: string, options: TotpOptions = {}): string {
  const digits = options.digits ?? TOTP_DIGITS;
  const period = options.periodSeconds ?? TOTP_PERIOD_SECONDS;
  const step = totpTimeStep(options.timestamp ?? Date.now(), period);
  return hotp(base32Decode(secret), step, digits);
}

function safeCodeEqual(expected: string, presented: string): boolean {
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(presented, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export interface VerifyTotpOptions extends TotpOptions {
  /** Number of time steps tolerated before/after the current step. Default ±1. */
  window?: number;
}

/** Verify a 6-digit TOTP code within ±window time steps. */
export function verifyTotp(secret: string, code: string, options: VerifyTotpOptions = {}): boolean {
  const trimmed = code.trim().replace(/\s+/g, '');
  if (!/^\d{6}$/.test(trimmed)) return false;
  const digits = options.digits ?? TOTP_DIGITS;
  const period = options.periodSeconds ?? TOTP_PERIOD_SECONDS;
  const window = options.window ?? 1;
  let key: Buffer;
  try {
    key = base32Decode(secret);
  } catch {
    return false;
  }
  if (key.length === 0) return false;
  const now = options.timestamp ?? Date.now();
  let matched = false;
  for (let delta = -window; delta <= window; delta += 1) {
    const step = totpTimeStep(now, period) + delta;
    if (step < 0) continue;
    const expected = hotp(key, step, digits);
    // Evaluate every candidate so timing does not reveal early matches.
    if (safeCodeEqual(expected, trimmed)) matched = true;
  }
  return matched;
}

export function buildOtpauthUrl(params: { secret: string; accountName: string; issuer?: string; digits?: number; periodSeconds?: number }): string {
  const issuer = params.issuer ?? 'Agent Security Gateway';
  const label = encodeURIComponent(`${issuer}:${params.accountName}`);
  const query = new URLSearchParams({
    secret: params.secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(params.digits ?? TOTP_DIGITS),
    period: String(params.periodSeconds ?? TOTP_PERIOD_SECONDS),
  });
  return `otpauth://totp/${label}?${query.toString()}`;
}
