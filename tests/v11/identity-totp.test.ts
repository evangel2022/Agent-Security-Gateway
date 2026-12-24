/**
 * Pure unit coverage for RFC 6238 TOTP + base32 + recovery-code hashing helpers.
 */
import { describe, expect, it } from 'vitest';
import {
  base32Decode,
  base32Encode,
  buildOtpauthUrl,
  generateTotp,
  generateTotpSecret,
  totpTimeStep,
  verifyTotp,
} from '../../server/security/totp';
import { generateRecoveryCodes, hashRecoveryCode, normalizeRecoveryCode } from '../../server/services/mfa-service';

// RFC 6238 Appendix B test secret: ASCII "12345678901234567890" in base32.
const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

describe('TOTP (RFC 6238, SHA1, 6 digits, 30s)', () => {
  it('matches RFC 6238 SHA1 test vectors (truncated to 6 digits)', () => {
    const vectors: Array<[number, string]> = [
      [59, '287082'],
      [1111111109, '081804'],
      [1111111111, '050471'],
      [1234567890, '005924'],
      [2000000000, '279037'],
      [20000000000, '353130'],
    ];
    for (const [seconds, expected] of vectors) {
      expect(generateTotp(RFC_SECRET, { timestamp: seconds * 1000 }), `T=${seconds}`).toBe(expected);
      expect(verifyTotp(RFC_SECRET, expected, { timestamp: seconds * 1000 }), `verify T=${seconds}`).toBe(true);
    }
  });

  it('accepts codes within ±1 time step and rejects codes outside the window', () => {
    const now = 1_700_000_000_000;
    const step = totpTimeStep(now);
    const previous = generateTotp(RFC_SECRET, { timestamp: (step - 1) * 30_000 });
    const next = generateTotp(RFC_SECRET, { timestamp: (step + 1) * 30_000 });
    const outside = generateTotp(RFC_SECRET, { timestamp: (step + 2) * 30_000 });
    expect(verifyTotp(RFC_SECRET, previous, { timestamp: now })).toBe(true);
    expect(verifyTotp(RFC_SECRET, next, { timestamp: now })).toBe(true);
    expect(verifyTotp(RFC_SECRET, outside, { timestamp: now })).toBe(false);
    expect(verifyTotp(RFC_SECRET, generateTotp(RFC_SECRET, { timestamp: now }), { timestamp: now })).toBe(true);
  });

  it('rejects malformed codes, invalid base32 and empty secrets', () => {
    const now = 1_700_000_000_000;
    const valid = generateTotp(RFC_SECRET, { timestamp: now });
    expect(verifyTotp(RFC_SECRET, '', { timestamp: now })).toBe(false);
    expect(verifyTotp(RFC_SECRET, 'abcdef', { timestamp: now })).toBe(false);
    expect(verifyTotp(RFC_SECRET, '12345', { timestamp: now })).toBe(false);
    expect(verifyTotp(RFC_SECRET, `${valid}0`, { timestamp: now })).toBe(false);
    expect(verifyTotp('NOT!BASE32', valid, { timestamp: now })).toBe(false);
    expect(verifyTotp('', valid, { timestamp: now })).toBe(false);
  });

  it('round-trips base32 and produces 160-bit secrets', () => {
    const bytes = Buffer.from('12345678901234567890', 'ascii');
    expect(base32Encode(bytes)).toBe(RFC_SECRET);
    expect(base32Decode(RFC_SECRET).toString('ascii')).toBe('12345678901234567890');
    // Lowercase, spaces and padding are tolerated on decode.
    expect(base32Decode('gezd gnbv gy3t qojq gezd gnbv gy3t qojq====').toString('ascii')).toBe('12345678901234567890');
    for (let i = 0; i < 25; i += 1) {
      const secret = generateTotpSecret();
      expect(secret).toMatch(/^[A-Z2-7]{32}$/);
      // Round-trip: a code generated from the secret verifies.
      expect(verifyTotp(secret, generateTotp(secret))).toBe(true);
    }
  });

  it('builds a standards-compliant otpauth URL without leaking anything else', () => {
    const url = buildOtpauthUrl({ secret: RFC_SECRET, accountName: 'alice@example.test', issuer: 'Agent Security Gateway' });
    expect(url.startsWith('otpauth://totp/')).toBe(true);
    const parsed = new URL(url);
    expect(parsed.searchParams.get('secret')).toBe(RFC_SECRET);
    expect(parsed.searchParams.get('algorithm')).toBe('SHA1');
    expect(parsed.searchParams.get('digits')).toBe('6');
    expect(parsed.searchParams.get('period')).toBe('30');
    expect(parsed.searchParams.get('issuer')).toBe('Agent Security Gateway');
  });
});

describe('recovery-code helpers', () => {
  it('generates 8 unique formatted codes and hashes them per-admin', () => {
    const codes = generateRecoveryCodes();
    expect(codes).toHaveLength(8);
    expect(new Set(codes).size).toBe(8);
    for (const code of codes) expect(code).toMatch(/^[A-Z2-7]{4}-[A-Z2-7]{4}$/);
    const a = hashRecoveryCode('adm-one', codes[0]);
    const b = hashRecoveryCode('adm-two', codes[0]);
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    // Normalization makes lookup tolerant of lowercase / separators.
    expect(hashRecoveryCode('adm-one', codes[0].toLowerCase().replace('-', ' '))).toBe(a);
    expect(normalizeRecoveryCode(`${codes[0].toLowerCase()} `)).toBe(codes[0].replace('-', ''));
  });
});
