import {
  createHash,
  createHmac,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto';

const SCRYPT_N = 16_384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;

export function randomId(prefix: string, bytes = 6): string {
  return `${prefix}-${randomBytes(bytes).toString('hex')}`;
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/** scrypt password hashing for the local administrator credential. */
export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const hash = scryptSync(password.normalize('NFKC'), salt, SCRYPT_KEYLEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('hex')}$${hash.toString('hex')}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  try {
    const [scheme, n, r, p, saltHex, hashHex] = stored.split('$');
    if (scheme !== 'scrypt' || !saltHex || !hashHex) return false;
    const expected = Buffer.from(hashHex, 'hex');
    const actual = scryptSync(password.normalize('NFKC'), Buffer.from(saltHex, 'hex'), expected.length, {
      N: Number(n),
      r: Number(r),
      p: Number(p),
    });
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

/** Agent API keys are stored only as a keyed hash; plaintext exists only in the creation response. */
export function hashApiKey(pepper: string, plaintextKey: string): string {
  return createHmac('sha256', pepper).update(plaintextKey, 'utf8').digest('hex');
}

export function generateApiKey(pepper: string): {
  keyId: string;
  plaintext: string;
  keyHash: string;
  prefix: string;
  lastFour: string;
} {
  const keyId = randomBytes(8).toString('hex');
  const secret = randomBytes(32).toString('base64url');
  const plaintext = `asg_${keyId}_${secret}`;
  return {
    keyId,
    plaintext,
    keyHash: hashApiKey(pepper, plaintext),
    prefix: plaintext.slice(0, 12),
    lastFour: plaintext.slice(-4),
  };
}

export function parseApiKey(plaintext: string): { keyId: string; secret: string } | null {
  const match = /^asg_([a-f0-9]{16})_([A-Za-z0-9_-]{20,})$/.exec(plaintext);
  if (!match) return null;
  return { keyId: match[1], secret: match[2] };
}

export function hashSessionToken(token: string): string {
  return sha256Hex(token);
}

export function safeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  try {
    return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

/** HMAC-signed short-lived value, used for nonce/CSRF-style comparisons where relevant. */
export function hmacHex(secret: string, value: string): string {
  return createHmac('sha256', secret).update(value).digest('hex');
}
