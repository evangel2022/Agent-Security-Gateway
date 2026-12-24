import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

/**
 * Application-level encryption for provider API keys and SSO client secrets.
 * AES-256-GCM with a key derived from ASG_CREDENTIAL_KEY (or a compatibility
 * derivation from ASG_API_KEY_PEPPER when the dedicated key is not configured).
 * Encrypted values are stored as `v1:<iv>:<tag>:<ciphertext>`; plaintext is
 * never returned by list/read APIs or written to logs/audit.
 */
export function deriveCredentialKey(material: string): Buffer {
  return createHash('sha256').update(`asg-credential-v1:${material}`, 'utf8').digest();
}

export function encryptSecret(plaintext: string, keyMaterial: string): string {
  const key = deriveCredentialKey(keyMaterial);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('base64url')}:${tag.toString('base64url')}:${ciphertext.toString('base64url')}`;
}

export function decryptSecret(blob: string, keyMaterial: string): string {
  const parts = blob.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') throw new Error('Unsupported encrypted secret format');
  const key = deriveCredentialKey(keyMaterial);
  const iv = Buffer.from(parts[1], 'base64url');
  const tag = Buffer.from(parts[2], 'base64url');
  const ciphertext = Buffer.from(parts[3], 'base64url');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

export function secretHint(plaintext: string): string {
  const trimmed = plaintext.trim();
  if (trimmed.length <= 8) return '••••';
  return `${trimmed.slice(0, 3)}…${trimmed.slice(-4)}`;
}
