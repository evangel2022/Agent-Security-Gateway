import { randomBytes } from 'node:crypto';
import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import type { AuditService } from './audit-service';
import { getSetting } from './settings-service';
import { encryptSecret, decryptSecret } from '../security/secrets';
import { base32Encode, buildOtpauthUrl, generateTotpSecret, verifyTotp } from '../security/totp';
import { safeEqualHex, sha256Hex, verifyPassword } from '../security/crypto';
import { badRequest, conflict, forbidden, notFound } from '../http/errors';

export type MfaPolicy = 'optional' | 'required_privileged' | 'required_all';

export const MFA_POLICIES: MfaPolicy[] = ['optional', 'required_privileged', 'required_all'];
/** Roles that `required_privileged` forces to enroll in TOTP MFA. */
export const MFA_PRIVILEGED_ROLES = ['super_admin', 'security_admin', 'policy_admin', 'approver'];

const PENDING_TTL_MS = 10 * 60_000;
const RECOVERY_CODE_COUNT = 8;
export const RECOVERY_CODE_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function readMfaPolicy(db: AppDatabase): MfaPolicy {
  const value = getSetting<string>(db, 'mfaPolicy', 'optional');
  return MFA_POLICIES.includes(value as MfaPolicy) ? (value as MfaPolicy) : 'optional';
}

export function mfaRequiredForRole(policy: MfaPolicy, role: string): boolean {
  if (policy === 'required_all') return true;
  if (policy === 'required_privileged') return MFA_PRIVILEGED_ROLES.includes(role);
  return false;
}

export function normalizeRecoveryCode(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export function generateRecoveryCodes(count = RECOVERY_CODE_COUNT): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const raw = base32Encode(randomBytes(5));
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}`);
  }
  return codes;
}

export function hashRecoveryCode(adminId: string, code: string): string {
  return sha256Hex(`asg-mfa-recovery-v1:${adminId}:${normalizeRecoveryCode(code)}`);
}

/**
 * Consume a one-time recovery code. Returns true only when an unused matching
 * hash existed; the row is marked used atomically. Plaintext codes are never stored.
 */
export function consumeRecoveryCode(db: AppDatabase, adminId: string, code: string): boolean {
  const normalized = normalizeRecoveryCode(code);
  if (normalized.length < 6) return false;
  const hash = hashRecoveryCode(adminId, normalized);
  const rows = db.all<{ id: number; code_hash: string }>('SELECT id, code_hash FROM admin_recovery_codes WHERE admin_id = ? AND used_at IS NULL', adminId);
  let matchedId: number | null = null;
  for (const row of rows) {
    if (safeEqualHex(row.code_hash, hash)) matchedId = row.id;
  }
  if (matchedId === null) return false;
  const result = db.run('UPDATE admin_recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL', new Date().toISOString(), matchedId);
  return result.changes === 1;
}

interface AdminMfaRow {
  id: string;
  username: string;
  display_name: string;
  role: string;
  password_hash: string;
  mfa_enabled: number;
  mfa_secret_enc: string | null;
  mfa_pending_secret_enc: string | null;
  mfa_pending_expires_at: string | null;
}

export interface MfaStatus {
  mfaEnabled: boolean;
  pendingEnrollment: boolean;
  recoveryCodesRemaining: number;
  policy: MfaPolicy;
}

export interface MfaSetupResult {
  secret: string;
  otpauthUrl: string;
  expiresAt: string;
  pendingEnrollment: true;
}

export class MfaService {
  constructor(
    private readonly db: AppDatabase,
    private readonly config: AppConfig,
    private readonly audit: AuditService,
  ) {}

  private requireAdmin(adminId: string): AdminMfaRow {
    const row = this.db.get<AdminMfaRow>(
      'SELECT id, username, display_name, role, password_hash, mfa_enabled, mfa_secret_enc, mfa_pending_secret_enc, mfa_pending_expires_at FROM admin_users WHERE id = ?',
      adminId,
    );
    if (!row) throw notFound('ADMIN_USER_NOT_FOUND', `Administrator ${adminId} was not found.`);
    return row;
  }

  private decrypt(value: string | null): string | null {
    if (!value) return null;
    try {
      return decryptSecret(value, this.config.credentialKey);
    } catch {
      return null;
    }
  }

  status(adminId: string): MfaStatus {
    const row = this.requireAdmin(adminId);
    const now = new Date().toISOString();
    const pending = Boolean(row.mfa_pending_secret_enc && row.mfa_pending_expires_at && row.mfa_pending_expires_at > now);
    const remaining = this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM admin_recovery_codes WHERE admin_id = ? AND used_at IS NULL', adminId)?.count ?? 0;
    return {
      mfaEnabled: Boolean(row.mfa_enabled),
      pendingEnrollment: pending,
      recoveryCodesRemaining: Number(remaining),
      policy: readMfaPolicy(this.db),
    };
  }

  setup(adminId: string): MfaSetupResult {
    const row = this.requireAdmin(adminId);
    if (row.mfa_enabled) throw conflict('MFA_ALREADY_ENABLED', 'TOTP MFA is already enabled for this account. Disable it before enrolling again.');
    const secret = generateTotpSecret(20);
    const expiresAt = new Date(Date.now() + PENDING_TTL_MS).toISOString();
    this.db.tx(() => {
      this.db.run(
        'UPDATE admin_users SET mfa_pending_secret_enc = ?, mfa_pending_expires_at = ?, updated_at = ? WHERE id = ?',
        encryptSecret(secret, this.config.credentialKey),
        expiresAt,
        new Date().toISOString(),
        adminId,
      );
      this.audit.append({
        event_type: 'admin.mfa_setup_started',
        stage: 'system',
        action: 'TOTP MFA enrollment started',
        summary: `${row.display_name} started TOTP MFA enrollment. The pending secret is encrypted and is not active until a valid code is verified.`,
        outcome: 'success',
        actor: row.display_name,
        identity_id: null,
        metadata_json: JSON.stringify({ adminId, expiresAt }),
      });
    });
    return {
      secret,
      otpauthUrl: buildOtpauthUrl({ secret, accountName: row.username, issuer: 'Agent Security Gateway' }),
      expiresAt,
      pendingEnrollment: true,
    };
  }

  enable(adminId: string, code: string, actor: string): { mfaEnabled: true; recoveryCodes: string[]; recoveryCodesRemaining: number } {
    const row = this.requireAdmin(adminId);
    if (row.mfa_enabled) throw conflict('MFA_ALREADY_ENABLED', 'TOTP MFA is already enabled for this account.');
    if (!row.mfa_pending_secret_enc || !row.mfa_pending_expires_at) throw badRequest('MFA_SETUP_REQUIRED', 'Start MFA setup before enabling it.');
    if (row.mfa_pending_expires_at <= new Date().toISOString()) {
      this.db.run('UPDATE admin_users SET mfa_pending_secret_enc = NULL, mfa_pending_expires_at = NULL WHERE id = ?', adminId);
      throw badRequest('MFA_SETUP_EXPIRED', 'The pending MFA enrollment expired. Start setup again.');
    }
    const secret = this.decrypt(row.mfa_pending_secret_enc);
    if (!secret || !verifyTotp(secret, String(code ?? ''))) {
      this.audit.append({
        event_type: 'admin.mfa_enable_failed',
        stage: 'system',
        action: 'TOTP MFA enrollment code rejected',
        summary: `TOTP enrollment code was rejected for ${row.display_name}; MFA remains disabled.`,
        outcome: 'failed',
        actor: row.display_name,
        error_code: 'MFA_CODE_INVALID',
        metadata_json: JSON.stringify({ adminId }),
      });
      throw badRequest('MFA_CODE_INVALID', 'The TOTP code is invalid or outside the allowed time window.');
    }
    const recoveryCodes = generateRecoveryCodes(RECOVERY_CODE_COUNT);
    const now = new Date().toISOString();
    this.db.tx(() => {
      this.db.run(
        'UPDATE admin_users SET mfa_enabled = 1, mfa_secret_enc = ?, mfa_pending_secret_enc = NULL, mfa_pending_expires_at = NULL, mfa_enabled_at = ?, updated_at = ? WHERE id = ?',
        encryptSecret(secret, this.config.credentialKey),
        now,
        now,
        adminId,
      );
      this.db.run('DELETE FROM admin_recovery_codes WHERE admin_id = ?', adminId);
      for (const recoveryCode of recoveryCodes) {
        this.db.run('INSERT INTO admin_recovery_codes (admin_id, code_hash, created_at) VALUES (?, ?, ?)', adminId, hashRecoveryCode(adminId, recoveryCode), now);
      }
      this.audit.append({
        event_type: 'admin.mfa_enabled',
        stage: 'system',
        action: 'TOTP MFA enabled',
        summary: `${row.display_name} enrolled TOTP MFA and generated ${recoveryCodes.length} one-time recovery codes (shown once, stored only as hashes).`,
        outcome: 'success',
        actor,
        metadata_json: JSON.stringify({ adminId, recoveryCodesGenerated: recoveryCodes.length }),
      });
    });
    return { mfaEnabled: true, recoveryCodes, recoveryCodesRemaining: recoveryCodes.length };
  }

  disable(adminId: string, currentPassword: string, code: string, actor: string): { mfaEnabled: false; recoveryCodesRemaining: 0 } {
    const row = this.requireAdmin(adminId);
    if (!row.mfa_enabled) throw conflict('MFA_NOT_ENABLED', 'TOTP MFA is not enabled for this account.');
    if (mfaRequiredForRole(readMfaPolicy(this.db), row.role)) {
      throw forbidden('MFA_REQUIRED_BY_POLICY', 'MFA is required for this role by the current mfaPolicy; it cannot be disabled.');
    }
    if (!verifyPassword(String(currentPassword ?? ''), row.password_hash)) {
      this.audit.append({
        event_type: 'admin.mfa_disable_failed',
        stage: 'system',
        action: 'TOTP MFA disable rejected',
        summary: `MFA disable was rejected for ${row.display_name}: current password verification failed.`,
        outcome: 'failed',
        actor,
        error_code: 'INVALID_CURRENT_PASSWORD',
        metadata_json: JSON.stringify({ adminId }),
      });
      throw badRequest('INVALID_CURRENT_PASSWORD', 'Current password is incorrect.');
    }
    const secret = this.decrypt(row.mfa_secret_enc);
    if (!secret || !verifyTotp(secret, String(code ?? ''))) {
      this.audit.append({
        event_type: 'admin.mfa_disable_failed',
        stage: 'system',
        action: 'TOTP MFA disable rejected',
        summary: `MFA disable was rejected for ${row.display_name}: TOTP code verification failed.`,
        outcome: 'failed',
        actor,
        error_code: 'MFA_CODE_INVALID',
        metadata_json: JSON.stringify({ adminId }),
      });
      throw badRequest('MFA_CODE_INVALID', 'The TOTP code is invalid or outside the allowed time window.');
    }
    this.db.tx(() => {
      this.db.run(
        'UPDATE admin_users SET mfa_enabled = 0, mfa_secret_enc = NULL, mfa_pending_secret_enc = NULL, mfa_pending_expires_at = NULL, mfa_enabled_at = NULL, updated_at = ? WHERE id = ?',
        new Date().toISOString(),
        adminId,
      );
      this.db.run('DELETE FROM admin_recovery_codes WHERE admin_id = ?', adminId);
      this.audit.append({
        event_type: 'admin.mfa_disabled',
        stage: 'system',
        action: 'TOTP MFA disabled',
        summary: `${row.display_name} disabled TOTP MFA and invalidated all recovery codes.`,
        outcome: 'success',
        actor,
        metadata_json: JSON.stringify({ adminId }),
      });
    });
    return { mfaEnabled: false, recoveryCodesRemaining: 0 };
  }
}

export { generateTotpSecret };
