import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import type { AuditService } from './audit-service';
import {
  generateApiKey,
  hashApiKey,
  hashPassword,
  hashSessionToken,
  parseApiKey,
  randomId,
  randomToken,
  safeEqualHex,
  verifyPassword,
} from '../security/crypto';
import { badRequest, conflict, forbidden, notFound, tooManyRequests, unauthorized } from '../http/errors';
import { ROLE_DEFINITIONS, isKnownRole } from '../security/rbac';
import { decryptSecret } from '../security/secrets';
import { verifyTotp } from '../security/totp';
import { consumeRecoveryCode, mfaRequiredForRole, readMfaPolicy } from './mfa-service';

export interface AdminUser {
  id: string;
  username: string;
  displayName: string;
  role: string;
  identityId: string;
  email: string | null;
  mfaEnabled: boolean;
  status: string;
}

export interface AdminUserView {
  id: string;
  username: string;
  displayName: string;
  email: string | null;
  role: string;
  roleName: string;
  identityId: string;
  status: 'active' | 'disabled';
  mfaEnabled: boolean;
  lockedUntil: string | null;
  lastLoginAt: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  mustChangePassword: boolean;
}

export interface AdminSession {
  admin: AdminUser;
  csrfToken: string;
  expiresAt: string;
}

interface AdminRow {
  id: string;
  username: string;
  display_name: string;
  password_hash: string;
  role: string;
  identity_id: string;
  status: string;
  email: string | null;
  mfa_enabled: number;
  created_at: string;
  updated_at: string | null;
  last_login_at: string | null;
  must_change_password: number;
  failed_login_count: number;
  locked_until: string | null;
  mfa_secret_enc: string | null;
  sso_provider_id?: string | null;
  sso_subject?: string | null;
}

interface SessionRow {
  token_hash: string;
  admin_id: string;
  csrf_token: string;
  created_at: string;
  expires_at: string;
}

interface AgentRow {
  id: string;
  name: string;
  identity_id: string;
  status: string;
  allowed_model_ids_json: string;
  allowed_tool_ids_json: string;
  data_source_ids_json: string;
  risk_level: string;
  tags_json: string;
}

interface IdentityRow {
  id: string;
  display_name: string;
  principal: string;
  type: string;
  agent_id: string | null;
  owner: string;
  role: string;
  auth_method: string;
  credential_hint: string;
  scopes_json: string;
  risk_level: string;
  last_authenticated: string | null;
  status: string;
  attestation: string;
  policy_ids_json: string;
  expires_at: string | null;
  mfa: number;
}

interface ApiKeyRow {
  id: string;
  agent_id: string;
  identity_id: string;
  name: string;
  key_hash: string;
  key_prefix: string;
  last_four: string;
  scopes_json: string;
  status: 'active' | 'disabled' | 'revoked' | 'rotated';
  created_at: string;
  created_by: string;
  expires_at: string | null;
  last_used_at: string | null;
  rotated_from: string | null;
  revoked_at: string | null;
  revoked_reason: string | null;
  rotated_to: string | null;
}

export interface ApiKeyMetadata {
  id: string;
  agentId: string;
  agentName: string;
  identityId: string;
  identityName: string;
  name: string;
  prefix: string;
  lastFour: string;
  scopes: string[];
  status: ApiKeyRow['status'];
  createdAt: string;
  createdBy: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  rotatedFrom: string | null;
  rotatedTo: string | null;
  revokedAt: string | null;
  revokedReason: string | null;
}

export interface AgentAuthContext {
  agent: AgentRow & { allowedModelIds: string[]; allowedToolIds: string[]; dataSourceIds: string[]; tags: string[] };
  identity: IdentityRow & { scopes: string[] };
  key: { id: string; name: string; scopes: string[]; keyPrefix: string };
  rawKeyId: string;
}

export interface CreateKeyInput {
  name: string;
  scopes?: string[];
  expiresAt?: string | null;
}

const VALID_SCOPES = ['models:invoke', 'tools:list', 'tools:invoke'];
const MAX_LOGIN_FAILURES = 5;
const LOGIN_WINDOW_MS = 5 * 60_000;
const DB_MAX_LOGIN_FAILURES = 5;
const DB_LOCK_MS = 15 * 60_000;
const MFA_CHALLENGE_TTL_MS = 5 * 60_000;
const MFA_MAX_ATTEMPTS = 5;
const MIN_PASSWORD_LENGTH = 12;

export interface LoginSessionResult {
  token: string;
  csrfToken: string;
  user: AdminUser;
  expiresAt: string;
}

export interface LoginMfaChallengeResult {
  mfaRequired: true;
  challengeToken: string;
  expiresAt: string;
}

export type LoginResult = LoginSessionResult | LoginMfaChallengeResult;

export interface AdminActorContext {
  id: string;
  identityId: string;
  role: string;
  displayName: string;
}

export interface CreateAdminUserInput {
  username: string;
  displayName: string;
  email?: string | null;
  role: string;
  password?: string;
  generatePassword?: boolean;
  identityId?: string | null;
}

export interface UpdateAdminUserInput {
  displayName?: string;
  email?: string | null;
  role?: string;
  status?: 'active' | 'disabled';
}

export function roleDisplayName(role: string): string {
  return ROLE_DEFINITIONS.find((definition) => definition.key === role)?.name ?? role;
}

function normalizeEmail(value: unknown): string | null {
  if (value === undefined || value === null || value === '') return null;
  return String(value).trim().toLowerCase();
}

function validateEmail(email: string | null): void {
  if (email === null) return;
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw badRequest('INVALID_EMAIL', 'email must be a valid email address.');
}

function generateTemporaryPassword(): string {
  // 18 random bytes → 24 base64url chars; always >= 12 chars, never persisted in plaintext.
  return `Tmp-${randomToken(15)}-${randomToken(4)}`;
}

function validatePasswordStrength(password: unknown): string {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    throw badRequest('WEAK_PASSWORD', `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
  }
  if (password.length > 256) throw badRequest('WEAK_PASSWORD', 'Password is too long.');
  return password;
}

export class AuthService {
  private readonly loginFailures = new Map<string, { count: number; firstAt: number }>();
  private readonly dummyHash = hashPassword('not-a-real-local-password');

  constructor(
    private readonly db: AppDatabase,
    private readonly config: AppConfig,
    private readonly audit: AuditService,
  ) {}

  private adminFromRow(row: AdminRow): AdminUser {
    return {
      id: row.id,
      username: row.username,
      displayName: row.display_name,
      role: row.role,
      identityId: row.identity_id,
      email: row.email ?? null,
      mfaEnabled: Boolean(row.mfa_enabled),
      status: row.status,
    };
  }

  private failureKey(username: string, ip: string): string {
    return `${username.toLowerCase()}|${ip}`;
  }

  private recordLoginFailure(key: string): void {
    const now = Date.now();
    const entry = this.loginFailures.get(key);
    if (!entry || now - entry.firstAt > LOGIN_WINDOW_MS) {
      this.loginFailures.set(key, { count: 1, firstAt: now });
      return;
    }
    entry.count += 1;
  }

  private isLoginLimited(key: string): boolean {
    const entry = this.loginFailures.get(key);
    if (!entry) return false;
    if (Date.now() - entry.firstAt > LOGIN_WINDOW_MS) {
      this.loginFailures.delete(key);
      return false;
    }
    return entry.count >= MAX_LOGIN_FAILURES;
  }

  /** Clear in-memory login failure counters for a username (used by the admin unlock endpoint). */
  clearLoginFailures(username: string): void {
    const prefix = `${username.toLowerCase()}|`;
    for (const key of [...this.loginFailures.keys()]) {
      if (key.startsWith(prefix)) this.loginFailures.delete(key);
    }
  }

  private resetDbFailures(adminId: string): void {
    this.db.run('UPDATE admin_users SET failed_login_count = 0, locked_until = NULL WHERE id = ?', adminId);
  }

  /** Record a failed credential/OTP attempt in the DB lockout counters. Returns true when this attempt tripped the lock. */
  private recordDbFailure(row: Pick<AdminRow, 'id' | 'failed_login_count' | 'display_name'>, auditActor: string, ip: string, errorCode: string): boolean {
    const now = Date.now();
    const count = Number(row.failed_login_count ?? 0) + 1;
    const locked = count >= DB_MAX_LOGIN_FAILURES;
    const nowIso = new Date(now).toISOString();
    this.db.run(
      'UPDATE admin_users SET failed_login_count = ?, last_failed_login_at = ?, locked_until = ? WHERE id = ?',
      count,
      nowIso,
      locked ? new Date(now + DB_LOCK_MS).toISOString() : null,
      row.id,
    );
    if (locked) {
      this.audit.append({
        event_type: 'admin.account_locked',
        stage: 'system',
        action: 'Admin account locked after repeated failures',
        summary: `Administrator ${row.display_name} was locked for 15 minutes after ${count} failed authentication attempts from ${ip}.`,
        outcome: 'blocked',
        actor: 'Authentication Service',
        source_ip: ip,
        error_code: errorCode,
        metadata_json: JSON.stringify({ adminId: row.id, failedAttempts: count, lockMinutes: 15 }),
      });
    }
    return locked;
  }

  login(username: string, password: string, ip: string, userAgent: string): LoginResult {
    const key = this.failureKey(username, ip);
    if (this.isLoginLimited(key)) {
      this.audit.append({
        event_type: 'admin.login_rate_limited',
        stage: 'system',
        action: 'Admin login rate limited',
        summary: `Admin login from ${ip} was rate limited after repeated failures.`,
        outcome: 'blocked',
        actor: 'Authentication Service',
        source_ip: ip,
        error_code: 'LOGIN_RATE_LIMITED',
      });
      throw tooManyRequests('LOGIN_RATE_LIMITED', 'Too many failed login attempts. Try again later.', 60);
    }
    const row = this.db.get<AdminRow>('SELECT * FROM admin_users WHERE username = ?', username);
    const nowIso = new Date().toISOString();
    if (row?.locked_until && row.locked_until > nowIso) {
      this.audit.append({
        event_type: 'admin.login_locked',
        stage: 'system',
        action: 'Admin login blocked — account locked',
        summary: `Admin login for "${row.username}" from ${ip} was blocked because the account is locked until ${row.locked_until}.`,
        outcome: 'blocked',
        actor: 'Authentication Service',
        source_ip: ip,
        error_code: 'ACCOUNT_LOCKED',
        metadata_json: JSON.stringify({ adminId: row.id, lockedUntil: row.locked_until }),
      });
      throw tooManyRequests('ACCOUNT_LOCKED', 'Account is temporarily locked after repeated failed sign-in attempts. Try again later or ask a super admin to unlock it.', 900);
    }
    const valid = row && row.status === 'active' && verifyPassword(password, row.password_hash);
    if (!row) verifyPassword(password, this.dummyHash);
    if (!valid || !row) {
      this.recordLoginFailure(key);
      if (row) this.recordDbFailure(row, row.display_name, ip, 'INVALID_CREDENTIALS');
      this.audit.append({
        event_type: 'admin.login_failed',
        stage: 'system',
        action: 'Admin login failed',
        summary: `Failed admin login for username "${username.slice(0, 60)}" from ${ip}.`,
        outcome: 'failed',
        actor: 'Authentication Service',
        source_ip: ip,
        error_code: 'INVALID_CREDENTIALS',
        metadata_json: JSON.stringify({ username: username.slice(0, 60) }),
      });
      throw unauthorized('INVALID_CREDENTIALS', 'Invalid username or password.');
    }
    this.loginFailures.delete(key);
    const mfaPolicy = readMfaPolicy(this.db);
    if (row.mfa_enabled) {
      const challengeToken = randomToken(32);
      const expiresAt = new Date(Date.now() + MFA_CHALLENGE_TTL_MS).toISOString();
      const createdAt = new Date().toISOString();
      this.db.tx(() => {
        this.db.run('DELETE FROM admin_mfa_challenges WHERE expires_at <= ?', createdAt);
        this.db.run(
          'INSERT INTO admin_mfa_challenges (token_hash, admin_id, created_at, expires_at, attempts, ip, user_agent) VALUES (?, ?, ?, ?, 0, ?, ?)',
          hashSessionToken(challengeToken),
          row.id,
          createdAt,
          expiresAt,
          ip,
          userAgent.slice(0, 300),
        );
        this.audit.append({
          event_type: 'admin.login_mfa_challenge',
          stage: 'system',
          action: 'Admin MFA challenge issued',
          summary: `Password verified for ${row.display_name}; a one-time TOTP challenge was issued from ${ip}. No session was created.`,
          outcome: 'pending',
          actor: row.display_name,
          source_ip: ip,
          metadata_json: JSON.stringify({ adminId: row.id, expiresAt }),
        });
      });
      return { mfaRequired: true, challengeToken, expiresAt };
    }
    if (mfaRequiredForRole(mfaPolicy, row.role)) {
      // Valid credentials, but the account has not enrolled in mandatory MFA. No session is issued.
      this.resetDbFailures(row.id);
      this.audit.append({
        event_type: 'admin.login_mfa_enrollment_required',
        stage: 'system',
        action: 'Admin login blocked — MFA enrollment required',
        summary: `Valid password for ${row.display_name} (${row.role}) but MFA enrollment is required by mfaPolicy "${mfaPolicy}". No session was created.`,
        outcome: 'blocked',
        actor: 'Authentication Service',
        source_ip: ip,
        error_code: 'MFA_ENROLLMENT_REQUIRED',
        metadata_json: JSON.stringify({ adminId: row.id, role: row.role, mfaPolicy }),
      });
      throw forbidden('MFA_ENROLLMENT_REQUIRED', 'Multi-factor authentication enrollment is required for this account before sign-in. Contact an administrator.');
    }
    return this.issueSessionForRow(row, ip, userAgent, 'password');
  }

  private issueSessionForRow(row: AdminRow, ip: string, userAgent: string, method: 'password' | 'mfa' | 'oidc', metadata: Record<string, unknown> = {}): LoginSessionResult {
    const token = randomToken(32);
    const csrfToken = randomToken(24);
    const now = Date.now();
    const expiresAt = new Date(now + this.config.sessionTtlHours * 3_600_000).toISOString();
    const createdAt = new Date(now).toISOString();
    this.db.tx(() => {
      // Expired sessions are cleaned up when a new login occurs.
      this.db.run('DELETE FROM admin_sessions WHERE expires_at <= ?', createdAt);
      this.db.run('DELETE FROM admin_mfa_challenges WHERE expires_at <= ?', createdAt);
      this.db.run(
        'INSERT INTO admin_sessions (token_hash, admin_id, csrf_token, created_at, expires_at, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)',
        hashSessionToken(token),
        row.id,
        csrfToken,
        createdAt,
        expiresAt,
        ip,
        userAgent.slice(0, 300),
      );
      this.db.run('UPDATE admin_users SET last_login_at = ?, failed_login_count = 0, locked_until = NULL WHERE id = ?', createdAt, row.id);
      this.audit.append({
        event_type: 'admin.login_succeeded',
        stage: 'system',
        action: 'Admin login succeeded',
        summary: `Local operator ${row.display_name} signed in from ${ip}${method === 'password' ? '' : method === 'mfa' ? ' using TOTP MFA' : ' via OIDC SSO'}.`,
        outcome: 'success',
        actor: row.display_name,
        source_ip: ip,
        metadata_json: JSON.stringify({ method, ...metadata }),
      });
    });
    return { token, csrfToken, user: this.adminFromRow(row), expiresAt };
  }

  /** Issue an admin session for an already-authenticated principal (MFA / OIDC paths). */
  createSessionForAdmin(adminId: string, ip: string, userAgent: string, method: 'mfa' | 'oidc' | 'password', metadata: Record<string, unknown> = {}): LoginSessionResult {
    const row = this.db.get<AdminRow>('SELECT * FROM admin_users WHERE id = ?', adminId);
    if (!row) throw unauthorized('ACCOUNT_NOT_FOUND', 'Administrator account no longer exists.');
    if (row.status !== 'active') throw forbidden('ACCOUNT_DISABLED', 'Administrator account is disabled.');
    return this.issueSessionForRow(row, ip, userAgent, method, metadata);
  }

  /**
   * Complete an MFA login challenge with a TOTP code or a one-time recovery code.
   * Challenges are single-use, expire after 5 minutes and allow at most 5 attempts.
   */
  verifyMfaChallenge(challengeToken: string, input: { code?: string; recoveryCode?: string }, ip: string, userAgent: string): LoginSessionResult {
    const token = typeof challengeToken === 'string' ? challengeToken.trim() : '';
    if (!token) throw badRequest('MFA_CHALLENGE_REQUIRED', 'challengeToken is required.');
    const hash = hashSessionToken(token);
    const row = this.db.get<AdminRow & { challenge_expires_at: string; challenge_attempts: number }>(
      `SELECT u.*, c.expires_at AS challenge_expires_at, c.attempts AS challenge_attempts
       FROM admin_mfa_challenges c JOIN admin_users u ON u.id = c.admin_id WHERE c.token_hash = ?`,
      hash,
    );
    if (!row) throw unauthorized('MFA_CHALLENGE_INVALID', 'MFA challenge is invalid or has already been used. Sign in again.');
    const nowIso = new Date().toISOString();
    if (row.challenge_expires_at <= nowIso) {
      this.db.run('DELETE FROM admin_mfa_challenges WHERE token_hash = ?', hash);
      this.audit.append({
        event_type: 'admin.mfa_failed',
        stage: 'system',
        action: 'Admin MFA challenge expired',
        summary: `Expired MFA challenge rejected for ${row.display_name} from ${ip}.`,
        outcome: 'failed',
        actor: 'Authentication Service',
        source_ip: ip,
        error_code: 'MFA_CHALLENGE_EXPIRED',
        metadata_json: JSON.stringify({ adminId: row.id }),
      });
      throw unauthorized('MFA_CHALLENGE_EXPIRED', 'MFA challenge has expired. Sign in again.');
    }
    if (Number(row.challenge_attempts) >= MFA_MAX_ATTEMPTS) {
      this.audit.append({
        event_type: 'admin.mfa_failed',
        stage: 'system',
        action: 'Admin MFA challenge attempt limit reached',
        summary: `MFA challenge for ${row.display_name} from ${ip} exceeded the attempt limit.`,
        outcome: 'blocked',
        actor: 'Authentication Service',
        source_ip: ip,
        error_code: 'MFA_ATTEMPTS_EXCEEDED',
        metadata_json: JSON.stringify({ adminId: row.id }),
      });
      throw tooManyRequests('MFA_ATTEMPTS_EXCEEDED', 'Too many invalid MFA codes for this challenge. Sign in again.', 300);
    }
    if (row.status !== 'active') throw unauthorized('MFA_CHALLENGE_INVALID', 'Administrator account is not active.');
    const recoveryCode = typeof input.recoveryCode === 'string' ? input.recoveryCode.trim() : '';
    const code = typeof input.code === 'string' ? input.code.trim() : '';
    if (!recoveryCode && !code) throw badRequest('MFA_CODE_REQUIRED', 'Provide a TOTP code or a recovery code.');

    let verified = false;
    let method: 'totp' | 'recovery_code' = 'totp';
    let failureCode = 'MFA_CODE_INVALID';
    if (recoveryCode) {
      method = 'recovery_code';
      verified = consumeRecoveryCode(this.db, row.id, recoveryCode);
      failureCode = 'MFA_RECOVERY_CODE_INVALID';
    } else {
      const secret = row.mfa_secret_enc ? (() => { try { return decryptSecret(row.mfa_secret_enc as string, this.config.credentialKey); } catch { return null; } })() : null;
      verified = Boolean(secret && verifyTotp(secret, code));
    }
    if (!verified) {
      const nextAttempts = Number(row.challenge_attempts) + 1;
      let lockedNow = false;
      this.db.tx(() => {
        this.db.run('UPDATE admin_mfa_challenges SET attempts = ? WHERE token_hash = ?', nextAttempts, hash);
        lockedNow = this.recordDbFailure(row, row.display_name, ip, failureCode);
        this.audit.append({
          event_type: 'admin.mfa_failed',
          stage: 'system',
          action: 'Admin MFA verification failed',
          summary: `Invalid ${method === 'recovery_code' ? 'recovery code' : 'TOTP code'} for ${row.display_name} from ${ip}. Attempts: ${nextAttempts}/${MFA_MAX_ATTEMPTS}.`,
          outcome: 'failed',
          actor: 'Authentication Service',
          source_ip: ip,
          error_code: failureCode,
          metadata_json: JSON.stringify({ adminId: row.id, attempts: nextAttempts, method, lockedNow }),
        });
      });
      if (lockedNow || nextAttempts >= MFA_MAX_ATTEMPTS) {
        throw tooManyRequests('MFA_ATTEMPTS_EXCEEDED', 'Too many invalid MFA codes for this challenge. Sign in again.', 300);
      }
      throw unauthorized(failureCode, method === 'recovery_code' ? 'Recovery code is invalid or has already been used.' : 'The TOTP code is invalid or outside the allowed time window.');
    }
    // Success: consume the challenge (single-use), invalidate sibling challenges and issue the session atomically.
    return this.db.tx(() => {
      const result = this.createSessionForAdmin(row.id, ip, userAgent, 'mfa', { method, adminId: row.id });
      this.db.run('DELETE FROM admin_mfa_challenges WHERE admin_id = ?', row.id);
      this.audit.append({
        event_type: 'admin.mfa_success',
        stage: 'system',
        action: 'Admin MFA verification succeeded',
        summary: `MFA verified for ${row.display_name} from ${ip} using ${method === 'recovery_code' ? 'a one-time recovery code' : 'TOTP'}.`,
        outcome: 'success',
        actor: row.display_name,
        source_ip: ip,
        metadata_json: JSON.stringify({ adminId: row.id, method }),
      });
      return result;
    });
  }

  getSession(token: string | undefined): AdminSession | null {
    if (!token) return null;
    const hash = hashSessionToken(token);
    const row = this.db.get<SessionRow & AdminRow>(
      `SELECT s.token_hash, s.admin_id, s.csrf_token, s.created_at, s.expires_at, u.id, u.username, u.display_name, u.password_hash, u.role, u.identity_id, u.status, u.email, u.mfa_enabled, u.created_at AS admin_created_at, u.updated_at
       FROM admin_sessions s JOIN admin_users u ON u.id = s.admin_id WHERE s.token_hash = ?`,
      hash,
    );
    if (!row) return null;
    if (row.expires_at <= new Date().toISOString() || row.status !== 'active') {
      this.db.run('DELETE FROM admin_sessions WHERE token_hash = ?', hash);
      return null;
    }
    return { admin: this.adminFromRow(row), csrfToken: row.csrf_token, expiresAt: row.expires_at };
  }

  logout(token: string | undefined, actor: string, ip: string): void {
    if (!token) return;
    const hash = hashSessionToken(token);
    const row = this.db.get<SessionRow>('SELECT * FROM admin_sessions WHERE token_hash = ?', hash);
    if (!row) return;
    this.db.tx(() => {
      this.db.run('DELETE FROM admin_sessions WHERE token_hash = ?', hash);
      this.audit.append({
        event_type: 'admin.logout',
        stage: 'system',
        action: 'Admin logged out',
        summary: `${actor} signed out from ${ip}.`,
        outcome: 'success',
        actor,
        source_ip: ip,
      });
    });
  }

  /**
   * Authenticate an agent API key. Raw keys are never stored or logged; only a
   * keyed hash and non-secret metadata are persisted. Failed attempts are audited.
   */
  authenticateAgent(authorizationHeader: string | undefined, xApiKey: string | undefined, ip: string, endpoint: string): AgentAuthContext | null {
    const presented = authorizationHeader?.startsWith('Bearer ')
      ? authorizationHeader.slice('Bearer '.length).trim()
      : xApiKey?.trim() ?? '';
    if (!presented) return null;
    const parsed = parseApiKey(presented);
    if (!parsed) {
      this.audit.append({
        event_type: 'agent.auth_failed',
        stage: 'system',
        action: 'Agent authentication failed',
        summary: `Malformed agent API key present at ${endpoint} from ${ip}.`,
        outcome: 'failed',
        actor: 'Authentication Service',
        source_ip: ip,
        error_code: 'MALFORMED_API_KEY',
        metadata_json: JSON.stringify({ endpoint }),
      });
      return null;
    }
    const keyRow = this.db.get<ApiKeyRow>('SELECT * FROM api_keys WHERE id = ?', parsed.keyId);
    const expectedHash = hashApiKey(this.config.apiKeyPepper, presented);
    const hashMatches = Boolean(keyRow && safeEqualHex(keyRow.key_hash, expectedHash));
    const now = new Date().toISOString();
    const expired = Boolean(keyRow?.expires_at && keyRow.expires_at <= now);
    const agent = keyRow ? this.db.get<AgentRow>('SELECT id, name, identity_id, status, allowed_model_ids_json, allowed_tool_ids_json, data_source_ids_json, risk_level, tags_json FROM agents WHERE id = ?', keyRow.agent_id) : undefined;
    const identity = keyRow ? this.db.get<IdentityRow>('SELECT * FROM identities WHERE id = ?', keyRow.identity_id) : undefined;
    if (!keyRow || !hashMatches || keyRow.status !== 'active' || expired || !agent || !identity || agent.status === 'suspended' || identity.status === 'suspended') {
      this.audit.append({
        event_type: 'agent.auth_failed',
        stage: 'system',
        action: 'Agent authentication failed',
        summary: `Rejected API key ${keyRow ? keyRow.key_prefix : 'asg_***'} at ${endpoint} from ${ip}: ${!keyRow || !hashMatches ? 'invalid key' : keyRow.status !== 'active' ? `key ${keyRow.status}` : expired ? 'key expired' : 'agent or identity suspended'}.`,
        outcome: 'failed',
        actor: 'Authentication Service',
        agent_id: agent?.id ?? null,
        identity_id: identity?.id ?? null,
        source_ip: ip,
        error_code: !keyRow || !hashMatches ? 'INVALID_API_KEY' : keyRow.status !== 'active' ? 'API_KEY_INACTIVE' : expired ? 'API_KEY_EXPIRED' : 'AGENT_SUSPENDED',
        route: endpoint,
        metadata_json: JSON.stringify({ keyId: parsed.keyId, endpoint }),
      });
      return null;
    }
    this.db.tx(() => {
      this.db.run('UPDATE api_keys SET last_used_at = ? WHERE id = ?', now, keyRow.id);
      this.db.run('UPDATE identities SET last_authenticated = ? WHERE id = ?', now, identity.id);
    });
    return {
      agent: {
        ...agent,
        allowedModelIds: JSON.parse(agent.allowed_model_ids_json) as string[],
        allowedToolIds: JSON.parse(agent.allowed_tool_ids_json) as string[],
        dataSourceIds: JSON.parse(agent.data_source_ids_json) as string[],
        tags: JSON.parse(agent.tags_json) as string[],
      },
      identity: { ...identity, scopes: JSON.parse(identity.scopes_json) as string[] },
      key: { id: keyRow.id, name: keyRow.name, scopes: JSON.parse(keyRow.scopes_json) as string[], keyPrefix: keyRow.key_prefix },
      rawKeyId: parsed.keyId,
    };
  }

  private validateScopes(scopes: string[] | undefined): string[] {
    const resolved = scopes?.length ? scopes : ['models:invoke', 'tools:list', 'tools:invoke'];
    for (const scope of resolved) {
      if (!VALID_SCOPES.includes(scope)) throw badRequest('INVALID_SCOPE', `Unknown API key scope: ${scope}`);
    }
    return [...new Set(resolved)];
  }

  private serializeKey(row: ApiKeyRow): ApiKeyMetadata {
    const agent = this.db.get<{ name: string }>('SELECT name FROM agents WHERE id = ?', row.agent_id);
    const identity = this.db.get<{ display_name: string }>('SELECT display_name FROM identities WHERE id = ?', row.identity_id);
    return {
      id: row.id,
      agentId: row.agent_id,
      agentName: agent?.name ?? row.agent_id,
      identityId: row.identity_id,
      identityName: identity?.display_name ?? row.identity_id,
      name: row.name,
      prefix: row.key_prefix,
      lastFour: row.last_four,
      scopes: JSON.parse(row.scopes_json) as string[],
      status: row.status,
      createdAt: row.created_at,
      createdBy: row.created_by,
      expiresAt: row.expires_at,
      lastUsedAt: row.last_used_at,
      rotatedFrom: row.rotated_from,
      rotatedTo: row.rotated_to,
      revokedAt: row.revoked_at,
      revokedReason: row.revoked_reason,
    };
  }

  listKeys(agentId?: string): ApiKeyMetadata[] {
    const rows = agentId
      ? this.db.all<ApiKeyRow>('SELECT * FROM api_keys WHERE agent_id = ? ORDER BY created_at DESC', agentId)
      : this.db.all<ApiKeyRow>('SELECT * FROM api_keys ORDER BY created_at DESC');
    return rows.map((row) => this.serializeKey(row));
  }

  createKey(agentId: string, input: CreateKeyInput, actor: string): { key: ApiKeyMetadata; plaintext: string } {
    if (!input.name || input.name.trim().length < 2 || input.name.trim().length > 80) throw badRequest('INVALID_KEY_NAME', 'Key name must be 2–80 characters.');
    const agent = this.db.get<AgentRow>('SELECT * FROM agents WHERE id = ?', agentId);
    if (!agent) throw notFound('AGENT_NOT_FOUND', `Agent ${agentId} does not exist.`);
    if (agent.status === 'suspended') throw conflict('AGENT_SUSPENDED', 'Cannot create a key for a suspended agent.');
    const scopes = this.validateScopes(input.scopes);
    const expiresAt = input.expiresAt ?? null;
    if (expiresAt && Number.isNaN(Date.parse(expiresAt))) throw badRequest('INVALID_EXPIRY', 'expiresAt must be an ISO-8601 timestamp.');
    if (expiresAt && new Date(expiresAt).getTime() <= Date.now()) throw badRequest('INVALID_EXPIRY', 'expiresAt must be in the future.');
    const generated = generateApiKey(this.config.apiKeyPepper);
    const now = new Date().toISOString();
    this.db.tx(() => {
      this.db.run(
        `INSERT INTO api_keys (id, agent_id, identity_id, name, key_hash, key_prefix, last_four, scopes_json, status, created_at, created_by, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)`,
        generated.keyId,
        agentId,
        agent.identity_id,
        input.name.trim(),
        generated.keyHash,
        generated.prefix,
        generated.lastFour,
        JSON.stringify(scopes),
        now,
        actor,
        expiresAt,
      );
      this.audit.append({
        event_type: 'api_key.created',
        stage: 'system',
        action: 'Agent API key created',
        summary: `Created API key "${input.name.trim()}" (${generated.prefix}…) for ${agent.name}. Secret is shown once and stored only as a keyed hash.`,
        outcome: 'success',
        actor,
        agent_id: agentId,
        identity_id: agent.identity_id,
        metadata_json: JSON.stringify({ keyId: generated.keyId, prefix: generated.prefix, scopes, expiresAt }),
      });
    });
    const row = this.db.get<ApiKeyRow>('SELECT * FROM api_keys WHERE id = ?', generated.keyId) as ApiKeyRow;
    return { key: this.serializeKey(row), plaintext: generated.plaintext };
  }

  private requireKey(id: string): ApiKeyRow {
    const row = this.db.get<ApiKeyRow>('SELECT * FROM api_keys WHERE id = ?', id);
    if (!row) throw notFound('API_KEY_NOT_FOUND', `API key ${id} was not found.`);
    return row;
  }

  setKeyStatus(id: string, action: 'disable' | 'enable' | 'revoke', actor: string, reason?: string): ApiKeyMetadata {
    const row = this.requireKey(id);
    if (action === 'revoke') {
      if (row.status === 'revoked') throw conflict('API_KEY_REVOKED', 'Key is already revoked.');
      const now = new Date().toISOString();
      this.db.tx(() => {
        this.db.run('UPDATE api_keys SET status = ?, revoked_at = ?, revoked_reason = ? WHERE id = ?', 'revoked', now, reason?.trim() || 'revoked by operator', id);
        this.audit.append({
          event_type: 'api_key.revoked',
          stage: 'system',
          action: 'Agent API key revoked',
          summary: `Revoked API key "${row.name}" (${row.key_prefix}…) for agent ${row.agent_id}.`,
          outcome: 'success',
          actor,
          agent_id: row.agent_id,
          identity_id: row.identity_id,
          metadata_json: JSON.stringify({ keyId: id, reason: reason?.trim() || 'revoked by operator' }),
        });
      });
      return this.serializeKey(this.requireKey(id));
    }
    if (row.status === 'revoked' || row.status === 'rotated') throw conflict('API_KEY_TERMINAL', `Key is ${row.status} and cannot be re-enabled.`);
    const nextStatus = action === 'disable' ? 'disabled' : 'active';
    if (row.status === nextStatus) return this.serializeKey(row);
    this.db.tx(() => {
      this.db.run('UPDATE api_keys SET status = ? WHERE id = ?', nextStatus, id);
      this.audit.append({
        event_type: action === 'disable' ? 'api_key.disabled' : 'api_key.enabled',
        stage: 'system',
        action: action === 'disable' ? 'Agent API key disabled' : 'Agent API key enabled',
        summary: `${action === 'disable' ? 'Disabled' : 'Re-enabled'} API key "${row.name}" (${row.key_prefix}…) for agent ${row.agent_id}.`,
        outcome: 'success',
        actor,
        agent_id: row.agent_id,
        identity_id: row.identity_id,
        metadata_json: JSON.stringify({ keyId: id }),
      });
    });
    return this.serializeKey(this.requireKey(id));
  }

  rotateKey(id: string, actor: string, options: { expiresAt?: string | null; name?: string } = {}): { key: ApiKeyMetadata; plaintext: string; rotatedFrom: string } {
    const row = this.requireKey(id);
    if (row.status === 'revoked' || row.status === 'rotated') throw conflict('API_KEY_TERMINAL', `Key is ${row.status} and cannot be rotated.`);
    const generated = generateApiKey(this.config.apiKeyPepper);
    const now = new Date().toISOString();
    const expiresAt = options.expiresAt ?? row.expires_at;
    const name = options.name?.trim() || row.name;
    this.db.tx(() => {
      this.db.run(
        `INSERT INTO api_keys (id, agent_id, identity_id, name, key_hash, key_prefix, last_four, scopes_json, status, created_at, created_by, expires_at, rotated_from)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)`,
        generated.keyId,
        row.agent_id,
        row.identity_id,
        name,
        generated.keyHash,
        generated.prefix,
        generated.lastFour,
        row.scopes_json,
        now,
        actor,
        expiresAt,
        id,
      );
      this.db.run('UPDATE api_keys SET status = ?, rotated_to = ?, revoked_at = ?, revoked_reason = ? WHERE id = ?', 'rotated', generated.keyId, now, 'rotated', id);
      this.audit.append({
        event_type: 'api_key.rotated',
        stage: 'system',
        action: 'Agent API key rotated',
        summary: `Rotated API key "${row.name}" (${row.key_prefix}…) for agent ${row.agent_id}; old key is now unusable. New secret is shown once.`,
        outcome: 'success',
        actor,
        agent_id: row.agent_id,
        identity_id: row.identity_id,
        metadata_json: JSON.stringify({ oldKeyId: id, newKeyId: generated.keyId, newPrefix: generated.prefix }),
      });
    });
    return { key: this.serializeKey(this.requireKey(generated.keyId)), plaintext: generated.plaintext, rotatedFrom: id };
  }

  createFirstKeyForAgent(agentId: string, actor: string, name = 'Primary runtime key'): { key: ApiKeyMetadata; plaintext: string } {
    return this.createKey(agentId, { name }, actor);
  }

  /* --------------------------- Administrator lifecycle -------------------------- */

  private serializeAdminUser(row: AdminRow): AdminUserView {
    return {
      id: row.id,
      username: row.username,
      displayName: row.display_name,
      email: row.email ?? null,
      role: row.role,
      roleName: roleDisplayName(row.role),
      identityId: row.identity_id,
      status: row.status === 'active' ? 'active' : 'disabled',
      mfaEnabled: Boolean(row.mfa_enabled),
      lockedUntil: row.locked_until ?? null,
      lastLoginAt: row.last_login_at ?? null,
      createdAt: row.created_at ?? null,
      updatedAt: row.updated_at ?? row.created_at ?? null,
      mustChangePassword: Boolean(row.must_change_password),
    };
  }

  private requireAdminRow(adminId: string): AdminRow {
    const row = this.db.get<AdminRow>('SELECT * FROM admin_users WHERE id = ?', adminId);
    if (!row) throw notFound('ADMIN_USER_NOT_FOUND', `Administrator ${adminId} was not found.`);
    return row;
  }

  listAdminUsers(): AdminUserView[] {
    return this.db.all<AdminRow>('SELECT * FROM admin_users ORDER BY created_at ASC, username ASC').map((row) => this.serializeAdminUser(row));
  }

  getAdminUserView(adminId: string): AdminUserView | null {
    const row = this.db.get<AdminRow>('SELECT * FROM admin_users WHERE id = ?', adminId);
    return row ? this.serializeAdminUser(row) : null;
  }

  findAdminByIdentity(identityId: string): AdminUserView | null {
    const row = this.db.get<AdminRow>('SELECT * FROM admin_users WHERE identity_id = ?', identityId);
    return row ? this.serializeAdminUser(row) : null;
  }

  findAdminByEmail(email: string): AdminUserView | null {
    const row = this.db.get<AdminRow>('SELECT * FROM admin_users WHERE LOWER(email) = LOWER(?)', email);
    return row ? this.serializeAdminUser(row) : null;
  }

  findAdminByUsername(username: string): AdminUserView | null {
    const row = this.db.get<AdminRow>('SELECT * FROM admin_users WHERE LOWER(username) = LOWER(?)', username);
    return row ? this.serializeAdminUser(row) : null;
  }

  /** Active administrators eligible to decide tool approvals (their role grants approvals.decide). */
  listActiveApprovers(canDecide: (role: string) => boolean): Array<{ identityId: string; adminId: string; displayName: string; role: string }> {
    return this.db
      .all<AdminRow>("SELECT * FROM admin_users WHERE status = 'active' ORDER BY display_name ASC")
      .filter((row) => canDecide(row.role))
      .map((row) => ({ identityId: row.identity_id, adminId: row.id, displayName: row.display_name, role: row.role }));
  }

  private assertCanManageSuperAdmin(target: AdminRow, actor: AdminActorContext, nextRole?: string, nextStatus?: string): void {
    if (target.role === 'super_admin' && actor.role !== 'super_admin') {
      throw forbidden('SUPER_ADMIN_REQUIRED', 'Only a super_admin may modify a super_admin account.');
    }
    if (nextRole === 'super_admin' && actor.role !== 'super_admin') {
      throw forbidden('SUPER_ADMIN_REQUIRED', 'Only a super_admin may grant the super_admin role.');
    }
    if (target.id === actor.id) {
      if (nextStatus === 'disabled') throw forbidden('SELF_DISABLE_FORBIDDEN', 'You cannot disable your own administrator account.');
      if (nextRole !== undefined && nextRole !== target.role) throw forbidden('SELF_DEMOTION_FORBIDDEN', 'You cannot change your own administrator role.');
    }
    const activeSuperAdmins = this.db.get<{ count: number }>("SELECT COUNT(*) AS count FROM admin_users WHERE role = 'super_admin' AND status = 'active'")?.count ?? 0;
    const removesActiveSuperAdmin = target.role === 'super_admin' && target.status === 'active' && (nextRole !== undefined && nextRole !== 'super_admin' || nextStatus === 'disabled');
    if (removesActiveSuperAdmin && Number(activeSuperAdmins) <= 1) {
      throw conflict('LAST_SUPER_ADMIN', 'Cannot disable or demote the last active super_admin.');
    }
  }

  private revokeSessionsForAdmin(adminId: string, exceptTokenHash?: string): number {
    const before = this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM admin_sessions WHERE admin_id = ?', adminId)?.count ?? 0;
    if (exceptTokenHash) this.db.run('DELETE FROM admin_sessions WHERE admin_id = ? AND token_hash != ?', adminId, exceptTokenHash);
    else this.db.run('DELETE FROM admin_sessions WHERE admin_id = ?', adminId);
    this.db.run('DELETE FROM admin_mfa_challenges WHERE admin_id = ?', adminId);
    return Math.max(0, Number(before) - (exceptTokenHash ? 1 : 0));
  }

  private assertUniqueEmail(email: string | null, exceptAdminId?: string): void {
    if (!email) return;
    const existing = this.db.get<{ id: string }>('SELECT id FROM admin_users WHERE LOWER(email) = LOWER(?)', email);
    if (existing && existing.id !== exceptAdminId) throw conflict('EMAIL_TAKEN', 'Another administrator already uses this email address.');
  }

  createAdminUser(input: CreateAdminUserInput, actor: AdminActorContext): { user: AdminUserView; temporaryPassword?: string } {
    const username = typeof input.username === 'string' ? input.username.trim() : '';
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._@-]{2,79}$/.test(username)) throw badRequest('INVALID_USERNAME', 'username must be 3–80 characters (letters, digits, . _ @ -).');
    const displayName = typeof input.displayName === 'string' ? input.displayName.trim() : '';
    if (displayName.length < 2 || displayName.length > 80) throw badRequest('INVALID_DISPLAY_NAME', 'displayName must be 2–80 characters.');
    const email = normalizeEmail(input.email);
    validateEmail(email);
    const role = typeof input.role === 'string' ? input.role.trim() : '';
    if (!isKnownRole(role)) throw badRequest('INVALID_ROLE', `Unknown role "${role.slice(0, 40)}".`);
    if (role === 'super_admin' && actor.role !== 'super_admin') throw forbidden('SUPER_ADMIN_REQUIRED', 'Only a super_admin may grant the super_admin role.');

    const existing = this.db.get<{ id: string }>('SELECT id FROM admin_users WHERE LOWER(username) = LOWER(?)', username);
    if (existing) throw conflict('USERNAME_TAKEN', `Username "${username}" is already in use.`);
    this.assertUniqueEmail(email);

    let temporaryPassword: string | undefined;
    let password: string;
    if (input.generatePassword) {
      password = generateTemporaryPassword();
      temporaryPassword = password;
    } else if (typeof input.password === 'string' && input.password.length > 0) {
      password = validatePasswordStrength(input.password);
    } else {
      throw badRequest('PASSWORD_REQUIRED', 'Provide a password (≥12 characters) or set generatePassword:true.');
    }
    const generated = Boolean(input.generatePassword);
    const mustChangePassword = generated ? 1 : 0;

    let identityId: string;
    if (input.identityId !== undefined && input.identityId !== null && String(input.identityId).trim() !== '') {
      identityId = String(input.identityId).trim();
      const identity = this.db.get<{ id: string; type: string }>('SELECT id, type FROM identities WHERE id = ?', identityId);
      if (!identity) throw badRequest('IDENTITY_NOT_FOUND', `Identity ${identityId} does not exist.`);
      if (identity.type !== 'human') throw badRequest('IDENTITY_NOT_HUMAN', `Identity ${identityId} is not a human identity and cannot back an administrator account.`);
      const inUse = this.db.get<{ id: string }>('SELECT id FROM admin_users WHERE identity_id = ?', identityId);
      if (inUse) throw conflict('IDENTITY_IN_USE', `Identity ${identityId} is already bound to administrator ${inUse.id}.`);
    } else {
      identityId = randomId('idn');
    }

    const adminId = randomId('adm');
    const now = new Date().toISOString();
    this.db.tx(() => {
      if (!input.identityId) {
        this.db.run(
          `INSERT INTO identities (id, display_name, principal, type, agent_id, owner, role, auth_method, credential_hint, scopes_json, risk_level, last_authenticated, status, attestation, policy_ids_json, expires_at, mfa, tenant_id, created_at, updated_at)
           VALUES (?, ?, ?, 'human', NULL, ?, ?, ?, ?, ?, 'low', NULL, 'active', 'verified', '[]', NULL, 0, 'tenant-demo', ?, ?)`,
          identityId,
          displayName,
          `${username}@local.asg`,
          'Security Operations',
          roleDisplayName(role),
          'Local password + TOTP MFA',
          'Local password (hashed)',
          JSON.stringify(['console:admin']),
          now,
          now,
        );
      }
      this.db.run(
        `INSERT INTO admin_users (id, username, display_name, password_hash, role, identity_id, status, created_at, email, updated_at, created_by, must_change_password, failed_login_count, mfa_enabled)
         VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, 0, 0)`,
        adminId,
        username,
        displayName,
        hashPassword(password),
        role,
        identityId,
        now,
        email,
        now,
        actor.id,
        mustChangePassword,
      );
      this.audit.append({
        event_type: 'admin.user_created',
        stage: 'system',
        action: 'Administrator account created',
        summary: `${actor.displayName} created administrator "${username}" (${roleDisplayName(role)})${generated ? ' with a one-time temporary password' : ''}. No password was logged.`,
        outcome: 'success',
        actor: actor.displayName,
        identity_id: identityId,
        metadata_json: JSON.stringify({ adminId, username, role, email, generatedPassword: generated, mustChangePassword: Boolean(mustChangePassword), createdBy: actor.id }),
      });
    });
    return { user: this.serializeAdminUser(this.requireAdminRow(adminId)), ...(temporaryPassword ? { temporaryPassword } : {}) };
  }

  updateAdminUser(adminId: string, input: UpdateAdminUserInput, actor: AdminActorContext): AdminUserView {
    const row = this.requireAdminRow(adminId);
    const changes: Record<string, { from: unknown; to: unknown }> = {};
    const updates: string[] = [];
    const params: Array<string | number | null> = [];
    let nextRole: string | undefined;
    let nextStatus: 'active' | 'disabled' | undefined;
    let nextDisplayName: string | undefined;
    let nextEmail: string | null | undefined;

    if (input.displayName !== undefined) {
      const value = String(input.displayName).trim();
      if (value.length < 2 || value.length > 80) throw badRequest('INVALID_DISPLAY_NAME', 'displayName must be 2–80 characters.');
      if (value !== row.display_name) {
        nextDisplayName = value;
        changes.displayName = { from: row.display_name, to: value };
      }
    }
    if (input.email !== undefined) {
      const value = normalizeEmail(input.email);
      validateEmail(value);
      if (value !== (row.email ?? null)) {
        this.assertUniqueEmail(value, row.id);
        nextEmail = value;
        changes.email = { from: row.email ?? null, to: value };
      }
    }
    if (input.role !== undefined) {
      const value = String(input.role).trim();
      if (!isKnownRole(value)) throw badRequest('INVALID_ROLE', `Unknown role "${value.slice(0, 40)}".`);
      if (value !== row.role) nextRole = value;
    }
    if (input.status !== undefined) {
      if (input.status !== 'active' && input.status !== 'disabled') throw badRequest('INVALID_STATUS', 'status must be "active" or "disabled".');
      if (input.status !== row.status) nextStatus = input.status;
    }
    if (nextRole === undefined && nextStatus === undefined && nextDisplayName === undefined && nextEmail === undefined) {
      return this.serializeAdminUser(row);
    }
    this.assertCanManageSuperAdmin(row, actor, nextRole, nextStatus);

    if (nextDisplayName !== undefined) {
      updates.push('display_name = ?');
      params.push(nextDisplayName);
    }
    if (nextEmail !== undefined) {
      updates.push('email = ?');
      params.push(nextEmail);
    }
    if (nextRole !== undefined) {
      updates.push('role = ?');
      params.push(nextRole);
      changes.role = { from: row.role, to: nextRole };
    }
    if (nextStatus !== undefined) {
      updates.push('status = ?');
      params.push(nextStatus);
      changes.status = { from: row.status, to: nextStatus };
    }
    updates.push('updated_at = ?');
    params.push(new Date().toISOString());
    const sessionChanging = nextRole !== undefined || nextStatus !== undefined;
    this.db.tx(() => {
      this.db.run(`UPDATE admin_users SET ${updates.join(', ')} WHERE id = ?`, ...params, row.id);
      if (nextStatus === 'active') {
        this.db.run('UPDATE admin_users SET failed_login_count = 0, locked_until = NULL WHERE id = ?', row.id);
      }
      let revoked = 0;
      if (sessionChanging) revoked = this.revokeSessionsForAdmin(row.id);
      this.audit.append({
        event_type: 'admin.user_updated',
        stage: 'system',
        action: 'Administrator account updated',
        summary: `${actor.displayName} updated administrator "${row.username}" (${Object.keys(changes).join(', ') || 'no-op'}).${sessionChanging ? ` ${revoked} session(s) revoked.` : ''}`,
        outcome: 'success',
        actor: actor.displayName,
        identity_id: row.identity_id,
        metadata_json: JSON.stringify({ adminId: row.id, username: row.username, changes, sessionsRevoked: revoked }),
      });
      if (nextRole !== undefined) {
        this.audit.append({
          event_type: 'admin.user_role_changed',
          stage: 'system',
          action: 'Administrator role changed',
          summary: `${actor.displayName} changed ${row.username}'s role from ${row.role} to ${nextRole}; existing sessions were revoked.`,
          outcome: 'success',
          actor: actor.displayName,
          identity_id: row.identity_id,
          metadata_json: JSON.stringify({ adminId: row.id, fromRole: row.role, toRole: nextRole, sessionsRevoked: revoked }),
        });
      }
      if (nextStatus !== undefined) {
        this.audit.append({
          event_type: nextStatus === 'disabled' ? 'admin.user_disabled' : 'admin.user_enabled',
          stage: 'system',
          action: nextStatus === 'disabled' ? 'Administrator disabled' : 'Administrator enabled',
          summary: `${actor.displayName} ${nextStatus === 'disabled' ? 'disabled' : 're-enabled'} administrator "${row.username}".${nextStatus === 'disabled' ? ' All sessions were revoked.' : ''}`,
          outcome: 'success',
          actor: actor.displayName,
          identity_id: row.identity_id,
          metadata_json: JSON.stringify({ adminId: row.id, status: nextStatus, sessionsRevoked: revoked }),
        });
      }
    });
    return this.serializeAdminUser(this.requireAdminRow(row.id));
  }

  setAdminUserStatus(adminId: string, status: 'active' | 'disabled', actor: AdminActorContext): AdminUserView {
    return this.updateAdminUser(adminId, { status }, actor);
  }

  resetAdminUserPassword(adminId: string, input: { password?: string; generatePassword?: boolean; requireChange?: boolean }, actor: AdminActorContext): { user: AdminUserView; temporaryPassword?: string } {
    const row = this.requireAdminRow(adminId);
    this.assertCanManageSuperAdmin(row, actor);
    const generated = Boolean(input.generatePassword);
    let temporaryPassword: string | undefined;
    let password: string;
    if (generated) {
      password = generateTemporaryPassword();
      temporaryPassword = password;
    } else if (typeof input.password === 'string' && input.password.length > 0) {
      password = validatePasswordStrength(input.password);
    } else {
      throw badRequest('PASSWORD_REQUIRED', 'Provide a password (≥12 characters) or set generatePassword:true.');
    }
    const requireChange = input.requireChange === undefined ? generated : Boolean(input.requireChange);
    const now = new Date().toISOString();
    this.db.tx(() => {
      this.db.run(
        'UPDATE admin_users SET password_hash = ?, must_change_password = ?, password_changed_at = ?, failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?',
        hashPassword(password),
        requireChange ? 1 : 0,
        now,
        now,
        adminId,
      );
      const revoked = this.revokeSessionsForAdmin(adminId);
      this.audit.append({
        event_type: 'admin.user_password_reset',
        stage: 'system',
        action: 'Administrator password reset',
        summary: `${actor.displayName} reset the password for administrator "${row.username}"${generated ? ' with a one-time temporary password' : ''}. ${revoked} session(s) revoked. No password was logged.`,
        outcome: 'success',
        actor: actor.displayName,
        identity_id: row.identity_id,
        metadata_json: JSON.stringify({ adminId, username: row.username, generatedPassword: generated, mustChangePassword: requireChange, sessionsRevoked: revoked }),
      });
    });
    return { user: this.serializeAdminUser(this.requireAdminRow(adminId)), ...(temporaryPassword ? { temporaryPassword } : {}) };
  }

  revokeAdminUserSessions(adminId: string, actor: AdminActorContext): { revoked: number; user: AdminUserView } {
    const row = this.requireAdminRow(adminId);
    this.assertCanManageSuperAdmin(row, actor);
    let revoked = 0;
    this.db.tx(() => {
      revoked = this.revokeSessionsForAdmin(adminId);
      this.audit.append({
        event_type: 'admin.sessions_revoked',
        stage: 'system',
        action: 'Administrator sessions revoked',
        summary: `${actor.displayName} revoked ${revoked} active session(s) for administrator "${row.username}".`,
        outcome: 'success',
        actor: actor.displayName,
        identity_id: row.identity_id,
        metadata_json: JSON.stringify({ adminId, username: row.username, revoked }),
      });
    });
    return { revoked, user: this.serializeAdminUser(this.requireAdminRow(adminId)) };
  }

  unlockAdminUser(adminId: string, actor: AdminActorContext): AdminUserView {
    const row = this.requireAdminRow(adminId);
    this.assertCanManageSuperAdmin(row, actor);
    const wasLocked = Boolean(row.locked_until && row.locked_until > new Date().toISOString());
    this.db.tx(() => {
      this.db.run('UPDATE admin_users SET failed_login_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?', new Date().toISOString(), adminId);
      this.clearLoginFailures(row.username);
      this.audit.append({
        event_type: 'admin.user_unlocked',
        stage: 'system',
        action: 'Administrator account unlocked',
        summary: `${actor.displayName} cleared failed sign-in counters and any lockout for administrator "${row.username}".`,
        outcome: 'success',
        actor: actor.displayName,
        identity_id: row.identity_id,
        metadata_json: JSON.stringify({ adminId, username: row.username, wasLocked }),
      });
    });
    return this.serializeAdminUser(this.requireAdminRow(adminId));
  }

  changeOwnPassword(adminId: string, currentPassword: string, newPassword: string, currentTokenHash: string): { ok: true; otherSessionsRevoked: number } {
    const row = this.requireAdminRow(adminId);
    if (!verifyPassword(String(currentPassword ?? ''), row.password_hash)) {
      this.audit.append({
        event_type: 'admin.password_change_failed',
        stage: 'system',
        action: 'Administrator password change rejected',
        summary: `Password change for "${row.username}" was rejected: current password verification failed.`,
        outcome: 'failed',
        actor: row.display_name,
        identity_id: row.identity_id,
        error_code: 'INVALID_CURRENT_PASSWORD',
        metadata_json: JSON.stringify({ adminId }),
      });
      throw badRequest('INVALID_CURRENT_PASSWORD', 'Current password is incorrect.');
    }
    const validated = validatePasswordStrength(newPassword);
    if (validated === currentPassword) throw badRequest('PASSWORD_REUSE', 'New password must differ from the current password.');
    let otherSessionsRevoked = 0;
    const now = new Date().toISOString();
    this.db.tx(() => {
      this.db.run('UPDATE admin_users SET password_hash = ?, must_change_password = 0, password_changed_at = ?, updated_at = ? WHERE id = ?', hashPassword(validated), now, now, adminId);
      otherSessionsRevoked = this.revokeSessionsForAdmin(adminId, currentTokenHash);
      this.audit.append({
        event_type: 'admin.password_changed',
        stage: 'system',
        action: 'Administrator changed own password',
        summary: `${row.display_name} changed their own password; ${otherSessionsRevoked} other session(s) were revoked. The current session remains valid. No password was logged.`,
        outcome: 'success',
        actor: row.display_name,
        identity_id: row.identity_id,
        metadata_json: JSON.stringify({ adminId, otherSessionsRevoked }),
      });
    });
    return { ok: true, otherSessionsRevoked };
  }

  requireAdminCsrf(session: AdminSession, csrfHeader: string | undefined, origin: string | undefined): void {
    if (!csrfHeader || csrfHeader !== session.csrfToken) throw forbidden('CSRF_TOKEN_INVALID', 'Missing or invalid CSRF token for admin mutation.');
    if (origin) {
      let originHost: string;
      try {
        originHost = new URL(origin).host;
      } catch {
        throw forbidden('ORIGIN_INVALID', 'Invalid Origin header.');
      }
      // Vite's local dev server (5173) proxies the API to the gateway; allow only loopback dev origins.
      const expectedHosts = [`${this.config.host}:${this.config.port}`, `127.0.0.1:${this.config.port}`, `localhost:${this.config.port}`, '127.0.0.1:5173', 'localhost:5173'];
      if (this.config.publicOrigin) {
        try {
          expectedHosts.push(new URL(this.config.publicOrigin).host);
        } catch {
          // ignore malformed optional public origin; config validation will catch this elsewhere
        }
      }
      if (this.config.port !== 0) {
        if (!expectedHosts.includes(originHost)) throw forbidden('ORIGIN_INVALID', 'Cross-origin admin mutation is not allowed.');
      } else {
        // Ephemeral test/dev ports: still reject non-loopback Origin headers.
        let originHostname = '';
        try {
          originHostname = new URL(origin).hostname.toLowerCase();
        } catch {
          originHostname = '';
        }
        if (!['127.0.0.1', 'localhost', '::1', '[::1]'].includes(originHostname)) throw forbidden('ORIGIN_INVALID', 'Cross-origin admin mutation is not allowed.');
      }
    }
  }
}

export function keyIdFromAuthorization(authorizationHeader: string | undefined): string | null {
  if (!authorizationHeader?.startsWith('Bearer ')) return null;
  return parseApiKey(authorizationHeader.slice('Bearer '.length).trim())?.keyId ?? null;
}
