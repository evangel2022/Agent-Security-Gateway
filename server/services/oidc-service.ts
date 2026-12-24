/**
 * V1.1 OIDC SSO (authorization code + PKCE, RS256 ID token verification via JWKS).
 *
 * - Provider client secrets are encrypted with server/security/secrets.ts and never returned.
 * - Authorization state is random, stored hashed, single-use and short-lived; nonce is bound to it.
 * - ID tokens are verified with jose: signature (RS256 against JWKS), issuer, audience, expiry and nonce.
 * - Accounts are matched by linked subject, email or username; optional JIT provisioning is
 *   restricted to a configured role and allowed email domains.
 */
import { createHash } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';
import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import type { AuditService } from './audit-service';
import type { AdminActorContext, AuthService, LoginSessionResult } from './identity-service';
import { hashPassword, randomId, randomToken, sha256Hex } from '../security/crypto';
import { decryptSecret, encryptSecret, secretHint } from '../security/secrets';
import { badRequest, notFound } from '../http/errors';
import { isKnownRole } from '../security/rbac';
import { mfaRequiredForRole, readMfaPolicy } from './mfa-service';

const DISCOVERY_TTL_MS = 5 * 60_000;
const AUTH_REQUEST_TTL_MS = 10 * 60_000;
const FETCH_TIMEOUT_MS = 6_000;
const TOKEN_TIMEOUT_MS = 8_000;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

export class OidcServiceError extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
    this.name = 'OidcServiceError';
  }
}

export interface OidcDiscovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint?: string;
  scopes_supported?: string[];
}

interface SsoProviderRow {
  id: string;
  name: string;
  issuer: string;
  client_id: string;
  client_secret_enc: string | null;
  client_secret_hint: string | null;
  redirect_uri: string | null;
  scopes: string;
  enabled: number;
  auto_provision_role: string | null;
  allowed_email_domains_json: string;
  created_at: string;
  updated_at: string;
  created_by: string | null;
}

interface OidcAuthRequestRow {
  state_hash: string;
  provider_id: string;
  nonce: string;
  code_verifier_enc: string;
  redirect_uri: string;
  created_at: string;
  expires_at: string;
  consumed_at: string | null;
  ip: string | null;
  user_agent: string | null;
}

interface AdminOidcRow {
  id: string;
  username: string;
  display_name: string;
  role: string;
  status: string;
  email: string | null;
  sso_provider_id: string | null;
  sso_subject: string | null;
}

export interface SsoProviderView {
  id: string;
  name: string;
  issuer: string;
  clientId: string;
  redirectUri: string | null;
  scopes: string[];
  enabled: boolean;
  autoProvisionRole: string | null;
  allowedEmailDomains: string[];
  hasClientSecret: boolean;
  clientSecretHint: string | null;
  createdAt: string;
  updatedAt: string;
  createdBy: string | null;
}

function normalizeIssuer(value: string): string {
  return value.trim().replace(/\/+$/, '');
}

function isLoopbackHostname(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

function validateHttpUrl(value: unknown, field: string): URL {
  if (typeof value !== 'string' || !value.trim()) throw badRequest('INVALID_SSO_PROVIDER', `${field} is required.`);
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    throw badRequest('INVALID_SSO_PROVIDER', `${field} must be a valid absolute URL.`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHostname(url.hostname))) {
    throw badRequest('INVALID_SSO_PROVIDER', `${field} must use https (http is allowed only for loopback mock IdPs).`);
  }
  if (url.username || url.password) throw badRequest('INVALID_SSO_PROVIDER', `${field} must not contain credentials.`);
  return url;
}

function validateOidcEndpoint(value: unknown, field: string): string {
  try {
    return validateHttpUrl(value, field).toString();
  } catch (error) {
    throw new OidcServiceError('DISCOVERY_INVALID', error instanceof Error ? error.message : `${field} is invalid.`);
  }
}

function parseScopes(value: unknown): string {
  const raw = Array.isArray(value) ? value.join(' ') : typeof value === 'string' ? value : 'openid email profile';
  const scopes = [...new Set(raw.split(/\s+/).map((item) => item.trim()).filter(Boolean))];
  if (!scopes.includes('openid')) throw badRequest('INVALID_SSO_PROVIDER', 'scopes must include "openid".');
  if (scopes.some((scope) => !/^[a-zA-Z0-9._:/-]+$/.test(scope))) throw badRequest('INVALID_SSO_PROVIDER', 'scopes contains an invalid scope token.');
  return scopes.join(' ');
}

export function parseEmailDomains(value: unknown): string[] {
  if (value === undefined || value === null) return [];
  const list = Array.isArray(value) ? value.map(String) : String(value).split(',');
  const domains = [...new Set(list.map((item) => item.trim().toLowerCase().replace(/^@/, '')).filter(Boolean))];
  for (const domain of domains) {
    if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(domain) || domain.includes('..')) {
      throw badRequest('INVALID_SSO_PROVIDER', `allowedEmailDomains contains an invalid domain: ${domain.slice(0, 60)}`);
    }
  }
  return domains;
}

function parseAllowedDomainsJson(value: string | null): string[] {
  if (!value) return [];
  try {
    const parsed = JSON.parse(value) as unknown;
    return Array.isArray(parsed) ? parsed.map(String).map((item) => item.toLowerCase()) : [];
  } catch {
    return [];
  }
}

function parseAutoProvisionRole(value: unknown): string | null {
  if (value === undefined || value === null || value === '') return null;
  const role = String(value).trim();
  if (!isKnownRole(role)) throw badRequest('INVALID_SSO_PROVIDER', `autoProvisionRole "${role.slice(0, 40)}" is not a known role.`);
  if (role === 'super_admin') throw badRequest('INVALID_SSO_PROVIDER', 'JIT provisioning cannot grant super_admin; provision super admins explicitly.');
  return role;
}

async function fetchWithTimeout(url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function mapJwtError(error: unknown): string {
  const code = String((error as { code?: string } | undefined)?.code ?? '');
  const claim = String((error as { claim?: string } | undefined)?.claim ?? '');
  if (code === 'ERR_JWT_EXPIRED') return 'ID_TOKEN_EXPIRED';
  if (code === 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED') return 'ID_TOKEN_SIGNATURE_INVALID';
  if (code === 'ERR_JWT_CLAIM_VALIDATION_FAILED') {
    if (claim === 'iss') return 'ID_TOKEN_ISSUER_INVALID';
    if (claim === 'aud') return 'ID_TOKEN_AUDIENCE_INVALID';
    if (claim === 'exp') return 'ID_TOKEN_EXPIRED';
    return 'ID_TOKEN_CLAIMS_INVALID';
  }
  if (code.includes('JWKS')) return 'ID_TOKEN_KEY_UNRESOLVED';
  return 'ID_TOKEN_INVALID';
}

export interface OidcServiceDeps {
  db: AppDatabase;
  config: AppConfig;
  audit: AuditService;
  auth: AuthService;
}

export class OidcService {
  private readonly discoveryCache = new Map<string, { doc: OidcDiscovery; expiresAt: number }>();
  private readonly jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

  constructor(private readonly deps: OidcServiceDeps) {}

  /* ------------------------------ Provider CRUD ----------------------------- */

  private requireRow(id: string): SsoProviderRow {
    const row = this.deps.db.get<SsoProviderRow>('SELECT * FROM sso_providers WHERE id = ?', id);
    if (!row) throw notFound('SSO_PROVIDER_NOT_FOUND', `SSO provider ${id} was not found.`);
    return row;
  }

  private serialize(row: SsoProviderRow): SsoProviderView {
    return {
      id: row.id,
      name: row.name,
      issuer: row.issuer,
      clientId: row.client_id,
      redirectUri: row.redirect_uri,
      scopes: row.scopes.split(/\s+/).filter(Boolean),
      enabled: Boolean(row.enabled),
      autoProvisionRole: row.auto_provision_role,
      allowedEmailDomains: parseAllowedDomainsJson(row.allowed_email_domains_json),
      hasClientSecret: Boolean(row.client_secret_enc),
      clientSecretHint: row.client_secret_hint ?? null,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      createdBy: row.created_by,
    };
  }

  listProviders(): SsoProviderView[] {
    return this.deps.db.all<SsoProviderRow>('SELECT * FROM sso_providers ORDER BY created_at ASC, id ASC').map((row) => this.serialize(row));
  }

  listEnabledPublic(): Array<{ id: string; name: string }> {
    return this.deps.db.all<SsoProviderRow>('SELECT * FROM sso_providers WHERE enabled = 1 ORDER BY name ASC').map((row) => ({ id: row.id, name: row.name }));
  }

  createProvider(input: Record<string, unknown>, actor: AdminActorContext): SsoProviderView {
    const { db, audit, config } = this.deps;
    const name = typeof input.name === 'string' ? input.name.trim() : '';
    if (name.length < 2 || name.length > 80) throw badRequest('INVALID_SSO_PROVIDER', 'name must be 2–80 characters.');
    const issuer = normalizeIssuer(typeof input.issuer === 'string' ? input.issuer : '');
    const issuerUrl = validateHttpUrl(issuer, 'issuer');
    if (issuerUrl.search || issuerUrl.hash) throw badRequest('INVALID_SSO_PROVIDER', 'issuer must not contain a query string or fragment.');
    const clientId = typeof input.clientId === 'string' ? input.clientId.trim() : '';
    if (clientId.length < 1 || clientId.length > 200) throw badRequest('INVALID_SSO_PROVIDER', 'clientId is required (1–200 characters).');
    const redirectUriRaw = input.redirectUri;
    let redirectUri: string | null = null;
    if (redirectUriRaw !== undefined && redirectUriRaw !== null && String(redirectUriRaw).trim() !== '') {
      redirectUri = validateHttpUrl(redirectUriRaw, 'redirectUri').toString();
    }
    const scopes = parseScopes(input.scopes);
    const enabled = input.enabled === undefined ? true : Boolean(input.enabled);
    const autoProvisionRole = parseAutoProvisionRole(input.autoProvisionRole);
    const allowedEmailDomains = parseEmailDomains(input.allowedEmailDomains);
    let clientSecretEnc: string | null = null;
    let clientSecretHint: string | null = null;
    if (typeof input.clientSecret === 'string' && input.clientSecret.length > 0) {
      if (input.clientSecret.length > 4096) throw badRequest('INVALID_SSO_PROVIDER', 'clientSecret is too long.');
      clientSecretEnc = encryptSecret(input.clientSecret, config.credentialKey);
      clientSecretHint = secretHint(input.clientSecret);
    }
    const id = randomId('sso');
    const now = new Date().toISOString();
    db.tx(() => {
      db.run(
        `INSERT INTO sso_providers (id, name, issuer, client_id, client_secret_enc, client_secret_hint, redirect_uri, scopes, enabled, auto_provision_role, allowed_email_domains_json, created_at, updated_at, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        id,
        name,
        issuer,
        clientId,
        clientSecretEnc,
        clientSecretHint,
        redirectUri,
        scopes,
        enabled ? 1 : 0,
        autoProvisionRole,
        JSON.stringify(allowedEmailDomains),
        now,
        now,
        actor.id,
      );
      audit.append({
        event_type: 'sso.provider_created',
        stage: 'system',
        action: 'OIDC SSO provider configured',
        summary: `${actor.displayName} configured OIDC provider "${name}" (issuer ${issuer}). Client secret is ${clientSecretEnc ? 'stored encrypted and never returned' : 'not configured'}.`,
        outcome: 'success',
        actor: actor.displayName,
        identity_id: actor.identityId,
        metadata_json: JSON.stringify({ providerId: id, name, issuer, clientId, enabled, autoProvisionRole, allowedEmailDomains, hasClientSecret: Boolean(clientSecretEnc) }),
      });
    });
    return this.serialize(this.requireRow(id));
  }

  updateProvider(id: string, input: Record<string, unknown>, actor: AdminActorContext): SsoProviderView {
    const { db, audit, config } = this.deps;
    const row = this.requireRow(id);
    const updates: string[] = [];
    const params: Array<string | number | null> = [];
    const changed: string[] = [];
    if (input.name !== undefined) {
      const name = String(input.name).trim();
      if (name.length < 2 || name.length > 80) throw badRequest('INVALID_SSO_PROVIDER', 'name must be 2–80 characters.');
      if (name !== row.name) {
        updates.push('name = ?');
        params.push(name);
        changed.push('name');
      }
    }
    if (input.issuer !== undefined) {
      const issuer = normalizeIssuer(String(input.issuer));
      const issuerUrl = validateHttpUrl(issuer, 'issuer');
      if (issuerUrl.search || issuerUrl.hash) throw badRequest('INVALID_SSO_PROVIDER', 'issuer must not contain a query string or fragment.');
      if (issuer !== row.issuer) {
        updates.push('issuer = ?');
        params.push(issuer);
        changed.push('issuer');
        this.discoveryCache.delete(row.issuer);
      }
    }
    if (input.clientId !== undefined) {
      const clientId = String(input.clientId).trim();
      if (clientId.length < 1 || clientId.length > 200) throw badRequest('INVALID_SSO_PROVIDER', 'clientId is required (1–200 characters).');
      if (clientId !== row.client_id) {
        updates.push('client_id = ?');
        params.push(clientId);
        changed.push('clientId');
      }
    }
    if (input.redirectUri !== undefined) {
      const value = input.redirectUri === null || input.redirectUri === '' ? null : validateHttpUrl(input.redirectUri, 'redirectUri').toString();
      if (value !== row.redirect_uri) {
        updates.push('redirect_uri = ?');
        params.push(value);
        changed.push('redirectUri');
      }
    }
    if (input.scopes !== undefined) {
      const scopes = parseScopes(input.scopes);
      if (scopes !== row.scopes) {
        updates.push('scopes = ?');
        params.push(scopes);
        changed.push('scopes');
      }
    }
    if (input.enabled !== undefined) {
      const enabled = input.enabled ? 1 : 0;
      if (enabled !== row.enabled) {
        updates.push('enabled = ?');
        params.push(enabled);
        changed.push('enabled');
      }
    }
    if (input.autoProvisionRole !== undefined) {
      const autoProvisionRole = parseAutoProvisionRole(input.autoProvisionRole);
      if (autoProvisionRole !== row.auto_provision_role) {
        updates.push('auto_provision_role = ?');
        params.push(autoProvisionRole);
        changed.push('autoProvisionRole');
      }
    }
    if (input.allowedEmailDomains !== undefined) {
      const domains = parseEmailDomains(input.allowedEmailDomains);
      const nextJson = JSON.stringify(domains);
      if (nextJson !== row.allowed_email_domains_json) {
        updates.push('allowed_email_domains_json = ?');
        params.push(nextJson);
        changed.push('allowedEmailDomains');
      }
    }
    if (typeof input.clientSecret === 'string' && input.clientSecret.length > 0) {
      if (input.clientSecret.length > 4096) throw badRequest('INVALID_SSO_PROVIDER', 'clientSecret is too long.');
      updates.push('client_secret_enc = ?', 'client_secret_hint = ?');
      params.push(encryptSecret(input.clientSecret, config.credentialKey), secretHint(input.clientSecret));
      changed.push('clientSecret');
    }
    if (changed.length === 0) return this.serialize(row);
    const now = new Date().toISOString();
    updates.push('updated_at = ?');
    params.push(now);
    db.tx(() => {
      db.run(`UPDATE sso_providers SET ${updates.join(', ')} WHERE id = ?`, ...params, id);
      audit.append({
        event_type: input.clientSecret !== undefined && changed.includes('clientSecret') ? 'sso.provider_secret_rotated' : 'sso.provider_updated',
        stage: 'system',
        action: 'OIDC SSO provider updated',
        summary: `${actor.displayName} updated OIDC provider "${row.name}" (${changed.join(', ')}). No client secret was logged or returned.`,
        outcome: 'success',
        actor: actor.displayName,
        identity_id: actor.identityId,
        metadata_json: JSON.stringify({ providerId: id, changed }),
      });
    });
    return this.serialize(this.requireRow(id));
  }

  disableProvider(id: string, actor: AdminActorContext): SsoProviderView {
    const { db, audit } = this.deps;
    const row = this.requireRow(id);
    if (row.enabled) {
      db.tx(() => {
        db.run('UPDATE sso_providers SET enabled = 0, updated_at = ? WHERE id = ?', new Date().toISOString(), id);
        audit.append({
          event_type: 'sso.provider_disabled',
          stage: 'system',
          action: 'OIDC SSO provider disabled',
          summary: `${actor.displayName} disabled OIDC provider "${row.name}". New SSO sign-ins through this provider are rejected.`,
          outcome: 'success',
          actor: actor.displayName,
          identity_id: actor.identityId,
          metadata_json: JSON.stringify({ providerId: id }),
        });
      });
    }
    return this.serialize(this.requireRow(id));
  }

  /* -------------------------------- Discovery ------------------------------- */

  async discover(issuerInput: string, bypassCache = false): Promise<OidcDiscovery> {
    const issuer = normalizeIssuer(issuerInput);
    if (!bypassCache) {
      const cached = this.discoveryCache.get(issuer);
      if (cached && cached.expiresAt > Date.now()) return cached.doc;
    }
    const discoveryUrl = `${issuer}/.well-known/openid-configuration`;
    let response: Response;
    try {
      response = await fetchWithTimeout(discoveryUrl, { headers: { Accept: 'application/json' } }, FETCH_TIMEOUT_MS);
    } catch {
      throw new OidcServiceError('DISCOVERY_UNREACHABLE', 'OIDC discovery endpoint could not be reached.');
    }
    if (!response.ok) throw new OidcServiceError('DISCOVERY_FAILED', `OIDC discovery endpoint returned HTTP ${response.status}.`);
    let raw: Record<string, unknown>;
    try {
      raw = (await response.json()) as Record<string, unknown>;
    } catch {
      throw new OidcServiceError('DISCOVERY_INVALID', 'OIDC discovery document is not valid JSON.');
    }
    if (typeof raw.issuer !== 'string' || normalizeIssuer(raw.issuer) !== issuer) throw new OidcServiceError('DISCOVERY_ISSUER_MISMATCH', 'OIDC discovery issuer does not match the configured issuer.');
    const doc: OidcDiscovery = {
      issuer,
      authorization_endpoint: validateOidcEndpoint(raw.authorization_endpoint, 'authorization_endpoint'),
      token_endpoint: validateOidcEndpoint(raw.token_endpoint, 'token_endpoint'),
      jwks_uri: validateOidcEndpoint(raw.jwks_uri, 'jwks_uri'),
      ...(typeof raw.userinfo_endpoint === 'string' ? { userinfo_endpoint: raw.userinfo_endpoint } : {}),
      ...(Array.isArray(raw.scopes_supported) ? { scopes_supported: raw.scopes_supported.map(String) } : {}),
    };
    this.discoveryCache.set(issuer, { doc, expiresAt: Date.now() + DISCOVERY_TTL_MS });
    return doc;
  }

  async testProvider(id: string): Promise<{ ok: boolean; discovery?: { issuer: string; authorizationEndpoint: string; tokenEndpoint: string; jwksUri: string }; errorCode?: string; message?: string }> {
    const { audit } = this.deps;
    const row = this.requireRow(id);
    try {
      const doc = await this.discover(row.issuer, true);
      audit.append({
        event_type: 'sso.provider_tested',
        stage: 'system',
        action: 'OIDC discovery test succeeded',
        summary: `OIDC discovery for provider "${row.name}" (${row.issuer}) succeeded. No client secret was used or returned.`,
        outcome: 'success',
        actor: 'SSO Provider Test',
        metadata_json: JSON.stringify({ providerId: id, issuer: row.issuer, ok: true }),
      });
      return {
        ok: true,
        discovery: { issuer: doc.issuer, authorizationEndpoint: doc.authorization_endpoint, tokenEndpoint: doc.token_endpoint, jwksUri: doc.jwks_uri },
      };
    } catch (error) {
      const code = error instanceof OidcServiceError ? error.code : 'DISCOVERY_FAILED';
      const message = error instanceof Error ? error.message : 'OIDC discovery failed.';
      audit.append({
        event_type: 'sso.provider_tested',
        stage: 'system',
        action: 'OIDC discovery test failed',
        summary: `OIDC discovery for provider "${row.name}" failed (${code}).`,
        outcome: 'failed',
        actor: 'SSO Provider Test',
        error_code: code,
        metadata_json: JSON.stringify({ providerId: id, issuer: row.issuer, ok: false, errorCode: code }),
      });
      return { ok: false, errorCode: code, message: message.slice(0, 200) };
    }
  }

  private jwksFor(providerId: string, jwksUri: string): ReturnType<typeof createRemoteJWKSet> {
    const cached = this.jwksCache.get(providerId);
    if (cached) return cached;
    const jwks = createRemoteJWKSet(new URL(jwksUri), { timeoutDuration: 5_000, cooldownDuration: 30_000 });
    this.jwksCache.set(providerId, jwks);
    return jwks;
  }

  /* ------------------------------ Login flow -------------------------------- */

  private fail(providerId: string | null, code: string, detail: string): { redirectUrl: string } {
    this.deps.audit.append({
      event_type: 'auth.oidc_failed',
      stage: 'system',
      action: 'OIDC SSO sign-in failed',
      summary: `OIDC SSO sign-in failed (${code}). No session was created and no token was disclosed.`,
      outcome: 'failed',
      actor: 'Authentication Service',
      error_code: code,
      metadata_json: JSON.stringify({ providerId, errorCode: code, detail: detail.slice(0, 240) }),
    });
    return { redirectUrl: '/login?error=oidc_failed' };
  }

  async start(id: string, origin: string, ip: string, userAgent: string): Promise<{ redirectUrl: string }> {
    const { db, audit } = this.deps;
    const provider = db.get<SsoProviderRow>('SELECT * FROM sso_providers WHERE id = ?', id);
    if (!provider || !provider.enabled) return this.fail(id, 'OIDC_PROVIDER_UNAVAILABLE', 'OIDC provider does not exist or is disabled.');
    let doc: OidcDiscovery;
    try {
      doc = await this.discover(provider.issuer);
    } catch (error) {
      const code = error instanceof OidcServiceError ? error.code : 'DISCOVERY_FAILED';
      return this.fail(provider.id, code, error instanceof Error ? error.message : 'OIDC discovery failed.');
    }
    let redirectUri: string;
    try {
      const fallbackOrigin = origin.replace(/\/+$/, '');
      redirectUri = provider.redirect_uri ?? `${fallbackOrigin}/api/auth/oidc/${encodeURIComponent(provider.id)}/callback`;
      validateHttpUrl(redirectUri, 'redirectUri');
    } catch {
      return this.fail(provider.id, 'OIDC_REDIRECT_URI_INVALID', 'Configured redirect URI is invalid.');
    }
    const state = randomToken(32);
    const nonce = randomToken(24);
    const codeVerifier = randomToken(32);
    const codeChallenge = createHash('sha256').update(codeVerifier, 'utf8').digest('base64url');
    const stateHash = sha256Hex(state);
    const now = new Date();
    const createdAt = now.toISOString();
    const expiresAt = new Date(now.getTime() + AUTH_REQUEST_TTL_MS).toISOString();
    db.tx(() => {
      db.run('DELETE FROM oidc_auth_requests WHERE expires_at <= ?', createdAt);
      db.run(
        `INSERT INTO oidc_auth_requests (state_hash, provider_id, nonce, code_verifier_enc, redirect_uri, created_at, expires_at, consumed_at, ip, user_agent)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
        stateHash,
        provider.id,
        nonce,
        encryptSecret(codeVerifier, this.deps.config.credentialKey),
        redirectUri,
        createdAt,
        expiresAt,
        ip,
        userAgent.slice(0, 300),
      );
      audit.append({
        event_type: 'auth.oidc_started',
        stage: 'system',
        action: 'OIDC SSO authorization started',
        summary: `OIDC authorization started for provider "${provider.name}" from ${ip}; state and nonce were generated and PKCE S256 is enforced. No session exists yet.`,
        outcome: 'pending',
        actor: 'Authentication Service',
        source_ip: ip,
        metadata_json: JSON.stringify({ providerId: provider.id, expiresAt }),
      });
    });
    const params = new URLSearchParams({
      client_id: provider.client_id,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: provider.scopes,
      state,
      nonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
    });
    const separator = doc.authorization_endpoint.includes('?') ? '&' : '?';
    return { redirectUrl: `${doc.authorization_endpoint}${separator}${params.toString()}` };
  }

  async callback(id: string, params: { code?: string; state?: string; error?: string }, ip: string, userAgent: string): Promise<{ redirectUrl: string; session?: LoginSessionResult }> {
    const { db, audit, config, auth } = this.deps;
    const provider = db.get<SsoProviderRow>('SELECT * FROM sso_providers WHERE id = ?', id);
    if (!provider || !provider.enabled) return this.fail(id, 'OIDC_PROVIDER_UNAVAILABLE', 'OIDC provider does not exist or is disabled.');
    const state = (params.state ?? '').trim();
    if (!state) return this.fail(provider.id, 'OIDC_STATE_MISSING', 'Authorization callback did not include state.');
    const stateHash = sha256Hex(state);
    const request = db.get<OidcAuthRequestRow>('SELECT * FROM oidc_auth_requests WHERE state_hash = ?', stateHash);
    if (!request || request.provider_id !== provider.id) return this.fail(provider.id, 'OIDC_STATE_INVALID', 'Unknown OIDC state.');
    const nowIso = new Date().toISOString();
    if (request.consumed_at) return this.fail(provider.id, 'OIDC_STATE_REPLAYED', 'OIDC state was already consumed.');
    if (request.expires_at <= nowIso) {
      db.run('DELETE FROM oidc_auth_requests WHERE state_hash = ?', stateHash);
      return this.fail(provider.id, 'OIDC_STATE_EXPIRED', 'OIDC authorization request expired.');
    }
    const consumed = db.run('UPDATE oidc_auth_requests SET consumed_at = ? WHERE state_hash = ? AND consumed_at IS NULL', nowIso, stateHash);
    if (consumed.changes !== 1) return this.fail(provider.id, 'OIDC_STATE_REPLAYED', 'OIDC state was already consumed.');

    if (params.error) return this.fail(provider.id, 'IDP_AUTHORIZATION_DENIED', 'The identity provider returned an authorization error.');
    const code = (params.code ?? '').trim();
    if (!code) return this.fail(provider.id, 'OIDC_CODE_MISSING', 'Authorization callback did not include a code.');

    let doc: OidcDiscovery;
    try {
      doc = await this.discover(provider.issuer);
    } catch (error) {
      return this.fail(provider.id, error instanceof OidcServiceError ? error.code : 'DISCOVERY_FAILED', 'OIDC discovery failed during callback.');
    }

    // Authorization-code exchange with client secret and PKCE verifier.
    let tokenResponse: Record<string, unknown>;
    try {
      const form = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: request.redirect_uri,
        client_id: provider.client_id,
      });
      if (provider.client_secret_enc) form.set('client_secret', decryptSecret(provider.client_secret_enc, config.credentialKey));
      form.set('code_verifier', decryptSecret(request.code_verifier_enc, config.credentialKey));
      const response = await fetchWithTimeout(
        doc.token_endpoint,
        { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, body: form.toString() },
        TOKEN_TIMEOUT_MS,
      );
      if (!response.ok) return this.fail(provider.id, 'TOKEN_EXCHANGE_FAILED', `Token endpoint returned HTTP ${response.status}.`);
      tokenResponse = (await response.json()) as Record<string, unknown>;
    } catch {
      return this.fail(provider.id, 'TOKEN_EXCHANGE_FAILED', 'Token exchange request failed.');
    }
    const idToken = typeof tokenResponse.id_token === 'string' ? tokenResponse.id_token : '';
    if (!idToken) return this.fail(provider.id, 'ID_TOKEN_MISSING', 'Token response did not contain an ID token.');

    // Verify signature, issuer, audience, expiry + required claims with jose.
    let payload: JWTPayload;
    try {
      const jwks = this.jwksFor(provider.id, doc.jwks_uri);
      const verified = await jwtVerify(idToken, jwks, {
        issuer: provider.issuer,
        audience: provider.client_id,
        algorithms: ['RS256'],
        clockTolerance: 5,
        requiredClaims: ['sub', 'exp', 'iat'],
      });
      payload = verified.payload;
    } catch (error) {
      return this.fail(provider.id, mapJwtError(error), 'ID token verification failed.');
    }
    if (payload.nonce !== request.nonce) return this.fail(provider.id, 'ID_TOKEN_NONCE_INVALID', 'ID token nonce does not match the authorization request.');
    const sub = typeof payload.sub === 'string' ? payload.sub.trim() : '';
    if (!sub) return this.fail(provider.id, 'ID_TOKEN_SUBJECT_MISSING', 'ID token did not contain a subject.');
    const email = typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
    const emailVerified = (payload as Record<string, unknown>).email_verified;
    const preferredUsername = typeof (payload as Record<string, unknown>).preferred_username === 'string' ? String((payload as Record<string, unknown>).preferred_username).trim() : '';
    const nameClaim = typeof payload.name === 'string' ? payload.name.trim() : '';

    // Map subject → existing account → email → username.
    let admin = db.get<AdminOidcRow>('SELECT * FROM admin_users WHERE sso_provider_id = ? AND sso_subject = ?', provider.id, sub);
    let matchReason: 'subject' | 'email' | 'username' | 'provisioned' = 'subject';
    let jitProvisioned = false;
    if (!admin && email) {
      admin = db.get<AdminOidcRow>('SELECT * FROM admin_users WHERE LOWER(email) = LOWER(?)', email);
      if (admin) matchReason = 'email';
    }
    if (!admin && preferredUsername) {
      admin = db.get<AdminOidcRow>('SELECT * FROM admin_users WHERE LOWER(username) = LOWER(?)', preferredUsername);
      if (admin) matchReason = 'username';
    }
    if (!admin && email) {
      admin = db.get<AdminOidcRow>('SELECT * FROM admin_users WHERE LOWER(username) = LOWER(?)', email);
      if (admin) matchReason = 'username';
    }

    // MFA policy mapping is evaluated before any JIT side effect: privileged roles under
    // required MFA need an IdP MFA assertion (amr). Local TOTP covers password login.
    const mfaPolicy = readMfaPolicy(db);
    const rawAmr = (payload as Record<string, unknown>).amr;
    const amr = Array.isArray(rawAmr) ? rawAmr.map((value) => String(value).toLowerCase()) : [];
    const idpMfa = amr.some((value) => ['mfa', 'otp', 'hwk', 'swk', 'pin'].includes(value));
    if (admin) {
      if (mfaRequiredForRole(mfaPolicy, admin.role) && !idpMfa) {
        return this.fail(provider.id, 'OIDC_MFA_REQUIRED', `mfaPolicy "${mfaPolicy}" requires MFA for role ${admin.role}, but the ID token made no MFA assertion (amr). Enable MFA at the identity provider or use local password + TOTP.`);
      }
    } else if (provider.auto_provision_role && isKnownRole(provider.auto_provision_role) && mfaRequiredForRole(mfaPolicy, provider.auto_provision_role) && !idpMfa) {
      return this.fail(provider.id, 'OIDC_MFA_REQUIRED', `mfaPolicy "${mfaPolicy}" requires MFA for JIT role ${provider.auto_provision_role}, but the ID token made no MFA assertion (amr). Enable MFA at the identity provider or use a lower-privileged JIT role.`);
    }

    if (admin) {
      if (admin.status !== 'active') return this.fail(provider.id, 'ACCOUNT_DISABLED', 'Matched administrator account is not active.');
      if (matchReason === 'email' && emailVerified === false) return this.fail(provider.id, 'EMAIL_NOT_VERIFIED', 'ID token email is not verified; refusing to link by email.');
      if (admin.sso_provider_id && admin.sso_provider_id !== provider.id) return this.fail(provider.id, 'OIDC_ACCOUNT_CONFLICT', 'Administrator account is already linked to a different SSO provider.');
      if (admin.sso_subject && admin.sso_subject !== sub) return this.fail(provider.id, 'OIDC_ACCOUNT_CONFLICT', 'Administrator account is already linked to a different SSO subject.');
      if (admin.sso_provider_id !== provider.id || admin.sso_subject !== sub) {
        const now = new Date().toISOString();
        db.tx(() => {
          db.run('UPDATE admin_users SET sso_provider_id = ?, sso_subject = ?, updated_at = ? WHERE id = ?', provider.id, sub, now, admin!.id);
          audit.append({
            event_type: 'admin.sso_linked',
            stage: 'system',
            action: 'Administrator linked to OIDC SSO subject',
            summary: `Administrator "${admin!.username}" was linked to OIDC provider "${provider.name}" by ${matchReason} match; this is the first SSO sign-in for the account.`,
            outcome: 'success',
            actor: 'Authentication Service',
            identity_id: null,
            source_ip: ip,
            metadata_json: JSON.stringify({ adminId: admin!.id, providerId: provider.id, matchReason }),
          });
        });
      }
    } else {
      // JIT provisioning: configured role + allowed email domain + verified (or unspecified) email.
      const autoRole = provider.auto_provision_role;
      if (!autoRole || !isKnownRole(autoRole) || autoRole === 'super_admin') return this.fail(provider.id, 'ACCOUNT_NOT_PROVISIONED', 'No local administrator matches this SSO identity and JIT provisioning is not enabled.');
      if (!email) return this.fail(provider.id, 'EMAIL_REQUIRED_FOR_PROVISIONING', 'JIT provisioning requires an email claim.');
      if (emailVerified === false) return this.fail(provider.id, 'EMAIL_NOT_VERIFIED', 'JIT provisioning requires a verified email.');
      const allowedDomains = parseAllowedDomainsJson(provider.allowed_email_domains_json);
      const domain = email.split('@').pop() ?? '';
      if (!allowedDomains.includes(domain)) return this.fail(provider.id, 'EMAIL_DOMAIN_NOT_ALLOWED', 'Email domain is not allowed for JIT provisioning.');
      let base = (preferredUsername || email.split('@')[0] || `sso-${sub.slice(0, 8)}`).toLowerCase().replace(/[^a-z0-9._-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
      if (base.length < 3) base = `${base || 'sso'}-user`.slice(0, 60);
      let username = base;
      let suffix = 0;
      while (db.get<{ id: string }>('SELECT id FROM admin_users WHERE LOWER(username) = LOWER(?)', username)) {
        suffix += 1;
        username = `${base.slice(0, 54)}-${suffix}${randomToken(2).replace(/[^a-zA-Z0-9]/g, '').toLowerCase()}`;
      }
      const displayName = (nameClaim || preferredUsername || email || username).slice(0, 80);
      const adminId = randomId('adm');
      const identityId = randomId('idn');
      const createdAt = new Date().toISOString();
      const passwordHash = hashPassword(randomToken(32)); // unusable random local password; SSO-only account
      db.tx(() => {
        db.run(
          `INSERT INTO identities (id, display_name, principal, type, agent_id, owner, role, auth_method, credential_hint, scopes_json, risk_level, last_authenticated, status, attestation, policy_ids_json, expires_at, mfa, tenant_id, created_at, updated_at)
           VALUES (?, ?, ?, 'human', NULL, ?, ?, ?, ?, ?, 'low', NULL, 'active', 'verified', '[]', NULL, 0, 'tenant-demo', ?, ?)`,
          identityId,
          displayName,
          email,
          'Security Operations',
          autoRole,
          'OIDC SSO (JIT)',
          'OIDC SSO · no local password',
          JSON.stringify(['console:admin']),
          createdAt,
          createdAt,
        );
        db.run(
          `INSERT INTO admin_users (id, username, display_name, password_hash, role, identity_id, status, created_at, email, updated_at, created_by, must_change_password, failed_login_count, mfa_enabled, sso_provider_id, sso_subject)
           VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, 0, 0, 0, ?, ?)`,
          adminId,
          username,
          displayName,
          passwordHash,
          autoRole,
          identityId,
          createdAt,
          email,
          createdAt,
          `oidc:${provider.id}`,
          provider.id,
          sub,
        );
        audit.append({
          event_type: 'admin.user_provisioned',
          stage: 'system',
          action: 'Administrator JIT-provisioned via OIDC SSO',
          summary: `JIT-provisioned administrator "${username}" (${autoRole}) for ${email} from OIDC provider "${provider.name}". No local password is usable; the account is bound to the SSO subject.`,
          outcome: 'success',
          actor: 'Authentication Service',
          identity_id: identityId,
          source_ip: ip,
          metadata_json: JSON.stringify({ adminId, username, role: autoRole, email, providerId: provider.id, jit: true }),
        });
      });
      admin = db.get<AdminOidcRow>('SELECT * FROM admin_users WHERE id = ?', adminId);
      if (!admin) return this.fail(provider.id, 'PROVISIONING_FAILED', 'JIT provisioning did not persist.');
      matchReason = 'provisioned';
      jitProvisioned = true;
    }

    const session = auth.createSessionForAdmin(admin.id, ip, userAgent, 'oidc', { providerId: provider.id, subject: sub, matchReason, jitProvisioned, mfaPolicy, amr: Array.isArray((payload as Record<string, unknown>).amr) ? (payload as Record<string, unknown>).amr : [] });
    audit.append({
      event_type: 'auth.oidc_succeeded',
      stage: 'system',
      action: 'OIDC SSO sign-in succeeded',
      summary: `${admin.display_name} signed in via OIDC provider "${provider.name}" (${matchReason === 'provisioned' ? 'JIT provisioned' : `matched by ${matchReason}`}). ID token signature, issuer, audience, expiry and nonce were verified.`,
      outcome: 'success',
      actor: admin.display_name,
      identity_id: null,
      source_ip: ip,
      metadata_json: JSON.stringify({ providerId: provider.id, adminId: admin.id, matchReason, jitProvisioned }),
    });
    return { redirectUrl: '/', session };
  }
}
