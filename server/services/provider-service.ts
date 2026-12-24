/**
 * V1.1 provider connections, health checks and call log (provider-v11).
 *
 * Security model:
 *  - Provider API keys are write-only. They are encrypted at rest with
 *    AES-256-GCM via server/security/secrets.ts and are only ever decrypted
 *    inside resolveUpstream() for the upstream Authorization header. No
 *    read/list/audit/log/response path contains the plaintext or ciphertext.
 *  - Base URLs are validated before storage: https for non-loopback hosts,
 *    http only for localhost/loopback, no credentials-in-URL, no query/hash,
 *    and cloud metadata / private-network targets are rejected (SSRF guard).
 *  - A provider WITHOUT a provider_connections row keeps the V1.0 config
 *    fallback (preserves old tests). A provider WITH a row never falls back:
 *    enabled=0 fails closed with PROVIDER_DISABLED in the chat gateway.
 *  - Every connection mutation and health test is audited (no secret).
 */
import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import type { AuditService } from './audit-service';
import { badRequest, conflict, notFound } from '../http/errors';
import { decryptSecret, encryptSecret } from '../security/secrets';
import { OpenAICompatibleProvider } from '../adapters/openai-provider';

export const DEFAULT_PROVIDER_TIMEOUT_MS = 15_000;
export const DEFAULT_CONNECT_TIMEOUT_MS = 5_000;
export const MIN_TIMEOUT_MS = 100;
export const MAX_TIMEOUT_MS = 300_000;
export const MIN_CONNECT_TIMEOUT_MS = 100;
export const MAX_CONNECT_TIMEOUT_MS = 120_000;
export const MAX_BASE_URL_LENGTH = 2048;
export const MAX_API_KEY_LENGTH = 4096;
export const PROVIDER_CALL_RETENTION = 5_000;

export type ProviderHealthStatus = 'healthy' | 'degraded' | 'unknown' | 'error';
export type ProviderCallStatus = 'succeeded' | 'error' | 'timeout' | 'cancelled';

export interface ProviderRow {
  id: string;
  name: string;
  short_name: string;
  status: string;
  data_processing: string;
  region: string;
  risk_level: string;
  approved: number;
  avg_latency_ms: number;
  notes: string;
}

export interface ProviderConnectionRow {
  provider_id: string;
  base_url: string;
  api_key_enc: string | null;
  api_key_hint: string | null;
  timeout_ms: number;
  connect_timeout_ms: number;
  enabled: number;
  health_status: ProviderHealthStatus;
  last_health_at: string | null;
  last_error: string | null;
  last_latency_ms: number | null;
  created_at: string;
  updated_at: string;
  created_by: string | null;
  updated_by: string | null;
}

export interface ProviderModelRow {
  id: string;
  name: string;
  provider_id: string;
  provider: string;
  status: string;
  upstream_model: string;
  risk_level: string;
}

export interface ProviderModelSummary {
  id: string;
  name: string;
  providerId: string;
  provider: string;
  upstreamModel: string;
  status: string;
  riskLevel: string;
  routingMode: 'connection' | 'config_fallback' | 'disabled';
}

export interface ProviderConnectionMetadata {
  providerId: string;
  configured: boolean;
  baseUrl: string | null;
  apiKeyHint: string | null;
  keyConfigured: boolean;
  timeoutMs: number | null;
  connectTimeoutMs: number | null;
  enabled: boolean;
  healthStatus: ProviderHealthStatus;
  lastHealthAt: string | null;
  lastError: string | null;
  lastLatencyMs: number | null;
  updatedAt: string | null;
  updatedBy: string | null;
  createdAt: string | null;
  routingMode: 'connection' | 'config_fallback' | 'disabled';
}

export interface ProviderSummary {
  providerId: string;
  id: string;
  name: string;
  shortName: string;
  status: string;
  approved: boolean;
  riskLevel: string;
  region: string;
  dataProcessing: string;
  connection: ProviderConnectionMetadata;
  models: ProviderModelSummary[];
}

export interface ProvidersListResponse {
  providers: ProviderSummary[];
  models: ProviderModelSummary[];
  generatedAt: string;
}

export interface ProviderActor {
  displayName: string;
  sourceIp?: string;
}

export interface ProviderHealthTestResult {
  providerId: string;
  healthy: boolean;
  httpStatus: number | null;
  latencyMs: number;
  errorCode: string | null;
  error: string | null;
  checkedAt: string;
}

export interface ProviderCallRecordInput {
  requestId: string;
  traceId: string;
  providerId: string | null;
  modelId: string | null;
  upstreamModel: string | null;
  status: ProviderCallStatus;
  httpStatus: number | null;
  latencyMs: number;
  errorCode: string | null;
  timestamp?: string;
  streaming?: boolean;
}

export interface ProviderCallRecord {
  requestId: string;
  traceId: string;
  providerId: string | null;
  modelId: string | null;
  upstreamModel: string | null;
  status: ProviderCallStatus;
  httpStatus: number | null;
  latencyMs: number;
  errorCode: string | null;
  timestamp: string;
  streaming: boolean;
}

export type UpstreamTarget =
  | {
      mode: 'connection';
      providerId: string;
      baseUrl: string;
      apiKey: string | null;
      timeoutMs: number;
      connectTimeoutMs: number;
      healthStatus: ProviderHealthStatus;
    }
  | {
      mode: 'fallback';
      providerId: string | null;
      baseUrl: string;
      apiKey: string | null;
      timeoutMs: number;
      connectTimeoutMs: undefined;
      healthStatus: 'unknown';
    }
  | { mode: 'disabled'; providerId: string; reason: string }
  | { mode: 'credential_error'; providerId: string; reason: string };

const METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'metadata.azure.com',
  'metadata.azure.internal',
  'metadata.tencentyun.com',
  'metadata.aliyun.com',
]);

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function stripBrackets(hostname: string): string {
  return hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
}

function parseIpv4(host: string): [number, number, number, number] | null {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    nums.push(value);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

/** Converts IPv4-mapped IPv6 forms such as `::ffff:7f00:1` / `::ffff:169.254.169.254`. */
function mappedIpv4(host: string): [number, number, number, number] | null {
  if (!host.startsWith('::ffff:')) return null;
  const rest = host.slice('::ffff:'.length);
  if (rest.includes('.')) return parseIpv4(rest);
  const match = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(rest);
  if (!match) return null;
  const hi = parseInt(match[1], 16);
  const lo = parseInt(match[2], 16);
  return [(hi >> 8) & 255, hi & 255, (lo >> 8) & 255, lo & 255];
}

function isLoopbackHost(hostname: string): boolean {
  const host = stripBrackets(hostname.toLowerCase()).replace(/\.$/, '');
  if (host === 'localhost') return true;
  if (host === '::1' || host === '0:0:0:0:0:0:0:1') return true;
  const ipv4 = parseIpv4(host) ?? mappedIpv4(host);
  return Boolean(ipv4 && ipv4[0] === 127);
}

function isMetadataTarget(hostname: string): boolean {
  const host = stripBrackets(hostname.toLowerCase()).replace(/\.$/, '');
  if (host === 'fd00:ec2::254' || host === 'fe80::a9fe:a9fe') return true;
  const ipv4 = parseIpv4(host) ?? mappedIpv4(host);
  if (ipv4) {
    if (ipv4[0] === 169 && ipv4[1] === 254) return true;
    if (ipv4[0] === 100 && ipv4[1] === 100 && ipv4[2] === 100 && ipv4[3] === 200) return true;
    return false;
  }
  return METADATA_HOSTS.has(host) || host.startsWith('metadata.');
}

function isPrivateTarget(hostname: string): boolean {
  const host = stripBrackets(hostname.toLowerCase()).replace(/\.$/, '');
  if (host === '::' || host === '0:0:0:0:0:0:0:0') return true;
  // IPv6 unique-local (fc00::/7) and link-local (fe80::/10).
  if (/^f[cd][0-9a-f]{0,2}:/.test(host)) return true;
  if (/^fe[89ab][0-9a-f]?:/.test(host)) return true;
  const ipv4 = parseIpv4(host) ?? mappedIpv4(host);
  if (!ipv4) return false;
  const [a, b] = ipv4;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true;
  return false;
}

/**
 * Validates and normalizes a provider base URL. Trailing slashes are removed;
 * the returned value is safe to store and to concatenate `/chat/completions`
 * or `/models` onto.
 */
export function validateBaseUrl(raw: unknown): string {
  if (typeof raw !== 'string') throw badRequest('INVALID_BASE_URL', 'baseUrl must be a string.');
  const trimmed = raw.trim();
  if (!trimmed) throw badRequest('INVALID_BASE_URL', 'baseUrl is required.');
  if (trimmed.length > MAX_BASE_URL_LENGTH) throw badRequest('INVALID_BASE_URL', `baseUrl must be at most ${MAX_BASE_URL_LENGTH} characters.`);
  if (/[\r\n\t\0]/.test(trimmed)) throw badRequest('INVALID_BASE_URL', 'baseUrl contains control characters.');
  // Credentials in the URL are rejected even when the URL parser would accept them.
  const authority = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(trimmed);
  if (authority && authority[1].includes('@')) {
    throw badRequest('CREDENTIALS_IN_URL', 'baseUrl must not contain credentials (user:password@host); configure the API key as a write-only field instead.');
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw badRequest('INVALID_BASE_URL', 'baseUrl must be a valid absolute URL.');
  }
  if (url.username || url.password) {
    throw badRequest('CREDENTIALS_IN_URL', 'baseUrl must not contain credentials (user:password@host); configure the API key as a write-only field instead.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw badRequest('INVALID_BASE_URL', 'baseUrl must use http or https.');
  }
  if (url.search || url.hash) {
    throw badRequest('INVALID_BASE_URL', 'baseUrl must not contain a query string or fragment.');
  }
  if (!url.hostname) throw badRequest('INVALID_BASE_URL', 'baseUrl must include a host.');
  const hostname = url.hostname.toLowerCase();
  const loopback = isLoopbackHost(hostname);
  if (url.protocol === 'http:' && !loopback) {
    throw badRequest('INSECURE_BASE_URL', 'baseUrl must use https for non-loopback hosts; plain http is allowed only for localhost/loopback test endpoints.');
  }
  if (isMetadataTarget(hostname)) {
    throw badRequest('METADATA_TARGET_BLOCKED', 'baseUrl targets a cloud metadata endpoint, which is not allowed.');
  }
  if (!loopback && isPrivateTarget(hostname)) {
    throw badRequest('PRIVATE_TARGET_BLOCKED', 'baseUrl targets a private or link-local network address, which is not allowed. Use a loopback endpoint or a public https endpoint.');
  }
  const pathname = url.pathname.replace(/\/+$/, '');
  return `${url.protocol}//${url.host}${pathname}`;
}

/** Masked hint for display/audit only: last four characters at most, never the full key. */
export function apiKeyHintFor(plaintext: string): string {
  const trimmed = plaintext.trim();
  if (trimmed.length <= 8) return '••••';
  return `••••${trimmed.slice(-4)}`;
}

function parseMillis(value: unknown, field: 'timeoutMs' | 'connectTimeoutMs', fallback: number): number {
  if (value === undefined || value === null) return fallback;
  const min = field === 'timeoutMs' ? MIN_TIMEOUT_MS : MIN_CONNECT_TIMEOUT_MS;
  const max = field === 'timeoutMs' ? MAX_TIMEOUT_MS : MAX_CONNECT_TIMEOUT_MS;
  if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value) || value < min || value > max) {
    throw badRequest('INVALID_TIMEOUT', `${field} must be an integer between ${min} and ${max} milliseconds.`);
  }
  return value;
}

function healthFromError(errorCode: string | null, httpStatus: number | null): ProviderHealthStatus {
  if (httpStatus === 429 || errorCode === 'PROVIDER_RATE_LIMITED') return 'degraded';
  return 'error';
}

export class ProviderService {
  constructor(
    private readonly db: AppDatabase,
    private readonly config: AppConfig,
    private readonly audit: AuditService,
  ) {}

  private requireProvider(providerId: string): ProviderRow {
    const row = this.db.get<ProviderRow>('SELECT * FROM providers WHERE id = ?', providerId);
    if (!row) throw notFound('PROVIDER_NOT_FOUND', `Provider "${providerId.slice(0, 80)}" was not found.`);
    return row;
  }

  getConnectionRow(providerId: string): ProviderConnectionRow | undefined {
    return this.db.get<ProviderConnectionRow>('SELECT * FROM provider_connections WHERE provider_id = ?', providerId);
  }

  private appendAudit(input: {
    eventType: string;
    action: string;
    summary: string;
    outcome: 'success' | 'failed';
    actor: ProviderActor;
    actorAdminId?: string | null;
    metadata: Record<string, unknown>;
    errorCode?: string | null;
    latencyMs?: number | null;
  }): void {
    // Metadata is explicitly constructed by this service and never includes the API key.
    this.audit.append({
      event_type: input.eventType,
      stage: 'admin',
      action: input.action,
      summary: input.summary,
      outcome: input.outcome,
      actor: input.actor.displayName,
      source_ip: input.actor.sourceIp ?? null,
      error_code: input.errorCode ?? null,
      latency_ms: input.latencyMs ?? null,
      metadata_json: JSON.stringify(input.metadata),
    });
  }

  private publicConnection(providerId: string, row: ProviderConnectionRow | undefined): ProviderConnectionMetadata {
    if (!row) {
      return {
        providerId,
        configured: false,
        baseUrl: null,
        apiKeyHint: null,
        keyConfigured: false,
        timeoutMs: null,
        connectTimeoutMs: null,
        enabled: false,
        healthStatus: 'unknown',
        lastHealthAt: null,
        lastError: null,
        lastLatencyMs: null,
        updatedAt: null,
        updatedBy: null,
        createdAt: null,
        routingMode: 'config_fallback',
      };
    }
    const enabled = Boolean(row.enabled);
    return {
      providerId,
      configured: true,
      baseUrl: row.base_url,
      apiKeyHint: row.api_key_hint,
      keyConfigured: Boolean(row.api_key_enc),
      timeoutMs: row.timeout_ms,
      connectTimeoutMs: row.connect_timeout_ms,
      enabled,
      healthStatus: row.health_status,
      lastHealthAt: row.last_health_at,
      lastError: row.last_error,
      lastLatencyMs: row.last_latency_ms,
      updatedAt: row.updated_at,
      updatedBy: row.updated_by,
      createdAt: row.created_at,
      routingMode: enabled ? 'connection' : 'disabled',
    };
  }

  private routingMode(row: ProviderConnectionRow | undefined): 'connection' | 'config_fallback' | 'disabled' {
    if (!row) return 'config_fallback';
    return row.enabled ? 'connection' : 'disabled';
  }

  listProviders(): ProvidersListResponse {
    const providers = this.db.all<ProviderRow>('SELECT * FROM providers ORDER BY id ASC');
    const connections = new Map(this.db.all<ProviderConnectionRow>('SELECT * FROM provider_connections').map((row) => [row.provider_id, row]));
    const modelRows = this.db.all<ProviderModelRow>('SELECT id, name, provider_id, provider, status, upstream_model, risk_level FROM models ORDER BY provider_id ASC, id ASC');
    const byProvider = new Map<string, ProviderModelSummary[]>();
    const allModels: ProviderModelSummary[] = [];
    for (const model of modelRows) {
      const routingMode = this.routingMode(connections.get(model.provider_id));
      const summary: ProviderModelSummary = {
        id: model.id,
        name: model.name,
        providerId: model.provider_id,
        provider: model.provider,
        upstreamModel: model.upstream_model,
        status: model.status,
        riskLevel: model.risk_level,
        routingMode,
      };
      allModels.push(summary);
      const list = byProvider.get(model.provider_id) ?? [];
      list.push(summary);
      byProvider.set(model.provider_id, list);
    }
    return {
      providers: providers.map((provider) => ({
        providerId: provider.id,
        id: provider.id,
        name: provider.name,
        shortName: provider.short_name,
        status: provider.status,
        approved: Boolean(provider.approved),
        riskLevel: provider.risk_level,
        region: provider.region,
        dataProcessing: provider.data_processing,
        connection: this.publicConnection(provider.id, connections.get(provider.id)),
        models: byProvider.get(provider.id) ?? [],
      })),
      models: allModels,
      generatedAt: new Date().toISOString(),
    };
  }

  getProviderSummary(providerId: string): ProviderSummary {
    const found = this.listProviders().providers.find((provider) => provider.providerId === providerId);
    if (!found) throw notFound('PROVIDER_NOT_FOUND', `Provider "${providerId.slice(0, 80)}" was not found.`);
    return found;
  }

  /**
   * Creates or updates a provider connection. `apiKey` is write-only:
   *  - non-empty string  => encrypt and replace the stored key
   *  - omitted / null / '' => keep the existing key unchanged
   *  - clearApiKey: true  => remove the stored key
   */
  upsertConnection(providerId: string, rawInput: unknown, actor: ProviderActor): { connection: ProviderConnectionMetadata; provider: ProviderSummary } {
    const provider = this.requireProvider(providerId);
    const body = asRecord(rawInput);
    if (!body) throw badRequest('INVALID_PROVIDER_CONNECTION', 'Request body must be a JSON object.');
    const existing = this.getConnectionRow(providerId);

    const baseUrl = validateBaseUrl(body.baseUrl);

    let keyAction: 'keep' | 'set' | 'clear' = 'keep';
    let plaintextKey: string | null = null;
    if (body.clearApiKey !== undefined && typeof body.clearApiKey !== 'boolean') {
      throw badRequest('INVALID_PROVIDER_CONNECTION', 'clearApiKey must be a boolean.');
    }
    if (body.apiKey !== undefined && body.apiKey !== null) {
      if (typeof body.apiKey !== 'string') throw badRequest('INVALID_API_KEY', 'apiKey must be a string (it is write-only and never returned).');
      const trimmed = body.apiKey.trim();
      if (trimmed.length > MAX_API_KEY_LENGTH) throw badRequest('INVALID_API_KEY', `apiKey must be at most ${MAX_API_KEY_LENGTH} characters.`);
      if (/[\r\n\t\0]/.test(trimmed)) throw badRequest('INVALID_API_KEY', 'apiKey must not contain control characters.');
      if (trimmed.length > 0) {
        keyAction = 'set';
        plaintextKey = trimmed;
      }
    }
    if (keyAction === 'keep' && body.clearApiKey === true) keyAction = 'clear';

    const timeoutMs = parseMillis(body.timeoutMs, 'timeoutMs', existing?.timeout_ms ?? DEFAULT_PROVIDER_TIMEOUT_MS);
    const connectTimeoutMs = parseMillis(body.connectTimeoutMs, 'connectTimeoutMs', existing?.connect_timeout_ms ?? DEFAULT_CONNECT_TIMEOUT_MS);
    // PUT is a replace-style upsert: a connection is enabled unless the caller
    // explicitly sends `enabled: false`. This makes reconnect-after-DELETE work
    // without re-specifying `enabled`, while the disabled state stays explicit.
    let enabled: boolean;
    if (body.enabled === undefined || body.enabled === null) enabled = true;
    else if (typeof body.enabled === 'boolean') enabled = body.enabled;
    else throw badRequest('INVALID_PROVIDER_CONNECTION', 'enabled must be a boolean.');

    const now = new Date().toISOString();
    let apiKeyEnc: string | null;
    let apiKeyHint: string | null;
    if (keyAction === 'set' && plaintextKey !== null) {
      apiKeyEnc = encryptSecret(plaintextKey, this.config.credentialKey);
      apiKeyHint = apiKeyHintFor(plaintextKey);
    } else if (keyAction === 'clear') {
      apiKeyEnc = null;
      apiKeyHint = null;
    } else {
      apiKeyEnc = existing?.api_key_enc ?? null;
      apiKeyHint = existing?.api_key_hint ?? null;
    }

    const keyChanged = keyAction !== 'keep';
    const baseChanged = !existing || existing.base_url !== baseUrl;
    const healthInvalidated = baseChanged || keyChanged;
    const healthStatus: ProviderHealthStatus = healthInvalidated ? 'unknown' : existing!.health_status;
    const lastHealthAt = healthInvalidated ? null : existing!.last_health_at;
    const lastError = healthInvalidated ? null : existing!.last_error;
    const lastLatencyMs = healthInvalidated ? null : existing!.last_latency_ms;

    const changedFields: string[] = [];
    if (!existing) changedFields.push('created');
    else {
      if (existing.base_url !== baseUrl) changedFields.push('baseUrl');
      if (existing.timeout_ms !== timeoutMs) changedFields.push('timeoutMs');
      if (existing.connect_timeout_ms !== connectTimeoutMs) changedFields.push('connectTimeoutMs');
      if (Boolean(existing.enabled) !== enabled) changedFields.push('enabled');
      if (keyChanged) changedFields.push(keyAction === 'set' ? 'apiKey' : 'apiKeyCleared');
    }

    const keyConfigured = Boolean(apiKeyEnc);
    const metadata = {
      providerId,
      baseUrl,
      apiKeyHint: apiKeyHint ?? null,
      keyConfigured,
      keyUpdated: keyAction === 'set',
      keyCleared: keyAction === 'clear',
      timeoutMs,
      connectTimeoutMs,
      enabled,
      changedFields,
      created: !existing,
      routingMode: enabled ? 'connection' : 'disabled',
    };

    this.db.tx(() => {
      if (!existing) {
        this.db.run(
          `INSERT INTO provider_connections (provider_id, base_url, api_key_enc, api_key_hint, timeout_ms, connect_timeout_ms, enabled, health_status, last_health_at, last_error, last_latency_ms, created_at, updated_at, created_by, updated_by)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'unknown', NULL, NULL, NULL, ?, ?, ?, ?)`,
          providerId,
          baseUrl,
          apiKeyEnc,
          apiKeyHint,
          timeoutMs,
          connectTimeoutMs,
          enabled ? 1 : 0,
          now,
          now,
          actor.displayName,
          actor.displayName,
        );
      } else {
        this.db.run(
          `UPDATE provider_connections
             SET base_url = ?, api_key_enc = ?, api_key_hint = ?, timeout_ms = ?, connect_timeout_ms = ?, enabled = ?, health_status = ?, last_health_at = ?, last_error = ?, last_latency_ms = ?, updated_at = ?, updated_by = ?
           WHERE provider_id = ?`,
          baseUrl,
          apiKeyEnc,
          apiKeyHint,
          timeoutMs,
          connectTimeoutMs,
          enabled ? 1 : 0,
          healthStatus,
          lastHealthAt,
          lastError,
          lastLatencyMs,
          now,
          actor.displayName,
          providerId,
        );
      }
      this.appendAudit({
        eventType: existing ? 'provider.connection_updated' : 'provider.connection_created',
        action: existing ? 'Provider connection updated' : 'Provider connection configured',
        summary: `Provider connection for ${provider.name} (${providerId}) ${existing ? 'updated' : 'configured'}: baseUrl=${baseUrl}; API key ${keyConfigured ? `configured (${apiKeyHint})` : 'not configured'}; timeout=${timeoutMs}ms; connectTimeout=${connectTimeoutMs}ms; enabled=${enabled}. The API key is write-only and was never stored, returned, logged or audited in plaintext.`,
        outcome: 'success',
        actor,
        metadata,
      });
    });

    const row = this.getConnectionRow(providerId);
    return { connection: this.publicConnection(providerId, row), provider: this.getProviderSummary(providerId) };
  }

  /**
   * Disconnects a provider connection. Default: disables it, clears the stored
   * credential and keeps the row so chat traffic fails closed with
   * PROVIDER_DISABLED instead of silently falling back to the V1.0 config
   * upstream. `purge: true` removes the row entirely (explicit fallback).
   */
  disconnectConnection(
    providerId: string,
    options: { purge?: boolean },
    actor: ProviderActor,
  ): { ok: true; providerId: string; removed: true; purged: boolean; connection: ProviderConnectionMetadata; provider: ProviderSummary } {
    const provider = this.requireProvider(providerId);
    const existing = this.getConnectionRow(providerId);
    if (!existing) throw notFound('PROVIDER_CONNECTION_NOT_FOUND', `Provider "${providerId.slice(0, 80)}" has no configured connection.`);
    const now = new Date().toISOString();
    const hadKey = Boolean(existing.api_key_enc);

    if (options.purge) {
      this.db.tx(() => {
        this.db.run('DELETE FROM provider_connections WHERE provider_id = ?', providerId);
        this.appendAudit({
          eventType: 'provider.connection_removed',
          action: 'Provider connection removed',
          summary: `Provider connection for ${provider.name} (${providerId}) was removed (baseUrl=${existing.base_url}; stored API key ${hadKey ? 'deleted' : 'was absent'}). Until a new connection is configured, models for this provider use the V1.0 config upstream fallback.`,
          outcome: 'success',
          actor,
          metadata: { providerId, purged: true, hadKey, baseUrl: existing.base_url, routingMode: 'config_fallback' },
        });
      });
      return { ok: true, providerId, removed: true, purged: true, connection: this.publicConnection(providerId, undefined), provider: this.getProviderSummary(providerId) };
    }

    this.db.tx(() => {
      this.db.run(
        `UPDATE provider_connections
           SET enabled = 0, api_key_enc = NULL, api_key_hint = NULL, health_status = 'unknown', last_health_at = NULL, last_error = ?, last_latency_ms = NULL, updated_at = ?, updated_by = ?
         WHERE provider_id = ?`,
        'Connection disabled by administrator; stored credential cleared.',
        now,
        actor.displayName,
        providerId,
      );
      this.appendAudit({
        eventType: 'provider.connection_disabled',
        action: 'Provider connection disabled',
        summary: `Provider connection for ${provider.name} (${providerId}) was disabled; stored API key ${hadKey ? 'cleared' : 'was absent'}. Chat traffic for this provider is rejected with PROVIDER_DISABLED before any upstream call (no config fallback) until it is reconnected.`,
        outcome: 'success',
        actor,
        metadata: { providerId, purged: false, enabled: false, keyCleared: hadKey, baseUrl: existing.base_url, routingMode: 'disabled' },
      });
    });
    const row = this.getConnectionRow(providerId);
    return { ok: true, providerId, removed: true, purged: false, connection: this.publicConnection(providerId, row), provider: this.getProviderSummary(providerId) };
  }

  /**
   * Real provider health check: GET `${baseUrl}/models` with the stored bearer
   * key. Updates provider_connections health fields and writes an audit event.
   */
  async testConnection(providerId: string, actor: ProviderActor): Promise<ProviderHealthTestResult & { provider: ProviderSummary }> {
    const provider = this.requireProvider(providerId);
    const row = this.getConnectionRow(providerId);
    if (!row) {
      throw conflict('PROVIDER_CONNECTION_NOT_CONFIGURED', `Provider "${providerId.slice(0, 80)}" has no configured connection to test. Configure a baseUrl first.`);
    }
    let apiKey: string | null = null;
    let credentialError: string | null = null;
    if (row.api_key_enc) {
      try {
        apiKey = decryptSecret(row.api_key_enc, this.config.credentialKey);
      } catch {
        credentialError = 'PROVIDER_CREDENTIAL_UNAVAILABLE';
      }
    }

    let result: { healthy: boolean; httpStatus: number | null; latencyMs: number; errorCode: string | null; error: string | null; checkedAt: string };
    if (credentialError) {
      result = {
        healthy: false,
        httpStatus: null,
        latencyMs: 0,
        errorCode: credentialError,
        error: 'Stored provider credential could not be decrypted with the configured credential key.',
        checkedAt: new Date().toISOString(),
      };
    } else {
      const adapter = new OpenAICompatibleProvider({
        baseUrl: row.base_url,
        apiKey,
        timeoutMs: row.timeout_ms,
        connectTimeoutMs: row.connect_timeout_ms,
        requestId: `health-${providerId.slice(0, 40)}`,
      });
      result = await adapter.healthCheck();
    }

    const healthStatus: ProviderHealthStatus = result.healthy ? 'healthy' : healthFromError(result.errorCode, result.httpStatus);
    const lastError = result.healthy ? null : `${result.errorCode ?? 'PROVIDER_ERROR'}${result.httpStatus !== null ? ` (HTTP ${result.httpStatus})` : ''}`;
    const latencyMs = Math.max(0, Math.round(result.latencyMs));
    const now = new Date().toISOString();

    this.db.tx(() => {
      // Only update if the connection still exists (guards against a concurrent delete).
      const changed = this.db.run(
        `UPDATE provider_connections
           SET health_status = ?, last_health_at = ?, last_error = ?, last_latency_ms = ?, updated_at = ?
         WHERE provider_id = ?`,
        healthStatus,
        result.checkedAt,
        lastError,
        latencyMs,
        now,
        providerId,
      ).changes;
      this.appendAudit({
        eventType: 'provider.connection_tested',
        action: result.healthy ? 'Provider connection health check passed' : 'Provider connection health check failed',
        summary: result.healthy
          ? `Health check for ${provider.name} (${providerId}) succeeded: GET ${row.base_url}/models returned HTTP ${result.httpStatus} in ${latencyMs}ms.`
          : `Health check for ${provider.name} (${providerId}) failed: GET ${row.base_url}/models -> ${result.errorCode ?? 'error'}${result.httpStatus !== null ? ` (HTTP ${result.httpStatus})` : ''} in ${latencyMs}ms.`,
        outcome: result.healthy ? 'success' : 'failed',
        actor,
        errorCode: result.errorCode,
        latencyMs,
        metadata: {
          providerId,
          baseUrl: row.base_url,
          healthy: result.healthy,
          httpStatus: result.httpStatus,
          latencyMs,
          errorCode: result.errorCode,
          checkedAt: result.checkedAt,
          healthStatus,
          connectionUpdated: changed > 0,
          credentialUsed: Boolean(row.api_key_enc),
        },
      });
    });

    return { providerId, ...result, latencyMs, provider: this.getProviderSummary(providerId) };
  }

  /**
   * Resolves the upstream target for a model's provider. Never returns the raw
   * row; the decrypted key only lives on the returned target object.
   */
  resolveUpstream(providerId: string | null): UpstreamTarget {
    const fallback = (): UpstreamTarget => ({
      mode: 'fallback',
      providerId,
      baseUrl: this.config.upstreamBaseUrl,
      apiKey: this.config.upstreamApiKey || null,
      timeoutMs: this.config.upstreamTimeoutMs,
      connectTimeoutMs: undefined,
      healthStatus: 'unknown',
    });
    if (!providerId) return fallback();
    const row = this.getConnectionRow(providerId);
    if (!row) return fallback();
    if (!row.enabled) {
      return { mode: 'disabled', providerId, reason: 'Provider connection is disabled.' };
    }
    let apiKey: string | null = null;
    if (row.api_key_enc) {
      try {
        apiKey = decryptSecret(row.api_key_enc, this.config.credentialKey);
      } catch {
        return { mode: 'credential_error', providerId, reason: 'Stored provider credential could not be decrypted.' };
      }
    }
    return {
      mode: 'connection',
      providerId,
      baseUrl: row.base_url,
      apiKey,
      timeoutMs: row.timeout_ms,
      connectTimeoutMs: row.connect_timeout_ms,
      healthStatus: row.health_status,
    };
  }

  /** Appends one upstream-call log row. Must be called inside the caller's transaction if atomicity is desired. */
  recordProviderCall(input: ProviderCallRecordInput): void {
    const timestamp = input.timestamp ?? new Date().toISOString();
    this.db.run(
      `INSERT INTO provider_calls (request_id, trace_id, provider_id, model_id, upstream_model, status, http_status, latency_ms, error_code, timestamp, streaming)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      input.requestId,
      input.traceId,
      input.providerId,
      input.modelId,
      input.upstreamModel,
      input.status,
      input.httpStatus,
      Math.max(0, Math.round(input.latencyMs)),
      input.errorCode,
      timestamp,
      input.streaming ? 1 : 0,
    );
    try {
      const cutoff = this.db.get<{ id: number }>('SELECT id FROM provider_calls ORDER BY id DESC LIMIT 1 OFFSET ?', PROVIDER_CALL_RETENTION);
      if (cutoff) this.db.run('DELETE FROM provider_calls WHERE id <= ?', cutoff.id);
    } catch {
      // Retention pruning is best-effort; the call record itself is already written.
    }
  }

  listProviderCalls(query: { limit?: unknown; providerId?: unknown; status?: unknown } = {}): {
    calls: ProviderCallRecord[];
    count: number;
    limit: number;
    retention: number;
  } {
    let limit = 100;
    if (query.limit !== undefined && query.limit !== null && query.limit !== '') {
      const parsed = Number(query.limit);
      if (Number.isFinite(parsed)) limit = Math.min(500, Math.max(1, Math.floor(parsed)));
    }
    const where: string[] = [];
    const params: Array<string | number> = [];
    if (typeof query.providerId === 'string' && query.providerId.trim()) {
      where.push('provider_id = ?');
      params.push(query.providerId.trim().slice(0, 120));
    }
    if (typeof query.status === 'string' && query.status.trim()) {
      const status = query.status.trim();
      if (!['succeeded', 'error', 'timeout', 'cancelled'].includes(status)) {
        throw badRequest('INVALID_STATUS', 'status must be succeeded, error, timeout or cancelled.');
      }
      where.push('status = ?');
      params.push(status);
    }
    const rows = this.db.all<{
      request_id: string;
      trace_id: string;
      provider_id: string | null;
      model_id: string | null;
      upstream_model: string | null;
      status: ProviderCallStatus;
      http_status: number | null;
      latency_ms: number;
      error_code: string | null;
      timestamp: string;
      streaming: number;
    }>(
      `SELECT request_id, trace_id, provider_id, model_id, upstream_model, status, http_status, latency_ms, error_code, timestamp, streaming
       FROM provider_calls ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY id DESC LIMIT ?`,
      ...params,
      limit,
    );
    const calls = rows.map((row) => ({
      requestId: row.request_id,
      traceId: row.trace_id,
      providerId: row.provider_id,
      modelId: row.model_id,
      upstreamModel: row.upstream_model,
      status: row.status,
      httpStatus: row.http_status === null ? null : Number(row.http_status),
      latencyMs: Number(row.latency_ms),
      errorCode: row.error_code,
      timestamp: row.timestamp,
      streaming: Boolean(row.streaming),
    }));
    return { calls, count: calls.length, limit, retention: PROVIDER_CALL_RETENTION };
  }
}
