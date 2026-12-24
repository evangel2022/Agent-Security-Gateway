/**
 * V1.1 Reliability / operations service.
 *
 * Provides read-only operational visibility (status, config check, Prometheus
 * metrics), online SQLite backups via `VACUUM INTO`, and independent
 * verification of backups (SHA-256 + PRAGMA integrity_check + audit hash chain).
 *
 * Safety properties:
 *  - No secret values are ever included in status, checks, metrics, backup
 *    metadata or audit events. Config checks report presence/length/shape only.
 *  - Backup verification only accepts a plain `*.sqlite` file name that resolves
 *    to a regular file inside the configured backup directory (after realpath).
 *  - Restore is intentionally NOT exposed through the HTTP API. Operators use
 *    `scripts/restore-db.mjs` with an explicit `--confirm` while the gateway is
 *    stopped.
 *  - Verification opens the backup read-only and never migrates or writes it.
 *    The audit chain is recomputed over the explicit V1.0 hashed column list so
 *    additive V1.1 audit columns do not invalidate old chains.
 *  - DB-dependent sections of `status()` degrade to explicit unavailable flags
 *    instead of throwing, so an operator can still see process/disk/config
 *    information when the database is unavailable.
 */
import { createHash } from 'node:crypto';
import { redactPostgresUrl } from '../db/postgres-database';
import {
  accessSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  statfsSync,
  type Stats,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from '../config';
import type { AppDatabase } from '../db/database';
import type { AuditService } from './audit-service';
import { HttpError, badRequest, notFound } from '../http/errors';
import { resolveRateLimitConfig } from '../security/rate-limiter';

export const OPS_VERSION = '1.1.0';
export const GENESIS_HASH = '0'.repeat(64);
const APP_STARTED_AT_MS = Date.now() - process.uptime() * 1000;

/**
 * Exact set of audit_events columns that are covered by the V1.0 hash chain
 * (everything in the original append row except id/event_hash and prev_hash,
 * which is folded in separately). Kept as an explicit allow-list so additive
 * non-hashed V1.1 columns do not break verification of older backups.
 */
export const AUDIT_HASHED_COLUMNS = [
  'event_id',
  'timestamp',
  'request_timestamp',
  'event_type',
  'stage',
  'action',
  'summary',
  'outcome',
  'actor',
  'agent_id',
  'identity_id',
  'request_id',
  'trace_id',
  'decision_id',
  'policy_id',
  'threat_id',
  'incident_id',
  'tool_id',
  'approval_id',
  'detection_result',
  'enforcement_result',
  'execution_result',
  'error_code',
  'latency_ms',
  'route',
  'source_ip',
  'redaction',
  'metadata_json',
] as const;

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(',')}}`;
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/** SHA-256 of a file's bytes (fresh read; not cached). */
export function sha256FileSync(filePath: string): string {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function errorCode(error: unknown, fallback = 'unavailable'): string {
  const err = error as { errstr?: unknown; code?: unknown; name?: unknown } | null;
  const candidate = err?.errstr ?? err?.code ?? err?.name;
  return typeof candidate === 'string' && candidate ? candidate.slice(0, 80) : fallback;
}

function safeStat(filePath: string): Stats | null {
  try {
    return statSync(filePath);
  } catch {
    return null;
  }
}

function nearestExistingDir(target: string): string | null {
  let current = path.resolve(target);
  for (let i = 0; i < 64; i += 1) {
    if (existsSync(current)) {
      try {
        return statSync(current).isDirectory() ? current : null;
      } catch {
        return null;
      }
    }
    const parent = path.dirname(current);
    if (parent === current) return null;
    current = parent;
  }
  return null;
}

function isWritableDir(dir: string): boolean {
  try {
    accessSync(dir, fsConstants.W_OK);
    return true;
  } catch {
    return false;
  }
}

export function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return normalized === 'localhost' || normalized === '::1' || normalized === '0:0:0:0:0:0:0:1' || /^127(?:\.\d{1,3}){3}$/.test(normalized);
}

/** Conservative placeholder detection for required secrets (never echoes the value). */
export function looksLikePlaceholder(value: string): boolean {
  const candidate = value.trim();
  if (!candidate) return true;
  return (
    /replace[-_ ]?with/i.test(candidate) ||
    /change[-_ ]?me/i.test(candidate) ||
    /^changeme/i.test(candidate) ||
    /placeholder/i.test(candidate) ||
    /^your[-_]/i.test(candidate) ||
    /<[^>]+>/.test(candidate) ||
    /^example[-_]/i.test(candidate) ||
    /^todo/i.test(candidate) ||
    /^x{8,}$/i.test(candidate) ||
    /^0{8,}$/i.test(candidate) ||
    /not[-_ ]?a[-_ ]?real/i.test(candidate)
  );
}

/* ------------------------------ Audit chain ------------------------------ */

export interface AuditChainCheck {
  /** True when the audit table could be inspected (independent of chain validity). */
  ok: boolean;
  verified: boolean;
  eventCount: number;
  checkedEvents: number;
  lastEventHash: string | null;
  headHash: string | null;
  brokenAtEventId?: string;
  brokenAtIndex?: number;
  firstBrokenReason?: string;
}

/**
 * Recompute the V1.0 audit hash chain from a raw (read-only) SQLite handle.
 * Mirrors `AuditService.verifyChain` for the hashed columns only.
 */
export function verifyAuditChainInDatabase(db: DatabaseSync): AuditChainCheck {
  const failure = (reason: string): AuditChainCheck => ({
    ok: false,
    verified: false,
    eventCount: 0,
    checkedEvents: 0,
    lastEventHash: null,
    headHash: null,
    firstBrokenReason: reason,
  });
  try {
    const tableInfo = db.prepare('PRAGMA table_info(audit_events)').all() as Array<{ name?: unknown }>;
    const columns = new Set(tableInfo.map((row) => String(row.name ?? '')));
    if (!columns.has('event_id') || !columns.has('prev_hash') || !columns.has('event_hash')) {
      return failure('audit_table_missing');
    }
    if (AUDIT_HASHED_COLUMNS.some((column) => !columns.has(column))) {
      return failure('audit_schema_incomplete');
    }
    const rows = db
      .prepare(`SELECT ${AUDIT_HASHED_COLUMNS.map((column) => `"${column}"`).join(', ')}, prev_hash, event_hash FROM audit_events ORDER BY id ASC`)
      .all() as Array<Record<string, unknown>>;

    let expectedPrev = GENESIS_HASH;
    let brokenAtEventId: string | undefined;
    let brokenAtIndex: number | undefined;
    let firstBrokenReason: string | undefined;
    let lastEventHash: string | null = null;
    let checkedEvents = 0;

    for (let index = 0; index < rows.length; index += 1) {
      const row = rows[index];
      checkedEvents = index + 1;
      const actualPrev = String(row.prev_hash ?? '');
      const actualHash = String(row.event_hash ?? '');
      const rest: Record<string, unknown> = {};
      for (const column of AUDIT_HASHED_COLUMNS) rest[column] = row[column];
      const recomputed = sha256Hex(`${expectedPrev}|${canonicalJson(rest)}`);
      if (brokenAtEventId === undefined && (actualPrev !== expectedPrev || actualHash !== recomputed)) {
        brokenAtEventId = String(row.event_id ?? '');
        brokenAtIndex = index;
        firstBrokenReason = actualPrev !== expectedPrev ? 'broken_prev_hash_link' : 'event_hash_mismatch';
      }
      expectedPrev = actualHash;
      lastEventHash = actualHash;
    }

    const headHash = rows.length > 0 ? lastEventHash : GENESIS_HASH;
    return {
      ok: true,
      verified: brokenAtEventId === undefined,
      eventCount: rows.length,
      checkedEvents,
      lastEventHash: rows.length > 0 ? lastEventHash : null,
      headHash,
      ...(brokenAtEventId !== undefined ? { brokenAtEventId, brokenAtIndex, firstBrokenReason } : {}),
    };
  } catch {
    return failure('audit_query_failed');
  }
}

/* ------------------------------ Public shapes --------------------------- */

export type ConfigCheckStatus = 'ok' | 'warn' | 'error' | 'info';

export interface ConfigCheckItem {
  id: string;
  label: string;
  status: ConfigCheckStatus;
  detail: string;
}

export interface ConfigCheckResult {
  ok: boolean;
  warnings: string[];
  errors: string[];
  checks: ConfigCheckItem[];
  generatedAt: string;
  env: string;
}

export interface BackupFileInfo {
  file: string;
  sizeBytes: number;
  /** ISO-8601 modification time. */
  mtime: string;
  mtimeMs: number;
  createdAt: string;
  sha256: string | null;
}

export interface BackupListResult {
  backups: BackupFileInfo[];
  directory: string;
  count: number;
  latest: BackupFileInfo | null;
  totalBytes: number;
}

export interface BackupVerification {
  verified: boolean;
  reason: string | null;
  file: string;
  sizeBytes: number;
  mtime: string;
  createdAt: string;
  sha256: string;
  expectedSha256?: string;
  integrity: { ok: boolean; results: string[] };
  audit: AuditChainCheck;
  checkedAt: string;
  auditRecorded: boolean;
  auditEventId: string | null;
}

export interface CreateBackupResult {
  ok: true;
  file: string;
  sha256: string;
  sizeBytes: number;
  mtime: string;
  createdAt: string;
  backup: BackupFileInfo;
  auditRecorded: boolean;
  auditEventId: string | null;
}

export interface ProviderSummary {
  available: boolean;
  catalog: number | null;
  connections: number;
  enabled: number;
  health: { healthy: number; degraded: number; unknown: number; error: number };
  lastHealthAt: string | null;
  callsLast24h: number | null;
  callsFailedLast24h: number | null;
  lastCallAt: string | null;
  summaryError?: string;
}

export interface McpSummary {
  available: boolean;
  servers: number;
  enabled: number;
  byStatus: Record<string, number>;
  errors: number;
  lastDiscoveredAt: string | null;
  discoveredTools: number | null;
  summaryError?: string;
}

export interface OpsStatus {
  service: string;
  version: string;
  environment: string;
  mode: string;
  nodeId: string;
  time: string;
  startedAt: string;
  uptimeSeconds: number;
  process: {
    pid: number;
    nodeVersion: string;
    platform: string;
    arch: string;
    versions: { node: string; v8: string | null; sqlite: string | null; openssl: string | null };
  };
  memory: {
    rssBytes: number;
    heapTotalBytes: number;
    heapUsedBytes: number;
    externalBytes: number;
    arrayBuffersBytes: number;
    systemTotalBytes: number;
    systemFreeBytes: number;
    rssPctOfSystem: number;
  };
  cpu: { percent: number; cores: number; loadAverage: number[] };
  database: {
    backend?: 'sqlite' | 'postgres';
    engine?: string;
    serverVersion?: string | null;
    databaseName?: string | null;
    pool?: { total: number; idle: number; waiting: number };
    path: string;
    available: boolean;
    isMemory: boolean;
    exists: boolean;
    sizeBytes: number;
    walSizeBytes: number;
    shmSizeBytes: number;
    totalSizeBytes: number;
    journalMode: string | null;
    pageCount: number | null;
    pageSize: number | null;
    sqliteVersion: string | null;
  };
  disk: {
    available: boolean;
    path: string | null;
    freeBytes: number | null;
    totalBytes: number | null;
    usedBytes: number | null;
    freePct: number | null;
  };
  backups: {
    directory: string;
    count: number;
    totalBytes: number;
    latest: BackupFileInfo | null;
    error?: string;
  };
  concurrency: { max: number; inFlight: number };
  rateLimit: {
    gatewayPerMin: number;
    adminPerMin: number;
    windowSeconds: number;
    gatewayEnabled: boolean;
    adminEnabled: boolean;
    scope: 'in-process-per-node';
  };
  audit: {
    verified: boolean;
    checkedEvents: number;
    headHash: string;
    checkedAt: string;
    brokenAtEventId?: string;
    brokenAtIndex?: number;
    firstBrokenReason?: string;
    error?: string;
  };
  counts: {
    agents: number | null;
    identities: number | null;
    policies: number | null;
    enabledPolicies: number | null;
    approvalsPending: number | null;
    incidentsOpen: number | null;
    incidentsTotal: number | null;
    threats: number | null;
    auditEvents: number | null;
    requests: number | null;
    toolExecutions: number | null;
    apiKeysActive: number | null;
  };
  providers: ProviderSummary;
  mcp: McpSummary;
  config: { ok: boolean; warnings: string[]; errors: string[] };
}

export interface OpsServiceOptions {
  db: AppDatabase;
  config: AppConfig;
  audit: AuditService;
  /** Override the backup directory (defaults to config.backupDir / ASG_BACKUP_DIR / artifacts/backups). */
  backupDir?: string;
  /** Injectable clock for tests (backup timestamps, 24h call window). */
  now?: () => number;
  /** Live concurrency limiter snapshot supplied by the route layer. */
  concurrency?: () => { max: number; inFlight: number };
}

export type MaintenanceAction = 'checkpoint' | 'optimize' | 'quick-check';

export interface MaintenanceResult {
  ok: boolean;
  action: MaintenanceAction;
  result: unknown;
  durationMs: number;
  at: string;
  auditRecorded: boolean;
  auditEventId: string | null;
}

/* --------------------------------- Service ------------------------------- */

export class OpsService {
  readonly backupDir: string;
  private readonly db: AppDatabase;
  private readonly config: AppConfig;
  private readonly audit: AuditService;
  private readonly now: () => number;
  private readonly concurrencyProvider?: () => { max: number; inFlight: number };
  private readonly hashCache = new Map<string, { sizeBytes: number; mtimeMs: number; sha256: string }>();
  private cpuSample: { usage: NodeJS.CpuUsage; at: number };

  constructor(options: OpsServiceOptions) {
    this.db = options.db;
    this.config = options.config;
    this.audit = options.audit;
    this.now = options.now ?? (() => Date.now());
    this.concurrencyProvider = options.concurrency;
    const configured = (options.config as AppConfig & { backupDir?: string }).backupDir;
    this.backupDir = path.resolve(options.backupDir ?? configured ?? process.env.ASG_BACKUP_DIR ?? './artifacts/backups');
    this.cpuSample = { usage: process.cpuUsage(), at: Date.now() };
  }

  /* ------------------------------ Config check ---------------------------- */

  configCheck(): ConfigCheckResult {
    const config = this.config;
    const env = config.env;
    const checks: ConfigCheckItem[] = [];
    const add = (id: string, label: string, status: ConfigCheckStatus, detail: string): void => {
      checks.push({ id, label, status, detail });
    };

    add('env.mode', 'Runtime environment', 'info', `ASG_ENV=${env}${env === 'production' ? ' (production-like safeguards enforced)' : ''}.`);

    const secretCheck = (id: string, label: string, value: string | undefined, minLength: number): void => {
      if (!value || !value.trim()) {
        add(id, label, 'error', `${label} is missing.`);
        return;
      }
      if (looksLikePlaceholder(value)) {
        add(id, label, 'error', `${label} still looks like a placeholder; replace it with a unique random value.`);
        return;
      }
      if (value.length < minLength) {
        add(id, label, 'error', `${label} is too short (${value.length} characters; minimum ${minLength}).`);
        return;
      }
      add(id, label, 'ok', `${label} is set (${value.length} characters; value not displayed).`);
    };

    secretCheck('secret.session', 'Session signing secret', config.sessionSecret, 32);
    secretCheck('secret.apiKeyPepper', 'API key pepper', config.apiKeyPepper, 32);

    // Bootstrap admin password: production requires >= 12 chars, local/test warn.
    const password = config.adminPassword ?? '';
    if (!password) {
      add('secret.adminPassword', 'Bootstrap admin password', 'error', 'Bootstrap admin password is missing.');
    } else if (looksLikePlaceholder(password)) {
      add('secret.adminPassword', 'Bootstrap admin password', 'error', 'Bootstrap admin password still looks like a placeholder; replace it.');
    } else if (password.length < 12) {
      add(
        'secret.adminPassword',
        'Bootstrap admin password',
        env === 'production' ? 'error' : 'warn',
        `Bootstrap admin password is short (${password.length} characters; production requires at least 12).`,
      );
    } else {
      add('secret.adminPassword', 'Bootstrap admin password', 'ok', `Bootstrap admin password is set (${password.length} characters; value not displayed).`);
    }

    // Credential encryption key: explicit key recommended; derived fallback is supported but reported.
    const credentialKey = config.credentialKey ?? '';
    if (!credentialKey.trim() || credentialKey.startsWith('derived:')) {
      add(
        'secret.credentialKey',
        'Credential encryption key',
        'warn',
        'ASG_CREDENTIAL_KEY is not explicitly set; encrypted provider/MCP/SSO secrets use the supported fallback derived from ASG_API_KEY_PEPPER. Set a dedicated random key for production.',
      );
    } else if (looksLikePlaceholder(credentialKey)) {
      add('secret.credentialKey', 'Credential encryption key', 'error', 'ASG_CREDENTIAL_KEY still looks like a placeholder; replace it.');
    } else if (credentialKey.length < 32) {
      add('secret.credentialKey', 'Credential encryption key', 'error', `ASG_CREDENTIAL_KEY is too short (${credentialKey.length} characters; minimum 32).`);
    } else {
      add('secret.credentialKey', 'Credential encryption key', 'ok', `ASG_CREDENTIAL_KEY is set (${credentialKey.length} characters; value not displayed).`);
    }

    if (env === 'production' && config.adminUsername === 'admin') {
      add('admin.username', 'Bootstrap admin username', 'warn', 'Bootstrap admin username is the well-known default "admin"; change ASG_ADMIN_USERNAME for a production deployment.');
    } else {
      add('admin.username', 'Bootstrap admin username', 'ok', `Bootstrap admin username is "${config.adminUsername}".`);
    }

    // Network / TLS posture.
    const loopback = isLoopbackHost(config.host);
    if (loopback) {
      add('network.bind', 'Loopback bind', 'ok', `ASG_HOST=${config.host} (loopback only).`);
    } else {
      add(
        'network.bind',
        'Loopback bind',
        'warn',
        `ASG_HOST=${config.host} is not loopback; the gateway listens on a non-loopback interface. Restrict it with a host firewall and terminate TLS at a trusted reverse proxy (see docs/DEPLOYMENT.md).`,
      );
    }

    if (config.publicOrigin) {
      let parsed: URL | null = null;
      try {
        parsed = new URL(config.publicOrigin);
      } catch {
        parsed = null;
      }
      if (!parsed) {
        add('network.tlsOrigin', 'Public origin / TLS', 'error', 'ASG_PUBLIC_ORIGIN is not a valid absolute URL.');
      } else if (parsed.protocol === 'https:') {
        add('network.tlsOrigin', 'Public origin / TLS', 'ok', `ASG_PUBLIC_ORIGIN=${config.publicOrigin} (HTTPS; session cookies are marked Secure and Origin checks use this host).`);
      } else if (parsed.protocol === 'http:') {
        if (loopback) {
          add('network.tlsOrigin', 'Public origin / TLS', 'info', 'ASG_PUBLIC_ORIGIN uses http:// for loopback/local use; Secure session cookies are disabled. Use https:// for any non-loopback deployment.');
        } else {
          add('network.tlsOrigin', 'Public origin / TLS', 'error', 'ASG_PUBLIC_ORIGIN uses http:// while ASG_HOST is non-loopback; HTTPS is required for a network-exposed deployment.');
        }
      } else {
        add('network.tlsOrigin', 'Public origin / TLS', 'warn', `ASG_PUBLIC_ORIGIN uses unsupported scheme "${parsed.protocol}"; expected https://.`);
      }
    } else if (loopback) {
      add('network.tlsOrigin', 'Public origin / TLS', 'info', 'ASG_PUBLIC_ORIGIN is not set; plain HTTP loopback only, Secure session cookies are disabled. Set https://<public-host> when serving behind a TLS reverse proxy.');
    } else {
      add(
        'network.tlsOrigin',
        'Public origin / TLS',
        'warn',
        `ASG_HOST=${config.host} is non-loopback but ASG_PUBLIC_ORIGIN is not set. Set ASG_PUBLIC_ORIGIN=https://<public-host> so Secure cookies and Origin checks apply.`,
      );
    }

    // Local fixture flags must be visible and must never be used for production-like traffic.
    const fixtureCheck = (id: string, label: string, enabled: boolean, envName: string, fixture: string): void => {
      if (!enabled) {
        add(id, label, 'ok', `${envName} is disabled.`);
        return;
      }
      if (env === 'production') {
        add(id, label, 'error', `${envName} is enabled in production; the ${fixture} is a local/test fixture and must be disabled for production-like operation.`);
      } else {
        add(id, label, 'warn', `${envName} is enabled (${fixture}; local/test fixture only — do not expose it as a real upstream, IdP, MCP server or detector).`);
      }
    };
    fixtureCheck('mock.upstream', 'Mock upstream', Boolean(config.enableMockUpstream), 'ASG_ENABLE_MOCK_UPSTREAM', 'built-in mock OpenAI-compatible upstream');
    fixtureCheck('mock.idp', 'Mock OIDC IdP', Boolean(config.enableMockIdp), 'ASG_ENABLE_MOCK_IDP', 'local OIDC test IdP');
    fixtureCheck('mock.localMcp', 'Local MCP fixture server', Boolean(config.enableLocalMcp), 'ASG_ENABLE_LOCAL_MCP', 'local MCP notes fixture server');
    fixtureCheck('mock.detector', 'Mock detector', Boolean((config as AppConfig & { enableMockDetector?: boolean }).enableMockDetector), 'ASG_ENABLE_MOCK_DETECTOR', 'local detector fixture server');

    // Approval TTL / retention windows.
    const approvalTtl = Number(config.approvalTtlSeconds);
    if (!Number.isFinite(approvalTtl) || approvalTtl <= 0) {
      add('security.approvalTtl', 'Approval TTL', 'error', 'ASG_APPROVAL_TTL_SECONDS must be a positive integer.');
    } else if (approvalTtl < 60 || approvalTtl > 86_400) {
      add('security.approvalTtl', 'Approval TTL', 'warn', `ASG_APPROVAL_TTL_SECONDS=${approvalTtl} is outside the recommended 60–86400 second range.`);
    } else {
      add('security.approvalTtl', 'Approval TTL', 'ok', `Approval requests expire after ${approvalTtl} seconds.`);
    }

    const retentionDays = Number(config.auditRetentionDays);
    if (!Number.isFinite(retentionDays) || retentionDays <= 0) {
      add('security.auditRetentionDays', 'Retention window', 'error', 'ASG_AUDIT_RETENTION_DAYS must be a positive integer.');
    } else if (retentionDays < 7 || retentionDays > 365) {
      add('security.auditRetentionDays', 'Retention window', 'warn', `ASG_AUDIT_RETENTION_DAYS=${retentionDays} is outside the recommended 7–365 day range (audit events themselves are never purged by the gateway).`);
    } else {
      add('security.auditRetentionDays', 'Retention window', 'ok', `Retention window is ${retentionDays} days (audit events are append-only and not purged by the gateway).`);
    }

    // Static console serving.
    if (config.serveStatic) {
      const indexFile = path.join(config.staticDir, 'index.html');
      if (existsSync(indexFile)) {
        add('static', 'Static Web Console', 'ok', `Static console enabled from ${config.staticDir}.`);
      } else {
        add('static', 'Static Web Console', 'warn', `ASG_SERVE_STATIC=true but ${indexFile} was not found; build the Web Console (npm run build:web) or set ASG_SERVE_STATIC=false.`);
      }
    } else {
      add('static', 'Static Web Console', 'info', 'ASG_SERVE_STATIC is disabled; the API is served without the Web Console (use the Vite dev server or a reverse proxy in front).');
    }

    // Persistence footprint: DB path / PostgreSQL endpoint, backup dir.
    const dbPath = config.dbPath;
    if (config.dbBackend === 'postgres') {
      if (!config.postgresUrl) {
        add('storage.postgresUrl', 'PostgreSQL connection', 'error', 'ASG_DB_BACKEND=postgres requires ASG_POSTGRES_URL.');
      } else {
        add('storage.postgresUrl', 'PostgreSQL connection', 'ok', `PostgreSQL backend configured at ${redactPostgresUrl(config.postgresUrl)} (pool ${config.postgresPoolSize}, connect timeout ${config.postgresConnectTimeoutMs} ms, statement timeout ${config.postgresStatementTimeoutMs} ms). Credentials are never displayed.`);
        if (config.env === 'production' && !/sslmode=(require|verify-ca|verify-full)/i.test(config.postgresUrl) && !/@(?:127\.0\.0\.1|localhost)[:/]/i.test(config.postgresUrl)) {
          add('storage.postgresTls', 'PostgreSQL transport', 'warn', 'Remote PostgreSQL URL has no sslmode=require/verify-*; use TLS for remote databases.');
        }
      }
      add('storage.postgresBackup', 'PostgreSQL backup mode', 'info', 'PostgreSQL logical backup/restore uses scripts/pg-backup.mjs and scripts/pg-restore.mjs (pg_dump-style SQLite VACUUM INTO is SQLite-only and not used for PostgreSQL).');
    } else if (dbPath === ':memory:') {
      add(
        'storage.database',
        'Database path',
        env === 'production' ? 'error' : 'info',
        'ASG_DB_PATH is :memory: (non-durable; intended for tests/demo only, never for a deployment that needs backups or restore).',
      );
    } else {
      const resolvedDb = path.resolve(dbPath);
      const dbDir = nearestExistingDir(path.dirname(resolvedDb));
      const dbWritable = dbDir ? isWritableDir(dbDir) : false;
      if (!dbWritable) {
        add('storage.database', 'Database path', 'error', `Database directory for ${resolvedDb} does not exist and cannot be created (no writable parent directory).`);
      } else if (existsSync(resolvedDb)) {
        add('storage.database', 'Database path', 'ok', `Database file exists at ${resolvedDb}.`);
      } else {
        add('storage.database', 'Database path', 'info', `Database file does not exist yet at ${resolvedDb}; it will be created on first start (SQLite WAL mode).`);
      }
    }

    try {
      if (existsSync(this.backupDir)) {
        const st = statSync(this.backupDir);
        if (!st.isDirectory()) {
          add('storage.backupDir', 'Backup directory', 'error', `Backup directory path is not a directory: ${this.backupDir}.`);
        } else if (isWritableDir(this.backupDir)) {
          add('storage.backupDir', 'Backup directory', 'ok', `Backup directory is writable: ${this.backupDir}.`);
        } else {
          add('storage.backupDir', 'Backup directory', 'error', `Backup directory is not writable: ${this.backupDir}.`);
        }
      } else {
        const parent = nearestExistingDir(this.backupDir);
        if (parent && isWritableDir(parent)) {
          add('storage.backupDir', 'Backup directory', 'info', `Backup directory does not exist yet (${this.backupDir}); it will be created on first backup.`);
        } else {
          add('storage.backupDir', 'Backup directory', 'error', `Backup directory cannot be created because no writable parent directory exists for ${this.backupDir}.`);
        }
      }
    } catch (error) {
      add('storage.backupDir', 'Backup directory', 'error', `Backup directory could not be inspected (${errorCode(error, 'filesystem_error')}).`);
    }

    // Rate limit configuration (the lead wires the middleware; this reports the configured values).
    const rateLimit = resolveRateLimitConfig(config);
    const rateLimitsDisabled = rateLimit.gatewayPerMin === 0 || rateLimit.adminPerMin === 0;
    const rateDetail = `Gateway ${rateLimit.gatewayPerMin === 0 ? 'disabled (0)' : `${rateLimit.gatewayPerMin}/min`}, admin ${rateLimit.adminPerMin === 0 ? 'disabled (0)' : `${rateLimit.adminPerMin}/min`}; in-process sliding window, counted per node.`;
    if (env === 'production' && rateLimitsDisabled) {
      add('rateLimit', 'Rate limits', 'warn', `${rateDetail} Enabling in-process limits and edge proxy limits is recommended for production.`);
    } else if (rateLimit.gatewayPerMin === 0 && rateLimit.adminPerMin === 0) {
      add('rateLimit', 'Rate limits', 'info', `${rateDetail} Both are disabled (0).`);
    } else {
      add('rateLimit', 'Rate limits', 'ok', rateDetail);
    }

    const warnings = checks.filter((check) => check.status === 'warn').map((check) => `${check.id}: ${check.detail}`);
    const errors = checks.filter((check) => check.status === 'error').map((check) => `${check.id}: ${check.detail}`);
    return { ok: errors.length === 0, warnings, errors, checks, generatedAt: new Date(this.now()).toISOString(), env };
  }

  /* --------------------------------- Status ------------------------------- */

  private dbAvailable(): boolean {
    try {
      this.db.get('SELECT 1 AS ok');
      return true;
    } catch {
      return false;
    }
  }

  private countOrNull(sql: string): number | null {
    try {
      const row = this.db.get<{ c: number | bigint }>(sql);
      return row ? Number(row.c) : 0;
    } catch {
      return null;
    }
  }

  private tableExists(table: string): boolean {
    try {
      if (this.db.backend === 'postgres') {
        return Boolean(this.db.get<{ name: string }>("SELECT table_name AS name FROM information_schema.tables WHERE table_schema = 'public' AND table_name = ?", table));
      }
      return Boolean(this.db.get<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?", table));
    } catch {
      return false;
    }
  }

  private tableColumns(table: string): Set<string> {
    try {
      if (this.db.backend === 'postgres') {
        return new Set(this.db.all<{ name: string }>("SELECT column_name AS name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = ?", table).map((row) => String(row.name)));
      }
      return new Set(this.db.all<{ name: string }>(`PRAGMA table_info("${table}")`).map((row) => String(row.name)));
    } catch {
      return new Set();
    }
  }

  private providerSummary(dbAvailable: boolean): ProviderSummary {
    const summary: ProviderSummary = {
      available: dbAvailable,
      catalog: null,
      connections: 0,
      enabled: 0,
      health: { healthy: 0, degraded: 0, unknown: 0, error: 0 },
      lastHealthAt: null,
      callsLast24h: null,
      callsFailedLast24h: null,
      lastCallAt: null,
    };
    if (!dbAvailable) {
      return { ...summary, summaryError: 'database_unavailable' };
    }
    try {
      if (this.tableExists('providers')) {
        const row = this.db.get<{ c: number }>('SELECT COUNT(*) AS c FROM providers');
        summary.catalog = row ? Number(row.c) : 0;
      }
      const connectionTable = this.tableExists('provider_connections') ? 'provider_connections' : this.tableExists('providers') && this.tableColumns('providers').has('health_status') ? 'providers' : null;
      if (connectionTable) {
        const columns = this.tableColumns(connectionTable);
        const rows = this.db.all<Record<string, unknown>>(`SELECT * FROM ${connectionTable}`);
        const health = { healthy: 0, degraded: 0, unknown: 0, error: 0 };
        let enabled = 0;
        let lastHealthAt: string | null = null;
        for (const row of rows) {
          const enabledValue = columns.has('enabled') ? row.enabled : 1;
          if (Number(enabledValue ?? 1) !== 0) enabled += 1;
          const state = String(row.health_status ?? 'unknown').toLowerCase();
          if (state === 'healthy' || state === 'degraded' || state === 'unknown' || state === 'error') health[state] += 1;
          else health.unknown += 1;
          if (columns.has('last_health_at') && typeof row.last_health_at === 'string' && row.last_health_at) {
            if (!lastHealthAt || row.last_health_at > lastHealthAt) lastHealthAt = row.last_health_at;
          }
        }
        summary.connections = rows.length;
        summary.enabled = enabled;
        summary.health = health;
        summary.lastHealthAt = lastHealthAt;
      }
      if (this.tableExists('provider_calls')) {
        const columns = this.tableColumns('provider_calls');
        if (columns.has('timestamp')) {
          const since = new Date(this.now() - 24 * 3_600_000).toISOString();
          try {
            summary.callsLast24h = Number(this.db.get<{ c: number }>('SELECT COUNT(*) AS c FROM provider_calls WHERE timestamp >= ?', since)?.c ?? 0);
          } catch {
            summary.callsLast24h = null;
          }
          if (columns.has('status')) {
            try {
              summary.callsFailedLast24h = Number(
                this.db.get<{ c: number }>("SELECT COUNT(*) AS c FROM provider_calls WHERE timestamp >= ? AND status <> 'succeeded'", since)?.c ?? 0,
              );
            } catch {
              summary.callsFailedLast24h = null;
            }
          }
          try {
            summary.lastCallAt = this.db.get<{ t: string | null }>('SELECT MAX(timestamp) AS t FROM provider_calls')?.t ?? null;
          } catch {
            summary.lastCallAt = null;
          }
        }
      }
      return summary;
    } catch {
      return { ...summary, available: false, summaryError: 'provider_summary_unavailable' };
    }
  }

  private mcpSummary(dbAvailable: boolean): McpSummary {
    const summary: McpSummary = {
      available: dbAvailable,
      servers: 0,
      enabled: 0,
      byStatus: {},
      errors: 0,
      lastDiscoveredAt: null,
      discoveredTools: null,
    };
    if (!dbAvailable) {
      return { ...summary, summaryError: 'database_unavailable' };
    }
    try {
      if (this.tableExists('mcp_servers')) {
        const columns = this.tableColumns('mcp_servers');
        const rows = this.db.all<Record<string, unknown>>('SELECT * FROM mcp_servers');
        const byStatus: Record<string, number> = {};
        let enabled = 0;
        let errors = 0;
        let lastDiscoveredAt: string | null = null;
        for (const row of rows) {
          const status = String(row.status ?? 'unknown').toLowerCase().replace(/[^a-z0-9_-]/g, '') || 'unknown';
          byStatus[status] = (byStatus[status] ?? 0) + 1;
          if (!columns.has('enabled') || Number(row.enabled ?? 1) !== 0) enabled += 1;
          const hasLastError = columns.has('last_error') && typeof row.last_error === 'string' && row.last_error.trim().length > 0;
          if (status === 'error' || hasLastError) errors += 1;
          if (columns.has('last_discovered_at') && typeof row.last_discovered_at === 'string' && row.last_discovered_at) {
            if (!lastDiscoveredAt || row.last_discovered_at > lastDiscoveredAt) lastDiscoveredAt = row.last_discovered_at;
          }
        }
        summary.servers = rows.length;
        summary.enabled = enabled;
        summary.byStatus = byStatus;
        summary.errors = errors;
        summary.lastDiscoveredAt = lastDiscoveredAt;
        if (this.tableExists('tools')) {
          const toolColumns = this.tableColumns('tools');
          if (toolColumns.has('source')) {
            summary.discoveredTools = this.countOrNull("SELECT COUNT(*) AS c FROM tools WHERE source = 'mcp'");
          }
        }
      }
      return summary;
    } catch {
      return { ...summary, available: false, summaryError: 'mcp_summary_unavailable' };
    }
  }

  private cpuApprox(): { percent: number; cores: number; loadAverage: number[] } {
    const usage = process.cpuUsage();
    const at = Date.now();
    const elapsedMs = Math.max(1, at - this.cpuSample.at);
    const deltaMicros = Math.max(0, usage.user - this.cpuSample.usage.user + (usage.system - this.cpuSample.usage.system));
    this.cpuSample = { usage, at };
    // Approximate process-wide CPU utilisation over the sample interval (capped at 100).
    const percent = Math.max(0, Math.min(100, Math.round((deltaMicros / 1000 / elapsedMs) * 100 * 10) / 10));
    let loadAverage: number[] = [];
    try {
      loadAverage = os.loadavg().map((value) => Math.round(value * 100) / 100);
    } catch {
      loadAverage = [];
    }
    return { percent, cores: os.cpus().length, loadAverage };
  }

  status(): OpsStatus {
    const nowMs = this.now();
    const nowIso = new Date(nowMs).toISOString();
    const config = this.config;
    const configReport = this.configCheck();
    const memoryUsage = process.memoryUsage();
    const totalMemory = os.totalmem();
    const freeMemory = os.freemem();
    const uptimeSeconds = Math.round(process.uptime());
    const versions = process.versions as unknown as Record<string, string | undefined>;
    const dbAvailable = this.dbAvailable();
    const isPostgres = this.db.backend === 'postgres';
    const pgStats = isPostgres && dbAvailable ? (this.db as unknown as { stats?: () => { totalCount: number; idleCount: number; waitingCount: number; serverVersion: string | null; databaseName: string | null; dbSizeBytes: number | null } }).stats?.() : null;
    const isMemory = !isPostgres && config.dbPath === ':memory:';
    const dbStat = isPostgres || isMemory ? null : safeStat(config.dbPath);
    const walStat = isPostgres || isMemory ? null : safeStat(`${config.dbPath}-wal`);
    const shmStat = isPostgres || isMemory ? null : safeStat(`${config.dbPath}-shm`);
    const dbSize = dbStat?.size ?? 0;
    const walSize = walStat?.size ?? 0;
    const shmSize = shmStat?.size ?? 0;

    let journalMode: string | null = isPostgres ? 'postgres' : null;
    let pageCount: number | null = null;
    let pageSize: number | null = null;
    let sqliteVersion: string | null = null;
    if (dbAvailable && !isPostgres) {
      try {
        const value = Number(this.db.get<{ page_count?: number }>('PRAGMA page_count')?.page_count ?? NaN);
        pageCount = Number.isFinite(value) ? value : null;
      } catch {
        pageCount = null;
      }
      try {
        const value = Number(this.db.get<{ page_size?: number }>('PRAGMA page_size')?.page_size ?? NaN);
        pageSize = Number.isFinite(value) ? value : null;
      } catch {
        pageSize = null;
      }
      try {
        journalMode = (this.db.get<{ journal_mode: string }>('PRAGMA journal_mode')?.journal_mode as string | undefined) ?? null;
      } catch {
        journalMode = null;
      }
      try {
        sqliteVersion = this.db.get<{ v: string }>('SELECT sqlite_version() AS v')?.v ?? null;
      } catch {
        sqliteVersion = null;
      }
    }

    // Disk space for the filesystem holding the database (or the data directory for :memory:).
    let disk: OpsStatus['disk'] = { available: false, path: null, freeBytes: null, totalBytes: null, usedBytes: null, freePct: null };
    try {
      const diskTarget = isPostgres || isMemory ? (existsSync(config.dataDir) ? config.dataDir : process.cwd()) : path.dirname(path.resolve(config.dbPath));
      const measuredDir = nearestExistingDir(diskTarget);
      if (measuredDir) {
        const stats = statfsSync(measuredDir) as unknown as { bsize: number | bigint; blocks: number | bigint; bfree: number | bigint; bavail: number | bigint };
        const blockSize = Number(stats.bsize);
        const blocks = Number(stats.blocks);
        const freeBlocks = Number(stats.bfree);
        const availableBlocks = Number(stats.bavail);
        const totalBytes = blocks * blockSize;
        const freeBytes = availableBlocks * blockSize;
        const usedBytes = Math.max(0, (blocks - freeBlocks) * blockSize);
        disk = {
          available: true,
          path: measuredDir,
          freeBytes,
          totalBytes,
          usedBytes,
          freePct: totalBytes > 0 ? Math.round((freeBytes / totalBytes) * 1000) / 10 : null,
        };
      }
    } catch {
      // statfs is best-effort; unavailable disk telemetry is reported explicitly.
    }

    // Backups summary (count + latest, without failing the whole status when the dir is broken).
    let backups: OpsStatus['backups'];
    try {
      const listed = this.listBackups();
      backups = { directory: listed.directory, count: listed.count, totalBytes: listed.totalBytes, latest: listed.latest };
    } catch {
      backups = { directory: this.backupDir, count: 0, totalBytes: 0, latest: null, error: 'backup_dir_unavailable' };
    }

    // Audit chain integrity: run the real chain verification and surface its result.
    let audit: OpsStatus['audit'];
    if (!dbAvailable) {
      audit = { verified: false, checkedEvents: 0, headHash: 'unknown', checkedAt: nowIso, error: 'database_unavailable' };
    } else {
      try {
        const verification = this.audit.verifyChain() as unknown as Record<string, unknown>;
        audit = {
          ...(verification as unknown as OpsStatus['audit']),
          verified: Boolean(verification.verified),
          checkedEvents: Number(verification.checkedEvents ?? 0),
          headHash: String(verification.headHash ?? 'unknown'),
          checkedAt: String(verification.checkedAt ?? nowIso),
        };
      } catch {
        audit = { verified: false, checkedEvents: 0, headHash: 'unknown', checkedAt: nowIso, error: 'audit_verification_unavailable' };
      }
    }

    const rateLimit = resolveRateLimitConfig(config);
    // Live in-flight count comes from AppServices.limiter via the route layer; when the
    // service is used directly (tests/scripts) fall back to the configured maximum.
    let concurrency = { max: config.maxConcurrency, inFlight: 0 };
    try {
      if (this.concurrencyProvider) concurrency = this.concurrencyProvider();
    } catch {
      concurrency = { max: config.maxConcurrency, inFlight: 0 };
    }

    const memory = {
      rssBytes: memoryUsage.rss,
      heapTotalBytes: memoryUsage.heapTotal,
      heapUsedBytes: memoryUsage.heapUsed,
      externalBytes: memoryUsage.external,
      arrayBuffersBytes: memoryUsage.arrayBuffers ?? 0,
      systemTotalBytes: totalMemory,
      systemFreeBytes: freeMemory,
      rssPctOfSystem: totalMemory > 0 ? Math.round((memoryUsage.rss / totalMemory) * 1000) / 10 : 0,
    };

    return {
      service: 'agent-security-gateway',
      version: OPS_VERSION,
      environment: config.env,
      mode: 'single-node-local',
      nodeId: 'node-local-01',
      time: nowIso,
      startedAt: new Date(APP_STARTED_AT_MS).toISOString(),
      uptimeSeconds,
      process: {
        pid: process.pid,
        nodeVersion: process.version,
        platform: process.platform,
        arch: process.arch,
        versions: {
          node: process.version,
          v8: versions.v8 ?? null,
          sqlite: versions.sqlite ?? null,
          openssl: versions.openssl ?? null,
        },
      },
      memory,
      cpu: this.cpuApprox(),
      database: {
        backend: config.dbBackend,
        engine: isPostgres ? 'postgresql' : 'sqlite',
        ...(isPostgres ? { serverVersion: pgStats?.serverVersion ?? null, databaseName: pgStats?.databaseName ?? null, pool: { total: pgStats?.totalCount ?? 0, idle: pgStats?.idleCount ?? 0, waiting: pgStats?.waitingCount ?? 0 } } : {}),
        path: isPostgres ? (this.db as unknown as { dbPath?: string }).dbPath ?? 'postgresql://[redacted]' : config.dbPath,
        available: dbAvailable,
        isMemory,
        exists: isPostgres ? true : isMemory ? true : Boolean(dbStat),
        sizeBytes: isPostgres ? pgStats?.dbSizeBytes ?? 0 : dbSize,
        walSizeBytes: walSize,
        shmSizeBytes: shmSize,
        totalSizeBytes: isPostgres ? pgStats?.dbSizeBytes ?? 0 : dbSize + walSize + shmSize,
        journalMode,
        pageCount,
        pageSize,
        sqliteVersion: isPostgres ? null : sqliteVersion,
      },
      disk,
      backups,
      concurrency,
      rateLimit: {
        gatewayPerMin: rateLimit.gatewayPerMin,
        adminPerMin: rateLimit.adminPerMin,
        windowSeconds: Math.round(rateLimit.windowMs / 1000),
        gatewayEnabled: rateLimit.gatewayPerMin > 0,
        adminEnabled: rateLimit.adminPerMin > 0,
        scope: 'in-process-per-node',
      },
      audit,
      counts: dbAvailable
        ? {
            agents: this.countOrNull('SELECT COUNT(*) AS c FROM agents'),
            identities: this.countOrNull('SELECT COUNT(*) AS c FROM identities'),
            policies: this.countOrNull('SELECT COUNT(*) AS c FROM policies'),
            enabledPolicies: this.countOrNull('SELECT COUNT(*) AS c FROM policies WHERE enabled = 1'),
            approvalsPending: this.countOrNull("SELECT COUNT(*) AS c FROM approvals WHERE status = 'pending'"),
            incidentsOpen: this.countOrNull("SELECT COUNT(*) AS c FROM incidents WHERE status <> 'resolved'"),
            incidentsTotal: this.countOrNull('SELECT COUNT(*) AS c FROM incidents'),
            threats: this.countOrNull('SELECT COUNT(*) AS c FROM threats'),
            auditEvents: this.countOrNull('SELECT COUNT(*) AS c FROM audit_events'),
            requests: this.countOrNull('SELECT COUNT(*) AS c FROM requests'),
            toolExecutions: this.countOrNull('SELECT COUNT(*) AS c FROM tool_executions'),
            apiKeysActive: this.countOrNull("SELECT COUNT(*) AS c FROM api_keys WHERE status = 'active'"),
          }
        : {
            agents: null,
            identities: null,
            policies: null,
            enabledPolicies: null,
            approvalsPending: null,
            incidentsOpen: null,
            incidentsTotal: null,
            threats: null,
            auditEvents: null,
            requests: null,
            toolExecutions: null,
            apiKeysActive: null,
          },
      providers: this.providerSummary(dbAvailable),
      mcp: this.mcpSummary(dbAvailable),
      config: { ok: configReport.ok, warnings: configReport.warnings, errors: configReport.errors },
    };
  }

  /** Prometheus text exposition (no labels, no secrets). */
  metrics(): string {
    const status = this.status();
    const lines: string[] = [];
    const gauge = (name: string, help: string, value: number | null | undefined): void => {
      lines.push(`# HELP ${name} ${help}`);
      lines.push(`# TYPE ${name} gauge`);
      lines.push(`${name} ${value === null || value === undefined || !Number.isFinite(Number(value)) ? 0 : Number(value)}`);
    };
    gauge('asg_up', 'Gateway process is serving requests.', 1);
    gauge('asg_database_available', '1 when the SQLite database answered a probe query.', status.database.available ? 1 : 0);
    gauge('asg_uptime_seconds', 'Process uptime in seconds.', status.uptimeSeconds);
    gauge('asg_process_resident_memory_bytes', 'Resident set size in bytes.', status.memory.rssBytes);
    gauge('asg_process_heap_used_bytes', 'V8 heap used in bytes.', status.memory.heapUsedBytes);
    gauge('asg_process_cpu_percent', 'Approximate process CPU utilisation over the last sample interval.', status.cpu.percent);
    gauge('asg_database_size_bytes', 'Main SQLite database file size in bytes.', status.database.sizeBytes);
    gauge('asg_database_wal_size_bytes', 'SQLite WAL file size in bytes.', status.database.walSizeBytes);
    gauge('asg_disk_free_bytes', 'Free bytes on the filesystem holding the database.', status.disk.freeBytes);
    gauge('asg_disk_total_bytes', 'Total bytes on the filesystem holding the database.', status.disk.totalBytes);
    gauge('asg_backups_count', 'Number of backup files in the backup directory.', status.backups.count);
    gauge('asg_backups_total_bytes', 'Total size of backup files in bytes.', status.backups.totalBytes);
    gauge('asg_audit_chain_verified', '1 when the audit hash chain verified on the last check.', status.audit.verified ? 1 : 0);
    gauge('asg_audit_events', 'Number of audit events in the live database.', status.counts.auditEvents);
    gauge('asg_concurrency_in_flight', 'Gateway requests currently in flight.', status.concurrency.inFlight);
    gauge('asg_concurrency_limit', 'Configured maximum in-flight gateway requests.', status.concurrency.max);
    gauge('asg_rate_limit_gateway_per_minute', 'Configured gateway requests per minute per API key (0 = disabled).', status.rateLimit.gatewayPerMin);
    gauge('asg_rate_limit_admin_per_minute', 'Configured admin requests per minute per IP (0 = disabled).', status.rateLimit.adminPerMin);
    gauge('asg_approvals_pending', 'Pending approvals.', status.counts.approvalsPending);
    gauge('asg_incidents_open', 'Incidents not yet resolved.', status.counts.incidentsOpen);
    gauge('asg_provider_connections', 'Configured provider connections.', status.providers.connections);
    gauge('asg_provider_healthy', 'Provider connections reporting healthy.', status.providers.health.healthy);
    gauge('asg_mcp_servers', 'Registered MCP servers.', status.mcp.servers);
    gauge('asg_mcp_error_servers', 'MCP servers in error state or reporting a last error.', status.mcp.errors);
    gauge('asg_config_ok', '1 when the config check reported no errors.', status.config.ok ? 1 : 0);
    return `${lines.join('\n')}\n`;
  }

  /* -------------------------------- Backups -------------------------------- */

  /** Create the backup directory if needed; throw a safe 503 when it cannot be used. */
  private ensureBackupDir(): void {
    try {
      if (existsSync(this.backupDir)) {
        const st = statSync(this.backupDir);
        if (!st.isDirectory()) throw new Error('backup path is not a directory');
        return;
      }
      mkdirSync(this.backupDir, { recursive: true });
    } catch {
      throw new HttpError(503, 'BACKUP_DIR_UNAVAILABLE', 'Backup directory is not accessible. Check ASG_BACKUP_DIR and filesystem permissions. No backup was created.');
    }
  }

  private hashFileCached(filePath: string, stat: Stats): string {
    const cached = this.hashCache.get(filePath);
    if (cached && cached.sizeBytes === stat.size && cached.mtimeMs === stat.mtimeMs) return cached.sha256;
    const sha256 = sha256FileSync(filePath);
    this.hashCache.set(filePath, { sizeBytes: stat.size, mtimeMs: stat.mtimeMs, sha256 });
    return sha256;
  }

  listBackups(): BackupListResult {
    let entries: string[];
    try {
      if (!existsSync(this.backupDir)) {
        // A missing directory is normal before the first backup; a path with a
        // non-directory ancestor (e.g. ASG_BACKUP_DIR points inside a file) is not.
        if (!nearestExistingDir(this.backupDir)) {
          throw new HttpError(503, 'BACKUP_DIR_UNAVAILABLE', 'Backup directory is not accessible. Check ASG_BACKUP_DIR and filesystem permissions.');
        }
        return { backups: [], directory: this.backupDir, count: 0, latest: null, totalBytes: 0 };
      }
      const directoryStat = statSync(this.backupDir);
      if (!directoryStat.isDirectory()) throw new Error('backup path is not a directory');
      entries = readdirSync(this.backupDir);
    } catch {
      throw new HttpError(503, 'BACKUP_DIR_UNAVAILABLE', 'Backup directory is not accessible. Check ASG_BACKUP_DIR and filesystem permissions.');
    }

    const backups: BackupFileInfo[] = [];
    for (const file of entries) {
      if ((!file.toLowerCase().endsWith('.sqlite') && !file.toLowerCase().endsWith('.pgbackup.json')) || file.startsWith('.')) continue;
      const absolute = path.join(this.backupDir, file);
      let stat: Stats;
      try {
        const lstat = lstatSync(absolute);
        if (lstat.isSymbolicLink() || !lstat.isFile()) continue;
        stat = statSync(absolute);
      } catch {
        continue;
      }
      let sha256: string | null = null;
      try {
        sha256 = this.hashFileCached(absolute, stat);
      } catch {
        sha256 = null;
      }
      backups.push({
        file,
        sizeBytes: stat.size,
        mtime: stat.mtime.toISOString(),
        mtimeMs: stat.mtimeMs,
        createdAt: stat.mtime.toISOString(),
        sha256,
      });
    }
    backups.sort((a, b) => b.mtimeMs - a.mtimeMs || b.file.localeCompare(a.file));
    const totalBytes = backups.reduce((sum, item) => sum + item.sizeBytes, 0);
    return { backups, directory: this.backupDir, count: backups.length, latest: backups[0] ?? null, totalBytes };
  }

  /**
   * Online consistent backup using `VACUUM INTO` (safe while the gateway is
   * serving; SQLite reads a consistent snapshot). The audit event is appended
   * after the snapshot, so it is not part of the backup itself.
   */
  createBackup(actor: string): CreateBackupResult {
    if (this.db.backend === 'postgres') {
      throw new HttpError(501, 'PG_BACKUP_CLI_ONLY', 'Online SQLite VACUUM INTO backups are not applicable to PostgreSQL. Use "node scripts/pg-backup.mjs" for a PostgreSQL logical backup (manifest + SHA-256); restore with scripts/pg-restore.mjs --confirm while the gateway is stopped.');
    }
    this.ensureBackupDir();
    const nowMs = this.now();
    const stamp = new Date(nowMs).toISOString().replace(/[:.]/g, '-');
    let file = `asg-${stamp}.sqlite`;
    let destination = path.join(this.backupDir, file);
    for (let suffix = 2; existsSync(destination) && suffix < 1000; suffix += 1) {
      file = `asg-${stamp}-${suffix}.sqlite`;
      destination = path.join(this.backupDir, file);
    }
    if (existsSync(destination)) {
      throw new HttpError(503, 'BACKUP_FAILED', 'Could not allocate a unique backup file name. No backup was created.');
    }
    // Defense in depth: the generated name must stay directly inside the backup directory.
    if (path.dirname(path.resolve(destination)) !== path.resolve(this.backupDir)) {
      throw new HttpError(503, 'BACKUP_FAILED', 'Backup destination escaped the backup directory. No backup was created.');
    }
    try {
      // Isolated failure-injection hook for the documented disk-full simulation test only.
      // Setting this in production makes backups fail closed (no partial file kept).
      if (process.env.ASG_TEST_FORCE_DISK_FULL === '1') {
        const simulated = new Error('ENOSPC: no space left on device (simulated by ASG_TEST_FORCE_DISK_FULL)') as Error & { code?: string };
        simulated.code = 'ENOSPC';
        throw simulated;
      }
      const escaped = destination.replaceAll("'", "''");
      this.db.raw.exec('PRAGMA busy_timeout = 5000;');
      this.db.raw.exec(`VACUUM INTO '${escaped}'`);
    } catch (error) {
      try {
        if (existsSync(destination)) rmSync(destination, { force: true });
      } catch {
        // best-effort cleanup of a partial backup only
      }
      const errorCode = (error as { code?: string })?.code === 'ENOSPC' ? 'ENOSPC' : 'BACKUP_FAILED';
      try {
        this.audit.append({
          event_type: 'backup.failed',
          stage: 'system',
          action: 'Online database backup failed',
          summary: `Operator ${actor}: backup failed (${errorCode}); no verified backup file was kept and no success is claimed.`,
          outcome: 'failed',
          actor,
          error_code: errorCode,
          metadata_json: JSON.stringify({ errorCode, simulated: process.env.ASG_TEST_FORCE_DISK_FULL === '1' }),
        });
      } catch {
        // The primary failure is reported even if the failure audit cannot be persisted.
      }
      throw new HttpError(503, 'BACKUP_FAILED', 'Online backup failed (VACUUM INTO). No backup file was kept. Check database health and disk space, then retry.');
    }
    let stat: Stats;
    let sha256: string;
    try {
      stat = statSync(destination);
      sha256 = sha256FileSync(destination);
      this.hashCache.set(destination, { sizeBytes: stat.size, mtimeMs: stat.mtimeMs, sha256 });
    } catch {
      throw new HttpError(503, 'BACKUP_FAILED', 'The backup file was written but could not be read back for hashing. Treat it as unverified.');
    }
    const backup: BackupFileInfo = {
      file,
      sizeBytes: stat.size,
      mtime: stat.mtime.toISOString(),
      mtimeMs: stat.mtimeMs,
      createdAt: stat.mtime.toISOString(),
      sha256,
    };
    let auditRecorded = false;
    let auditEventId: string | null = null;
    try {
      const event = this.audit.append({
        event_type: 'backup.created',
        stage: 'system',
        action: 'Online database backup created',
        summary: `Operator ${actor} created an online SQLite backup "${file}" (${stat.size} bytes, SHA-256 ${sha256}).`,
        outcome: 'success',
        actor,
        metadata_json: JSON.stringify({ file, sizeBytes: stat.size, sha256 }),
      });
      auditRecorded = true;
      auditEventId = event.event_id;
    } catch {
      // The backup itself is valid; report honestly that its audit record could not be written.
      auditRecorded = false;
    }
    return { ok: true, file, sha256, sizeBytes: stat.size, mtime: backup.mtime, createdAt: backup.createdAt, backup, auditRecorded, auditEventId };
  }

  /** Resolve and validate a user-supplied backup file name; rejects traversal/symlinks. */
  private resolveBackupFile(fileInput: unknown): { absolute: string; file: string } {
    if (typeof fileInput !== 'string') {
      throw badRequest('INVALID_BACKUP_FILE', 'file must be the name of a backup file inside the backup directory.');
    }
    const file = fileInput.trim();
    if (!file || file.length > 255) {
      throw badRequest('INVALID_BACKUP_FILE', 'file must be a non-empty backup file name (maximum 255 characters).');
    }
    if (
      file !== path.basename(file) ||
      file.includes('/') ||
      file.includes('\\') ||
      file.includes('\0') ||
      file.includes('..') ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]*\.sqlite$/.test(file)
    ) {
      throw badRequest('INVALID_BACKUP_FILE', 'file must be a plain *.sqlite file name inside the backup directory (no paths, separators or traversal).');
    }
    if (!existsSync(this.backupDir)) {
      throw notFound('BACKUP_NOT_FOUND', `Backup "${file}" was not found.`);
    }
    let directoryStat: Stats;
    try {
      directoryStat = statSync(this.backupDir);
    } catch {
      throw new HttpError(503, 'BACKUP_DIR_UNAVAILABLE', 'Backup directory is not accessible. Check ASG_BACKUP_DIR and filesystem permissions.');
    }
    if (!directoryStat.isDirectory()) {
      throw new HttpError(503, 'BACKUP_DIR_UNAVAILABLE', 'Backup directory is not accessible. Check ASG_BACKUP_DIR and filesystem permissions.');
    }
    const candidate = path.resolve(this.backupDir, file);
    if (path.relative(path.resolve(this.backupDir), candidate) !== file) {
      throw badRequest('INVALID_BACKUP_FILE', 'file must be a plain *.sqlite file name inside the backup directory (no paths, separators or traversal).');
    }
    if (!existsSync(candidate)) {
      throw notFound('BACKUP_NOT_FOUND', `Backup "${file}" was not found.`);
    }
    let linkStat: Stats;
    try {
      linkStat = lstatSync(candidate);
    } catch {
      throw notFound('BACKUP_NOT_FOUND', `Backup "${file}" was not found.`);
    }
    if (linkStat.isSymbolicLink() || !linkStat.isFile()) {
      throw badRequest('INVALID_BACKUP_FILE', 'Backup path must be a regular file inside the backup directory.');
    }
    let resolved: string;
    let directoryReal: string;
    try {
      resolved = realpathSync(candidate);
      directoryReal = realpathSync(this.backupDir);
    } catch {
      throw new HttpError(503, 'BACKUP_DIR_UNAVAILABLE', 'Backup path could not be resolved on the filesystem.');
    }
    if (path.relative(directoryReal, resolved) !== file) {
      throw badRequest('INVALID_BACKUP_FILE', 'Backup path escapes the backup directory.');
    }
    return { absolute: resolved, file };
  }

  /**
   * Verify a backup file without touching the live database:
   * SHA-256, read-only `PRAGMA integrity_check`, and the audit hash chain
   * (event count, last hash, link/hash verification). Tampered/corrupt files
   * return `verified:false` with a reason; they are not thrown as 5xx errors.
   */
  verifyBackup(fileInput: unknown, options: { actor?: string; expectedSha256?: string; audit?: boolean } = {}): BackupVerification {
    if (this.db.backend === 'postgres') {
      throw new HttpError(501, 'PG_BACKUP_CLI_ONLY', 'SQLite backup verification is not applicable to PostgreSQL. Verify PostgreSQL logical backups with "node scripts/pg-backup.mjs --verify <file>" (or docs in the deployment guide).');
    }
    const actor = options.actor ?? 'Operator';
    const expected = options.expectedSha256?.trim().toLowerCase();
    if (expected !== undefined && !/^[a-f0-9]{64}$/.test(expected)) {
      throw badRequest('INVALID_SHA256', 'sha256 must be a 64-character hex digest.');
    }
    const { absolute, file } = this.resolveBackupFile(fileInput);
    const stat = statSync(absolute);
    const checkedAt = new Date(this.now()).toISOString();
    const sha256 = sha256FileSync(absolute);
    const shaMatches = expected === undefined || expected === sha256;

    let integrity: { ok: boolean; results: string[] } = { ok: false, results: [] };
    let audit: AuditChainCheck = { ok: false, verified: false, eventCount: 0, checkedEvents: 0, lastEventHash: null, headHash: null, firstBrokenReason: 'audit_not_checked' };
    let openError: string | null = null;
    let backupDb: DatabaseSync | null = null;
    try {
      backupDb = new DatabaseSync(absolute, { readOnly: true });
      try {
        const rows = backupDb.prepare('PRAGMA integrity_check').all() as Array<Record<string, unknown>>;
        const results = rows.map((row) => String(Object.values(row)[0] ?? '')).slice(0, 20);
        integrity = { ok: results.length === 1 && results[0].toLowerCase() === 'ok', results: results.map((line) => line.slice(0, 300)) };
      } catch (error) {
        integrity = { ok: false, results: [`integrity_check_error: ${errorCode(error, 'sqlite_error')}`] };
      }
      audit = verifyAuditChainInDatabase(backupDb);
    } catch (error) {
      openError = errorCode(error, 'backup_unreadable');
      integrity = integrity.ok ? { ok: false, results: [`open_error: ${openError}`] } : integrity;
    } finally {
      try {
        backupDb?.close();
      } catch {
        // read-only handle close is best-effort
      }
    }

    let reason: string | null = null;
    if (!integrity.ok) reason = 'integrity_check_failed';
    else if (!audit.ok) reason = 'audit_query_failed';
    else if (!audit.verified) reason = audit.firstBrokenReason ?? 'audit_chain_failed';
    else if (!shaMatches) reason = 'sha256_mismatch';
    const verified = reason === null;

    let auditRecorded = false;
    let auditEventId: string | null = null;
    if (options.audit !== false) {
      try {
        const event = this.audit.append({
          event_type: 'backup.verified',
          stage: 'system',
          action: verified ? 'Backup verified' : 'Backup verification failed',
          summary: verified
            ? `Operator ${actor} verified backup "${file}": integrity ok, audit chain intact (${audit.eventCount} events, head ${audit.headHash ?? 'GENESIS'}).`
            : `Operator ${actor} verified backup "${file}": verification FAILED (${reason}).`,
          outcome: verified ? 'success' : 'failed',
          actor,
          error_code: verified ? null : 'BACKUP_VERIFICATION_FAILED',
          metadata_json: JSON.stringify({
            file,
            sha256,
            sizeBytes: stat.size,
            verified,
            integrityOk: integrity.ok,
            auditVerified: audit.verified,
            auditEventCount: audit.eventCount,
            auditLastEventHash: audit.lastEventHash,
            auditHeadHash: audit.headHash,
            ...(reason ? { reason } : {}),
            ...(openError ? { openError } : {}),
          }),
        });
        auditRecorded = true;
        auditEventId = event.event_id;
      } catch {
        auditRecorded = false;
      }
    }

    return {
      verified,
      reason,
      file,
      sizeBytes: stat.size,
      mtime: stat.mtime.toISOString(),
      createdAt: stat.mtime.toISOString(),
      sha256,
      ...(expected !== undefined ? { expectedSha256: expected } : {}),
      integrity,
      audit,
      checkedAt,
      auditRecorded,
      auditEventId,
    };
  }

  /* ------------------------------ Maintenance ----------------------------- */

  /**
   * Additive operator maintenance actions. No destructive operations here;
   * retention/purge remains in the audit-ops module. Gated by ops.maintenance.
   */
  runMaintenance(actionInput: unknown, actor: string): MaintenanceResult {
    const action = (actionInput === undefined || actionInput === null || actionInput === '' ? 'checkpoint' : String(actionInput)) as MaintenanceAction;
    if (action !== 'checkpoint' && action !== 'optimize' && action !== 'quick-check') {
      throw badRequest('INVALID_MAINTENANCE_ACTION', 'action must be one of "checkpoint", "optimize" or "quick-check".');
    }
    const started = Date.now();
    let result: unknown;
    let ok = true;
    try {
      if (action === 'checkpoint') {
        const row = this.db.get<{ busy?: number; log?: number; checkpointed?: number }>('PRAGMA wal_checkpoint(TRUNCATE)');
        const checkpoint = { busy: Number(row?.busy ?? 0), log: Number(row?.log ?? -1), checkpointed: Number(row?.checkpointed ?? -1) };
        result = checkpoint;
        ok = checkpoint.busy === 0;
      } else if (action === 'optimize') {
        const rows = this.db.all<Record<string, unknown>>('PRAGMA optimize');
        result = { statements: rows.length };
      } else {
        const rows = this.db.all<Record<string, unknown>>('PRAGMA quick_check');
        const results = rows.map((row) => String(Object.values(row)[0] ?? '')).slice(0, 20);
        ok = results.length === 1 && results[0].toLowerCase() === 'ok';
        result = { ok, results };
      }
    } catch (error) {
      throw new HttpError(503, 'MAINTENANCE_FAILED', `Database maintenance "${action}" could not run (${errorCode(error, 'sqlite_error')}). No data was changed.`);
    }
    const at = new Date(this.now()).toISOString();
    const durationMs = Math.max(0, Date.now() - started);
    let auditRecorded = false;
    let auditEventId: string | null = null;
    try {
      const event = this.audit.append({
        event_type: 'ops.maintenance',
        stage: 'system',
        action: 'Database maintenance executed',
        summary: `Operator ${actor} ran database maintenance "${action}" (${ok ? 'ok' : 'reported issues'}, ${durationMs} ms).`,
        outcome: ok ? 'success' : 'failed',
        actor,
        error_code: ok ? null : 'MAINTENANCE_CHECK_FAILED',
        metadata_json: JSON.stringify({ action, ok, durationMs }),
      });
      auditRecorded = true;
      auditEventId = event.event_id;
    } catch {
      auditRecorded = false;
    }
    return { ok, action, result, durationMs, at, auditRecorded, auditEventId };
  }
}
