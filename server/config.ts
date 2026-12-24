import 'dotenv/config';
import path from 'node:path';

export interface AppConfig {
  env: 'local' | 'test' | 'production';
  host: string;
  port: number;
  dataDir: string;
  dbPath: string;
  /** V1.1.0: explicit persistence backend. SQLite remains the default and the only backend for legacy tests. */
  dbBackend: 'sqlite' | 'postgres';
  /** PostgreSQL connection URL. Never logged; required when dbBackend=postgres. */
  postgresUrl?: string;
  postgresPoolSize: number;
  postgresConnectTimeoutMs: number;
  postgresStatementTimeoutMs: number;
  /** Optional comma-separated trusted reverse-proxy IP/CIDR list for Express `trust proxy`. Empty = trust no proxy headers. */
  trustedProxies: string[];
  /** V1.1.0: periodic audit archive scheduler (seconds; 0 disables). */
  auditArchiveIntervalSeconds: number;
  /** Optional local/HTTP alert webhook for archive/anchor failures (no secrets are sent). */
  auditAlertWebhookUrl?: string;
  adminUsername: string;
  adminPassword: string;
  sessionSecret: string;
  apiKeyPepper: string;
  credentialKey: string;
  sessionTtlHours: number;
  upstreamBaseUrl: string;
  upstreamApiKey: string;
  upstreamTimeoutMs: number;
  enableMockUpstream: boolean;
  mockUpstreamPort: number;
  enableMockIdp: boolean;
  mockIdpPort: number;
  enableLocalMcp: boolean;
  localMcpPort: number;
  enableMockDetector: boolean;
  mockDetectorPort: number;
  gatewayRatePerMin: number;
  adminRatePerMin: number;
  backupDir: string;
  maxBodyBytes: number;
  maxConcurrency: number;
  approvalTtlSeconds: number;
  auditRetentionDays: number;
  networkAllowlist: string[];
  serveStatic: boolean;
  staticDir: string;
  publicOrigin?: string;
}

function required(env: NodeJS.ProcessEnv, key: string): string {
  const value = env[key]?.trim();
  if (!value) {
    throw new Error(`Missing required configuration ${key}. Run "npm run setup:local" or copy .env.example to .env and fill it in.`);
  }
  return value;
}

function intValue(env: NodeJS.ProcessEnv, key: string, fallback: number): number {
  const raw = env[key];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0 || !Number.isInteger(value)) {
    throw new Error(`Configuration ${key} must be a non-negative integer`);
  }
  return value;
}

function boolValue(env: NodeJS.ProcessEnv, key: string, fallback: boolean): boolean {
  const raw = env[key];
  if (raw === undefined || raw === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(raw.toLowerCase());
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const appEnv = (env.ASG_ENV ?? (env.NODE_ENV === 'production' ? 'production' : 'local')) as AppConfig['env'];
  const dataDir = path.resolve(env.ASG_DATA_DIR ?? './data');
  const dbPath = path.resolve(env.ASG_DB_PATH ?? path.join(dataDir, 'asg.sqlite'));
  const sessionSecret = required(env, 'ASG_SESSION_SECRET');
  const apiKeyPepper = required(env, 'ASG_API_KEY_PEPPER');
  const adminPassword = required(env, 'ASG_ADMIN_PASSWORD');
  const dbBackendRaw = (env.ASG_DB_BACKEND ?? 'sqlite').trim().toLowerCase();
  if (dbBackendRaw !== 'sqlite' && dbBackendRaw !== 'postgres') {
    throw new Error('ASG_DB_BACKEND must be "sqlite" or "postgres".');
  }
  const dbBackend = dbBackendRaw as AppConfig['dbBackend'];
  const postgresUrl = env.ASG_POSTGRES_URL?.trim() || undefined;
  if (dbBackend === 'postgres' && !postgresUrl) {
    throw new Error('ASG_POSTGRES_URL is required when ASG_DB_BACKEND=postgres.');
  }
  if (sessionSecret.length < 32 || apiKeyPepper.length < 32) {
    throw new Error('ASG_SESSION_SECRET and ASG_API_KEY_PEPPER must each be at least 32 characters. Run "npm run setup:local" to generate strong values.');
  }
  if (appEnv === 'production' && adminPassword.length < 12) {
    throw new Error('ASG_ADMIN_PASSWORD must be at least 12 characters in production-like mode.');
  }
  return {
    env: appEnv,
    host: env.ASG_HOST?.trim() || '127.0.0.1',
    port: intValue(env, 'ASG_PORT', 8787),
    dataDir,
    dbPath,
    dbBackend,
    ...(postgresUrl ? { postgresUrl } : {}),
    postgresPoolSize: intValue(env, 'ASG_POSTGRES_POOL_SIZE', 8),
    postgresConnectTimeoutMs: intValue(env, 'ASG_POSTGRES_CONNECT_TIMEOUT_MS', 5000),
    postgresStatementTimeoutMs: intValue(env, 'ASG_POSTGRES_STATEMENT_TIMEOUT_MS', 10000),
    trustedProxies: (env.ASG_TRUSTED_PROXIES ?? '').split(',').map((item) => item.trim()).filter(Boolean),
    auditArchiveIntervalSeconds: intValue(env, 'ASG_AUDIT_ARCHIVE_INTERVAL_SECONDS', 0),
    ...(env.ASG_AUDIT_ALERT_WEBHOOK_URL?.trim() ? { auditAlertWebhookUrl: env.ASG_AUDIT_ALERT_WEBHOOK_URL.trim() } : {}),
    adminUsername: env.ASG_ADMIN_USERNAME?.trim() || 'admin',
    adminPassword,
    sessionSecret,
    apiKeyPepper,
    credentialKey: env.ASG_CREDENTIAL_KEY?.trim() || `derived:${apiKeyPepper}`,
    sessionTtlHours: intValue(env, 'ASG_SESSION_TTL_HOURS', 8),
    upstreamBaseUrl: env.ASG_UPSTREAM_BASE_URL?.trim() || 'http://127.0.0.1:8092/v1',
    upstreamApiKey: env.ASG_UPSTREAM_API_KEY?.trim() || '',
    upstreamTimeoutMs: intValue(env, 'ASG_UPSTREAM_TIMEOUT_MS', 15_000),
    enableMockUpstream: boolValue(env, 'ASG_ENABLE_MOCK_UPSTREAM', true),
    mockUpstreamPort: intValue(env, 'ASG_MOCK_UPSTREAM_PORT', 8092),
    enableMockIdp: boolValue(env, 'ASG_ENABLE_MOCK_IDP', false),
    mockIdpPort: intValue(env, 'ASG_MOCK_IDP_PORT', 8094),
    enableLocalMcp: boolValue(env, 'ASG_ENABLE_LOCAL_MCP', false),
    localMcpPort: intValue(env, 'ASG_LOCAL_MCP_PORT', 8093),
    enableMockDetector: boolValue(env, 'ASG_ENABLE_MOCK_DETECTOR', false),
    mockDetectorPort: intValue(env, 'ASG_MOCK_DETECTOR_PORT', 8095),
    gatewayRatePerMin: intValue(env, 'ASG_GATEWAY_RATE_PER_MIN', 600),
    adminRatePerMin: intValue(env, 'ASG_ADMIN_RATE_PER_MIN', 1200),
    backupDir: path.resolve(env.ASG_BACKUP_DIR ?? './artifacts/backups'),
    maxBodyBytes: intValue(env, 'ASG_MAX_BODY_BYTES', 1_048_576),
    maxConcurrency: intValue(env, 'ASG_MAX_CONCURRENCY', 32),
    approvalTtlSeconds: intValue(env, 'ASG_APPROVAL_TTL_SECONDS', 1800),
    auditRetentionDays: intValue(env, 'ASG_AUDIT_RETENTION_DAYS', 30),
    networkAllowlist: (env.ASG_NETWORK_ALLOWLIST ?? 'docs.asg.demo')
      .split(',')
      .map((item) => item.trim().toLowerCase())
      .filter(Boolean),
    serveStatic: boolValue(env, 'ASG_SERVE_STATIC', true),
    staticDir: path.resolve(env.ASG_STATIC_DIR ?? './dist'),
    publicOrigin: env.ASG_PUBLIC_ORIGIN?.trim() || undefined,
  };
}

export function testConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  const base: AppConfig = {
    env: 'test',
    host: '127.0.0.1',
    port: 0,
    dataDir: path.resolve('./test-results/v1-test-data'),
    dbPath: ':memory:',
    dbBackend: 'sqlite',
    postgresPoolSize: 4,
    postgresConnectTimeoutMs: 3000,
    postgresStatementTimeoutMs: 5000,
    trustedProxies: [],
    auditArchiveIntervalSeconds: 0,
    adminUsername: 'admin',
    adminPassword: 'Test-Local-Admin-Password-2026!',
    sessionSecret: 'test-session-secret-0123456789abcdef0123456789abcdef',
    apiKeyPepper: 'test-api-key-pepper-0123456789abcdef0123456789abcdef',
    credentialKey: 'test-credential-key-0123456789abcdef0123456789abcdef',
    sessionTtlHours: 8,
    upstreamBaseUrl: 'http://127.0.0.1:0/v1',
    upstreamApiKey: 'test-mock-upstream-key',
    upstreamTimeoutMs: 5_000,
    enableMockUpstream: false,
    mockUpstreamPort: 0,
    enableMockIdp: false,
    mockIdpPort: 0,
    enableLocalMcp: false,
    localMcpPort: 0,
    enableMockDetector: false,
    mockDetectorPort: 0,
    gatewayRatePerMin: 0,
    adminRatePerMin: 0,
    backupDir: path.resolve('./test-results/v1-tests/backups'),
    maxBodyBytes: 1_048_576,
    maxConcurrency: 32,
    approvalTtlSeconds: 1800,
    auditRetentionDays: 30,
    networkAllowlist: ['docs.asg.demo'],
    serveStatic: false,
    staticDir: path.resolve('./dist'),
  };
  return { ...base, ...overrides };
}
