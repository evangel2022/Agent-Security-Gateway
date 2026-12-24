/**
 * Isolated PostgreSQL test harness for the V1.1.0 PostgreSQL backend.
 * Requires a local isolated PostgreSQL instance configured via `.env.pg-test`
 * (ASG_TEST_POSTGRES_ADMIN_URL + ASG_TEST_POSTGRES_BASE_URL) or environment.
 * Every harness creates/drops its own uniquely named database; it never touches
 * the application demo database or SQLite tests. Tests skip cleanly when no
 * PostgreSQL test instance is configured.
 */
import { randomBytes } from 'node:crypto';
import { mkdirSync, rmSync } from 'node:fs';
import path from 'node:path';
import { config as loadEnv } from 'dotenv';
import pg from 'pg';
import { AGENTS, chatBody, injectionPrompt, MODELS } from '../helpers/v1-harness';
import { testConfig, type AppConfig } from '../../server/config';
import { startServer, type StartedServer } from '../../server/server';

loadEnv({ path: '.env.pg-test' });

export const PG_ADMIN_URL = process.env.ASG_TEST_POSTGRES_ADMIN_URL ?? '';
export const PG_BASE_URL = process.env.ASG_TEST_POSTGRES_BASE_URL ?? '';
export const pgTestAvailable = Boolean(PG_ADMIN_URL && PG_BASE_URL);

export interface TestSession { cookie: string; csrf: string; user: any }
export interface ApiResponse { status: number; headers: Headers; text: string; body: any }

export interface PgHarness {
  started: StartedServer;
  dbUrl: string;
  dbName: string;
  dataDir: string;
  session: TestSession | null;
  login(username?: string, password?: string): Promise<TestSession>;
  api(pathname: string, options?: { method?: string; body?: unknown; headers?: Record<string, string> }): Promise<ApiResponse>;
  adminApi(pathname: string, options?: { method?: string; body?: unknown; csrf?: string | null; origin?: string; headers?: Record<string, string> }): Promise<ApiResponse>;
  createAgentKey(agentId: string, name?: string): Promise<{ key: any; plaintext: string; id: string }>;
  chat(apiKey: string, body: unknown): Promise<ApiResponse>;
  mcp(apiKey: string, method: string, params?: Record<string, unknown>, approvalId?: string): Promise<{ status: number; body: any }>;
  pgQuery<T = any>(sql: string, params?: unknown[]): Promise<T[]>;
  stopServer(): Promise<void>;
  dropDatabase(): Promise<void>;
  close(): Promise<void>;
}

export async function adminQuery<T = any>(sql: string, params?: unknown[]): Promise<T[]> {
  const client = new pg.Client({ connectionString: PG_ADMIN_URL, connectionTimeoutMillis: 5000 });
  await client.connect();
  try {
    const res = await client.query(sql, params);
    return res.rows as T[];
  } finally {
    await client.end().catch(() => {});
  }
}

export async function createDatabase(dbName: string): Promise<string> {
  if (!/^[a-z0-9_]+$/.test(dbName)) throw new Error('Unsafe test database name.');
  await adminQuery(`CREATE DATABASE "${dbName}"`);
  return `${PG_BASE_URL.replace(/\/$/, '')}/${dbName}`;
}

export async function dropDatabase(dbName: string): Promise<void> {
  if (!/^[a-z0-9_]+$/.test(dbName) || !dbName.startsWith('asg_test_')) throw new Error('Refusing to drop unexpected database name.');
  await adminQuery(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`).catch(async () => {
    await adminQuery(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, [dbName]);
    await adminQuery(`DROP DATABASE IF EXISTS "${dbName}" WITH (FORCE)`);
  });
}

export async function startPgGateway(dbUrl: string, dataDir: string, overrides: Partial<AppConfig> = {}): Promise<StartedServer> {
  mkdirSync(dataDir, { recursive: true });
  const config = testConfig({
    dbBackend: 'postgres',
    postgresUrl: dbUrl,
    dbPath: ':memory:',
    dataDir,
    backupDir: path.join(dataDir, 'backups'),
    enableMockUpstream: true,
    mockUpstreamPort: 0,
    enableLocalMcp: true,
    localMcpPort: 0,
    enableMockIdp: false,
    enableMockDetector: false,
    gatewayRatePerMin: 0,
    adminRatePerMin: 0,
    ...overrides,
  });
  return startServer(config);
}

export async function createPgHarness(label = 'core', overrides: Partial<AppConfig> = {}): Promise<PgHarness> {
  if (!pgTestAvailable) throw new Error('PostgreSQL test instance is not configured.');
  const dbName = `asg_test_${label.replace(/[^a-z0-9]/gi, '').toLowerCase().slice(0, 24)}_${randomBytes(4).toString('hex')}`;
  const dbUrl = await createDatabase(dbName);
  const dataDir = path.resolve('test-results/v110-pg', dbName);
  const started = await startPgGateway(dbUrl, dataDir, overrides);
  const baseUrl = started.baseUrl;
  let pgClient: pg.Client | null = null;
  async function getPgClient(): Promise<pg.Client> {
    if (!pgClient) {
      pgClient = new pg.Client({ connectionString: dbUrl, connectionTimeoutMillis: 5000 });
      await pgClient.connect();
    }
    return pgClient;
  }
  const harness: PgHarness = {
    started,
    dbUrl,
    dbName,
    dataDir,
    session: null,
    async api(pathname, options = {}) {
      const res = await fetch(`${baseUrl}${pathname}`, {
        method: options.method ?? 'GET',
        headers: { ...(options.body !== undefined ? { 'content-type': 'application/json' } : {}), ...(options.headers ?? {}) },
        ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
      });
      const text = await res.text();
      let body: any = null;
      try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text }; }
      return { status: res.status, headers: res.headers, text, body };
    },
    async login(username = started.config.adminUsername, password = started.config.adminPassword) {
      const res = await harness.api('/api/auth/login', { method: 'POST', body: { username, password } });
      if (res.status !== 200) throw new Error(`PostgreSQL harness admin login failed: HTTP ${res.status} ${res.text.slice(0, 200)}`);
      const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [res.headers.get('set-cookie') ?? ''];
      const setCookie = setCookies.find((value) => value.startsWith('asg_session=')) ?? '';
      const session: TestSession = { cookie: setCookie.split(';')[0], csrf: res.body.csrfToken, user: res.body.user };
      harness.session = session;
      return session;
    },
    async adminApi(pathname, options = {}) {
      const method = (options.method ?? 'GET').toUpperCase();
      const headers: Record<string, string> = { ...(options.headers ?? {}) };
      if (harness.session) {
        headers.cookie = harness.session.cookie;
        const csrf = options.csrf === undefined ? harness.session.csrf : options.csrf;
        if (csrf && method !== 'GET' && method !== 'HEAD') headers['x-asg-csrf'] = csrf;
      }
      if (options.origin) headers.origin = options.origin;
      if (options.body !== undefined) headers['content-type'] = 'application/json';
      const res = await fetch(`${baseUrl}${pathname}`, { method, headers, ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}) });
      const text = await res.text();
      let body: any = null;
      try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text }; }
      return { status: res.status, headers: res.headers, text, body };
    },
    async createAgentKey(agentId, name = 'postgres test key') {
      const res = await harness.adminApi(`/api/agents/${agentId}/keys`, { method: 'POST', body: { name } });
      if (res.status !== 201) throw new Error(`Unable to create agent key: ${res.status} ${res.text.slice(0, 200)}`);
      return { key: res.body.key, plaintext: res.body.plaintext, id: res.body.key.id };
    },
    async chat(apiKey, body) {
      const res = await fetch(`${baseUrl}/v1/chat/completions`, { method: 'POST', headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' }, body: JSON.stringify(body) });
      const text = await res.text();
      let parsed: any = null;
      try { parsed = text ? JSON.parse(text) : null; } catch { parsed = { raw: text }; }
      return { status: res.status, headers: res.headers, text, body: parsed };
    },
    async mcp(apiKey, method, params, approvalId) {
      const res = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json', ...(approvalId ? { 'x-asg-approval-id': approvalId } : {}) },
        body: JSON.stringify({ jsonrpc: '2.0', id: Math.floor(Math.random() * 100000), method, ...(params ? { params } : {}) }),
      });
      const text = await res.text();
      let body: any = null;
      try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text }; }
      return { status: res.status, body };
    },
    async pgQuery(sql, params = []) {
      const client = await getPgClient();
      const res = await client.query(sql, params as any[]);
      return res.rows as any[];
    },
    async stopServer() {
      await started.close();
    },
    async dropDatabase() {
      if (pgClient) { await pgClient.end().catch(() => {}); pgClient = null; }
      await dropDatabase(dbName);
    },
    async close() {
      await harness.stopServer().catch(() => {});
      if (pgClient) { await pgClient.end().catch(() => {}); pgClient = null; }
      await dropDatabase(dbName).catch(() => {});
      try { rmSync(dataDir, { recursive: true, force: true }); } catch { /* best-effort temp data */ }
    },
  };
  return harness;
}

export { AGENTS, MODELS, chatBody, injectionPrompt };
