import { afterEach, describe, expect, it } from 'vitest';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createHarness, type Harness, type HarnessOptions } from '../helpers/v1-harness';
import { OpsService } from '../../server/services/ops-service';
import { HttpError } from '../../server/http/errors';
import type { AppDatabase } from '../../server/db/database';
import type { AppConfig } from '../../server/config';

const ROOT = process.cwd();
const OPS_TEST_ROOT = path.join(ROOT, 'test-results', 'ops');
const harnesses: Harness[] = [];
const workspaces: string[] = [];

function makeWorkspace(label: string): { root: string; backupDir: string; preRestoreDir: string } {
  mkdirSync(OPS_TEST_ROOT, { recursive: true });
  const root = mkdtempSync(path.join(OPS_TEST_ROOT, `${label}-`));
  workspaces.push(root);
  return { root, backupDir: path.join(root, 'backups'), preRestoreDir: path.join(root, 'pre-restore') };
}

async function opsHarness(backupDir: string, overrides: Partial<HarnessOptions> = {}): Promise<Harness> {
  const harness = await createHarness({ tempDb: true, tempLabel: 'ops', backupDir, ...overrides });
  harnesses.push(harness);
  await harness.login();
  return harness;
}

afterEach(async () => {
  for (const harness of harnesses.splice(0)) {
    try {
      await harness.close();
    } catch {
      // best-effort scratch cleanup
    }
  }
  for (const dir of workspaces.splice(0)) {
    try {
      if (path.resolve(dir).startsWith(path.resolve(OPS_TEST_ROOT))) rmSync(dir, { recursive: true, force: true });
    } catch {
      // best-effort scratch cleanup
    }
  }
});

function assertNoSecrets(serialized: string, harness: Harness): void {
  for (const secret of [harness.config.sessionSecret, harness.config.apiKeyPepper, harness.config.adminPassword, harness.config.credentialKey]) {
    expect(secret.length).toBeGreaterThan(10);
    expect(serialized).not.toContain(secret);
  }
  expect(serialized).not.toMatch(/password_hash|scrypt\$/);
}

function tamperAuditRow(file: string): void {
  const db = new DatabaseSync(file);
  try {
    // audit_events is append-only at the DB level (triggers reject UPDATE/DELETE).
    // An offline attacker with the backup file could drop those triggers first, so
    // the test does the same on the COPY to exercise hash-chain detection.
    const triggers = db.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_events'").all() as Array<{ name: string }>;
    for (const trigger of triggers) db.exec(`DROP TRIGGER IF EXISTS "${trigger.name.replaceAll('"', '""')}"`);
    const result = db.prepare("UPDATE audit_events SET summary = summary || ' [TAMPERED]' WHERE id = (SELECT MIN(id) FROM audit_events)").run();
    expect(Number(result.changes)).toBe(1);
  } finally {
    db.close();
  }
}

async function createBackupViaApi(harness: Harness): Promise<any> {
  const response = await harness.adminApi('/api/ops/backups', { method: 'POST' });
  expect(response.status, response.text.slice(0, 300)).toBe(201);
  return response.body;
}

function readonlyDbView(db: AppDatabase): AppDatabase {
  const view = Object.create(db) as AppDatabase;
  Object.defineProperty(view, 'raw', {
    value: {
      prepare: (sql: string) => db.raw.prepare(sql),
      exec: () => {
        const error = new Error('attempt to write a readonly database');
        (error as unknown as { code: string; errstr: string }).code = 'ERR_SQLITE_ERROR';
        (error as unknown as { code: string; errstr: string }).errstr = 'attempt to write a readonly database';
        throw error;
      },
      close: () => undefined,
    },
  });
  return view;
}

describe('GET /api/ops/status', () => {
  it('returns the documented health/resource shape without secrets', async () => {
    const { backupDir } = makeWorkspace('status');
    const harness = await opsHarness(backupDir);
    const response = await harness.adminApi('/api/ops/status');
    expect(response.status, response.text.slice(0, 300)).toBe(200);
    const status = response.body;

    expect(status.service).toBe('agent-security-gateway');
    expect(status.version).toBe('1.1.0');
    expect(status.environment).toBe('test');
    expect(status.mode).toBe('single-node-local');
    expect(typeof status.uptimeSeconds).toBe('number');
    expect(status.uptimeSeconds).toBeGreaterThanOrEqual(0);
    expect(Date.parse(status.time)).not.toBeNaN();

    expect(status.process.nodeVersion).toBe(process.version);
    expect(status.process.versions.node).toBe(process.version);
    expect(typeof status.process.pid).toBe('number');

    expect(status.memory.rssBytes).toBeGreaterThan(0);
    expect(status.memory.heapUsedBytes).toBeGreaterThan(0);
    expect(status.memory.systemTotalBytes).toBeGreaterThan(0);
    expect(typeof status.memory.rssPctOfSystem).toBe('number');
    expect(status.cpu.percent).toBeGreaterThanOrEqual(0);
    expect(status.cpu.percent).toBeLessThanOrEqual(100);
    expect(status.cpu.cores).toBeGreaterThan(0);

    // Real temp DB file: path/size/WAL information is present.
    expect(status.database.path).toBe(harness.dbPath);
    expect(status.database.available).toBe(true);
    expect(status.database.isMemory).toBe(false);
    expect(status.database.exists).toBe(true);
    expect(status.database.sizeBytes).toBeGreaterThan(0);
    expect(status.database.walSizeBytes).toBeGreaterThanOrEqual(0);
    expect(status.database.shmSizeBytes).toBeGreaterThanOrEqual(0);
    expect(status.database.journalMode).toBe('wal');
    expect(status.database.sqliteVersion).toBeTruthy();
    expect(status.database.pageCount).toBeGreaterThan(0);
    expect(status.database.pageSize).toBeGreaterThan(0);

    expect(status.disk.available).toBe(true);
    expect(status.disk.totalBytes).toBeGreaterThan(0);
    expect(status.disk.freeBytes).toBeGreaterThanOrEqual(0);
    expect(status.disk.freeBytes).toBeLessThanOrEqual(status.disk.totalBytes);
    expect(status.disk.freePct).toBeGreaterThanOrEqual(0);
    expect(status.disk.freePct).toBeLessThanOrEqual(100);

    // Seed data: real counts and a verified audit chain.
    expect(status.audit.verified).toBe(true);
    expect(status.audit.checkedEvents).toBe(status.counts.auditEvents);
    expect(status.audit.checkedEvents).toBeGreaterThan(0);
    expect(status.audit.headHash).toMatch(/^[a-f0-9]{64}$/);
    expect(status.counts.agents).toBeGreaterThan(0);
    expect(status.counts.identities).toBeGreaterThan(0);
    expect(status.counts.policies).toBeGreaterThan(0);
    expect(status.counts.enabledPolicies).toBeGreaterThan(0);
    expect(typeof status.counts.threats).toBe('number');
    expect(status.counts.threats).toBeGreaterThanOrEqual(0);
    expect(typeof status.counts.incidentsTotal).toBe('number');
    expect(status.counts.incidentsTotal).toBeGreaterThanOrEqual(0);
    expect(typeof status.counts.approvalsPending).toBe('number');

    // Fixtures for other modules may not exist yet: summaries must be safe + available.
    expect(status.providers.available).toBe(true);
    expect(status.providers.catalog).toBeGreaterThan(0);
    expect(status.providers.health).toEqual(expect.objectContaining({ healthy: expect.any(Number), degraded: expect.any(Number), unknown: expect.any(Number), error: expect.any(Number) }));
    expect(status.mcp.available).toBe(true);
    expect(status.mcp.servers).toBeGreaterThan(0);
    expect(status.mcp.byStatus).toEqual(expect.any(Object));
    expect(typeof status.mcp.discoveredTools === 'number' || status.mcp.discoveredTools === null).toBe(true);

    expect(status.backups.directory).toBe(path.resolve(backupDir));
    expect(status.backups.count).toBe(0);
    expect(status.backups.latest).toBeNull();
    expect(status.concurrency.max).toBe(harness.config.maxConcurrency);
    expect(status.concurrency.inFlight).toBe(0);
    expect(status.rateLimit.gatewayPerMin).toBe(0); // testConfig disables in-process limits
    expect(status.rateLimit.adminPerMin).toBe(0);
    expect(status.rateLimit.windowSeconds).toBe(60);
    expect(status.rateLimit.gatewayEnabled).toBe(false);
    expect(status.rateLimit.scope).toBe('in-process-per-node');
    expect(status.config.ok).toBe(true);
    expect(status.config.errors).toEqual([]);

    assertNoSecrets(response.text, harness);
  });

  it('reports backup count/latest and remaining fields after a backup is created', async () => {
    const { backupDir } = makeWorkspace('status-backups');
    const harness = await opsHarness(backupDir);
    const created = await createBackupViaApi(harness);
    const status = (await harness.adminApi('/api/ops/status')).body;
    expect(status.backups.count).toBe(1);
    expect(status.backups.latest.file).toBe(created.file);
    expect(status.backups.latest.sha256).toBe(created.sha256);
    expect(status.backups.totalBytes).toBe(created.sizeBytes);
    expect(status.audit.verified).toBe(true);
    assertNoSecrets(JSON.stringify(status), harness);
  });

  it('requires an authenticated administrator session', async () => {
    const { backupDir } = makeWorkspace('status-unauth');
    const harness = await createHarness({ tempDb: true, tempLabel: 'ops', backupDir });
    harnesses.push(harness);
    const response = await harness.api('/api/ops/status');
    expect(response.status).toBe(401);
    expect(response.body.error.code).toBe('UNAUTHENTICATED');
  });
});

describe('GET /api/ops/config-check', () => {
  it('returns {ok,warnings,errors,checks} with no secret values for the test configuration', async () => {
    const { backupDir } = makeWorkspace('config-check');
    const harness = await opsHarness(backupDir);
    const response = await harness.adminApi('/api/ops/config-check');
    expect(response.status, response.text.slice(0, 300)).toBe(200);
    const report = response.body;
    expect(report.ok).toBe(true);
    expect(report.errors).toEqual([]);
    // createHarness enables the local mock upstream fixture; that single warning is expected.
    expect(report.warnings.map((warning: string) => warning.split(':')[0])).toEqual(['mock.upstream']);
    expect(report.env).toBe('test');
    expect(Date.parse(report.generatedAt)).not.toBeNaN();
    expect(Array.isArray(report.checks)).toBe(true);
    const ids = report.checks.map((check: any) => check.id);
    for (const expectedId of [
      'env.mode',
      'secret.session',
      'secret.apiKeyPepper',
      'secret.adminPassword',
      'secret.credentialKey',
      'network.bind',
      'network.tlsOrigin',
      'mock.upstream',
      'mock.idp',
      'mock.localMcp',
      'mock.detector',
      'security.approvalTtl',
      'security.auditRetentionDays',
      'static',
      'storage.database',
      'storage.backupDir',
      'rateLimit',
    ]) {
      expect(ids).toContain(expectedId);
    }
    for (const check of report.checks) {
      expect(check).toEqual(expect.objectContaining({ id: expect.any(String), label: expect.any(String), status: expect.any(String), detail: expect.any(String) }));
      expect(['ok', 'warn', 'error', 'info']).toContain(check.status);
    }
    expect(report.checks.find((check: any) => check.id === 'network.bind').status).toBe('ok');
    // createHarness runs with the local mock upstream fixture enabled; the other fixtures are off.
    expect(report.checks.find((check: any) => check.id === 'mock.upstream').status).toBe('warn');
    expect(report.checks.find((check: any) => check.id === 'mock.upstream').detail).toContain('enabled');
    expect(report.checks.find((check: any) => check.id === 'mock.idp').detail).toContain('disabled');
    expect(report.checks.find((check: any) => check.id === 'mock.localMcp').detail).toContain('disabled');
    expect(report.checks.find((check: any) => check.id === 'mock.detector').detail).toContain('disabled');
    expect(report.checks.find((check: any) => check.id === 'rateLimit').detail).toContain('disabled');
    assertNoSecrets(response.text, harness);
  });

  it('reports placeholder/short secrets as errors without echoing values; non-loopback and mock flags as warnings', async () => {
    const { backupDir } = makeWorkspace('config-variants');
    const harness = await opsHarness(backupDir);
    const baseConfig = harness.config;
    const audit = harness.started.app.services.audit;
    const serviceFor = (overrides: Partial<AppConfig>) => new OpsService({ db: harness.db, config: { ...baseConfig, ...overrides }, audit, backupDir });

    // Non-loopback bind without a public origin -> warnings (not errors).
    const nonLoopback = serviceFor({ host: '0.0.0.0', publicOrigin: undefined }).configCheck();
    expect(nonLoopback.ok).toBe(true);
    expect(nonLoopback.errors).toEqual([]);
    expect(nonLoopback.warnings.join('\n')).toContain('network.bind');
    expect(nonLoopback.warnings.join('\n')).toContain('network.tlsOrigin');
    expect(nonLoopback.checks.find((c) => c.id === 'network.tlsOrigin').status).toBe('warn');

    // Non-loopback + https public origin -> origin check ok, bind still warns.
    const withHttps = serviceFor({ host: '0.0.0.0', publicOrigin: 'https://asg.example.internal' }).configCheck();
    expect(withHttps.checks.find((c) => c.id === 'network.tlsOrigin').status).toBe('ok');
    expect(withHttps.checks.find((c) => c.id === 'network.bind').status).toBe('warn');

    // Non-loopback + plain http public origin -> error.
    const withHttp = serviceFor({ host: '0.0.0.0', publicOrigin: 'http://asg.example.internal' }).configCheck();
    expect(withHttp.ok).toBe(false);
    expect(withHttp.errors.join('\n')).toContain('network.tlsOrigin');

    // Mock fixtures in production-like mode are errors; in local/test they are warnings.
    const prodMock = serviceFor({ env: 'production', enableMockUpstream: true, enableMockIdp: true, enableLocalMcp: true, enableMockDetector: true }).configCheck();
    expect(prodMock.ok).toBe(false);
    expect(prodMock.errors.map((e) => e.split(':')[0])).toEqual(expect.arrayContaining(['mock.upstream', 'mock.idp', 'mock.localMcp', 'mock.detector']));
    // Production-mode warnings (rate limits disabled, default admin username) are not errors.
    expect(prodMock.warnings.map((w) => w.split(':')[0])).toEqual(expect.arrayContaining(['rateLimit', 'admin.username']));

    const localMock = serviceFor({ env: 'local', enableMockUpstream: true, enableMockIdp: true, enableLocalMcp: true, enableMockDetector: true, gatewayRatePerMin: 600, adminRatePerMin: 0 }).configCheck();
    expect(localMock.ok).toBe(true);
    expect(localMock.warnings.map((w) => w.split(':')[0])).toEqual(expect.arrayContaining(['mock.upstream', 'mock.idp', 'mock.localMcp', 'mock.detector']));

    // Placeholder/short/missing secrets -> errors, and the values are never echoed.
    const placeholderSession = 'replace-with-64-hex-characters';
    const placeholderPassword = 'change-me-admin-password';
    const placeholderCredential = 'replace-with-credential-key';
    const bad = serviceFor({
      env: 'production',
      sessionSecret: placeholderSession,
      apiKeyPepper: 'short-pepper',
      adminPassword: placeholderPassword,
      credentialKey: placeholderCredential,
      approvalTtlSeconds: 0,
      auditRetentionDays: 0,
      publicOrigin: 'not-a-url',
      dbPath: ':memory:',
    }).configCheck();
    expect(bad.ok).toBe(false);
    const errorIds = bad.errors.map((e) => e.split(':')[0]);
    expect(errorIds).toEqual(expect.arrayContaining(['secret.session', 'secret.apiKeyPepper', 'secret.adminPassword', 'secret.credentialKey', 'security.approvalTtl', 'security.auditRetentionDays', 'network.tlsOrigin', 'storage.database']));
    const serialized = JSON.stringify(bad);
    expect(serialized).not.toContain(placeholderSession);
    expect(serialized).not.toContain('short-pepper');
    expect(serialized).not.toContain(placeholderPassword);
    expect(serialized).not.toContain(placeholderCredential);
    // Short secret findings report a length, not the value.
    expect(bad.errors.find((e) => e.startsWith('secret.apiKeyPepper'))).toContain('too short');
    expect(bad.errors.find((e) => e.startsWith('secret.apiKeyPepper'))).not.toContain('short-pepper');

    // Derived credential key fallback is a warning, not an error.
    const derived = serviceFor({ credentialKey: `derived:${baseConfig.apiKeyPepper}` }).configCheck();
    expect(derived.ok).toBe(true);
    expect(derived.warnings.map((w) => w.split(':')[0])).toContain('secret.credentialKey');

    // Missing required secrets are errors.
    const missing = serviceFor({ sessionSecret: '', apiKeyPepper: '', adminPassword: '' }).configCheck();
    expect(missing.ok).toBe(false);
    expect(missing.errors.map((e) => e.split(':')[0])).toEqual(expect.arrayContaining(['secret.session', 'secret.apiKeyPepper', 'secret.adminPassword']));
  });

  it('exposes config warnings in /api/ops/status and never leaks the values', async () => {
    const { backupDir } = makeWorkspace('config-status');
    const harness = await opsHarness(backupDir);
    const audit = harness.started.app.services.audit;
    const service = new OpsService({ db: harness.db, config: { ...harness.config, host: '0.0.0.0', publicOrigin: undefined, gatewayRatePerMin: 600, adminRatePerMin: 1200 }, audit, backupDir });
    const status = service.status();
    expect(status.config.ok).toBe(true);
    expect(status.config.warnings.join('\n')).toContain('network.bind');
    expect(status.rateLimit).toMatchObject({ gatewayPerMin: 600, adminPerMin: 1200, gatewayEnabled: true, adminEnabled: true });
    assertNoSecrets(JSON.stringify(status), harness);
  });
});

describe('backup API: create / list / verify', () => {
  it('creates an online backup, lists it with size/mtime/sha256, verifies integrity + audit chain, and audits both actions', async () => {
    const { backupDir } = makeWorkspace('backup-lifecycle');
    const harness = await opsHarness(backupDir);
    const auditBefore = harness.count('audit_events');

    const created = await createBackupViaApi(harness);
    expect(created.ok).toBe(true);
    expect(created.file).toMatch(/^asg-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z\.sqlite$/);
    expect(created.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(created.sizeBytes).toBeGreaterThan(0);
    expect(created.backup.file).toBe(created.file);
    expect(created.backup.sha256).toBe(created.sha256);
    expect(created.backup.sizeBytes).toBe(created.sizeBytes);
    expect(created.auditRecorded).toBe(true);
    expect(created.auditEventId).toBeTruthy();
    const backupFile = path.join(backupDir, created.file);
    expect(existsSync(backupFile)).toBe(true);
    expect(readFileSync(backupFile).length).toBe(created.sizeBytes);

    // backup.created audit event was written after the snapshot; metadata carries file/sha only.
    const createdEvent = harness.one<any>("SELECT * FROM audit_events WHERE event_type = 'backup.created' ORDER BY id DESC LIMIT 1");
    expect(createdEvent).toBeTruthy();
    expect(createdEvent.actor).toBe('Avery Morgan');
    expect(createdEvent.outcome).toBe('success');
    const createdMeta = JSON.parse(createdEvent.metadata_json);
    expect(createdMeta).toMatchObject({ file: created.file, sha256: created.sha256, sizeBytes: created.sizeBytes });
    expect(harness.count('audit_events')).toBe(auditBefore + 1);

    const listed = await harness.adminApi('/api/ops/backups');
    expect(listed.status).toBe(200);
    expect(listed.body.count).toBe(1);
    expect(listed.body.directory).toBe(path.resolve(backupDir));
    expect(listed.body.latest.file).toBe(created.file);
    expect(listed.body.backups[0]).toMatchObject({
      file: created.file,
      sizeBytes: created.sizeBytes,
      sha256: created.sha256,
      createdAt: created.createdAt,
    });
    expect(Date.parse(listed.body.backups[0].mtime)).not.toBeNaN();
    expect(listed.body.totalBytes).toBe(created.sizeBytes);

    const verifiedResponse = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: created.file, sha256: created.sha256 } });
    expect(verifiedResponse.status, verifiedResponse.text.slice(0, 300)).toBe(200);
    const verified = verifiedResponse.body;
    expect(verified.verified).toBe(true);
    expect(verified.reason).toBeNull();
    expect(verified.file).toBe(created.file);
    expect(verified.sha256).toBe(created.sha256);
    expect(verified.expectedSha256).toBe(created.sha256);
    expect(verified.sizeBytes).toBe(created.sizeBytes);
    expect(verified.integrity.ok).toBe(true);
    expect(verified.integrity.results).toEqual(['ok']);
    // The backup was taken before backup.created was appended, so its chain has one fewer event than the live DB.
    expect(verified.audit.ok).toBe(true);
    expect(verified.audit.verified).toBe(true);
    expect(verified.audit.eventCount).toBe(auditBefore);
    expect(verified.audit.checkedEvents).toBe(auditBefore);
    expect(verified.audit.lastEventHash).toMatch(/^[a-f0-9]{64}$/);
    expect(verified.audit.headHash).toBe(verified.audit.lastEventHash);
    expect(verified.auditRecorded).toBe(true);
    expect(verified.auditEventId).toBeTruthy();
    expect(Date.parse(verified.checkedAt)).not.toBeNaN();

    const verifiedEvent = harness.one<any>("SELECT * FROM audit_events WHERE event_type = 'backup.verified' ORDER BY id DESC LIMIT 1");
    expect(verifiedEvent).toBeTruthy();
    expect(verifiedEvent.outcome).toBe('success');
    const verifiedMeta = JSON.parse(verifiedEvent.metadata_json);
    expect(verifiedMeta).toMatchObject({ file: created.file, sha256: created.sha256, verified: true, integrityOk: true, auditVerified: true, auditEventCount: auditBefore });

    // The live audit chain is still intact after backup + verification activity.
    const status = (await harness.adminApi('/api/ops/status')).body;
    expect(status.audit.verified).toBe(true);
    expect(status.audit.checkedEvents).toBe(auditBefore + 2);
    expect(status.backups.count).toBe(1);
    assertNoSecrets(JSON.stringify({ created, listed: listed.body, verified, status }), harness);
  });

  it('rejects a mismatched expected sha256 and a missing backup file', async () => {
    const { backupDir } = makeWorkspace('backup-sha');
    const harness = await opsHarness(backupDir);
    const created = await createBackupViaApi(harness);

    const mismatch = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: created.file, sha256: '0'.repeat(64) } });
    expect(mismatch.status, mismatch.text.slice(0, 300)).toBe(200);
    expect(mismatch.body.verified).toBe(false);
    expect(mismatch.body.reason).toBe('sha256_mismatch');
    expect(mismatch.body.integrity.ok).toBe(true);
    expect(mismatch.body.audit.verified).toBe(true);
    expect(mismatch.body.expectedSha256).toBe('0'.repeat(64));
    const failedEvent = harness.one<any>("SELECT * FROM audit_events WHERE event_type = 'backup.verified' ORDER BY id DESC LIMIT 1");
    expect(failedEvent.outcome).toBe('failed');
    expect(failedEvent.error_code).toBe('BACKUP_VERIFICATION_FAILED');

    const missing = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: 'asg-does-not-exist.sqlite' } });
    expect(missing.status).toBe(404);
    expect(missing.body.error.code).toBe('BACKUP_NOT_FOUND');

    const invalidSha = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: created.file, sha256: 'xyz' } });
    expect(invalidSha.status).toBe(400);
    expect(invalidSha.body.error.code).toBe('INVALID_SHA256');
  });

  it('rejects path traversal, absolute paths, separators and non-string file names', async () => {
    const { root, backupDir } = makeWorkspace('backup-traversal');
    const harness = await opsHarness(backupDir);
    await createBackupViaApi(harness);

    // A real SQLite file outside the backup directory that must never be reachable by traversal.
    const outsideDir = path.join(root, 'outside');
    mkdirSync(outsideDir, { recursive: true });
    const outsideFile = path.join(outsideDir, 'asg-outside.sqlite');
    writeFileSync(outsideFile, 'not a real db but exists outside the backup dir');
    mkdirSync(path.join(backupDir, 'nested'), { recursive: true });

    const attempts: unknown[] = [
      '../outside/asg-outside.sqlite',
      '..\\outside\\asg-outside.sqlite',
      '../../data/asg.sqlite',
      'nested/anything.sqlite',
      'nested\\anything.sqlite',
      outsideFile, // absolute path
      '/etc/passwd',
      'C:\\Windows\\win.ini',
      '..%2Foutside%2Fasg-outside.sqlite',
      'asg-..sqlite',
      '..',
      '.',
      '',
      '   ',
      null,
      123,
      { file: '../../data/asg.sqlite' },
      ['../x.sqlite'],
      'asg-not-sqlite.txt',
      'a'.repeat(300) + '.sqlite',
    ];
    for (const file of attempts) {
      const response = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file } });
      expect(response.status, `file=${JSON.stringify(file)} -> ${response.status} ${response.text.slice(0, 160)}`).toBe(400);
      expect(response.body.error.code).toBe('INVALID_BACKUP_FILE');
      expect(response.text).not.toContain('not a real db');
    }
    // Missing body field.
    const noFile = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: {} });
    expect(noFile.status).toBe(400);
    expect(noFile.body.error.code).toBe('INVALID_BACKUP_FILE');

    // No backup.verified audit events should have been produced by rejected attempts.
    expect(harness.count('audit_events', "event_type = 'backup.verified'")).toBe(0);
    // Listing only includes top-level *.sqlite regular files.
    const listed = await harness.adminApi('/api/ops/backups');
    expect(listed.status).toBe(200);
    expect(listed.body.backups.every((item: any) => !item.file.includes('/') && !item.file.includes('\\') && item.file.endsWith('.sqlite'))).toBe(true);
    expect(listed.body.backups.some((item: any) => item.file === 'asg-outside.sqlite')).toBe(false);
  });

  it('rejects a tampered backup (audit row modified) with verified:false and an audit event, without touching the file', async () => {
    const { backupDir } = makeWorkspace('backup-tamper');
    const harness = await opsHarness(backupDir);
    const created = await createBackupViaApi(harness);
    const tamperedFile = 'asg-tampered.sqlite';
    const tamperedPath = path.join(backupDir, tamperedFile);
    copyFileSync(path.join(backupDir, created.file), tamperedPath);
    tamperAuditRow(tamperedPath);
    const tamperedBefore = readFileSync(tamperedPath);

    const response = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: tamperedFile } });
    expect(response.status, response.text.slice(0, 300)).toBe(200);
    expect(response.body.verified).toBe(false);
    expect(response.body.reason).toBe('event_hash_mismatch');
    // SQLite structure is intact; the tamper is detected by the hash chain.
    expect(response.body.integrity.ok).toBe(true);
    expect(response.body.audit.ok).toBe(true);
    expect(response.body.audit.verified).toBe(false);
    expect(response.body.audit.firstBrokenReason).toBe('event_hash_mismatch');
    expect(response.body.audit.brokenAtEventId).toBeTruthy();
    expect(response.body.audit.eventCount).toBeGreaterThan(0);
    expect(response.body.auditRecorded).toBe(true);
    // Verification is read-only: the tampered file is unchanged.
    expect(readFileSync(tamperedPath).equals(tamperedBefore)).toBe(true);

    const event = harness.one<any>("SELECT * FROM audit_events WHERE event_type = 'backup.verified' ORDER BY id DESC LIMIT 1");
    expect(event.outcome).toBe('failed');
    expect(event.error_code).toBe('BACKUP_VERIFICATION_FAILED');
    expect(JSON.parse(event.metadata_json)).toMatchObject({ file: tamperedFile, verified: false, integrityOk: true, auditVerified: false, reason: 'event_hash_mismatch' });
    // The live chain is unaffected by the failed verification event.
    expect((await harness.adminApi('/api/ops/status')).body.audit.verified).toBe(true);
    // The untampered original still verifies.
    expect((await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: created.file } })).body.verified).toBe(true);
  });

  it('rejects structurally corrupt and truncated copies (integrity_check failure) gracefully', async () => {
    const { backupDir } = makeWorkspace('backup-corrupt');
    const harness = await opsHarness(backupDir);
    const created = await createBackupViaApi(harness);
    const original = readFileSync(path.join(backupDir, created.file));

    writeFileSync(path.join(backupDir, 'asg-garbage.sqlite'), 'this is definitely not a SQLite database file'.repeat(20));
    const garbage = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: 'asg-garbage.sqlite' } });
    expect(garbage.status).toBe(200);
    expect(garbage.body.verified).toBe(false);
    expect(garbage.body.reason).toBe('integrity_check_failed');
    expect(garbage.body.integrity.ok).toBe(false);
    expect(garbage.body.audit.verified).toBe(false);

    writeFileSync(path.join(backupDir, 'asg-truncated.sqlite'), original.subarray(0, 1024));
    const truncated = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: 'asg-truncated.sqlite' } });
    expect(truncated.status).toBe(200);
    expect(truncated.body.verified).toBe(false);
    expect(truncated.body.integrity.ok).toBe(false);
    expect(['integrity_check_failed', 'audit_query_failed']).toContain(truncated.body.reason);

    // Corrupt backups still appear in the list (operators must be able to see them) and the original remains valid.
    const listed = await harness.adminApi('/api/ops/backups');
    expect(listed.body.count).toBe(3);
    expect((await harness.adminApi('/api/ops/backups/verify', { method: 'POST', body: { file: created.file } })).body.verified).toBe(true);
  });

  it('keeps backups list/verify read-only for read_only role and blocks backup creation (permission gate)', async () => {
    // Full permission matrix lives in ops-permissions.test.ts; this is the backup-specific path.
    const { backupDir } = makeWorkspace('backup-role');
    const harness = await opsHarness(backupDir);
    const created = await createBackupViaApi(harness);

    const { hashPassword } = await import('../../server/security/crypto');
    const identity = harness.one<{ id: string }>('SELECT id FROM identities LIMIT 1');
    const now = new Date().toISOString();
    harness.db.run(
      'INSERT INTO admin_users (id, username, display_name, password_hash, role, identity_id, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      'adm-ops-readonly',
      'ops-readonly',
      'Ops Read Only',
      hashPassword('Ops-Read-Only-Password-2026!'),
      'read_only',
      identity!.id,
      'active',
      now,
      now,
    );
    expect(harness.started.app.services.rbac.hasPermission('read_only', 'ops.read')).toBe(true);
    expect(harness.started.app.services.rbac.hasPermission('read_only', 'ops.backup')).toBe(false);
    expect(harness.started.app.services.rbac.hasPermission('read_only', 'ops.maintenance')).toBe(false);

    const login = await harness.api('/api/auth/login', { method: 'POST', body: { username: 'ops-readonly', password: 'Ops-Read-Only-Password-2026!' } });
    expect(login.status, login.text.slice(0, 200)).toBe(200);
    const cookie = (login.headers.getSetCookie?.()[0] ?? login.headers.get('set-cookie') ?? '').split(';')[0];
    const csrf = login.body.csrfToken;

    // read_only can read everything.
    expect((await harness.adminApi('/api/ops/status', { cookie })).status).toBe(200);
    expect((await harness.adminApi('/api/ops/config-check', { cookie })).status).toBe(200);
    expect((await harness.adminApi('/api/ops/backups', { cookie })).status).toBe(200);
    expect((await harness.adminApi('/api/ops/metrics', { cookie })).status).toBe(200);
    // read_only + CSRF may verify (ops.read + CSRF per contract), but cannot create a backup.
    const readOnlyVerify = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', cookie, csrf, body: { file: created.file } });
    expect(readOnlyVerify.status, readOnlyVerify.text.slice(0, 200)).toBe(200);
    expect(readOnlyVerify.body.verified).toBe(true);
    const noCsrf = await harness.adminApi('/api/ops/backups/verify', { method: 'POST', cookie, csrf: null, body: { file: created.file } });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');

    const deniedBackup = await harness.adminApi('/api/ops/backups', { method: 'POST', cookie, csrf });
    expect(deniedBackup.status).toBe(403);
    expect(deniedBackup.body.error.code).toBe('FORBIDDEN');
    expect(deniedBackup.body.error.details.permission).toBe('ops.backup');
    expect(existsSync(path.join(backupDir, created.file))).toBe(true);
    expect((await harness.adminApi('/api/ops/backups', { cookie })).body.count).toBe(1);

    const deniedMaintenance = await harness.adminApi('/api/ops/maintenance', { method: 'POST', cookie, csrf, body: { action: 'checkpoint' } });
    expect(deniedMaintenance.status).toBe(403);
    expect(deniedMaintenance.body.error.details.permission).toBe('ops.maintenance');

    // The bootstrap super_admin (used by this harness) still passes everything.
    expect((await createBackupViaApi(harness)).ok).toBe(true);
    const maintenance = await harness.adminApi('/api/ops/maintenance', { method: 'POST', body: { action: 'checkpoint' } });
    expect(maintenance.status).toBe(200);
    expect(maintenance.body.ok).toBe(true);
  });
});

describe('GET /api/ops/metrics and POST /api/ops/maintenance', () => {
  it('serves Prometheus text with real gauges and no secrets', async () => {
    const { backupDir } = makeWorkspace('metrics');
    const harness = await opsHarness(backupDir);
    await createBackupViaApi(harness);
    const response = await harness.adminApi('/api/ops/metrics');
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('text/plain');
    expect(response.headers.get('content-type')).toContain('version=0.0.4');
    const text = response.text;
    expect(text).toContain('# TYPE asg_uptime_seconds gauge');
    expect(text).toMatch(/^asg_uptime_seconds \d+$/m);
    expect(text).toMatch(/^asg_database_available 1$/m);
    expect(text).toMatch(/^asg_audit_chain_verified 1$/m);
    expect(text).toMatch(/^asg_backups_count 1$/m);
    expect(text).toMatch(/^asg_concurrency_limit 32$/m);
    expect(text).toMatch(/^asg_config_ok 1$/m);
    expect(text).toContain('asg_disk_free_bytes ');
    expect(text).toContain('asg_provider_connections ');
    expect(text).toContain('asg_mcp_servers ');
    assertNoSecrets(text, harness);
  });

  it('runs checkpoint/optimize/quick-check maintenance gated by ops.maintenance and audits it', async () => {
    const { backupDir } = makeWorkspace('maintenance');
    const harness = await opsHarness(backupDir);

    for (const action of ['checkpoint', 'optimize', 'quick-check'] as const) {
      const before = harness.count('audit_events');
      const response = await harness.adminApi('/api/ops/maintenance', { method: 'POST', body: { action } });
      expect(response.status, response.text.slice(0, 300)).toBe(200);
      expect(response.body.ok).toBe(true);
      expect(response.body.action).toBe(action);
      expect(response.body.auditRecorded).toBe(true);
      expect(response.body.auditEventId).toBeTruthy();
      expect(typeof response.body.durationMs).toBe('number');
      expect(Date.parse(response.body.at)).not.toBeNaN();
      if (action === 'checkpoint') {
        expect(response.body.result).toEqual(expect.objectContaining({ busy: expect.any(Number), log: expect.any(Number), checkpointed: expect.any(Number) }));
        expect(response.body.result.busy).toBe(0);
      }
      if (action === 'quick-check') {
        expect(response.body.result.ok).toBe(true);
        expect(response.body.result.results).toEqual(['ok']);
      }
      expect(harness.count('audit_events')).toBe(before + 1);
      const event = harness.one<any>("SELECT * FROM audit_events WHERE event_type = 'ops.maintenance' ORDER BY id DESC LIMIT 1");
      expect(event.outcome).toBe('success');
      expect(JSON.parse(event.metadata_json)).toMatchObject({ action, ok: true });
    }

    // Default action is checkpoint; an unknown action is a 400.
    const defaulted = await harness.adminApi('/api/ops/maintenance', { method: 'POST', body: {} });
    expect(defaulted.status).toBe(200);
    expect(defaulted.body.action).toBe('checkpoint');
    const invalid = await harness.adminApi('/api/ops/maintenance', { method: 'POST', body: { action: 'drop-everything' } });
    expect(invalid.status).toBe(400);
    expect(invalid.body.error.code).toBe('INVALID_MAINTENANCE_ACTION');

    // Existing audit events are untouched and the chain still verifies.
    expect((await harness.adminApi('/api/ops/status')).body.audit.verified).toBe(true);
    expect(harness.count('audit_events', "event_type = 'ops.maintenance'")).toBe(4);
  });
});

describe('failure handling (isolated temp DB/dirs only)', () => {
  it('degrades safely when the backup directory cannot be created; backup creation returns 503 and no file/audit is produced', async () => {
    const { root } = makeWorkspace('backup-write-failure');
    // A regular file where the backup directory's parent should be => mkdir(backupDir) fails with ENOTDIR.
    const blockingFile = path.join(root, 'not-a-directory');
    writeFileSync(blockingFile, 'blocker');
    const backupDir = path.join(blockingFile, 'backups');
    const harness = await opsHarness(backupDir);

    const status = await harness.adminApi('/api/ops/status');
    expect(status.status).toBe(200);
    expect(status.body.backups.count).toBe(0);
    expect(status.body.backups.error).toBe('backup_dir_unavailable');
    expect(status.body.config.ok).toBe(false);
    expect(status.body.config.errors.join('\n')).toContain('storage.backupDir');

    const configCheck = await harness.adminApi('/api/ops/config-check');
    expect(configCheck.status).toBe(200);
    expect(configCheck.body.ok).toBe(false);
    expect(configCheck.body.errors.join('\n')).toContain('storage.backupDir');

    const before = harness.count('audit_events');
    const created = await harness.adminApi('/api/ops/backups', { method: 'POST' });
    expect(created.status).toBe(503);
    expect(created.body.error.code).toBe('BACKUP_DIR_UNAVAILABLE');
    expect(created.body.error.message).not.toContain(blockingFile);
    expect(harness.count('audit_events')).toBe(before); // no backup.created event for a failed backup
    expect(harness.count('audit_events', "event_type = 'backup.created'")).toBe(0);

    const list = await harness.adminApi('/api/ops/backups');
    expect(list.status).toBe(503);
    expect(list.body.error.code).toBe('BACKUP_DIR_UNAVAILABLE');
    // Status/audit remain usable.
    expect((await harness.adminApi('/api/ops/status')).body.audit.verified).toBe(true);
  });

  it('simulates a read-only DB (backup write failure): createBackup fails 503, leaves no partial file, read/status still work', async () => {
    const { backupDir } = makeWorkspace('backup-readonly-db');
    const harness = await opsHarness(backupDir);
    const readonlyDb = readonlyDbView(harness.db);
    const service = new OpsService({ db: readonlyDb, config: harness.config, audit: harness.started.app.services.audit, backupDir });

    let thrown: unknown;
    try {
      service.createBackup('Read Only Tester');
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(HttpError);
    const httpError = thrown as HttpError;
    expect(httpError.status).toBe(503);
    expect(httpError.code).toBe('BACKUP_FAILED');
    expect(existsSync(backupDir) ? readdirSync(backupDir).filter((name) => name.endsWith('.sqlite')) : []).toEqual([]);
    expect(harness.count('audit_events', "event_type = 'backup.created'")).toBe(0);

    // Read paths keep working against the same view.
    const status = service.status();
    expect(status.database.available).toBe(true);
    expect(status.audit.verified).toBe(true);
    expect(status.backups.count).toBe(0);
    expect(service.listBackups().count).toBe(0);
  });

  it('reports unavailable state instead of throwing when the database handle is closed; backup verification still works without a live DB', async () => {
    const { backupDir } = makeWorkspace('db-unavailable');
    const harness = await opsHarness(backupDir);
    const created = await createBackupViaApi(harness);
    const config = harness.config;
    const audit = harness.started.app.services.audit;

    // Close the live DB handle (scratch DB only) to simulate a DB outage for the ops service.
    harness.db.close();
    harnesses.splice(harnesses.indexOf(harness), 1);

    const service = new OpsService({ db: harness.db, config, audit, backupDir, concurrency: () => ({ max: 7, inFlight: 3 }) });
    const status = service.status();
    expect(status.database.available).toBe(false);
    expect(status.counts.agents).toBeNull();
    expect(status.counts.auditEvents).toBeNull();
    expect(status.audit.verified).toBe(false);
    expect(status.audit.error).toBe('database_unavailable');
    expect(status.providers.available).toBe(false);
    expect(status.mcp.available).toBe(false);
    expect(status.concurrency).toEqual({ max: 7, inFlight: 3 });
    expect(status.config.ok).toBe(true); // config is still inspectable
    expect(status.memory.rssBytes).toBeGreaterThan(0);

    // Creating a backup against a closed DB fails cleanly with 503 and leaves no file.
    let thrown: unknown;
    try {
      service.createBackup('Outage Tester');
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(HttpError);
    expect((thrown as HttpError).status).toBe(503);
    expect((thrown as HttpError).code).toBe('BACKUP_FAILED');
    expect(readdirSync(backupDir).filter((name) => name.endsWith('.sqlite'))).toEqual([created.file]);

    // Verification is independent of the live DB: it still verifies the backup read-only.
    // The audit record cannot be written (DB down), which is reported honestly.
    const verification = service.verifyBackup(created.file, { actor: 'Outage Tester' });
    expect(verification.verified).toBe(true);
    expect(verification.audit.verified).toBe(true);
    expect(verification.auditRecorded).toBe(false);
    expect(verification.auditEventId).toBeNull();

    await harness.close();
  });

  it('does not expose restore over HTTP (no restore route exists)', async () => {
    const { backupDir } = makeWorkspace('no-restore-api');
    const harness = await opsHarness(backupDir);
    const created = await createBackupViaApi(harness);
    for (const [method, url] of [
      ['POST', '/api/ops/restore'],
      ['POST', '/api/ops/backups/restore'],
      ['POST', `/api/ops/backups/${created.file}/restore`],
      ['PUT', '/api/ops/restore'],
    ] as const) {
      const response = await harness.adminApi(url, { method, body: { file: created.file, confirm: true } });
      expect([404, 405], `${method} ${url} -> ${response.status}`).toContain(response.status);
    }
    // Target DB is untouched.
    expect((await harness.adminApi('/api/ops/status')).body.audit.verified).toBe(true);
  });
});
