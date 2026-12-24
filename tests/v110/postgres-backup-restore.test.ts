import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { AGENTS, createPgHarness, PG_BASE_URL, pgTestAvailable, startPgGateway, dropDatabase, adminQuery, type PgHarness } from './postgres-harness';

const describePg = pgTestAvailable ? describe : describe.skip;
let h: PgHarness | null = null;
const createdDbs: string[] = [];
const tempDirs: string[] = [];

afterEach(async () => {
  if (h) { await h.close().catch(() => {}); h = null; }
  while (createdDbs.length) await dropDatabase(createdDbs.pop()!).catch(() => {});
  while (tempDirs.length) { try { rmSync(tempDirs.pop()!, { recursive: true, force: true }); } catch { /* ignore */ } }
});

function runScript(script: string, args: string[]): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [script, ...args], { cwd: process.cwd(), encoding: 'utf8', timeout: 120_000, env: { ...process.env } });
  return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
}
function lastJson(stdout: string): any {
  const lines = stdout.trim().split(/\r?\n/).filter(Boolean);
  return JSON.parse(lines[lines.length - 1] ?? '{}');
}

describePg('V1.1.0 PostgreSQL backup, restore and migration consistency', () => {
  it('takes a consistent logical backup with SHA-256 manifest, verifies it, restores into a new PostgreSQL database and preserves audit chain + pending approvals (then executes once)', async () => {
    h = await createPgHarness('backup', { enableLocalMcp: true });
    await h.login();
    const { plaintext: key } = await h.createAgentKey(AGENTS.atlas);
    expect((await h.adminApi('/api/mcp-servers/mcp-local-notes/discover', { method: 'POST', body: {} })).status).toBe(200);
    const args = { title: 'PG backup/restore pending approval', body: 'This approval must survive a PostgreSQL logical backup and restore.', targetResource: 'notes://local' };
    const pendingRes = await h.mcp(key, 'tools/call', { name: 'notes.create', arguments: args });
    const approvalId = pendingRes.body.error?.data?.approvalId;
    expect(approvalId).toBeTruthy();
    const before = await h.pgQuery('SELECT COUNT(*)::int AS c FROM audit_events');
    const head = (await h.pgQuery('SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1'))[0].event_hash;

    const backupDir = path.resolve('test-results/v110-pg-backups', randomBytes(4).toString('hex'));
    mkdirSync(backupDir, { recursive: true });
    tempDirs.push(backupDir);
    const backupRun = runScript('scripts/pg-backup.mjs', ['--json', '--out', backupDir, '--url', h.dbUrl]);
    expect(backupRun.status, backupRun.stderr).toBe(0);
    const backup = lastJson(backupRun.stdout);
    expect(backup.ok).toBe(true);
    expect(backup.audit.eventCount).toBe(before[0].c);
    expect(backup.audit.lastEventHash).toBe(head);
    expect(backup.tables).toBeGreaterThanOrEqual(45);

    const verifyRun = runScript('scripts/pg-backup.mjs', ['--verify', backup.file, '--json']);
    expect(verifyRun.status, verifyRun.stderr).toBe(0);
    expect(lastJson(verifyRun.stdout)).toMatchObject({ ok: true, verified: true, sha256: backup.sha256 });

    // Tampered copy must fail verification and restore must refuse without touching the target.
    const tampered = path.join(backupDir, 'tampered.pgbackup.json');
    copyFileSync(backup.file, tampered);
    copyFileSync(backup.manifest, `${tampered}.manifest.json`);
    writeFileSync(tampered, readFileSync(tampered, 'utf8').replace('PG backup/restore pending approval', 'TAMPERED pending approval'));
    expect(runScript('scripts/pg-backup.mjs', ['--verify', tampered, '--json']).status).not.toBe(0);

    // Stop the source gateway before restoring to a separate fresh database.
    await h.stopServer();
    const targetName = `asg_test_restore_${randomBytes(4).toString('hex')}`;
    createdDbs.push(targetName);
    await adminQuery(`CREATE DATABASE "${targetName}"`);
    const targetUrl = `${PG_BASE_URL.replace(/\/$/, '')}/${targetName}`;
    const refuseTampered = runScript('scripts/pg-restore.mjs', [tampered, '--confirm', '--target-url', targetUrl, '--json']);
    expect(refuseTampered.status).not.toBe(0);
    expect(refuseTampered.stdout).toMatch(/integrity check FAILED|verification failed/i);
    // Same-source restore guard (before any restore is performed on the target).
    const sameDb = runScript('scripts/pg-restore.mjs', [backup.file, '--confirm', '--target-url', h.dbUrl, '--json']);
    expect(sameDb.status).not.toBe(0);
    expect(sameDb.stdout).toMatch(/source database/i);

    const restoreRun = runScript('scripts/pg-restore.mjs', [backup.file, '--confirm', '--target-url', targetUrl, '--json']);
    expect(restoreRun.status, restoreRun.stderr).toBe(0);
    const restored = lastJson(restoreRun.stdout);
    expect(restored).toMatchObject({ ok: true, restored: true, database: targetName, auditEvents: before[0].c });
    expect(restored.rowsInserted).toBeGreaterThan(100);

    const targetDir = path.resolve('test-results/v110-pg-restored', targetName);
    tempDirs.push(targetDir);
    const restarted = await startPgGateway(targetUrl, targetDir);
    try {
      const login = await fetch(`${restarted.baseUrl}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'Test-Local-Admin-Password-2026!' }) });
      expect(login.status).toBe(200);
      const lj = await login.json();
      const cookie = (login.headers.get('set-cookie') ?? '').split(';')[0];
      const api = async (pathname: string, method = 'GET', body?: unknown) => {
        const res = await fetch(`${restarted.baseUrl}${pathname}`, { method, headers: { cookie, ...(method !== 'GET' ? { 'content-type': 'application/json', 'x-asg-csrf': lj.csrfToken } : {}) }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
        return { status: res.status, body: await res.json() };
      };
      const verify = await api('/api/audit/verify', 'POST', {});
      expect(verify.status).toBe(200);
      expect(verify.body.verified).toBe(true);
      expect(verify.body.checkedEvents).toBeGreaterThanOrEqual(before[0].c);
      const approvals = await api('/api/approvals');
      expect(approvals.status).toBe(200);
      const restoredApproval = approvals.body.approvals.find((a: any) => a.id === approvalId);
      expect(restoredApproval, 'pending approval must survive backup/restore').toMatchObject({ id: approvalId, status: 'pending' });
      // The restored pending approval remains decidable and executes exactly once with the original bound arguments/key.
      expect((await api(`/api/approvals/${approvalId}/decision`, 'POST', { decision: 'approved', note: 'Restored PG approval reviewed after backup/restore.' })).status).toBe(200);
      const rpc = async () => {
        const res = await fetch(`${restarted.baseUrl}/mcp`, { method: 'POST', headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json', 'x-asg-approval-id': approvalId }, body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'notes.create', arguments: args } }) });
        return { status: res.status, body: await res.json() };
      };
      const executed = await rpc();
      expect(executed.status).toBe(200);
      expect(executed.body.result?._meta).toBeTruthy();
      const replay = await rpc();
      expect(replay.body.error?.data?.code).toBe('APPROVAL_REPLAY');
      const verifyAfter = await api('/api/audit/verify', 'POST', {});
      expect(verifyAfter.body.verified).toBe(true);
    } finally {
      await restarted.close();
    }
  }, 120_000);

  it('migrates a SQLite gateway database into a fresh PostgreSQL database with audit head/count preserved', async () => {
    // Build a real SQLite source using the current gateway on a temp DB via the standard SQLite path.
    // Reuse the repository's SQLite test harness for the source, then migrate its DB file to PostgreSQL.
    const { createHarness, AGENTS: SQLITE_AGENTS, MODELS, chatBody, injectionPrompt } = await import('../helpers/v1-harness');
    const label = `sqlite-src-${randomBytes(4).toString('hex')}`;
    const sqlite = await createHarness({ tempDb: true, tempLabel: label, enableMockUpstream: true });
    let sourceFile = '';
    const exportDir = path.resolve('test-results/v110-sqlite-migration', label);
    mkdirSync(exportDir, { recursive: true });
    tempDirs.push(exportDir);
    try {
      await sqlite.login();
      const key = (await sqlite.createAgentKey(SQLITE_AGENTS.atlas)).plaintext;
      expect((await sqlite.chat(key, chatBody(MODELS.gpt52, 'SQLite source benign event for PostgreSQL migration.'))).status).toBe(200);
      expect((await sqlite.chat(key, chatBody(MODELS.gpt52, injectionPrompt('SQLITE_TO_PG')))).status).toBe(403);
      // Consistent SQLite snapshot before the test harness removes its temp DB files.
      sourceFile = path.join(exportDir, 'source.sqlite');
      sqlite.db.raw.exec(`VACUUM INTO '${sourceFile.replaceAll("'", "''")}'`);
    } finally {
      await sqlite.close();
    }
    const sourceCount = (() => {
      // count from a read-only sqlite handle
      const db = new DatabaseSync(sourceFile, { readOnly: true });
      const c = db.prepare('SELECT COUNT(*) AS c FROM audit_events').get().c as number;
      db.close();
      return c;
    })();
    const targetName = `asg_test_migrate_${randomBytes(4).toString('hex')}`;
    createdDbs.push(targetName);
    await adminQuery(`CREATE DATABASE "${targetName}"`);
    const targetUrl = `${PG_BASE_URL.replace(/\/$/, '')}/${targetName}`;
    const migrate = runScript('scripts/sqlite-to-postgres.mjs', [sourceFile, '--target-url', targetUrl, '--confirm', '--json']);
    expect(migrate.status, migrate.stderr + migrate.stdout).toBe(0);
    const result = lastJson(migrate.stdout);
    expect(result).toMatchObject({ ok: true, migrated: true, auditMatches: true });
    expect(result.sourceAudit.eventCount).toBe(sourceCount);
    expect(result.targetAudit.eventCount).toBe(sourceCount);
    const targetDir = path.resolve('test-results/v110-pg-migrated', targetName);
    tempDirs.push(targetDir);
    const started = await startPgGateway(targetUrl, targetDir, { enableLocalMcp: false, enableMockUpstream: false });
    try {
      const login = await fetch(`${started.baseUrl}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'Test-Local-Admin-Password-2026!' }) });
      expect(login.status).toBe(200);
      const lj = await login.json();
      const cookie = (login.headers.get('set-cookie') ?? '').split(';')[0];
      const verify = await (await fetch(`${started.baseUrl}/api/audit/verify`, { method: 'POST', headers: { cookie, 'content-type': 'application/json', 'x-asg-csrf': lj.csrfToken }, body: '{}' })).json();
      expect(verify.verified).toBe(true);
      expect(verify.checkedEvents).toBeGreaterThanOrEqual(sourceCount);
      const boot = await (await fetch(`${started.baseUrl}/api/bootstrap`, { headers: { cookie } })).json();
      expect(boot.user.role).toBe('super_admin');
      expect(boot.policies).toHaveLength(16);
    } finally {
      await started.close();
    }
  }, 120_000);
});
