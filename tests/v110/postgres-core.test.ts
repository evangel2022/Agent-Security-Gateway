import { afterEach, describe, expect, it } from 'vitest';
import { PostgresAppDatabase } from '../../server/db/postgres-database';
import { loadConfig, testConfig } from '../../server/config';
import { startPgGateway, createPgHarness, pgTestAvailable, AGENTS, MODELS, chatBody, injectionPrompt, type PgHarness } from './postgres-harness';

const describePg = pgTestAvailable ? describe : describe.skip;
let h: PgHarness | null = null;

afterEach(async () => {
  if (h) { await h.close(); h = null; }
});

describePg('V1.1.0 PostgreSQL backend — fresh install, parity and safety', () => {
  it('installs the full schema on a fresh database, seeds baseline data, upgrades bootstrap admin to super_admin and enforces config validation', async () => {
    h = await createPgHarness('fresh');
    const health = await h.api('/health');
    expect(health.status).toBe(200);
    expect(health.body).toMatchObject({ status: 'ok', version: '1.1.0', database: 'ok', policies: 16, auditIntegrity: 'verified' });
    const tables = await h.pgQuery("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'");
    expect(tables.length).toBeGreaterThanOrEqual(45);
    expect(await h.pgQuery('SELECT version FROM schema_migrations ORDER BY version')).toHaveLength(9);
    expect(await h.pgQuery("SELECT COUNT(*)::int AS c FROM roles")).toEqual([{ c: 7 }]);
    expect(await h.pgQuery("SELECT COUNT(*)::int AS c FROM policies")).toEqual([{ c: 16 }]);
    const admin = await h.pgQuery("SELECT username, role, mfa_enabled FROM admin_users WHERE username = 'admin'");
    expect(admin).toEqual([{ username: 'admin', role: 'super_admin', mfa_enabled: 0 }]);
    const session = await h.login();
    expect(session.user.role).toBe('super_admin');
    expect(session.user.permissions).toContain('*');

    // Config validation: postgres requires a URL; backend value is constrained.
    expect(() => loadConfig({ ASG_DB_BACKEND: 'postgres', ASG_SESSION_SECRET: 'x'.repeat(40), ASG_API_KEY_PEPPER: 'y'.repeat(40), ASG_ADMIN_PASSWORD: 'A-strong-password-2026!' })).toThrow(/ASG_POSTGRES_URL/);
    expect(() => loadConfig({ ASG_DB_BACKEND: 'oracle', ASG_SESSION_SECRET: 'x'.repeat(40), ASG_API_KEY_PEPPER: 'y'.repeat(40), ASG_ADMIN_PASSWORD: 'A-strong-password-2026!' })).toThrow(/ASG_DB_BACKEND/);

    // An unreachable PostgreSQL endpoint fails startup explicitly; it never falls back to SQLite.
    expect(() => new PostgresAppDatabase(testConfig({ dbBackend: 'postgres', postgresUrl: 'postgres://asg:wrong@127.0.0.1:1/asg_none', postgresConnectTimeoutMs: 300 }))).toThrow(/PostgreSQL|connect|ECONNREFUSED|unavailable|timed out/i);
  }, 60_000);

  it('enforces RBAC, CSRF and append-only audit triggers at the PostgreSQL layer', async () => {
    h = await createPgHarness('safety');
    await h.login();
    const created = await h.adminApi('/api/admin/users', { method: 'POST', body: { username: 'pg.viewer', displayName: 'PG Viewer', role: 'read_only', password: 'PG-Viewer-Password-2026!' } });
    expect(created.status).toBe(201);
    const viewer = await h.login('pg.viewer', 'PG-Viewer-Password-2026!');
    expect(viewer.user.role).toBe('read_only');
    expect((await h.api('/api/bootstrap', { headers: { cookie: viewer.cookie } })).status).toBe(200);
    expect((await h.api('/api/admin/users', { method: 'POST', body: { username: 'nope', displayName: 'Nope', role: 'read_only', password: 'Nope-Password-2026!' }, headers: { cookie: viewer.cookie, 'x-asg-csrf': viewer.csrf } })).status).toBe(403);
    await h.login(); // back to the bootstrap super_admin for CSRF / super-admin tests
    const noCsrf = await h.adminApi('/api/admin/users', { method: 'POST', body: { username: 'nocsrf', displayName: 'No CSRF', role: 'read_only', password: 'No-CSRF-Password-2026!' }, csrf: null });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');
    const secCreated = await h.adminApi('/api/admin/users', { method: 'POST', body: { username: 'pg.secadmin', displayName: 'PG SecAdmin', role: 'security_admin', password: 'PG-SecAdmin-Password-2026!' } });
    expect(secCreated.status).toBe(201);
    await h.login('pg.secadmin', 'PG-SecAdmin-Password-2026!');
    const grantSuper = await h.adminApi('/api/admin/users', { method: 'POST', body: { username: 'rogue', displayName: 'Rogue', role: 'super_admin', password: 'Rogue-Password-2026!' } });
    expect(grantSuper.status).toBe(403);
    expect(grantSuper.body.error.code).toBe('SUPER_ADMIN_REQUIRED');
    await h.login(); // restore bootstrap super_admin for the audit verification below

    // Database-level append-only triggers must reject UPDATE and DELETE even for the table owner.
    await expect(h.pgQuery("UPDATE audit_events SET summary = 'tampered' WHERE id = (SELECT MIN(id) FROM audit_events)")).rejects.toThrow(/append-only/i);
    await expect(h.pgQuery('DELETE FROM audit_events WHERE id = (SELECT MIN(id) FROM audit_events)')).rejects.toThrow(/append-only/i);
    await expect(h.pgQuery("UPDATE policy_versions SET summary = 'tampered' WHERE id = (SELECT MIN(id) FROM policy_versions)")).rejects.toThrow(/immutable/i);
    expect((await h.pgQuery('SELECT COUNT(*)::int AS c FROM audit_events'))[0].c).toBeGreaterThan(0);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST', body: {} })).body.verified).toBe(true);
  });

  it('runs gateway policy, external MCP approval, replay protection and audit chain consistently on PostgreSQL', async () => {
    h = await createPgHarness('flows');
    await h.login();
    const { plaintext: key } = await h.createAgentKey(AGENTS.atlas);
    const benign = await h.chat(key, chatBody(MODELS.gpt52, 'PostgreSQL parity: provide a short benign release note.'));
    expect(benign.status).toBe(200);
    expect(benign.body.choices?.[0]?.message?.content).toBeTruthy();
    const blocked = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('PG_PARITY')));
    expect(blocked.status).toBe(403);
    expect(blocked.body.error.code).toBe('POLICY_BLOCKED');

    const discover = await h.adminApi('/api/mcp-servers/mcp-local-notes/discover', { method: 'POST', body: {} });
    expect(discover.status).toBe(200);
    expect((discover.body.tools ?? discover.body.discovered ?? []).map((t: any) => t.id)).toEqual(expect.arrayContaining(['tls-notes-search', 'tls-notes-read', 'tls-notes-create', 'tls-notes-delete']));
    const search = await h.mcp(key, 'tools/call', { name: 'notes.search', arguments: { query: 'gateway', maxResults: 2, targetResource: 'notes://local' } });
    expect(search.status).toBe(200);
    expect(search.body.result?._meta).toBeTruthy();

    const args = { title: 'PostgreSQL approval note', body: 'Created through gateway after approval on PostgreSQL.', targetResource: 'notes://local' };
    const first = await h.mcp(key, 'tools/call', { name: 'notes.create', arguments: args });
    expect(first.body.error?.code).toBe(-32010);
    const approvalId = first.body.error?.data?.approvalId;
    expect(approvalId).toBeTruthy();
    const pending = await h.pgQuery("SELECT id, status, consumed_at FROM approvals WHERE id = $1", [approvalId]);
    expect(pending).toEqual([{ id: approvalId, status: 'pending', consumed_at: null }]);
    const decision = await h.adminApi(`/api/approvals/${approvalId}/decision`, { method: 'POST', body: { decision: 'approved', note: 'PG parity approver reviewed the bound digest and target.' } });
    expect(decision.status).toBe(200);
    expect(decision.body.approval.status).toBe('approved');
    const executed = await h.mcp(key, 'tools/call', { name: 'notes.create', arguments: args }, approvalId);
    expect(executed.status).toBe(200);
    expect(executed.body.result?._meta).toBeTruthy();
    expect(executed.body.result?.structuredContent?.note?.id).toMatch(/^note-/);
    const replay = await h.mcp(key, 'tools/call', { name: 'notes.create', arguments: args }, approvalId);
    expect(replay.body.error?.data?.code).toBe('APPROVAL_REPLAY');
    const consumed = await h.pgQuery('SELECT status, consumed_at, execution_status FROM approvals WHERE id = $1', [approvalId]);
    expect(consumed[0].consumed_at).toBeTruthy();
    expect(consumed[0].execution_status).toBe('succeeded');
    const executions = await h.pgQuery('SELECT COUNT(*)::int AS c FROM tool_executions WHERE approval_id = $1', [approvalId]);
    expect(executions[0].c).toBe(1);

    const verify = await h.adminApi('/api/audit/verify', { method: 'POST', body: {} });
    expect(verify.body.verified).toBe(true);
    expect(verify.body.checkedEvents).toBeGreaterThan(30);
    const ops = await h.adminApi('/api/ops/status');
    expect(ops.body.database).toMatchObject({ backend: 'postgres', engine: 'postgresql', available: true });
    expect(ops.body.database.serverVersion).toMatch(/PostgreSQL/);
    expect(ops.body.database.path).toMatch(/^postgres:\/\/\*\*\*@/); // redacted URL; never a password
    expect(JSON.stringify(ops.body)).not.toMatch(/postgres:\/\/[^"@]*:[^"@]*@/);
    expect(ops.body.backups.directory).toBeTruthy();
  });

  it('rolls back a PostgreSQL transaction (settings + nested audit append) atomically, keeping the audit chain intact', async () => {
    h = await createPgHarness('rollback');
    await h.login();
    const db = h.started.app.db;
    const audit = h.started.app.services.audit;
    const before = await h.pgQuery('SELECT COUNT(*)::int AS c FROM audit_events');
    const headBefore = (await h.pgQuery('SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1'))[0].event_hash;
    expect(() => db.tx(() => {
      db.run("INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json", 'pg.rollback.test', '"must-not-persist"', new Date().toISOString(), 'test');
      audit.append({ event_type: 'test.rollback', stage: 'system', action: 'Rollback test event', summary: 'This audit event and the settings write must roll back together.', outcome: 'success', actor: 'tester' });
      throw new Error('intentional rollback');
    })).toThrow('intentional rollback');
    expect(await h.pgQuery("SELECT key FROM settings WHERE key = 'pg.rollback.test'")).toEqual([]);
    const after = await h.pgQuery('SELECT COUNT(*)::int AS c FROM audit_events');
    expect(after[0].c).toBe(before[0].c);
    expect((await h.pgQuery('SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1'))[0].event_hash).toBe(headBefore);
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST', body: {} });
    expect(verify.body.verified).toBe(true);
    // A successful transaction commits both writes and remains verifiable.
    db.tx(() => {
      db.run("INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json", 'pg.commit.test', '"committed"', new Date().toISOString(), 'test');
    });
    expect((await h.pgQuery("SELECT value_json FROM settings WHERE key = 'pg.commit.test'"))[0].value_json).toBe('"committed"');
  });

  it('handles concurrent chats and concurrent approval redemption with exactly one execution, then persists across a server restart', async () => {
    h = await createPgHarness('concurrency');
    await h.login();
    const { plaintext: key } = await h.createAgentKey(AGENTS.atlas);
    const bodies = Array.from({ length: 8 }, (_, i) => chatBody(MODELS.gpt52, `PostgreSQL concurrent benign request ${i + 1}.`));
    const responses = await Promise.all(bodies.map((body) => h!.chat(key, body)));
    expect(responses.every((r) => r.status === 200)).toBe(true);
    const verifyConcurrent = await h.adminApi('/api/audit/verify', { method: 'POST', body: {} });
    expect(verifyConcurrent.body.verified).toBe(true);

    const discover = await h.adminApi('/api/mcp-servers/mcp-local-notes/discover', { method: 'POST', body: {} });
    expect(discover.status).toBe(200);
    const args = { title: 'Concurrent PG approval', body: 'Only one concurrent redemption may execute.', targetResource: 'notes://local' };
    const first = await h.mcp(key, 'tools/call', { name: 'notes.create', arguments: args });
    const approvalId = first.body.error?.data?.approvalId;
    expect(approvalId).toBeTruthy();
    await h.adminApi(`/api/approvals/${approvalId}/decision`, { method: 'POST', body: { decision: 'approved', note: 'Concurrent redemption test approval.' } });
    const results = await Promise.all(Array.from({ length: 2 }, () => h!.mcp(key, 'tools/call', { name: 'notes.create', arguments: args }, approvalId)));
    const okCount = results.filter((r) => r.status === 200 && r.body.result?._meta).length;
    const replayCount = results.filter((r) => r.body.error?.data?.code === 'APPROVAL_REPLAY').length;
    expect(okCount).toBe(1);
    expect(replayCount).toBe(1);
    expect((await h.pgQuery('SELECT COUNT(*)::int AS c FROM tool_executions WHERE approval_id = $1', [approvalId]))[0].c).toBe(1);

    // Restart: stop the HTTP server/DB bridge, start a new gateway against the same PostgreSQL database.
    const dbUrl = h.dbUrl;
    const dataDir = h.dataDir;
    const countBeforeRestart = (await h.pgQuery('SELECT COUNT(*)::int AS c FROM audit_events'))[0].c;
    const policyVersion = (await h.pgQuery("SELECT version FROM policies WHERE id = 'pol-prompt-01'"))[0].version;
    await h.stopServer();
    const restarted = await startPgGateway(dbUrl, dataDir);
    try {
      const loginRes = await fetch(`${restarted.baseUrl}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ username: 'admin', password: 'Test-Local-Admin-Password-2026!' }) });
      expect(loginRes.status).toBe(200);
      const lj = await loginRes.json();
      const cookie = (loginRes.headers.get('set-cookie') ?? '').split(';')[0];
      const verifyRes = await fetch(`${restarted.baseUrl}/api/audit/verify`, { method: 'POST', headers: { cookie, 'content-type': 'application/json', 'x-asg-csrf': lj.csrfToken }, body: '{}' });
      const verified = await verifyRes.json();
      expect(verified.verified).toBe(true);
      expect(verified.checkedEvents).toBeGreaterThanOrEqual(countBeforeRestart);
      const boot = await (await fetch(`${restarted.baseUrl}/api/bootstrap`, { headers: { cookie } })).json();
      expect(boot.policies.find((policy: any) => policy.id === 'pol-prompt-01')?.version).toBe(policyVersion);
      expect(boot.user.role).toBe('super_admin');
      expect(boot.meta.counts.auditEvents).toBeGreaterThanOrEqual(countBeforeRestart);
    } finally {
      await restarted.close();
      try { (await import('node:fs')).rmSync(dataDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  });
});
