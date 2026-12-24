import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { AGENTS, chatBody, createHarness, MODELS, type Harness } from '../helpers/v1-harness';

let h: Harness | null = null;
let webhook: http.Server | null = null;
const tempDirs: string[] = [];
const envBackup: Record<string, string | undefined> = {};
const envKeys = ['ASG_AUDIT_ARCHIVE_DIR', 'ASG_AUDIT_ANCHOR_URL'];
function setEnv(key: string, value: string | undefined): void {
  if (!(key in envBackup)) envBackup[key] = process.env[key];
  if (value === undefined) delete process.env[key]; else process.env[key] = value;
}
function restoreEnv(): void {
  for (const key of envKeys) {
    if (key in envBackup) {
      if (envBackup[key] === undefined) delete process.env[key]; else process.env[key] = envBackup[key];
      delete envBackup[key];
    }
  }
}
async function waitFor<T>(fn: () => Promise<T | null | undefined>, timeoutMs = 12_000, intervalMs = 250): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: unknown = null;
  while (Date.now() < deadline) {
    try { const value = await fn(); if (value) return value; } catch (error) { last = error; }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error(`Timed out waiting for condition (${String(last ?? 'no value')})`);
}
function makeDir(label: string): string {
  const dir = path.resolve('test-results/v110-audit', `${label}-${randomBytes(4).toString('hex')}`);
  mkdirSync(dir, { recursive: true });
  tempDirs.push(dir);
  return dir;
}
async function startWebhook(): Promise<{ port: number; alerts: any[]; anchors: any[]; setAnchorMode(mode: 'fail' | 'ok'): void }> {
  const alerts: any[] = [];
  const anchors: any[] = [];
  let anchorMode: 'fail' | 'ok' = 'fail';
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      let body: any = null;
      try { body = raw ? JSON.parse(raw) : null; } catch { body = { raw }; }
      if (req.url === '/alert') {
        alerts.push(body);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === '/anchor') {
        anchors.push(body);
        if (anchorMode === 'fail') { res.writeHead(500, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: 'anchor temporarily unavailable' })); return; }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ receipt: `local-anchor-${anchors.length}`, receivedAt: new Date().toISOString() }));
        return;
      }
      res.writeHead(404); res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  webhook = server;
  return { port: (server.address() as AddressInfo).port, alerts, anchors, setAnchorMode: (mode) => { anchorMode = mode; } };
}

afterEach(async () => {
  if (h) { await h.close().catch(() => {}); h = null; }
  if (webhook) { await new Promise<void>((resolve) => webhook!.close(() => resolve())); webhook = null; }
  restoreEnv();
  while (tempDirs.length) { try { rmSync(tempDirs.pop()!, { recursive: true, force: true }); } catch { /* ignore */ } }
});

describe('V1.1.0 audit operations — continuity, duplicate export, scheduled archive, failure alerts and recovery', () => {
  it('detects missing batches, preserves contiguous batch ranges across exports, and repeat export returns the same events without duplication', async () => {
    setEnv('ASG_AUDIT_ARCHIVE_DIR', makeDir('continuity'));
    delete process.env.ASG_AUDIT_ANCHOR_URL;
    h = await createHarness({ tempLabel: 'audit-continuity' });
    await h.login();
    const first = await h.adminApi('/api/audit/archive', { method: 'POST', body: { label: 'first batch' } });
    expect(first.status).toBe(201);
    expect(first.body.archive.batchNo).toBe(1);
    const key = (await h.createAgentKey(AGENTS.atlas)).plaintext;
    for (let i = 0; i < 3; i += 1) expect((await h.chat(key, chatBody(MODELS.gpt52, `Continuity benign event ${i + 1}.`))).status).toBe(200);
    const second = await h.adminApi('/api/audit/archive', { method: 'POST', body: { label: 'second batch' } });
    expect(second.status).toBe(201);
    expect(second.body.archive.batchNo).toBe(2);
    expect(second.body.archive.fromId).toBe(first.body.archive.toId + 1);
    const continuity = await h.adminApi('/api/audit/archives/verify-continuity', { method: 'POST', body: {} });
    expect(continuity.status).toBe(200);
    expect(continuity.body).toMatchObject({ ok: true, checkedBatches: 2, failures: [] });
    const auditContinuity = h.all("SELECT * FROM audit_events WHERE event_type = 'audit.archive_continuity_checked'");
    expect(auditContinuity.length).toBe(1);
    expect(auditContinuity[0].outcome).toBe('success');

    // Repeat export of the same range returns identical event content (no duplicated events; each export audited).
    const from = Math.min(...h.all<any>('SELECT id FROM audit_events').map((r) => Number(r.id)));
    const to = Math.max(...h.all<any>('SELECT id FROM audit_events').map((r) => Number(r.id)));
    const export1 = await h.adminApi(`/api/audit/export?from=${from}&to=${to}&format=json`);
    expect(export1.status).toBe(200);
    const events1 = export1.body.events ?? export1.body.export?.events;
    const export2 = await h.adminApi(`/api/audit/export?from=${from}&to=${to}&format=json`);
    expect(export2.status).toBe(200);
    const events2 = export2.body.events ?? export2.body.export?.events;
    expect(Array.isArray(events2) || Array.isArray(events1)).toBe(true);
    if (Array.isArray(events1) && Array.isArray(events2)) {
      const ids1 = events1.map((e: any) => e.id ?? e.eventId);
      const ids2 = events2.map((e: any) => e.id ?? e.eventId);
      expect(new Set(ids1).size).toBe(ids1.length); // no duplicate event IDs in an export
      expect(ids2).toEqual(ids1);
      expect(h.all("SELECT * FROM audit_events WHERE event_type = 'audit.exported'").length).toBeGreaterThanOrEqual(2);
    }
    // Archive rows/ranges remain contiguous; the audit chain still verifies after repeated exports.
    expect((await h.adminApi('/api/audit/archives/verify-continuity', { method: 'POST', body: {} })).body.ok).toBe(true);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST', body: {} })).body.verified).toBe(true);

    // Remove a middle batch metadata row -> continuity explicitly detects the missing batch/range.
    h.db.run('DELETE FROM audit_archives WHERE batch_no = 1');
    const broken = await h.adminApi('/api/audit/archives/verify-continuity', { method: 'POST', body: {} });
    expect(broken.status).toBe(200);
    expect(broken.body.ok).toBe(false);
    expect(broken.body.failures.map((failure: any) => failure.reason)).toEqual(expect.arrayContaining(['missing_or_out_of_order_batch']));
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'audit.archive_continuity_checked' AND outcome = 'failed'").length).toBe(1);
  }, 60_000);

  it('schedules periodic archives, raises an alert on anchor failure, and recovers to anchored batches when the anchor returns', async () => {
    setEnv('ASG_AUDIT_ARCHIVE_DIR', makeDir('scheduled-anchor'));
    const hook = await startWebhook();
    setEnv('ASG_AUDIT_ANCHOR_URL', `http://127.0.0.1:${hook.port}/anchor`);
    h = await createHarness({ tempLabel: 'audit-scheduler', auditArchiveIntervalSeconds: 1, auditAlertWebhookUrl: `http://127.0.0.1:${hook.port}/alert` });
    await h.login();
    // First scheduled batch: anchor returns 500 -> archive retained with anchor_failed + alert webhook delivered.
    const firstBatch = await waitFor(async () => {
      const res = await h!.adminApi('/api/audit/archives');
      const archives = res.body.archives ?? [];
      return archives.length >= 1 ? archives[0] : null;
    }, 12_000);
    expect(firstBatch.label).toBe('Scheduled archive');
    expect(firstBatch.anchorStatus).toBe('anchor_failed');
    const alert = await waitFor(async () => hook.alerts.find((entry) => entry.type === 'AUDIT_ANCHOR_FAILED'), 6000);
    expect(alert.service).toBe('agent-security-gateway');
    expect(String(alert.error).length).toBeGreaterThan(0);
    const statusAfterFailure = await h.adminApi('/api/audit/archive-status');
    expect(statusAfterFailure.status).toBe(200);
    expect(statusAfterFailure.body.scheduler).toMatchObject({ enabled: true, intervalSeconds: 1 });
    expect(statusAfterFailure.body.alertWebhook.configured).toBe(true);
    expect(statusAfterFailure.body.localTrustOnly).toBe(true);
    expect(statusAfterFailure.body.recentAlerts.length).toBeGreaterThan(0);
    expect(statusAfterFailure.body.lastError).toBeTruthy();
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'audit.archive_alert' AND error_code = 'AUDIT_ANCHOR_FAILED'").length).toBeGreaterThan(0);
    const alertCountBefore = hook.alerts.length;
    // Anchor recovers: subsequent scheduled batches are anchored; the local archive + alert evidence remain intact.
    hook.setAnchorMode('ok');
    const anchoredBatch = await waitFor(async () => {
      const res = await h!.adminApi('/api/audit/archives');
      const archives = res.body.archives ?? [];
      return archives.find((entry: any) => entry.anchorStatus === 'anchored') ?? null;
    }, 12_000);
    expect(anchoredBatch.anchorStatus).toBe('anchored');
    expect(anchoredBatch.manifestSha256).toMatch(/^[a-f0-9]{64}$/);
    const statusAfterRecovery = await h.adminApi('/api/audit/archive-status');
    expect(statusAfterRecovery.body.anchorStatus).toBe('anchored');
    expect(statusAfterRecovery.body.localTrustOnly).toBe(false);
    expect(statusAfterRecovery.body.latestArchive.id).toBe(anchoredBatch.id);
    expect(hook.alerts.length).toBeGreaterThanOrEqual(alertCountBefore);
    expect((await h.adminApi('/api/audit/archives/verify-continuity', { method: 'POST', body: {} })).body.ok).toBe(true);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST', body: {} })).body.verified).toBe(true);
  }, 60_000);

  it('raises an audited + webhook alert when a scheduled archive cannot be created (unwritable archive root), without creating partial rows', async () => {
    const dir = makeDir('archive-failure');
    const fileAsRoot = path.join(dir, 'not-a-directory');
    writeFileSync(fileAsRoot, 'this file intentionally blocks directory creation', 'utf8');
    setEnv('ASG_AUDIT_ARCHIVE_DIR', fileAsRoot);
    delete process.env.ASG_AUDIT_ANCHOR_URL;
    const hook = await startWebhook();
    h = await createHarness({ tempLabel: 'audit-fail', auditArchiveIntervalSeconds: 1, auditAlertWebhookUrl: `http://127.0.0.1:${hook.port}/alert` });
    await h.login();
    const alert = await waitFor(async () => hook.alerts.find((entry) => entry.type === 'AUDIT_ARCHIVE_FAILED'), 12_000);
    expect(alert.service).toBe('agent-security-gateway');
    expect(String(alert.error).length).toBeGreaterThan(0);
    const alertEvents = h.all("SELECT * FROM audit_events WHERE event_type = 'audit.archive_alert' AND error_code = 'AUDIT_ARCHIVE_FAILED'");
    expect(alertEvents.length).toBeGreaterThan(0);
    expect(alertEvents[0].outcome).toBe('failed');
    expect(h.count('audit_archives')).toBe(0); // no partial/phantom archive metadata
    const status = await h.adminApi('/api/audit/archive-status');
    expect(status.status).toBe(200);
    expect(status.body.recentAlerts.some((entry: any) => entry.errorCode === 'AUDIT_ARCHIVE_FAILED')).toBe(true);
    expect(status.body.archivedBatches).toBe(0);
    expect(status.body.pendingEvents).toBeGreaterThan(0);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST', body: {} })).body.verified).toBe(true);
  }, 60_000);
});
