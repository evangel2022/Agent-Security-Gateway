// @vitest-environment node
/**
 * V1.1 audit chain verification enhancements:
 * source attribution, subject-linkage counts, duplicate event ids/hashes,
 * sequence gaps and precedence of the first broken reason. All tamper cases
 * run on isolated temp DBs (never the shared data/ database).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { chatBody, createHarness, MODELS, type Harness } from '../helpers/v1-harness';
import { heroKey, openInjectionIncident } from './audit-helpers';

let h: Harness;

async function verify(): Promise<any> {
  const response = await h.adminApi('/api/audit/verify', { method: 'POST' });
  expect(response.status).toBe(200);
  return response.body;
}

function integrityStatus(): string {
  const row = h.one<{ value_json: string }>("SELECT value_json FROM settings WHERE key = 'auditIntegrityStatus'");
  return JSON.parse(row!.value_json) as string;
}

beforeEach(async () => {
  h = await createHarness({ tempLabel: 'audit-verify' });
  await h.login();
});

afterEach(async () => {
  if (h) await h.close();
});

describe('extended audit verification on a healthy chain', () => {
  it('keeps all V1.0 return fields and adds sourceCounts, subjects, distinctSubjects and empty anomalies without mutating the chain', async () => {
    const key = await heroKey(h);
    expect((await h.chat(key, chatBody(MODELS.gpt52, 'verify source attribution benign request'))).status).toBe(200);
    const incident = await openInjectionIncident(h, key, 'VERIFY_SOURCE_ATTRIBUTION');
    // One genuinely system-source event (not gateway, not admin) to exercise all three buckets.
    h.started.app.services.audit.append({
      event_type: 'system.heartbeat',
      stage: 'system',
      action: 'Runtime heartbeat',
      summary: 'Synthetic runtime heartbeat recorded for source attribution coverage.',
      outcome: 'success',
      actor: 'Gateway Runtime',
    });
    const total = h.count('audit_events');
    const last = h.one<any>('SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1');
    expect(total).toBeGreaterThanOrEqual(20);

    const first = await verify();
    // V1.0 fields and semantics preserved.
    expect(first).toMatchObject({ verified: true, checkedEvents: total, headHash: last.event_hash });
    expect(first.checkedAt).toBeTruthy();
    expect(first.brokenAtEventId).toBeUndefined();
    expect(first.brokenAtIndex).toBeUndefined();
    expect(first.firstBrokenReason).toBeUndefined();

    // Source counts: gateway (8 clean + 9 blocked incl. incident.opened), admin (login + api key), system (heartbeat).
    expect(first.sourceCounts).toEqual({ gateway: 17, admin: 2, system: 1 });
    expect(first.sourceCounts.gateway + first.sourceCounts.admin + first.sourceCounts.system).toBe(total);

    // Subject links: 17 gateway events carry agent/identity/request/trace links; admin/system events do not.
    expect(first.subjects.eventsWithLinks).toBe(18);
    expect(first.subjects.eventsWithoutLinks).toBe(total - 18);
    expect(first.subjects.eventsWithLinks + first.subjects.eventsWithoutLinks).toBe(total);
    expect(first.subjects.agents).toBe(18);
    expect(first.subjects.identities).toBe(18);
    expect(first.subjects.requests).toBe(17);
    expect(first.subjects.traces).toBe(17);
    // incident.opened + three gateway 8-stage events carry the incident link (enforcement, audit, incident).
    expect(first.subjects.incidents).toBe(4);
    // detection, enforcement, audit, incident stage events plus incident.opened reference the threat.
    expect(first.subjects.threats).toBe(5);
    expect(first.subjects.approvals).toBe(0);
    expect(first.subjects.tools).toBe(0);
    expect(first.subjects.policies).toBeGreaterThanOrEqual(2);
    expect(first.subjects.decisions).toBeGreaterThanOrEqual(4);

    // Distinct linked subject IDs.
    expect(first.distinctSubjects.agents).toBe(1);
    expect(first.distinctSubjects.identities).toBe(1);
    expect(first.distinctSubjects.requests).toBe(2);
    expect(first.distinctSubjects.traces).toBe(2);
    expect(first.distinctSubjects.incidents).toBe(1);
    expect(first.distinctSubjects.threats).toBe(1);
    expect(first.distinctSubjects.policies).toBe(1);
    expect(first.distinctSubjects.tools).toBe(0);
    expect(first.distinctSubjects.approvals).toBe(0);
    expect(first.distinctSubjects.requests).toBeLessThanOrEqual(first.subjects.requests);

    // No anomalies on a healthy chain.
    expect(first.anomalies).toEqual({ duplicateEventIds: [], duplicateEventHashes: [], sequenceGaps: [] });

    // Verification is read-only for evidence: no audit event appended, no hashes rewritten.
    expect(h.count('audit_events')).toBe(total);
    expect(h.one<any>('SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1').event_hash).toBe(last.event_hash);
    expect(integrityStatus()).toBe('verified');

    // A second verify is stable and idempotent.
    const second = await verify();
    expect(second.checkedEvents).toBe(total);
    expect(second.headHash).toBe(last.event_hash);
    expect(second.sourceCounts).toEqual(first.sourceCounts);
    expect(second.subjects).toEqual(first.subjects);
    expect(second.verified).toBe(true);
    expect(h.count('audit_events')).toBe(total);

    // The old audit list read model still reports the verified chain.
    const list = await h.adminApi('/api/audit?limit=5000');
    expect(list.status).toBe(200);
    expect(list.body.chainVerified).toBe(true);
    expect(list.body.events.length).toBe(total);
    expect(incident.incidentId).toBeTruthy();
  });
});

describe('sequence gaps and duplicate events (isolated temp DB copies)', () => {
  it('reports sequence_gap when a middle audit row is deleted out of band, and when the first row is missing', async () => {
    const key = await heroKey(h);
    await h.chat(key, chatBody(MODELS.gpt52, 'sequence gap fixture request'));
    const before = h.all<any>('SELECT id, event_id, event_hash FROM audit_events ORDER BY id ASC');
    const total = before.length;
    expect(total).toBeGreaterThanOrEqual(10);
    const deleted = before.find((row) => row.id === 3)!;
    const following = before.find((row) => row.id === 4)!;
    const lastHash = before[before.length - 1].event_hash;

    // Test-only: drop the append-only delete trigger so we can simulate out-of-band deletion.
    h.db.exec('DROP TRIGGER IF EXISTS audit_events_no_delete');
    h.db.run('DELETE FROM audit_events WHERE id = ?', deleted.id);
    expect(h.count('audit_events')).toBe(total - 1);

    let result = await verify();
    expect(result.verified).toBe(false);
    expect(result.firstBrokenReason).toBe('sequence_gap');
    expect(result.brokenAtEventId).toBe(following.event_id);
    expect(result.brokenAtIndex).toBe(2); // rows for ids 1, 2 then the row for id 4
    expect(result.checkedEvents).toBe(total - 1);
    expect(result.headHash).toBe(lastHash);
    expect(result.anomalies.sequenceGaps).toEqual([{ index: 2, expectedId: 3, actualId: 4, eventId: following.event_id }]);
    expect(result.anomalies.duplicateEventIds).toEqual([]);
    expect(result.anomalies.duplicateEventHashes).toEqual([]);
    expect(result.sourceCounts.gateway + result.sourceCounts.admin + result.sourceCounts.system).toBe(total - 1);
    expect(integrityStatus()).toBe('pending_review');
    expect(JSON.parse(h.one<{ value_json: string }>("SELECT value_json FROM settings WHERE key = 'auditIntegrityStatus'")!.value_json)).toBe('pending_review');
    const bootstrap = await h.adminApi('/api/bootstrap');
    expect(bootstrap.body.settings.auditIntegrityStatus).toBe('pending_review');

    // Delete the first row as well: the chain now starts at id 2 and must report a gap at index 0.
    h.db.run('DELETE FROM audit_events WHERE id = 1');
    const rows = h.all<any>('SELECT id, event_id FROM audit_events ORDER BY id ASC');
    result = await verify();
    expect(result.verified).toBe(false);
    expect(result.firstBrokenReason).toBe('sequence_gap');
    expect(result.brokenAtEventId).toBe(rows[0].event_id);
    expect(result.brokenAtIndex).toBe(0);
    expect(result.checkedEvents).toBe(rows.length);
    expect(result.anomalies.sequenceGaps[0]).toMatchObject({ index: 0, expectedId: 1, actualId: 2, eventId: rows[0].event_id });
  });

  it('reports duplicate_event_id when two rows share an event_id (table rebuilt without the UNIQUE constraint in the test copy)', async () => {
    const key = await heroKey(h);
    await h.chat(key, chatBody(MODELS.gpt52, 'duplicate event id fixture request'));
    const total = h.count('audit_events');
    const firstRow = h.one<any>('SELECT id, event_id, event_hash FROM audit_events WHERE id = 1');
    const secondRow = h.one<any>('SELECT id, event_id, event_hash FROM audit_events WHERE id = 2');

    // Test-only table rebuild: the production schema keeps UNIQUE(event_id); the
    // copy drops it so a duplicate id can exist for verification to detect.
    const originalSql = h.one<{ sql: string }>("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'")!.sql;
    h.db.exec('DROP TRIGGER IF EXISTS audit_events_no_update');
    h.db.exec('DROP TRIGGER IF EXISTS audit_events_no_delete');
    h.db.exec('ALTER TABLE audit_events RENAME TO audit_events_old');
    const relaxedSql = originalSql.replace('event_id TEXT NOT NULL UNIQUE', 'event_id TEXT NOT NULL');
    expect(relaxedSql).not.toBe(originalSql);
    h.db.exec(relaxedSql);
    h.db.exec('INSERT INTO audit_events SELECT * FROM audit_events_old');
    h.db.exec('DROP TABLE audit_events_old');
    h.db.run('UPDATE audit_events SET event_id = ? WHERE id = ?', firstRow.event_id, secondRow.id);

    const result = await verify();
    expect(result.verified).toBe(false);
    expect(result.firstBrokenReason).toBe('duplicate_event_id');
    expect(result.brokenAtEventId).toBe(firstRow.event_id);
    expect(result.brokenAtIndex).toBe(1);
    expect(result.checkedEvents).toBe(total);
    expect(result.anomalies.duplicateEventIds).toEqual([firstRow.event_id]);
    expect(result.anomalies.sequenceGaps).toEqual([]);
    // The duplicated row's changing event_id also invalidates its own hash, but the
    // duplicate id is reported first (and is the more actionable finding).
    expect(result.headHash).toMatch(/^[a-f0-9]{64}$/);
    expect(integrityStatus()).toBe('pending_review');
  });

  it('reports duplicate_event_hash when a row reuses another row event_hash, with duplicate precedence over hash mismatch', async () => {
    const key = await heroKey(h);
    await h.chat(key, chatBody(MODELS.gpt52, 'duplicate event hash fixture request'));
    const total = h.count('audit_events');
    const row2 = h.one<any>('SELECT id, event_hash FROM audit_events WHERE id = 2');
    const row3 = h.one<any>('SELECT id, event_id FROM audit_events WHERE id = 3');
    expect(row3.event_id).toBeTruthy();

    h.db.exec('DROP TRIGGER IF EXISTS audit_events_no_update');
    h.db.run('UPDATE audit_events SET event_hash = ? WHERE id = ?', row2.event_hash, row3.id);

    const result = await verify();
    expect(result.verified).toBe(false);
    expect(result.firstBrokenReason).toBe('duplicate_event_hash');
    expect(result.brokenAtEventId).toBe(row3.event_id);
    expect(result.brokenAtIndex).toBe(2);
    expect(result.checkedEvents).toBe(total);
    expect(result.anomalies.duplicateEventHashes).toEqual([row2.event_hash]);
    expect(result.anomalies.duplicateEventIds).toEqual([]);
    expect(result.anomalies.sequenceGaps).toEqual([]);
    expect(integrityStatus()).toBe('pending_review');
  });

  it('keeps the V1.0 tamper semantics: an out-of-band summary rewrite still reports event_hash_mismatch at the rewritten row', async () => {
    const key = await heroKey(h);
    await h.chat(key, chatBody(MODELS.gpt52, 'summary tamper fixture request'));
    const ordered = h.all<any>('SELECT id, event_id FROM audit_events ORDER BY id ASC');
    const target = ordered.find((row) => row.id === 4)!;
    const expectedIndex = ordered.findIndex((row) => row.event_id === target.event_id);
    await h.adminApi('/api/audit/verify', { method: 'POST' });

    h.db.exec('DROP TRIGGER IF EXISTS audit_events_no_update');
    h.db.run("UPDATE audit_events SET summary = 'TAMPERED summary only' WHERE id = ?", target.id);

    const result = await verify();
    expect(result.verified).toBe(false);
    expect(result.brokenAtEventId).toBe(target.event_id);
    expect(result.brokenAtIndex).toBe(expectedIndex);
    expect(result.firstBrokenReason).toBe('event_hash_mismatch');
    expect(result.anomalies).toEqual({ duplicateEventIds: [], duplicateEventHashes: [], sequenceGaps: [] });
    expect(result.sourceCounts.gateway + result.sourceCounts.admin + result.sourceCounts.system).toBe(ordered.length);
    expect(integrityStatus()).toBe('pending_review');
    // Read model still exposes the tampered row and reports chainVerified false.
    const list = await h.adminApi('/api/audit?limit=5000');
    expect(list.body.chainVerified).toBe(false);
    expect(list.body.events.find((event: any) => event.id === target.event_id).summary).toBe('TAMPERED summary only');
  });
});
