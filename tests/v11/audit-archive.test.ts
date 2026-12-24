// @vitest-environment node
/**
 * V1.1 audit archive / anchoring / export coverage.
 *
 * Every test runs against its own isolated in-memory SQLite DB, ephemeral
 * loopback server and OS-temp archive directory. The shared dev server on
 * 127.0.0.1:8787, the live data/ directory and artifacts/audit-archive are
 * never touched.
 */
import http from 'node:http';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createHmac } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  ADMIN_DISPLAY_NAME,
  chatBody,
  createHarness,
  getFreePort,
  MODELS,
  type Harness,
} from '../helpers/v1-harness';
import { canonicalJson, sha256Hex } from '../../server/security/validation';
import { GENESIS_HASH } from '../../server/services/audit-service';
import { cleanupArchiveDir, heroKey, loginAsRole, makeArchiveDir, openInjectionIncident } from './audit-helpers';

let h: Harness;
let archiveRoot: string | null = null;

/** Independent V1.0 hash recomputation (must never include id/event_hash). */
function recomputeEventHash(row: Record<string, unknown>, expectedPrev: string): string {
  const rest: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row)) {
    if (key === 'id' || key === 'event_hash' || key === 'prev_hash') continue;
    rest[key] = value;
  }
  return sha256Hex(`${expectedPrev}|${canonicalJson(rest)}`);
}

function recomputeManifestDigest(manifest: Record<string, unknown>): string {
  const { manifestSha256: _m, hmacSignature: _h, ...core } = manifest;
  return sha256Hex(canonicalJson(core));
}

function recomputeManifestHmac(manifest: Record<string, unknown>, credentialKey: string): string {
  const { hmacSignature: _h, ...signed } = manifest;
  return createHmac('sha256', credentialKey).update(canonicalJson(signed), 'utf8').digest('hex');
}

function listArchiveDirs(root: string): string[] {
  try {
    return existsSync(root) ? readdirSync(root).filter((name) => name.startsWith('batch-')) : [];
  } catch {
    return [];
  }
}

async function postArchive(label?: string): Promise<{ archive: any; manifest: any; status: number }> {
  const response = await h.adminApi('/api/audit/archive', { method: 'POST', body: label === undefined ? {} : { label } });
  return { status: response.status, archive: response.body?.archive, manifest: response.body?.manifest };
}

interface AnchorServer {
  url: string;
  requests: any[];
  close(): Promise<void>;
}

async function startAnchorServer(mode: 'ok' | 'stall' | 'error'): Promise<AnchorServer> {
  const requests: any[] = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
    });
    req.on('end', () => {
      try {
        requests.push(JSON.parse(body || '{}'));
      } catch {
        requests.push({ raw: body });
      }
      if (mode === 'ok') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ receiptId: 'anchor-receipt-1', anchoredAt: new Date().toISOString(), stored: true }));
      } else if (mode === 'error') {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'anchor unavailable' }));
      }
      // mode === 'stall': intentionally never respond; the service timeout aborts the fetch.
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  return {
    url: `http://127.0.0.1:${port}/anchor`,
    requests,
    close: async () => {
      try {
        server.closeAllConnections?.();
      } catch {
        // best effort
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

beforeEach(async () => {
  archiveRoot = makeArchiveDir();
  // Keep anchor timeout short so the timeout test is fast; the service reads
  // this env at route-registration (createHarness) time.
  process.env.ASG_AUDIT_ANCHOR_TIMEOUT_MS = '250';
  delete process.env.ASG_AUDIT_ANCHOR_URL;
  h = await createHarness({ tempLabel: 'audit-archive' });
  await h.login();
});

afterEach(async () => {
  try {
    if (h) await h.close();
  } finally {
    cleanupArchiveDir(archiveRoot);
    archiveRoot = null;
    delete process.env.ASG_AUDIT_ANCHOR_URL;
    delete process.env.ASG_AUDIT_ANCHOR_TIMEOUT_MS;
  }
});

describe('audit archive creation, manifest and verification', () => {
  it('creates a local-only batch from genesis, writes events.jsonl + manifest.json, links the chain and verifies locally without claiming host-admin tamper resistance', async () => {
    const key = await heroKey(h);
    expect((await h.chat(key, chatBody(MODELS.gpt52, 'benign archive fixture request'))).status).toBe(200);
    const incident = await openInjectionIncident(h, key, 'ARCHIVE_BATCH_ONE');
    expect(incident.incidentId).toMatch(/^inc-/);
    const before = h.count('audit_events');
    expect(before).toBeGreaterThanOrEqual(10);

    const created = await postArchive('RC evidence batch one');
    expect(created.status).toBe(201);
    const { archive, manifest } = created;
    expect(archive).toMatchObject({
      batchNo: 1,
      fromId: 1,
      toId: before,
      eventCount: before,
      label: 'RC evidence batch one',
      firstPrevHash: GENESIS_HASH,
      prevBatchHash: GENESIS_HASH,
      anchorStatus: 'local_only',
      anchor: null,
      createdBy: ADMIN_DISPLAY_NAME,
      verifiedAt: null,
      lastVerification: null,
    });
    expect(archive.batchId).toMatch(/^arc-b0001-/);
    expect(archive.batchId).toBe(archive.id);
    expect(archive.directory).toMatch(/^batch-1-/);
    expect(archive.sha256Events).toMatch(/^[0-9a-f]{64}$/);
    expect(archive.manifestSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(archive.hmacSignature).toMatch(/^[0-9a-f]{64}$/);
    expect(archive.firstEventHash).toBe(h.one<any>('SELECT event_hash FROM audit_events WHERE id = 1').event_hash);
    expect(archive.lastEventHash).toBe(h.one<any>('SELECT event_hash FROM audit_events WHERE id = ?', before).event_hash);

    // Manifest fields requested by the contract + honest local-only trust note.
    for (const field of ['batchNo', 'batchId', 'fromId', 'toId', 'eventCount', 'firstPrevHash', 'firstEventHash', 'lastEventHash', 'prevBatchHash', 'sha256Events', 'manifestSha256', 'hmacSignature', 'anchorStatus', 'createdAt', 'createdBy']) {
      expect(manifest[field], `manifest.${field}`).toBeDefined();
    }
    expect(manifest.batchId).toBe(archive.batchId);
    expect(manifest.batchNo).toBe(1);
    expect(manifest.anchorStatus).toBe('local_only');
    expect(manifest.anchor).toBeUndefined();
    expect(manifest.trustNote).toContain('NOT host-admin tamper resistance');
    expect(manifest.trustNote).toContain('external anchor');
    expect(manifest.hmacKey).toBe('ASG_CREDENTIAL_KEY');

    // Files exist under OUR temp archive root, in the generated batch dir only.
    const dir = path.join(archiveRoot as string, archive.directory);
    const eventsPath = path.join(dir, 'events.jsonl');
    const manifestPath = path.join(dir, 'manifest.json');
    expect(existsSync(eventsPath)).toBe(true);
    expect(existsSync(manifestPath)).toBe(true);
    expect(listArchiveDirs(archiveRoot as string)).toEqual([archive.directory]);

    const eventsRaw = readFileSync(eventsPath, 'utf8');
    const lines = eventsRaw.split('\n').filter((line) => line.length > 0);
    expect(lines).toHaveLength(before);
    expect(sha256Hex(eventsRaw)).toBe(archive.sha256Events);
    const archivedEvents = lines.map((line) => JSON.parse(line) as Record<string, any>);
    expect(archivedEvents[0].id).toBe(1);
    expect(archivedEvents[archivedEvents.length - 1].id).toBe(before);
    expect(archivedEvents.every((event, index) => event.id === index + 1)).toBe(true);
    // The archived rows still hash exactly like the V1.0 chain (id/event_hash excluded from payload).
    let expectedPrev = GENESIS_HASH;
    for (const event of archivedEvents) {
      expect(event.prev_hash).toBe(expectedPrev);
      expect(recomputeEventHash(event, expectedPrev)).toBe(event.event_hash);
      expectedPrev = event.event_hash;
    }

    // Manifest digest + HMAC recompute independently with the configured credential key.
    const onDiskManifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as Record<string, unknown>;
    expect(onDiskManifest).toEqual(manifest);
    expect(recomputeManifestDigest(onDiskManifest)).toBe(manifest.manifestSha256);
    expect(recomputeManifestHmac(onDiskManifest, h.config.credentialKey)).toBe(manifest.hmacSignature);

    // audit.archived was appended AFTER the batch and is not inside it.
    expect(h.count('audit_events')).toBe(before + 1);
    const archivedEvent = h.one<any>("SELECT * FROM audit_events WHERE event_type = 'audit.archived' ORDER BY id DESC LIMIT 1");
    expect(archivedEvent.id).toBe(before + 1);
    expect(archivedEvent.actor).toBe(ADMIN_DISPLAY_NAME);
    expect(archivedEvent.incident_id).toBeNull();
    expect(JSON.parse(archivedEvent.metadata_json)).toMatchObject({ batchId: archive.batchId, batchNo: 1, fromId: 1, toId: before, eventCount: before, anchorStatus: 'local_only' });
    expect(archivedEvent.summary).toContain(archive.batchId);

    // List / detail read models.
    const list = await h.adminApi('/api/audit/archives');
    expect(list.status).toBe(200);
    expect(list.body.archives).toHaveLength(1);
    expect(list.body.archives[0]).toMatchObject({ batchId: archive.batchId, batchNo: 1, anchorStatus: 'local_only' });
    expect(list.body.archives[0].manifest).toBeUndefined();
    expect(typeof list.body.archiveRoot).toBe('string');
    const missing = await h.adminApi('/api/audit/archives/arc-does-not-exist');
    expect(missing.status).toBe(404);
    expect(missing.body.error.code).toBe('ARCHIVE_NOT_FOUND');
    const detail = await h.adminApi(`/api/audit/archives/${archive.batchId}`);
    expect(detail.status).toBe(200);
    expect(detail.body.archive.manifest).toMatchObject({ batchId: archive.batchId, eventCount: before });
    expect(detail.body.manifest.batchId).toBe(archive.batchId);

    // POST verify recomputes file/manifest/HMAC/continuity/current-chain relation.
    const verify = await h.adminApi(`/api/audit/archives/${archive.batchId}/verify`, { method: 'POST' });
    expect(verify.status).toBe(200);
    const verification = verify.body.verification;
    expect(verification.verified).toBe(true);
    expect(verification.failures).toEqual([]);
    expect(verification.anchorStatus).toBe('local_only');
    expect(verification.hmacVerified).toBe(true);
    expect(verification.trust).toMatchObject({ independent: false, localOnly: true });
    expect(verification.trust.note).toContain('NOT host-admin tamper resistance');
    expect(verification.currentChain).toMatchObject({ archivedLastId: before, relation: 'extends_archive', eventsAfterArchive: 1 });
    expect(verification.currentChain.headId).toBe(before + 1);
    expect(verification.currentChain.headHash).toBe(archivedEvent.event_hash);
    const checkNames = verification.checks.map((check: any) => check.name);
    for (const name of ['directory_contained', 'manifest_present', 'manifest_digest', 'hmac_signature', 'manifest_identity', 'anchor_status', 'events_file_digest', 'events_parse', 'event_count', 'events_range', 'event_hash_chain', 'prev_batch_continuity', 'current_chain_range', 'current_chain_link']) {
      expect(checkNames, name).toContain(name);
    }
    expect(verification.checks.every((check: any) => check.passed)).toBe(true);
    expect(verify.body.archive.verifiedAt).toBeTruthy();
    expect(verify.body.archive.lastVerification.verified).toBe(true);
    expect(verify.body.archive.verification.verified).toBe(true);

    // Verification itself is audited, after the checks, and the chain still verifies.
    const verifiedEvent = h.one<any>("SELECT * FROM audit_events WHERE event_type = 'audit.archive_verified' ORDER BY id DESC LIMIT 1");
    expect(verifiedEvent.outcome).toBe('success');
    expect(verifiedEvent.actor).toBe(ADMIN_DISPLAY_NAME);
    expect(JSON.parse(verifiedEvent.metadata_json)).toMatchObject({ archiveId: archive.batchId, batchId: archive.batchId, batchNo: 1, verified: true, failures: [], anchorStatus: 'local_only' });
    expect(h.count('audit_events')).toBe(before + 2);
    const oldVerify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(oldVerify.status).toBe(200);
    expect(oldVerify.body.verified).toBe(true);
    expect(oldVerify.body.checkedEvents).toBe(before + 2);
    expect(oldVerify.body.sourceCounts.gateway + oldVerify.body.sourceCounts.admin + oldVerify.body.sourceCounts.system).toBe(before + 2);
  });

  it('chains successive batches: prevBatchHash links the previous manifest hash and firstPrevHash continues the previous last event hash', async () => {
    const key = await heroKey(h);
    expect((await h.chat(key, chatBody(MODELS.gpt52, 'batch chain seed request'))).status).toBe(200);
    const batch1 = await postArchive('first');
    expect(batch1.status).toBe(201);
    expect(batch1.archive.anchorStatus).toBe('local_only');

    // More traffic + an auto-opened incident between batches.
    await openInjectionIncident(h, key, 'ARCHIVE_BATCH_TWO');
    expect((await h.chat(key, chatBody(MODELS.gpt52, 'batch two trailing benign request'))).status).toBe(200);
    const before2 = h.count('audit_events');
    const batch2 = await postArchive('second');
    expect(batch2.status).toBe(201);
    expect(batch2.archive).toMatchObject({
      batchNo: 2,
      fromId: batch1.archive.toId + 1,
      toId: before2,
      eventCount: before2 - batch1.archive.toId,
      prevBatchHash: batch1.archive.manifestSha256,
      firstPrevHash: batch1.archive.lastEventHash,
    });
    expect(batch2.archive.batchId).not.toBe(batch1.archive.batchId);
    expect(batch2.archive.firstEventHash).not.toBe(batch1.archive.lastEventHash);
    // Batch 2 starts at the audit.archived event of batch 1 (appended after batch 1's boundary).
    const firstOfBatch2 = h.one<any>('SELECT * FROM audit_events WHERE id = ?', batch2.archive.fromId);
    expect(firstOfBatch2.event_type).toBe('audit.archived');
    expect(firstOfBatch2.event_hash).toBe(batch2.archive.firstEventHash);

    const verify1 = await h.adminApi(`/api/audit/archives/${batch1.archive.batchId}/verify`, { method: 'POST' });
    expect(verify1.body.verification.verified).toBe(true);
    expect(verify1.body.verification.failures).toEqual([]);
    const verify2 = await h.adminApi(`/api/audit/archives/${batch2.archive.batchId}/verify`, { method: 'POST' });
    expect(verify2.body.verification.verified).toBe(true);
    expect(verify2.body.verification.checks.find((check: any) => check.name === 'prev_batch_continuity').passed).toBe(true);
    expect(verify2.body.verification.checks.find((check: any) => check.name === 'current_chain_link').passed).toBe(true);

    const list = await h.adminApi('/api/audit/archives');
    expect(list.body.archives.map((item: any) => item.batchNo)).toEqual([2, 1]);
    expect(list.body.archives[0].batchId).toBe(batch2.archive.batchId);

    // A third batch after a verified/exported event still chains correctly.
    const batch3 = await postArchive('third');
    expect(batch3.status).toBe(201);
    expect(batch3.archive.batchNo).toBe(3);
    expect(batch3.archive.prevBatchHash).toBe(batch2.archive.manifestSha256);
    expect(batch3.archive.firstPrevHash).toBe(batch2.archive.lastEventHash);
    const verify3 = await h.adminApi(`/api/audit/archives/${batch3.archive.batchId}/verify`, { method: 'POST' });
    expect(verify3.body.verification.verified).toBe(true);
    // The earlier batches still verify after later batches exist.
    const reverify1 = await h.adminApi(`/api/audit/archives/${batch1.archive.batchId}/verify`, { method: 'POST' });
    expect(reverify1.body.verification.verified).toBe(true);
  });

  it('re-exports an archived range as byte-identical JSONL and equivalent JSON, with export metadata and an audit.exported event', async () => {
    const key = await heroKey(h);
    await h.chat(key, chatBody(MODELS.gpt52, 'export fixture request'));
    const batch = await postArchive('exportable');
    expect(batch.status).toBe(201);
    const range = { from: batch.archive.fromId, to: batch.archive.toId };
    const eventsPath = path.join(archiveRoot as string, batch.archive.directory, 'events.jsonl');
    const archivedJsonl = readFileSync(eventsPath, 'utf8');

    // JSONL export: identical bytes to the archived events.jsonl, metadata in headers.
    const jsonl = await h.adminApi(`/api/audit/export?from=${range.from}&to=${range.to}&format=jsonl`);
    expect(jsonl.status).toBe(200);
    expect(jsonl.headers.get('content-type')).toContain('application/x-ndjson');
    expect(jsonl.headers.get('content-disposition')).toContain('attachment; filename="audit-export-');
    expect(jsonl.text).toBe(archivedJsonl);
    expect(jsonl.headers.get('x-asg-export-sha256')).toBe(batch.archive.sha256Events);
    expect(jsonl.headers.get('x-asg-export-events')).toBe(String(batch.archive.eventCount));
    expect(jsonl.headers.get('x-asg-export-from')).toBe(String(range.from));
    expect(jsonl.headers.get('x-asg-export-to')).toBe(String(range.to));
    expect(jsonl.headers.get('x-asg-export-format')).toBe('jsonl');
    expect(jsonl.headers.get('x-asg-export-head-id')).toBe(String(batch.archive.toId + 1));

    // JSON export: same raw rows + metadata, sha256 over the JSONL representation.
    const json = await h.adminApi(`/api/audit/export?from=${range.from}&to=${range.to}&format=json`);
    expect(json.status).toBe(200);
    expect(json.body.export).toMatchObject({
      fromId: range.from,
      toId: range.to,
      eventCount: batch.archive.eventCount,
      sha256Events: batch.archive.sha256Events,
      firstEventHash: batch.archive.firstEventHash,
      lastEventHash: batch.archive.lastEventHash,
      exportedBy: ADMIN_DISPLAY_NAME,
      format: 'json',
    });
    expect(json.body.export.exportedAt).toBeTruthy();
    expect(json.body.events).toHaveLength(batch.archive.eventCount);
    const dbRows = h.all<any>('SELECT * FROM audit_events WHERE id >= ? AND id <= ? ORDER BY id ASC', range.from, range.to);
    expect(json.body.events).toEqual(dbRows);
    expect(json.body.events[0]).toHaveProperty('event_hash');
    expect(json.body.events[0]).toHaveProperty('prev_hash');
    expect(json.body.events[0]).toHaveProperty('id', 1);

    // Each export appended an audit.exported event AFTER its snapshot; the exported ranges exclude it.
    const exportedEvents = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'audit.exported' ORDER BY id ASC");
    expect(exportedEvents).toHaveLength(2);
    expect(exportedEvents[0].id).toBe(batch.archive.toId + 2); // +1 is audit.archived, +2 is the first export
    expect(JSON.parse(exportedEvents[0].metadata_json)).toMatchObject({ format: 'jsonl', fromId: range.from, toId: range.to, eventCount: batch.archive.eventCount, sha256Events: batch.archive.sha256Events });
    expect(exportedEvents[1].id).toBe(exportedEvents[0].id + 1);
    expect(JSON.parse(exportedEvents[1].metadata_json)).toMatchObject({ format: 'json', sha256Events: batch.archive.sha256Events });
    expect(json.body.events.some((event: any) => event.event_type === 'audit.exported')).toBe(false);

    // Default export covers the whole chain up to the current head; head metadata is a snapshot.
    const headBefore = h.one<any>('SELECT id, event_hash FROM audit_events ORDER BY id DESC LIMIT 1');
    const full = await h.adminApi('/api/audit/export');
    expect(full.status).toBe(200);
    expect(full.body.export.fromId).toBe(1);
    expect(full.body.export.toId).toBe(headBefore.id);
    expect(full.body.export.eventCount).toBe(headBefore.id);
    expect(full.body.export.headId).toBe(headBefore.id);
    expect(full.body.export.headHash).toBe(headBefore.event_hash);
    expect(full.body.events[full.body.events.length - 1].id).toBe(headBefore.id);
    expect(full.body.events.some((event: any) => event.event_type === 'audit.exported' && event.id > headBefore.id)).toBe(false);
    expect(h.count('audit_events')).toBe(headBefore.id + 1);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);

    // Validation errors for malformed ranges/formats.
    for (const query of ['from=abc', 'from=0', 'from=99999', 'from=5&to=1', 'format=xml']) {
      const bad = await h.adminApi(`/api/audit/export?${query}`);
      expect(bad.status, query).toBe(400);
    }
    expect((await h.adminApi('/api/audit/export?from=abc')).body.error.code).toBe('INVALID_EXPORT_RANGE');
    expect((await h.adminApi('/api/audit/export?format=xml')).body.error.code).toBe('INVALID_EXPORT_FORMAT');
    // to beyond the head is clamped (never invents rows).
    const headBeforeClamp = h.one<any>('SELECT id FROM audit_events ORDER BY id DESC LIMIT 1').id;
    const clamped = await h.adminApi('/api/audit/export?from=1&to=999999&format=json');
    expect(clamped.status).toBe(200);
    expect(clamped.body.export.toId).toBe(headBeforeClamp);
    // Validation failures appended no extra audit.exported events.
    expect(h.count('audit_events', "event_type = 'audit.exported'")).toBe(4);
  });
});

describe('archive tamper detection and path safety', () => {
  it('detects tampered events.jsonl, tampered manifest fields and a bad HMAC, then verifies again once restored', async () => {
    const key = await heroKey(h);
    await h.chat(key, chatBody(MODELS.gpt52, 'tamper fixture request'));
    const batch = await postArchive('tamperable');
    expect(batch.status).toBe(201);
    const dir = path.join(archiveRoot as string, batch.archive.directory);
    const eventsPath = path.join(dir, 'events.jsonl');
    const manifestPath = path.join(dir, 'manifest.json');
    const eventsOriginal = readFileSync(eventsPath, 'utf8');
    const manifestOriginal = readFileSync(manifestPath, 'utf8');

    const archiveId = batch.archive.batchId;
    const verify = async () => (await h.adminApi(`/api/audit/archives/${archiveId}/verify`, { method: 'POST' })).body.verification as any;
    expect((await verify()).verified).toBe(true);

    // 1) Tamper one archived event's summary on disk.
    const tamperedEvents = eventsOriginal
      .split('\n')
      .filter((line) => line.length > 0)
      .map((line, index) => {
        const event = JSON.parse(line);
        if (index === 2) event.summary = 'TAMPERED archive evidence';
        return JSON.stringify(event);
      })
      .join('\n') + '\n';
    writeFileSync(eventsPath, tamperedEvents, 'utf8');
    let result = await verify();
    expect(result.verified).toBe(false);
    expect(result.failures).toEqual(expect.arrayContaining(['events_file_digest', 'event_hash_chain']));
    expect(result.failures).not.toContain('hmac_signature');
    expect(result.failures).not.toContain('manifest_digest');
    expect(result.hmacVerified).toBe(true);
    const flagged = h.one<any>("SELECT * FROM audit_events WHERE event_type = 'audit.archive_verified' ORDER BY id DESC LIMIT 1");
    expect(flagged.outcome).toBe('flagged');
    expect(JSON.parse(flagged.metadata_json).verified).toBe(false);
    expect(JSON.parse(flagged.metadata_json).failures).toEqual(expect.arrayContaining(['events_file_digest']));
    writeFileSync(eventsPath, eventsOriginal, 'utf8');
    expect((await verify()).verified).toBe(true);

    // 2) Tamper a signed manifest field (eventCount) on disk.
    const tamperedManifest = { ...JSON.parse(manifestOriginal), eventCount: JSON.parse(manifestOriginal).eventCount + 1 };
    writeFileSync(manifestPath, JSON.stringify(tamperedManifest, null, 2) + '\n', 'utf8');
    result = await verify();
    expect(result.verified).toBe(false);
    expect(result.failures).toEqual(expect.arrayContaining(['manifest_digest', 'hmac_signature', 'manifest_identity']));
    writeFileSync(manifestPath, manifestOriginal, 'utf8');
    expect((await verify()).verified).toBe(true);

    // 3) Tamper only the HMAC: self-digest still matches, the keyed signature does not.
    const badHmac = { ...JSON.parse(manifestOriginal), hmacSignature: 'a'.repeat(64) };
    writeFileSync(manifestPath, JSON.stringify(badHmac, null, 2) + '\n', 'utf8');
    result = await verify();
    expect(result.verified).toBe(false);
    expect(result.failures).toContain('hmac_signature');
    expect(result.failures).not.toContain('manifest_digest');
    expect(result.hmacVerified).toBe(false);
    writeFileSync(manifestPath, manifestOriginal, 'utf8');
    expect((await verify()).verified).toBe(true);

    // 4) Delete the events file: every event-dependent check fails, archive row remains.
    rmSync(eventsPath, { force: true });
    result = await verify();
    expect(result.verified).toBe(false);
    expect(result.failures).toEqual(expect.arrayContaining(['events_file_digest', 'events_parse', 'event_count', 'events_range', 'event_hash_chain', 'current_chain_range']));
    writeFileSync(eventsPath, eventsOriginal, 'utf8');
    expect((await verify()).verified).toBe(true);

    // 5) Out-of-band tamper of the LIVE audit row makes the archive/current-chain relation fail.
    h.db.exec('DROP TRIGGER IF EXISTS audit_events_no_update');
    h.db.run("UPDATE audit_events SET summary = 'LIVE TAMPER' WHERE id = 2");
    result = await verify();
    expect(result.verified).toBe(false);
    expect(result.failures).toContain('current_chain_range');
    writeFileSync(eventsPath, eventsOriginal, 'utf8');
  });

  it('keeps archive paths inside the archive root: a forged directory is rejected and never read', async () => {
    const key = await heroKey(h);
    await h.chat(key, chatBody(MODELS.gpt52, 'path safety fixture'));
    const batch = await postArchive();
    expect(batch.status).toBe(201);
    const now = new Date().toISOString();
    // Create a directory outside the archive root that contains a tempting manifest.
    const outside = path.join(archiveRoot as string, '..', `outside-${Date.now()}`);
    mkdirSync(outside, { recursive: true });
    writeFileSync(path.join(outside, 'manifest.json'), JSON.stringify({ note: 'must never be read' }), 'utf8');
    writeFileSync(path.join(outside, 'events.jsonl'), '{"fake":true}\n', 'utf8');
    try {
      h.db.run(
        `INSERT INTO audit_archives (id, batch_id, batch_no, label, from_id, to_id, event_count, first_prev_hash, first_event_hash, last_event_hash, prev_batch_hash, sha256_events, manifest_sha256, hmac_signature, anchor_status, directory, manifest_json, created_at, created_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        'arc-evil',
        'arc-evil',
        99,
        null,
        1,
        0,
        0,
        GENESIS_HASH,
        GENESIS_HASH,
        GENESIS_HASH,
        GENESIS_HASH,
        'f'.repeat(64),
        'f'.repeat(64),
        'f'.repeat(64),
        'local_only',
        `../${path.basename(outside)}`,
        '{"note":"db manifest"}',
        now,
        'forged',
      );
      const response = await h.adminApi('/api/audit/archives/arc-evil/verify', { method: 'POST' });
      expect(response.status).toBe(200);
      const verification = response.body.verification;
      expect(verification.verified).toBe(false);
      expect(verification.failures).toContain('directory_contained');
      expect(verification.failures).toContain('manifest_present');
      expect(verification.failures).toContain('events_file_digest');
      // The outside manifest was never read: all manifest-dependent checks report "manifest unavailable".
      expect(verification.checks.find((check: any) => check.name === 'manifest_digest').detail).toBe('manifest unavailable');
      expect(JSON.stringify(verification)).not.toContain('must never be read');
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }

    // Path-like ids are looked up in the database only (no filesystem lookup); never found.
    for (const id of ['..%2F..%2Fetc', '..%2Foutside', 'batch-1-..%2F..%2Fetc']) {
      const response = await h.adminApi(`/api/audit/archives/${id}`);
      expect(response.status, id).toBe(404);
    }
    // The real archive is still intact and verifies.
    const ok = await h.adminApi(`/api/audit/archives/${batch.archive.batchId}/verify`, { method: 'POST' });
    expect(ok.body.verification.verified).toBe(true);
  });
});

describe('optional external anchor', () => {
  it('anchors when ASG_AUDIT_ANCHOR_URL accepts the digest, records the receipt, and reports independent trust only through the anchor', async () => {
    const anchor = await startAnchorServer('ok');
    try {
      process.env.ASG_AUDIT_ANCHOR_URL = anchor.url;
      const key = await heroKey(h);
      await h.chat(key, chatBody(MODELS.gpt52, 'anchor fixture'));
      const created = await postArchive('anchored batch');
      expect(created.status).toBe(201);
      const { archive, manifest } = created;
      expect(archive.anchorStatus).toBe('anchored');
      expect(archive.anchor).toMatchObject({ url: anchor.url, digest: archive.anchor.digest, receipt: { receiptId: 'anchor-receipt-1', stored: true } });
      expect(archive.anchor.digest).toMatch(/^[0-9a-f]{64}$/);
      expect(archive.anchor.error).toBeUndefined();
      expect(manifest.anchorStatus).toBe('anchored');
      expect(manifest.anchor.url).toBe(anchor.url);
      expect(manifest.anchor.digest).toBe(archive.anchor.digest);
      expect(manifest.trustNote).toContain('external anchor receipt');

      // The anchor actually received the batch digest (not the events themselves).
      expect(anchor.requests).toHaveLength(1);
      const posted = anchor.requests[0];
      expect(posted).toMatchObject({
        anchorVersion: 'v1.1',
        batchId: archive.batchId,
        batchNo: 1,
        fromId: archive.fromId,
        toId: archive.toId,
        eventCount: archive.eventCount,
        lastEventHash: archive.lastEventHash,
        prevBatchHash: archive.prevBatchHash,
        sha256Events: archive.sha256Events,
        digestAlgorithm: 'sha256',
      });
      expect(posted.digest).toBe(archive.anchor.digest);
      expect(posted.events).toBeUndefined();
      expect(JSON.stringify(posted)).not.toContain('"summary"');
      // The anchored manifest still recomputes digest + HMAC independently.
      expect(recomputeManifestDigest(manifest)).toBe(manifest.manifestSha256);
      expect(recomputeManifestHmac(manifest, h.config.credentialKey)).toBe(manifest.hmacSignature);

      const verified = await h.adminApi(`/api/audit/archives/${archive.batchId}/verify`, { method: 'POST' });
      expect(verified.status).toBe(200);
      expect(verified.body.verification.verified).toBe(true);
      expect(verified.body.verification.anchorStatus).toBe('anchored');
      expect(verified.body.verification.checks.find((check: any) => check.name === 'anchor_status').passed).toBe(true);
      // Independent trust is never claimed to be established by this service itself.
      expect(verified.body.verification.trust.independent).toBe(false);
      expect(verified.body.verification.trust.localOnly).toBe(false);
      expect(anchor.requests).toHaveLength(1);
    } finally {
      delete process.env.ASG_AUDIT_ANCHOR_URL;
      await anchor.close();
    }
  });

  it('retains the archive with anchor_failed when the anchor is unreachable, returns HTTP error or times out', async () => {
    // 1) Unreachable endpoint (reserved free port, then closed).
    const closedPort = await getFreePort();
    process.env.ASG_AUDIT_ANCHOR_URL = `http://127.0.0.1:${closedPort}/anchor`;
    await heroKey(h);
    const unreachable = await postArchive('anchor down');
    expect(unreachable.status).toBe(201);
    expect(unreachable.archive.anchorStatus).toBe('anchor_failed');
    expect(unreachable.archive.anchor.error).toBeTruthy();
    expect(unreachable.manifest.anchorStatus).toBe('anchor_failed');
    expect(unreachable.archive.anchor.digest).toMatch(/^[0-9a-f]{64}$/);
    expect(existsSync(path.join(archiveRoot as string, unreachable.archive.directory, 'events.jsonl'))).toBe(true);
    expect(existsSync(path.join(archiveRoot as string, unreachable.archive.directory, 'manifest.json'))).toBe(true);
    const detail = await h.adminApi(`/api/audit/archives/${unreachable.archive.batchId}`);
    expect(detail.status).toBe(200);
    expect(detail.body.archive.anchorStatus).toBe('anchor_failed');

    // 2) Anchor HTTP 503.
    const errorAnchor = await startAnchorServer('error');
    try {
      process.env.ASG_AUDIT_ANCHOR_URL = errorAnchor.url;
      const errored = await postArchive('anchor 503');
      expect(errored.status).toBe(201);
      expect(errored.archive.anchorStatus).toBe('anchor_failed');
      expect(errored.archive.anchor.error).toBe('http_503');
      expect(errorAnchor.requests).toHaveLength(1);
    } finally {
      await errorAnchor.close();
    }

    // 3) Anchor that never responds -> short timeout, archive retained.
    const stalled = await startAnchorServer('stall');
    try {
      process.env.ASG_AUDIT_ANCHOR_URL = stalled.url;
      const started = Date.now();
      const timedOut = await postArchive('anchor stall');
      const elapsed = Date.now() - started;
      expect(timedOut.status).toBe(201);
      expect(timedOut.archive.anchorStatus).toBe('anchor_failed');
      expect(timedOut.archive.anchor.error).toBe('timeout');
      expect(elapsed).toBeLessThan(4_000);
      expect(stalled.requests).toHaveLength(1);
    } finally {
      await stalled.close();
    }

    // None of the anchor failures lost an archive or broke its local verification.
    const list = await h.adminApi('/api/audit/archives');
    expect(list.body.archives).toHaveLength(3);
    expect(list.body.archives.every((item: any) => item.anchorStatus === 'anchor_failed')).toBe(true);
    for (const item of list.body.archives) {
      const verified = await h.adminApi(`/api/audit/archives/${item.batchId}/verify`, { method: 'POST' });
      expect(verified.body.verification.verified, item.batchId).toBe(true);
      expect(verified.body.verification.anchorStatus).toBe('anchor_failed');
      expect(verified.body.verification.trust.localOnly).toBe(true);
    }
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });
});

describe('archive and export permissions + CSRF', () => {
  it('requires a session + CSRF for archive/verify and enforces audit permissions for read-only and specialist roles', async () => {
    const key = await heroKey(h);
    await h.chat(key, chatBody(MODELS.gpt52, 'permission fixture'));

    // Unauthenticated.
    expect((await h.api('/api/audit/archive', { method: 'POST', body: {} })).status).toBe(401);
    expect((await h.api('/api/audit/archives')).status).toBe(401);
    expect((await h.api('/api/audit/export')).status).toBe(401);

    // CSRF is required for archive creation even for the super admin.
    const noCsrf = await h.adminApi('/api/audit/archive', { method: 'POST', body: {}, csrf: null });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');
    expect(h.count('audit_archives')).toBe(0);

    // Read-only: can read archives, cannot archive/verify/export.
    await loginAsRole(h, 'read_only');
    expect((await h.adminApi('/api/audit/archives')).status).toBe(200);
    const roArchive = await h.adminApi('/api/audit/archive', { method: 'POST', body: {} });
    expect(roArchive.status).toBe(403);
    expect(roArchive.body.error.code).toBe('FORBIDDEN');
    expect(roArchive.body.error.details.permission).toBe('audit.archive');
    expect((await h.adminApi('/api/audit/export')).status).toBe(403);
    expect((await h.adminApi('/api/audit/archives/anything/verify', { method: 'POST' })).status).toBe(403);
    expect((await h.adminApi('/api/retention/preview')).status).toBe(403);
    expect((await h.adminApi('/api/retention/purge', { method: 'POST', body: { confirm: true, targets: ['threats'] } })).status).toBe(403);

    // Analyst: no audit.archive / audit.export.
    await loginAsRole(h, 'security_analyst');
    expect((await h.adminApi('/api/audit/archive', { method: 'POST', body: {} })).status).toBe(403);
    expect((await h.adminApi('/api/audit/export')).status).toBe(403);
    expect((await h.adminApi('/api/audit/archives')).status).toBe(200);

    // Auditor: may archive, verify and export; no retention purge or incident writes.
    await loginAsRole(h, 'auditor');
    const audited = await postArchive('auditor batch');
    expect(audited.status).toBe(201);
    expect(audited.archive.createdBy).toBe('Test auditor');
    const verify = await h.adminApi(`/api/audit/archives/${audited.archive.batchId}/verify`, { method: 'POST' });
    expect(verify.status).toBe(200);
    expect(verify.body.verification.verified).toBe(true);
    expect((await h.adminApi('/api/audit/export?format=json')).status).toBe(200);
    expect((await h.adminApi('/api/retention/purge', { method: 'POST', body: { confirm: true, targets: ['threats'] } })).status).toBe(403);
    expect((await h.adminApi('/api/incidents/inc-does-not-exist/false-positive', { method: 'PATCH', body: { falsePositive: true, reason: 'not allowed' } })).status).toBe(403);

    // Back to super admin: anchor-free archive with CSRF works and auditor's verify event is in the chain.
    await h.login();
    const finalArchive = await postArchive();
    expect(finalArchive.status).toBe(201);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'audit.archived'").length).toBe(2);
  });
});
