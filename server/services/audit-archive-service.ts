import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { AppConfig } from '../config';
import type { AppDatabase } from '../db/database';
import { badRequest, conflict, HttpError, notFound } from '../http/errors';
import { hmacHex, randomId, safeEqualHex } from '../security/crypto';
import { canonicalJson, sha256Hex } from '../security/validation';
import {
  analyzeAuditChain,
  computeAuditEventHash,
  GENESIS_HASH,
  type AuditEventRow,
  type AuditService,
} from './audit-service';
import { getSetting } from './settings-service';

export const DEFAULT_AUDIT_ARCHIVE_ROOT = 'artifacts/audit-archive';
export const AUDIT_ARCHIVE_VERSION = 'v1.1';
export const DEFAULT_ANCHOR_TIMEOUT_MS = 1_500;
export const MAX_AUDIT_EXPORT_EVENTS = 100_000;

export type AnchorStatus = 'local_only' | 'anchored' | 'anchor_failed';

export interface AuditArchiveRow {
  id: string;
  batch_id: string;
  batch_no: number;
  label: string | null;
  from_id: number;
  to_id: number;
  event_count: number;
  first_prev_hash: string;
  first_event_hash: string;
  last_event_hash: string;
  prev_batch_hash: string;
  sha256_events: string;
  manifest_sha256: string;
  hmac_signature: string;
  anchor_status: AnchorStatus;
  anchor_url: string | null;
  anchor_digest: string | null;
  anchor_attempted_at: string | null;
  anchor_receipt_json: string | null;
  anchor_error: string | null;
  directory: string;
  manifest_json: string;
  created_at: string;
  created_by: string;
  verified_at: string | null;
  verify_result_json: string | null;
}

export interface AuditArchiveManifest {
  archiveVersion: string;
  batchId: string;
  batchNo: number;
  label?: string;
  fromId: number;
  toId: number;
  eventCount: number;
  firstPrevHash: string;
  firstEventHash: string;
  lastEventHash: string;
  prevBatchHash: string;
  sha256Events: string;
  hashAlgorithm: 'sha256';
  hmacAlgorithm: 'hmac-sha256';
  hmacKey: 'ASG_CREDENTIAL_KEY';
  anchorStatus: AnchorStatus;
  anchor?: {
    url: string;
    digest: string;
    attemptedAt: string;
    receipt?: unknown;
    error?: string;
  };
  manifestSha256: string;
  hmacSignature: string;
  createdAt: string;
  createdBy: string;
  trustNote: string;
}

export interface ArchiveCheck {
  name: string;
  passed: boolean;
  detail?: string;
}

export interface ArchiveVerification {
  verified: boolean;
  archiveId: string;
  batchId: string;
  batchNo: number;
  checkedAt: string;
  checks: ArchiveCheck[];
  failures: string[];
  anchorStatus: AnchorStatus;
  trust: { independent: boolean; localOnly: boolean; note: string };
  currentChain: {
    headId: number;
    headHash: string;
    archivedLastId: number;
    eventsAfterArchive: number;
    relation: 'archive_at_head' | 'extends_archive' | 'disconnected';
  };
  manifestSha256: string;
  hmacVerified: boolean;
}

export interface AuditExportResult {
  format: 'json' | 'jsonl';
  body: string;
  events: AuditEventRow[];
  export: {
    exportedAt: string;
    exportedBy: string;
    fromId: number;
    toId: number;
    eventCount: number;
    headId: number;
    headHash: string;
    firstEventHash: string | null;
    lastEventHash: string | null;
    sha256Events: string;
    format: 'json' | 'jsonl';
    hashAlgorithm: 'sha256';
  };
  headers: Record<string, string>;
  auditEventId: string;
}

export const LOCAL_ARCHIVE_TRUST_NOTE =
  'Local integrity only: archive files, manifest HMAC and the signing key live on the same host. A host administrator with access to the database, archive directory and credential key could rewrite all of them; this is NOT host-admin tamper resistance. Configure an external anchor (ASG_AUDIT_ANCHOR_URL) for independent digest custody.';
export const ANCHORED_ARCHIVE_TRUST_NOTE =
  'Local integrity plus an external anchor receipt: the manifest hash/HMAC are stored on this host and a batch digest was submitted to the configured anchor. Independent tamper evidence depends on the anchor accepting, retaining and being trusted to hold that digest; never treat the anchor receipt alone as proof without checking the anchor.';

/** Serialize audit rows to the exact archive/export JSONL representation. */
export function auditEventsJsonl(events: AuditEventRow[]): string {
  return events.length === 0 ? '' : `${events.map((event) => JSON.stringify(event)).join('\n')}\n`;
}

function splitJsonl(raw: string): string[] {
  if (!raw) return [];
  const lines = raw.split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  return lines;
}

function errorMessage(error: unknown): string {
  const value = error as { name?: string; message?: string; code?: string };
  if (value?.name === 'AbortError' || value?.name === 'TimeoutError') return 'timeout';
  return String(value?.code ?? value?.message ?? 'anchor_request_failed').slice(0, 160);
}

function safeReceipt(value: unknown): unknown {
  try {
    const encoded = JSON.stringify(value);
    if (encoded === undefined || encoded.length <= 600) return value;
    return encoded.slice(0, 600);
  } catch {
    return undefined;
  }
}

function anchorDigestFor(fields: {
  batchId: string;
  batchNo: number;
  fromId: number;
  toId: number;
  eventCount: number;
  firstPrevHash: string;
  firstEventHash: string;
  lastEventHash: string;
  prevBatchHash: string;
  sha256Events: string;
  createdAt: string;
}): string {
  return sha256Hex(
    canonicalJson({
      batchId: fields.batchId,
      batchNo: fields.batchNo,
      fromId: fields.fromId,
      toId: fields.toId,
      eventCount: fields.eventCount,
      firstPrevHash: fields.firstPrevHash,
      firstEventHash: fields.firstEventHash,
      lastEventHash: fields.lastEventHash,
      prevBatchHash: fields.prevBatchHash,
      sha256Events: fields.sha256Events,
      createdAt: fields.createdAt,
    }),
  );
}

/** Serialize a row for API responses (never exposes the internal absolute archive root). */
function publicArchivePath(archiveRoot: string, directory: string): string {
  const relative = path.relative(process.cwd(), path.resolve(archiveRoot, directory));
  return (relative || directory).replace(/\\/g, '/');
}

/**
 * Audit archive batches, manifest integrity, optional external anchoring and
 * audit event export.
 *
 * Threat model: an archive is a local integrity artifact. The manifest HMAC is
 * keyed with the gateway credential key (ASG_CREDENTIAL_KEY) and both files are
 * on the same host. `local_only` (the default) is never presented as
 * host-admin tamper resistance. An optional anchor URL receives a batch digest;
 * a failed anchor keeps the local archive and records `anchor_failed`.
 */
export class AuditArchiveService {
  private readonly archiveDir: string;
  private readonly anchorTimeoutMs: number;

  constructor(
    private readonly db: AppDatabase,
    private readonly config: AppConfig,
    private readonly audit: AuditService,
    options: { archiveDir?: string; anchorTimeoutMs?: number } = {},
  ) {
    const configuredDir = options.archiveDir ?? process.env.ASG_AUDIT_ARCHIVE_DIR?.trim() ?? DEFAULT_AUDIT_ARCHIVE_ROOT;
    this.archiveDir = path.resolve(configuredDir || DEFAULT_AUDIT_ARCHIVE_ROOT);
    const envTimeout = Number(process.env.ASG_AUDIT_ANCHOR_TIMEOUT_MS);
    const timeout = options.anchorTimeoutMs ?? (Number.isFinite(envTimeout) && envTimeout > 0 ? envTimeout : DEFAULT_ANCHOR_TIMEOUT_MS);
    this.anchorTimeoutMs = Math.min(Math.max(timeout, 50), 10_000);
  }

  /** Read-only accessor used by routes/tests for the resolved (local) archive root. */
  get archiveRoot(): string {
    return this.archiveDir;
  }

  private resolveAnchorUrl(): string {
    const envUrl = process.env.ASG_AUDIT_ANCHOR_URL?.trim();
    if (envUrl) return envUrl;
    const setting = getSetting<string | null>(this.db, 'auditAnchorUrl', null);
    return typeof setting === 'string' ? setting.trim() : '';
  }

  private getRow(id: string): AuditArchiveRow | undefined {
    return this.db.get<AuditArchiveRow>('SELECT * FROM audit_archives WHERE id = ? OR batch_id = ?', id, id);
  }

  private requireRow(id: string): AuditArchiveRow {
    const row = this.getRow(id);
    if (!row) throw notFound('ARCHIVE_NOT_FOUND', `Audit archive ${id} was not found.`);
    return row;
  }

  private parseManifest(row: AuditArchiveRow): AuditArchiveManifest | null {
    try {
      const parsed = JSON.parse(row.manifest_json) as AuditArchiveManifest;
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch {
      return null;
    }
  }

  serializeArchive(row: AuditArchiveRow, options: { detail?: boolean } = {}): Record<string, unknown> {
    let verification: ArchiveVerification | null = null;
    if (row.verify_result_json) {
      try {
        verification = JSON.parse(row.verify_result_json) as ArchiveVerification;
      } catch {
        verification = null;
      }
    }
    let manifest: AuditArchiveManifest | null = null;
    if (options.detail) manifest = this.parseManifest(row);
    const anchor = row.anchor_url
      ? {
          url: row.anchor_url,
          digest: row.anchor_digest,
          attemptedAt: row.anchor_attempted_at,
          ...(row.anchor_receipt_json ? { receipt: this.parseReceipt(row.anchor_receipt_json) } : {}),
          ...(row.anchor_error ? { error: row.anchor_error } : {}),
        }
      : null;
    return {
      id: row.id,
      batchId: row.batch_id,
      batchNo: row.batch_no,
      label: row.label ?? null,
      fromId: row.from_id,
      toId: row.to_id,
      eventCount: row.event_count,
      firstPrevHash: row.first_prev_hash,
      firstEventHash: row.first_event_hash,
      lastEventHash: row.last_event_hash,
      prevBatchHash: row.prev_batch_hash,
      sha256Events: row.sha256_events,
      manifestSha256: row.manifest_sha256,
      hmacSignature: row.hmac_signature,
      anchorStatus: row.anchor_status,
      anchor,
      createdAt: row.created_at,
      createdBy: row.created_by,
      directory: row.directory,
      path: publicArchivePath(this.archiveDir, row.directory),
      verifiedAt: row.verified_at,
      lastVerification: verification
        ? { verified: verification.verified, checkedAt: verification.checkedAt, failures: verification.failures ?? [] }
        : null,
      ...(options.detail ? { manifest, verification } : {}),
    };
  }

  private parseReceipt(raw: string): unknown {
    try {
      return JSON.parse(raw) as unknown;
    } catch {
      return raw;
    }
  }

  listArchives(): Array<Record<string, unknown>> {
    const rows = this.db.all<AuditArchiveRow>('SELECT * FROM audit_archives ORDER BY batch_no DESC');
    return rows.map((row) => this.serializeArchive(row));
  }

  getArchive(id: string): { archive: Record<string, unknown>; manifest: AuditArchiveManifest | null } {
    const row = this.requireRow(id);
    const manifest = this.parseManifest(row);
    return { archive: this.serializeArchive(row, { detail: true }), manifest };
  }

  /**
   * Create one archive batch containing every audit event after the last
   * archived id, up to the current head. Archive creation is serialized
   * in-process so batch numbers and prevBatchHash links cannot race. The
   * `audit.archived` event is appended AFTER the batch boundary and is
   * therefore included in the next batch, not in this one.
   */
  async createArchive(input: { label?: string | null; actor: string }): Promise<{ archive: Record<string, unknown>; manifest: AuditArchiveManifest }> {
    return withArchiveLock(async () => {
      const last = this.db.get<AuditArchiveRow>('SELECT * FROM audit_archives ORDER BY batch_no DESC LIMIT 1');
      const lastToId = last?.to_id ?? 0;
      const batchNo = (last?.batch_no ?? 0) + 1;
      const prevBatchHash = last?.manifest_sha256 ?? GENESIS_HASH;
      const expectedFirstPrevHash = last ? last.last_event_hash : GENESIS_HASH;
      const expectedFirstId = lastToId + 1;

      const events = this.db.all<AuditEventRow>('SELECT * FROM audit_events WHERE id > ? ORDER BY id ASC', lastToId);
      if (events.length === 0) {
        throw conflict('NO_NEW_AUDIT_EVENTS', 'No new audit events exist since the last archived id; nothing to archive.');
      }

      // Refuse to seal a range that does not verify: an archive must be internally
      // consistent and continue the previous archive's chain head.
      const analysis = analyzeAuditChain(events, { expectedFirstPrevHash, expectedFirstId });
      if (!analysis.verified && analysis.firstBroken) {
        throw new HttpError(409, 'AUDIT_CHAIN_INTEGRITY_FAILED', `Audit chain does not verify (${analysis.firstBroken.reason}); archive was not created. Run audit verification and review the broken event.`, {
          details: {
            reason: analysis.firstBroken.reason,
            eventId: analysis.firstBroken.eventId,
            index: analysis.firstBroken.index,
            expectedFirstPrevHash,
            expectedFirstId,
          },
        });
      }

      const fromId = events[0].id;
      const toId = events[events.length - 1].id;
      const eventCount = events.length;
      const firstPrevHash = events[0].prev_hash;
      const firstEventHash = events[0].event_hash;
      const lastEventHash = events[events.length - 1].event_hash;
      const eventsRaw = auditEventsJsonl(events);
      const sha256Events = sha256Hex(eventsRaw);

      const createdAt = new Date().toISOString();
      const compactTs = createdAt.replace(/[-:.]/g, '');
      const batchId = `arc-b${String(batchNo).padStart(4, '0')}-${compactTs}`;
      let directory = `batch-${batchNo}-${compactTs}`;
      if (existsSync(path.join(this.archiveDir, directory))) {
        directory = `${directory}-${randomId('r').split('-')[1] ?? 'dup'}`;
      }

      // Optional external anchor: attempt BEFORE signing so anchorStatus/anchor
      // receipt are covered by manifestSha256/HMAC. Failure never loses the archive.
      const { status: anchorStatus, anchor } = await this.attemptAnchor({
        batchId,
        batchNo,
        fromId,
        toId,
        eventCount,
        firstPrevHash,
        firstEventHash,
        lastEventHash,
        prevBatchHash,
        sha256Events,
        createdAt,
      });

      const trustNote = anchorStatus === 'local_only' ? LOCAL_ARCHIVE_TRUST_NOTE : ANCHORED_ARCHIVE_TRUST_NOTE;
      const core: Record<string, unknown> = {
        archiveVersion: AUDIT_ARCHIVE_VERSION,
        batchId,
        batchNo,
        ...(input.label ? { label: input.label } : {}),
        fromId,
        toId,
        eventCount,
        firstPrevHash,
        firstEventHash,
        lastEventHash,
        prevBatchHash,
        sha256Events,
        hashAlgorithm: 'sha256',
        hmacAlgorithm: 'hmac-sha256',
        hmacKey: 'ASG_CREDENTIAL_KEY',
        anchorStatus,
        ...(anchor ? { anchor } : {}),
        createdAt,
        createdBy: input.actor,
        trustNote,
      };
      const manifestSha256 = sha256Hex(canonicalJson(core));
      const hmacSignature = hmacHex(this.config.credentialKey, canonicalJson({ ...core, manifestSha256 }));
      const manifest = { ...core, manifestSha256, hmacSignature } as AuditArchiveManifest;
      const manifestRaw = `${JSON.stringify(manifest, null, 2)}\n`;

      const dir = path.join(this.archiveDir, directory);
      try {
        mkdirSync(this.archiveDir, { recursive: true });
        mkdirSync(dir, { recursive: false });
        writeFileSync(path.join(dir, 'events.jsonl.tmp'), eventsRaw, { encoding: 'utf8', mode: 0o600 });
        writeFileSync(path.join(dir, 'manifest.json.tmp'), manifestRaw, { encoding: 'utf8', mode: 0o600 });
        renameSync(path.join(dir, 'events.jsonl.tmp'), path.join(dir, 'events.jsonl'));
        renameSync(path.join(dir, 'manifest.json.tmp'), path.join(dir, 'manifest.json'));
      } catch (error) {
        try {
          rmSync(dir, { recursive: true, force: true });
        } catch {
          // best-effort cleanup of our own incomplete batch directory only
        }
        throw error;
      }

      this.db.tx(() => {
        this.db.run(
          `INSERT INTO audit_archives (id, batch_id, batch_no, label, from_id, to_id, event_count, first_prev_hash, first_event_hash, last_event_hash, prev_batch_hash, sha256_events, manifest_sha256, hmac_signature, anchor_status, anchor_url, anchor_digest, anchor_attempted_at, anchor_receipt_json, anchor_error, directory, manifest_json, created_at, created_by)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          batchId,
          batchId,
          batchNo,
          input.label ?? null,
          fromId,
          toId,
          eventCount,
          firstPrevHash,
          firstEventHash,
          lastEventHash,
          prevBatchHash,
          sha256Events,
          manifestSha256,
          hmacSignature,
          anchorStatus,
          anchor?.url ?? null,
          anchor?.digest ?? null,
          anchor?.attemptedAt ?? null,
          anchor?.receipt !== undefined ? JSON.stringify(anchor.receipt).slice(0, 1_200) : null,
          anchor?.error ?? null,
          directory,
          JSON.stringify(manifest),
          createdAt,
          input.actor,
        );
        this.audit.append({
          event_type: 'audit.archived',
          stage: 'system',
          action: 'Audit archive created',
          summary: `Audit archive ${batchId} (batch ${batchNo}) sealed ${eventCount} event(s) ids ${fromId}–${toId}; anchor status ${anchorStatus}.`,
          outcome: 'success',
          actor: input.actor,
          metadata_json: JSON.stringify({
            archiveId: batchId,
            batchId,
            batchNo,
            label: input.label ?? null,
            fromId,
            toId,
            eventCount,
            firstPrevHash,
            lastEventHash,
            prevBatchHash,
            sha256Events,
            manifestSha256,
            anchorStatus,
            directory,
          }),
        });
      });

      const row = this.requireRow(batchId);
      return { archive: this.serializeArchive(row, { detail: true }), manifest };
    });
  }

  private async attemptAnchor(fields: {
    batchId: string;
    batchNo: number;
    fromId: number;
    toId: number;
    eventCount: number;
    firstPrevHash: string;
    firstEventHash: string;
    lastEventHash: string;
    prevBatchHash: string;
    sha256Events: string;
    createdAt: string;
  }): Promise<{ status: AnchorStatus; anchor?: AuditArchiveManifest['anchor'] }> {
    const rawUrl = this.resolveAnchorUrl();
    if (!rawUrl) return { status: 'local_only' };
    const attemptedAt = new Date().toISOString();
    const digest = anchorDigestFor(fields);
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl);
      if (!['http:', 'https:'].includes(parsedUrl.protocol) || parsedUrl.username || parsedUrl.password) throw new Error('unsupported_anchor_url');
    } catch {
      return { status: 'anchor_failed', anchor: { url: rawUrl.slice(0, 500), digest, attemptedAt, error: 'invalid_anchor_url' } };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.anchorTimeoutMs);
    try {
      const response = await fetch(parsedUrl.toString(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          anchorVersion: AUDIT_ARCHIVE_VERSION,
          batchId: fields.batchId,
          batchNo: fields.batchNo,
          fromId: fields.fromId,
          toId: fields.toId,
          eventCount: fields.eventCount,
          firstPrevHash: fields.firstPrevHash,
          firstEventHash: fields.firstEventHash,
          lastEventHash: fields.lastEventHash,
          prevBatchHash: fields.prevBatchHash,
          sha256Events: fields.sha256Events,
          digest,
          digestAlgorithm: 'sha256',
          createdAt: fields.createdAt,
        }),
        signal: controller.signal,
      });
      const text = await response.text().catch(() => '');
      if (!response.ok) {
        return { status: 'anchor_failed', anchor: { url: rawUrl.slice(0, 500), digest, attemptedAt, error: `http_${response.status}` } };
      }
      let receipt: unknown;
      if (text) {
        try {
          receipt = JSON.parse(text) as unknown;
        } catch {
          receipt = text.slice(0, 300);
        }
      }
      const safe = safeReceipt(receipt);
      return { status: 'anchored', anchor: { url: rawUrl.slice(0, 500), digest, attemptedAt, ...(safe !== undefined ? { receipt: safe } : {}) } };
    } catch (error) {
      return { status: 'anchor_failed', anchor: { url: rawUrl.slice(0, 500), digest, attemptedAt, error: errorMessage(error) } };
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Resolve an archive directory name to a path that is strictly inside the
   * archive root. User input never reaches the filesystem: only the directory
   * name stored on our own audit_archives row is used, and it must have the
   * generated `batch-<n>-<timestamp>` shape.
   */
  private safeArchiveDir(row: AuditArchiveRow): { valid: boolean; dir: string; reason?: string } {
    const root = path.resolve(this.archiveDir);
    const name = String(row.directory ?? '');
    const dir = path.resolve(root, name);
    if (path.dirname(dir) !== root) return { valid: false, dir, reason: 'directory_outside_archive_root' };
    if (!/^batch-\d+-[0-9A-Za-z-]+$/.test(name)) return { valid: false, dir, reason: 'unexpected_directory_name' };
    if (!name.startsWith(`batch-${row.batch_no}-`)) return { valid: false, dir, reason: 'directory_batch_mismatch' };
    try {
      const stat = lstatSync(dir);
      if (stat.isSymbolicLink()) return { valid: false, dir, reason: 'directory_is_symlink' };
      if (!stat.isDirectory()) return { valid: false, dir, reason: 'not_a_directory' };
    } catch {
      return { valid: false, dir, reason: 'directory_missing' };
    }
    return { valid: true, dir };
  }

  /**
   * Recompute the archive from disk + DB and relate it to the live audit chain.
   * A verification audit event is appended after all checks complete.
   */
  verifyArchive(id: string, actor: string): { verification: ArchiveVerification; archive: Record<string, unknown> } {
    const row = this.requireRow(id);
    const checkedAt = new Date().toISOString();
    const checks: ArchiveCheck[] = [];
    const add = (name: string, passed: boolean, detail?: string): void => {
      checks.push({ name, passed, ...(detail !== undefined ? { detail } : {}) });
    };

    const dirInfo = this.safeArchiveDir(row);
    add('directory_contained', dirInfo.valid, dirInfo.valid ? `${row.directory} is inside the configured archive root` : dirInfo.reason);

    let manifest: Record<string, unknown> | null = null;
    let manifestError: string | undefined;
    if (dirInfo.valid) {
      try {
        const parsed = JSON.parse(readFileSync(path.join(dirInfo.dir, 'manifest.json'), 'utf8')) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) manifest = parsed as Record<string, unknown>;
        else manifestError = 'manifest is not a JSON object';
      } catch (error) {
        manifestError = errorMessage(error);
      }
    } else {
      manifestError = 'archive directory unavailable';
    }
    add('manifest_present', manifest !== null, manifestError);

    let eventsRaw: string | null = null;
    let eventsFileError: string | undefined;
    if (dirInfo.valid) {
      try {
        eventsRaw = readFileSync(path.join(dirInfo.dir, 'events.jsonl'), 'utf8');
      } catch (error) {
        eventsFileError = errorMessage(error);
      }
    } else {
      eventsFileError = 'archive directory unavailable';
    }

    let manifestDigestOk = false;
    let hmacOk = false;
    let anchorOk = false;
    let identityOk = false;
    let continuityOk = false;
    let eventsDigestOk = false;
    let eventsParseOk = false;
    let eventCountOk = false;
    let rangeOk = false;
    let chainOk = false;
    let currentRangeOk = false;
    let currentLinkOk = false;
    let relation: ArchiveVerification['currentChain']['relation'] = 'disconnected';
    let liveHeadId = 0;
    let liveHeadHash = GENESIS_HASH;
    let eventsAfterArchive = 0;
    let archivedEvents: AuditEventRow[] = [];

    if (manifest) {
      // 1) Manifest self-digest and HMAC (manifestSha256 = sha256(canonical core); HMAC = hmac(key, canonical core + manifestSha256)).
      const { manifestSha256, hmacSignature, ...core } = manifest;
      const recomputedManifestSha = sha256Hex(canonicalJson(core));
      manifestDigestOk = typeof manifestSha256 === 'string' && recomputedManifestSha === manifestSha256;
      add('manifest_digest', manifestDigestOk, manifestDigestOk ? undefined : 'manifestSha256 does not match the manifest contents');

      const signedCore = { ...core, manifestSha256 };
      const expectedHmac = hmacHex(this.config.credentialKey, canonicalJson(signedCore));
      hmacOk = typeof hmacSignature === 'string' && /^[0-9a-f]{64}$/.test(hmacSignature) && safeEqualHex(expectedHmac, hmacSignature);
      add('hmac_signature', hmacOk, hmacOk ? undefined : 'HMAC signature does not match the credential key and manifest contents');

      // 2) Manifest identity vs DB record.
      const identityDiff: string[] = [];
      const expectIdentity: Array<[string, unknown, unknown]> = [
        ['batchId', manifest.batchId, row.batch_id],
        ['batchNo', manifest.batchNo, row.batch_no],
        ['fromId', manifest.fromId, row.from_id],
        ['toId', manifest.toId, row.to_id],
        ['eventCount', manifest.eventCount, row.event_count],
        ['firstPrevHash', manifest.firstPrevHash, row.first_prev_hash],
        ['firstEventHash', manifest.firstEventHash, row.first_event_hash],
        ['lastEventHash', manifest.lastEventHash, row.last_event_hash],
        ['prevBatchHash', manifest.prevBatchHash, row.prev_batch_hash],
        ['sha256Events', manifest.sha256Events, row.sha256_events],
        ['manifestSha256', manifest.manifestSha256, row.manifest_sha256],
        ['hmacSignature', manifest.hmacSignature, row.hmac_signature],
        ['anchorStatus', manifest.anchorStatus, row.anchor_status],
        ['createdAt', manifest.createdAt, row.created_at],
        ['createdBy', manifest.createdBy, row.created_by],
      ];
      for (const [key, manifestValue, rowValue] of expectIdentity) {
        if (manifestValue !== rowValue) identityDiff.push(key);
      }
      identityOk = identityDiff.length === 0;
      add('manifest_identity', identityOk, identityOk ? undefined : `manifest/DB mismatch: ${identityDiff.join(', ')}`);

      // 3) Anchor status (local-only is a valid, honestly-labelled state; anchored must carry a matching digest).
      const anchorStatus = String(manifest.anchorStatus);
      let anchorDetail: string | undefined;
      if (!['local_only', 'anchored', 'anchor_failed'].includes(anchorStatus)) {
        anchorDetail = 'invalid anchorStatus';
      } else if (anchorStatus === 'anchored') {
        const anchor = manifest.anchor as { digest?: string } | undefined;
        const expectedDigest = anchorDigestFor({
          batchId: String(manifest.batchId),
          batchNo: Number(manifest.batchNo),
          fromId: Number(manifest.fromId),
          toId: Number(manifest.toId),
          eventCount: Number(manifest.eventCount),
          firstPrevHash: String(manifest.firstPrevHash),
          firstEventHash: String(manifest.firstEventHash),
          lastEventHash: String(manifest.lastEventHash),
          prevBatchHash: String(manifest.prevBatchHash),
          sha256Events: String(manifest.sha256Events),
          createdAt: String(manifest.createdAt),
        });
        if (!anchor || anchor.digest !== expectedDigest || row.anchor_digest !== expectedDigest) anchorDetail = 'anchor digest does not match the batch';
      }
      anchorOk = anchorDetail === undefined;
      add('anchor_status', anchorOk, anchorDetail);

      // 4) events.jsonl digest and shape.
      eventsDigestOk = eventsRaw !== null && eventsRaw.length > 0 && sha256Hex(eventsRaw) === manifest.sha256Events;
      add('events_file_digest', eventsDigestOk, eventsDigestOk ? undefined : eventsFileError ?? 'events.jsonl sha256 does not match manifest.sha256Events');

      if (eventsRaw !== null) {
        const parseErrors: string[] = [];
        const parsedEvents: AuditEventRow[] = [];
        for (const [index, line] of splitJsonl(eventsRaw).entries()) {
          try {
            const value = JSON.parse(line) as AuditEventRow;
            if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('not an object');
            parsedEvents.push(value);
          } catch {
            parseErrors.push(`line ${index + 1}`);
          }
        }
        eventsParseOk = parseErrors.length === 0;
        archivedEvents = parsedEvents;
        add('events_parse', eventsParseOk, eventsParseOk ? undefined : `unparseable JSONL: ${parseErrors.slice(0, 5).join(', ')}`);

        eventCountOk = eventsParseOk && archivedEvents.length === manifest.eventCount && archivedEvents.length === row.event_count;
        add('event_count', eventCountOk, eventCountOk ? undefined : `expected ${String(manifest.eventCount)} events, parsed ${archivedEvents.length}`);

        if (eventsParseOk && archivedEvents.length > 0) {
          const first = archivedEvents[0];
          const last = archivedEvents[archivedEvents.length - 1];
          rangeOk =
            first.id === manifest.fromId &&
            last.id === manifest.toId &&
            first.prev_hash === manifest.firstPrevHash &&
            first.event_hash === manifest.firstEventHash &&
            last.event_hash === manifest.lastEventHash;
          add('events_range', rangeOk, rangeOk ? undefined : 'archived event ids/hashes do not match the manifest range');

          const chainIssues: string[] = [];
          const seenIds = new Set<number>();
          const seenHashes = new Set<string>();
          let expectedPrev = String(manifest.firstPrevHash);
          let prevId: number | null = null;
          for (const event of archivedEvents) {
            if (seenIds.has(event.id)) chainIssues.push(`duplicate id ${event.id}`);
            seenIds.add(event.id);
            if (seenHashes.has(event.event_hash)) chainIssues.push(`duplicate event_hash at id ${event.id}`);
            seenHashes.add(event.event_hash);
            if (prevId !== null && event.id !== prevId + 1) chainIssues.push(`sequence gap after ${prevId} (got ${event.id})`);
            if (event.prev_hash !== expectedPrev) chainIssues.push(`prev_hash mismatch at id ${event.id}`);
            const recomputed = computeAuditEventHash({ ...event, prev_hash: expectedPrev });
            if (recomputed !== event.event_hash) chainIssues.push(`event_hash mismatch at id ${event.id}`);
            expectedPrev = event.event_hash;
            prevId = event.id;
          }
          chainOk = chainIssues.length === 0;
          add('event_hash_chain', chainOk, chainOk ? undefined : chainIssues.slice(0, 5).join('; '));
          add('events_not_empty', archivedEvents.length > 0);
        } else {
          add('events_range', false, 'no parsable archived events');
          add('event_hash_chain', false, 'no parsable archived events');
        }
      } else {
        add('events_parse', false, eventsFileError ?? 'events.jsonl missing');
        add('event_count', false, 'events.jsonl missing');
        add('events_range', false, 'events.jsonl missing');
        add('event_hash_chain', false, 'events.jsonl missing');
      }

      // 5) Continuity with the previous batch manifest (or genesis for batch 1).
      const continuityIssues: string[] = [];
      if (manifest.batchNo === 1) {
        if (manifest.prevBatchHash !== GENESIS_HASH) continuityIssues.push('batch 1 prevBatchHash must be GENESIS');
        if (manifest.firstPrevHash !== GENESIS_HASH) continuityIssues.push('batch 1 firstPrevHash must be GENESIS');
      } else {
        const prev = this.db.get<AuditArchiveRow>('SELECT * FROM audit_archives WHERE batch_no = ?', Number(manifest.batchNo) - 1);
        if (!prev) {
          continuityIssues.push('previous batch record is missing');
        } else {
          const prevDir = this.safeArchiveDir(prev);
          let prevManifest: Record<string, unknown> | null = null;
          if (prevDir.valid) {
            try {
              prevManifest = JSON.parse(readFileSync(path.join(prevDir.dir, 'manifest.json'), 'utf8')) as Record<string, unknown>;
            } catch {
              prevManifest = null;
            }
          }
          if (!prevManifest) {
            continuityIssues.push('previous batch manifest is unreadable');
          } else {
            const { manifestSha256: prevManifestSha, hmacSignature: prevHmac, ...prevCore } = prevManifest;
            const recomputedPrev = sha256Hex(canonicalJson(prevCore));
            if (recomputedPrev !== prevManifestSha) continuityIssues.push('previous batch manifest digest does not recompute');
            if (prevManifestSha !== manifest.prevBatchHash) continuityIssues.push('prevBatchHash does not match the previous manifest hash');
            const expectedPrevHmac = hmacHex(this.config.credentialKey, canonicalJson({ ...prevCore, manifestSha256: prevManifestSha }));
            if (typeof prevHmac !== 'string' || !safeEqualHex(expectedPrevHmac, prevHmac)) continuityIssues.push('previous batch HMAC does not verify');
          }
          if (prev.last_event_hash !== manifest.firstPrevHash) continuityIssues.push('firstPrevHash does not link to the previous archive lastEventHash');
          if (prev.manifest_sha256 !== manifest.prevBatchHash) continuityIssues.push('previous DB manifest hash differs from prevBatchHash');
          if (prev.last_event_hash !== row.first_prev_hash) continuityIssues.push('DB firstPrevHash does not link to the previous archive');
        }
      }
      continuityOk = continuityIssues.length === 0;
      add('prev_batch_continuity', continuityOk, continuityOk ? undefined : continuityIssues.join('; '));

      // 6) Relation to the live audit chain (archived rows must still be present and unchanged,
      //    and the live event immediately after the range must link to the archived last hash).
      const liveHead = this.db.get<{ id: number; event_hash: string }>('SELECT id, event_hash FROM audit_events ORDER BY id DESC LIMIT 1');
      liveHeadId = liveHead?.id ?? 0;
      liveHeadHash = liveHead?.event_hash ?? GENESIS_HASH;
      const liveRange = this.db.all<AuditEventRow>('SELECT * FROM audit_events WHERE id >= ? AND id <= ? ORDER BY id ASC', Number(manifest.fromId), Number(manifest.toId));
      const rangeIssues: string[] = [];
      if (liveRange.length !== archivedEvents.length) rangeIssues.push(`live range has ${liveRange.length} events, archive has ${archivedEvents.length}`);
      for (let index = 0; index < Math.min(liveRange.length, archivedEvents.length); index += 1) {
        const live = liveRange[index];
        const archived = archivedEvents[index];
        if (live.event_id !== archived.event_id || live.event_hash !== archived.event_hash || live.prev_hash !== archived.prev_hash) {
          rangeIssues.push(`live event ${live.id} differs from the archived copy`);
          break;
        }
        // The live row must still be byte-for-byte the archived evidence and still
        // recompute to its own stored hash (catches out-of-band edits of any column).
        if (canonicalJson(live) !== canonicalJson(archived)) {
          rangeIssues.push(`live event ${live.id} content differs from the archived copy`);
          break;
        }
        if (computeAuditEventHash({ ...live }) !== live.event_hash) {
          rangeIssues.push(`live event ${live.id} no longer matches its own event_hash`);
          break;
        }
      }
      currentRangeOk = rangeIssues.length === 0;
      add('current_chain_range', currentRangeOk, currentRangeOk ? undefined : rangeIssues.join('; '));

      const next = this.db.get<{ id: number; prev_hash: string }>('SELECT id, prev_hash FROM audit_events WHERE id > ? ORDER BY id ASC LIMIT 1', Number(manifest.toId));
      eventsAfterArchive = Math.max(0, liveHeadId - Number(manifest.toId));
      const linkIssues: string[] = [];
      if (next) {
        if (next.id !== Number(manifest.toId) + 1) linkIssues.push(`expected next live event id ${Number(manifest.toId) + 1}, found ${next.id}`);
        if (next.prev_hash !== manifest.lastEventHash) linkIssues.push('live next event prev_hash does not link to lastEventHash');
        currentLinkOk = linkIssues.length === 0;
        relation = currentLinkOk ? 'extends_archive' : 'disconnected';
      } else {
        currentLinkOk = liveHeadId === Number(manifest.toId);
        if (!currentLinkOk) linkIssues.push(`live head is id ${liveHeadId}, archive ends at ${String(manifest.toId)}`);
        relation = currentLinkOk ? 'archive_at_head' : 'disconnected';
      }
      add('current_chain_link', currentLinkOk, currentLinkOk ? undefined : linkIssues.join('; '));
    } else {
      for (const name of [
        'manifest_digest',
        'hmac_signature',
        'manifest_identity',
        'anchor_status',
        'events_file_digest',
        'events_parse',
        'event_count',
        'events_range',
        'event_hash_chain',
        'prev_batch_continuity',
        'current_chain_range',
        'current_chain_link',
      ]) {
        add(name, false, 'manifest unavailable');
      }
      const liveHead = this.db.get<{ id: number; event_hash: string }>('SELECT id, event_hash FROM audit_events ORDER BY id DESC LIMIT 1');
      liveHeadId = liveHead?.id ?? 0;
      liveHeadHash = liveHead?.event_hash ?? GENESIS_HASH;
    }

    const failures = checks.filter((check) => !check.passed).map((check) => check.name);
    const verified = failures.length === 0;
    const anchorStatus = (row.anchor_status ?? 'local_only') as AnchorStatus;
    const trustNote = anchorStatus === 'anchored' ? ANCHORED_ARCHIVE_TRUST_NOTE : LOCAL_ARCHIVE_TRUST_NOTE;
    const verification: ArchiveVerification = {
      verified,
      archiveId: row.id,
      batchId: row.batch_id,
      batchNo: row.batch_no,
      checkedAt,
      checks,
      failures,
      anchorStatus,
      trust: {
        independent: false,
        localOnly: anchorStatus !== 'anchored',
        note: trustNote,
      },
      currentChain: {
        headId: liveHeadId,
        headHash: liveHeadHash === GENESIS_HASH ? 'GENESIS' : liveHeadHash,
        archivedLastId: row.to_id,
        eventsAfterArchive,
        relation,
      },
      manifestSha256: row.manifest_sha256,
      hmacVerified: hmacOk,
    };
    void manifestDigestOk;
    void eventsDigestOk;
    void eventsFileError;

    this.db.run(
      'UPDATE audit_archives SET verified_at = ?, verify_result_json = ? WHERE id = ?',
      verified ? checkedAt : null,
      JSON.stringify(verification),
      row.id,
    );
    const auditEvent = this.audit.append({
      event_type: 'audit.archive_verified',
      stage: 'system',
      action: 'Audit archive verified',
      summary: verified
        ? `Audit archive ${row.batch_id} (batch ${row.batch_no}) passed local verification: ${checks.length} checks over ${row.event_count} event(s), anchor ${anchorStatus}.`
        : `Audit archive ${row.batch_id} (batch ${row.batch_no}) FAILED verification: ${failures.join(', ')}.`,
      outcome: verified ? 'success' : 'flagged',
      actor,
      metadata_json: JSON.stringify({
        archiveId: row.id,
        batchId: row.batch_id,
        batchNo: row.batch_no,
        verified,
        failures,
        checksRun: checks.length,
        anchorStatus,
        manifestSha256: row.manifest_sha256,
      }),
    });
    void auditEvent;

    return { verification, archive: this.serializeArchive(this.requireRow(row.id), { detail: true }) };
  }

  /**
   * Export an inclusive numeric audit-id range. Events are returned as raw
   * audit rows; JSONL bytes are identical to the archive events.jsonl format
   * for the same range. The `audit.exported` event is appended AFTER the
   * export snapshot and is therefore not part of the exported range.
   */
  exportAuditEvents(input: { from?: number; to?: number; format: 'json' | 'jsonl'; actor: string }): AuditExportResult {
    const head = this.db.get<{ id: number; event_hash: string }>('SELECT id, event_hash FROM audit_events ORDER BY id DESC LIMIT 1');
    const headId = head?.id ?? 0;
    const headHash = head?.event_hash ?? GENESIS_HASH;
    const from = input.from ?? 1;
    if (!Number.isInteger(from) || from < 1) throw badRequest('INVALID_EXPORT_RANGE', 'from must be a positive integer audit event id.');
    let to = input.to ?? headId;
    if (!Number.isInteger(to) || to < 0) throw badRequest('INVALID_EXPORT_RANGE', 'to must be a non-negative integer audit event id.');
    if (headId === 0) {
      if (from !== 1 || (input.to !== undefined && input.to !== 0)) throw badRequest('INVALID_EXPORT_RANGE', 'The audit chain is empty.');
      to = 0;
    } else {
      if (from > headId) throw badRequest('INVALID_EXPORT_RANGE', `from (${from}) exceeds the current audit head id (${headId}).`);
      if (to < from) throw badRequest('INVALID_EXPORT_RANGE', 'to must be greater than or equal to from.');
      if (to > headId) to = headId;
    }

    let events: AuditEventRow[] = [];
    if (headId > 0) {
      const count = this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM audit_events WHERE id >= ? AND id <= ?', from, to)?.count ?? 0;
      if (count > MAX_AUDIT_EXPORT_EVENTS) {
        throw badRequest('EXPORT_RANGE_TOO_LARGE', `The requested range contains ${count} events; the maximum single export is ${MAX_AUDIT_EXPORT_EVENTS}. Narrow the from/to range.`);
      }
      events = this.db.all<AuditEventRow>('SELECT * FROM audit_events WHERE id >= ? AND id <= ? ORDER BY id ASC', from, to);
    }

    const eventsRaw = auditEventsJsonl(events);
    const sha256Events = sha256Hex(eventsRaw);
    const exportedAt = new Date().toISOString();
    const actualToId = events.length > 0 ? events[events.length - 1].id : to;
    const firstEventHash = events.length > 0 ? events[0].event_hash : null;
    const lastEventHash = events.length > 0 ? events[events.length - 1].event_hash : null;
    const exportMeta = {
      exportedAt,
      exportedBy: input.actor,
      fromId: from,
      toId: actualToId,
      eventCount: events.length,
      headId,
      headHash: headHash === GENESIS_HASH ? 'GENESIS' : headHash,
      firstEventHash,
      lastEventHash,
      sha256Events,
      format: input.format,
      hashAlgorithm: 'sha256' as const,
    };
    const body = input.format === 'jsonl' ? eventsRaw : JSON.stringify({ export: exportMeta, events });
    const auditEvent = this.audit.append({
      event_type: 'audit.exported',
      stage: 'system',
      action: 'Audit events exported',
      summary: `Audit export (${input.format.toUpperCase()}) by ${input.actor}: ${events.length} event(s), ids ${from}–${actualToId}, sha256 ${sha256Events.slice(0, 16)}…; head id ${headId}.`,
      outcome: 'success',
      actor: input.actor,
      metadata_json: JSON.stringify({
        format: input.format,
        fromId: from,
        toId: actualToId,
        eventCount: events.length,
        sha256Events,
        headId,
        headHash: headHash === GENESIS_HASH ? 'GENESIS' : headHash,
      }),
    });
    const headers: Record<string, string> = {
      'X-ASG-Export-Format': input.format,
      'X-ASG-Export-From': String(from),
      'X-ASG-Export-To': String(actualToId),
      'X-ASG-Export-Events': String(events.length),
      'X-ASG-Export-Sha256': sha256Events,
      'X-ASG-Export-Head-Id': String(headId),
      'X-ASG-Export-Head-Hash': headHash === GENESIS_HASH ? 'GENESIS' : headHash,
      'X-ASG-Export-At': exportedAt,
    };
    return { format: input.format, body, events, export: exportMeta, headers, auditEventId: auditEvent.event_id };
  }

  /**
   * Archive monitoring snapshot for the console/ops: pending events since the last batch,
   * anchor status, scheduler configuration, recent alerts and the local-trust boundary note.
   */
  archiveStatus(options: { intervalSeconds: number; webhookConfigured: boolean }): Record<string, unknown> {
    const archives = this.listArchives();
    const latestRow = this.db.get<AuditArchiveRow>('SELECT * FROM audit_archives ORDER BY batch_no DESC LIMIT 1');
    const lastToId = latestRow?.to_id ?? 0;
    const pendingEvents = Number(this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM audit_events WHERE id > ?', lastToId)?.count ?? 0);
    const alerts = this.db.all<AuditEventRow>("SELECT * FROM audit_events WHERE event_type IN ('audit.archive_alert','audit.archive_alert_delivery_failed') ORDER BY id DESC LIMIT 10").map((row) => ({
      eventId: row.event_id,
      timestamp: row.timestamp,
      eventType: row.event_type,
      outcome: row.outcome,
      summary: row.summary,
      errorCode: row.error_code,
    }));
    const latest = archives[0] ?? null;
    const anchorStatus = (latest?.anchorStatus as string | undefined) ?? null;
    const lastError = latestRow
      ? (latestRow.anchor_status === 'anchor_failed' ? (latestRow.anchor_error ?? 'External anchor failed; local archive retained.') : null)
      : (alerts[0]?.summary ?? null);
    return {
      generatedAt: new Date().toISOString(),
      archiveRoot: this.archiveDir,
      scheduler: { enabled: options.intervalSeconds > 0, intervalSeconds: options.intervalSeconds, label: 'Scheduled archive' },
      alertWebhook: { configured: options.webhookConfigured },
      latestArchive: latest,
      archivedBatches: archives.length,
      pendingEvents,
      anchorStatus,
      lastError,
      recentAlerts: alerts,
      localTrustOnly: anchorStatus !== 'anchored',
      trustNote: anchorStatus === 'anchored' ? ANCHORED_ARCHIVE_TRUST_NOTE : LOCAL_ARCHIVE_TRUST_NOTE,
    };
  }

  /**
   * Verify batch sequence continuity without reading archive files:
   * no missing/duplicate batch numbers, contiguous audit ID ranges, and a valid
   * prevBatchHash -> manifestSha256 / firstPrevHash -> lastEventHash chain.
   * Per-file/manifest/HMAC checks remain in verifyArchive().
   */
  verifyArchiveContinuity(): { ok: boolean; checkedBatches: number; failures: Array<{ batchNo: number | null; reason: string; detail: string }>; checkedAt: string } {
    const rows = this.db.all<AuditArchiveRow>('SELECT * FROM audit_archives ORDER BY batch_no ASC, created_at ASC');
    const failures: Array<{ batchNo: number | null; reason: string; detail: string }> = [];
    const seen = new Set<number>();
    for (let i = 0; i < rows.length; i += 1) {
      const row = rows[i];
      const expectedBatchNo = i + 1;
      if (seen.has(row.batch_no)) failures.push({ batchNo: row.batch_no, reason: 'duplicate_batch_no', detail: `Batch number ${row.batch_no} appears more than once.` });
      seen.add(row.batch_no);
      if (row.batch_no !== expectedBatchNo) failures.push({ batchNo: row.batch_no, reason: 'missing_or_out_of_order_batch', detail: `Expected batch #${expectedBatchNo}, found #${row.batch_no}.` });
      if (!(row.to_id >= row.from_id) || row.event_count <= 0) failures.push({ batchNo: row.batch_no, reason: 'invalid_range', detail: `Invalid ID range ${row.from_id}..${row.to_id} or eventCount ${row.event_count}.` });
      if (i === 0) {
        if (row.from_id !== 1) failures.push({ batchNo: row.batch_no, reason: 'missing_initial_events', detail: `First batch starts at event ${row.from_id}, expected 1.` });
        if (row.prev_batch_hash !== GENESIS_HASH) failures.push({ batchNo: row.batch_no, reason: 'invalid_genesis_link', detail: 'First batch prevBatchHash is not the genesis hash.' });
        if (row.first_prev_hash !== GENESIS_HASH) failures.push({ batchNo: row.batch_no, reason: 'invalid_first_prev_hash', detail: 'First batch first event does not link to genesis.' });
      } else {
        const prev = rows[i - 1];
        if (row.from_id !== prev.to_id + 1) failures.push({ batchNo: row.batch_no, reason: 'event_range_gap', detail: `Batch starts at ${row.from_id}, previous batch ended at ${prev.to_id}.` });
        if (row.first_prev_hash !== prev.last_event_hash) failures.push({ batchNo: row.batch_no, reason: 'chain_break_prev_hash', detail: 'First prev_hash does not match the previous batch lastEventHash.' });
        if (row.prev_batch_hash !== prev.manifest_sha256) failures.push({ batchNo: row.batch_no, reason: 'chain_break_batch_hash', detail: 'prevBatchHash does not match the previous manifest SHA-256.' });
      }
    }
    return { ok: failures.length === 0, checkedBatches: rows.length, failures, checkedAt: new Date().toISOString() };
  }
}

/* --------------------------- in-process archive lock ----------------------- */

let archiveQueue: Promise<unknown> = Promise.resolve();

/** Serialize archive creation in this process so batchNo and prevBatchHash never race. */
async function withArchiveLock<T>(fn: () => Promise<T>): Promise<T> {
  const previous = archiveQueue;
  let release!: () => void;
  archiveQueue = new Promise<void>((resolve) => {
    release = resolve;
  });
  await previous.catch(() => undefined);
  try {
    return await fn();
  } finally {
    release();
  }
}
