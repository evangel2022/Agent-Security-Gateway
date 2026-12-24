#!/usr/bin/env node
/**
 * Verify an Agent Security Gateway SQLite backup without modifying it.
 *
 *   node scripts/verify-backup.mjs latest
 *   node scripts/verify-backup.mjs artifacts/backups/asg-<timestamp>.sqlite
 *   node scripts/verify-backup.mjs <file> --sha256 <expected-hex> --json
 *
 * Checks:
 *  1. SHA-256 of the file (reported; optionally compared with --sha256).
 *  2. A read-only SQLite connection with PRAGMA integrity_check.
 *  3. The V1.0 audit hash chain (prev_hash/event_hash over the explicit hashed
 *     column set, so additive V1.1 columns do not break old chains), audit event
 *     count and last/head hash.
 *
 * Exit codes: 0 = verified, 1 = verification failed / file unreadable,
 *             2 = usage error. The file is opened read-only and never migrated.
 * Output never contains secret values.
 */
import 'dotenv/config';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

export const GENESIS_HASH = '0'.repeat(64);

/** Exact V1.0 hashed audit columns (see server/services/audit-service.ts hashPayload). */
export const AUDIT_HASHED_COLUMNS = [
  'event_id', 'timestamp', 'request_timestamp', 'event_type', 'stage', 'action', 'summary', 'outcome', 'actor',
  'agent_id', 'identity_id', 'request_id', 'trace_id', 'decision_id', 'policy_id', 'threat_id', 'incident_id',
  'tool_id', 'approval_id', 'detection_result', 'enforcement_result', 'execution_result', 'error_code',
  'latency_ms', 'route', 'source_ip', 'redaction', 'metadata_json',
];

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  const record = value;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(',')}}`;
}

export function sha256Hex(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function errorCode(error, fallback = 'unavailable') {
  const candidate = error && (error.errstr || error.code || error.name);
  return typeof candidate === 'string' && candidate ? candidate.slice(0, 80) : fallback;
}

/**
 * Recompute the audit hash chain on a raw (read-only) SQLite handle.
 * Mirrors server/services/ops-service.ts verifyAuditChainInDatabase and
 * AuditService.verifyChain for the hashed columns.
 */
export function verifyAuditChain(db) {
  const failure = (reason) => ({
    ok: false, verified: false, eventCount: 0, checkedEvents: 0, lastEventHash: null, headHash: null, firstBrokenReason: reason,
  });
  try {
    const tableInfo = db.prepare('PRAGMA table_info(audit_events)').all();
    const columns = new Set(tableInfo.map((row) => String(row.name ?? '')));
    if (!columns.has('event_id') || !columns.has('prev_hash') || !columns.has('event_hash')) return failure('audit_table_missing');
    if (AUDIT_HASHED_COLUMNS.some((column) => !columns.has(column))) return failure('audit_schema_incomplete');
    const rows = db
      .prepare(`SELECT ${AUDIT_HASHED_COLUMNS.map((column) => `"${column}"`).join(', ')}, prev_hash, event_hash FROM audit_events ORDER BY id ASC`)
      .all();
    let expectedPrev = GENESIS_HASH;
    let brokenAtEventId;
    let brokenAtIndex;
    let firstBrokenReason;
    let lastEventHash = null;
    let checkedEvents = 0;
    for (let index = 0; index < rows.length; index += 1) {
      const row = rows[index];
      checkedEvents = index + 1;
      const actualPrev = String(row.prev_hash ?? '');
      const actualHash = String(row.event_hash ?? '');
      const rest = {};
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

export function latestBackupIn(backupDir) {
  const dir = path.resolve(backupDir);
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return null;
  }
  const files = [];
  for (const file of entries) {
    if (!file.toLowerCase().endsWith('.sqlite') || file.startsWith('.')) continue;
    try {
      const stat = statSync(path.join(dir, file));
      if (!stat.isFile()) continue;
      files.push({ file, path: path.join(dir, file), mtimeMs: stat.mtimeMs });
    } catch {
      // skip unreadable entries
    }
  }
  files.sort((a, b) => b.mtimeMs - a.mtimeMs || b.file.localeCompare(a.file));
  return files[0] ?? null;
}

/** Resolve a CLI backup argument (`latest` -> newest file in backup dir). */
export function resolveBackupPath(arg, backupDir = process.env.ASG_BACKUP_DIR ?? './artifacts/backups') {
  if (!arg || arg === 'latest') {
    const latest = latestBackupIn(backupDir);
    if (!latest) throw new Error(`No *.sqlite backups found in ${path.resolve(backupDir)}`);
    return latest.path;
  }
  return path.resolve(arg);
}

/**
 * Verify a backup file. Throws only when the file cannot be read/opened at all
 * by the filesystem; a corrupt or tampered SQLite file returns verified:false.
 */
export function verifyBackupFile(filePath, options = {}) {
  const resolved = path.resolve(filePath);
  if (!existsSync(resolved)) throw new Error(`Backup file not found: ${resolved}`);
  const stat = statSync(resolved);
  if (!stat.isFile()) throw new Error(`Backup path is not a regular file: ${resolved}`);
  const expected = options.expectedSha256 === undefined ? undefined : String(options.expectedSha256).trim().toLowerCase();
  if (expected !== undefined && !/^[a-f0-9]{64}$/.test(expected)) {
    throw new Error('Expected SHA-256 must be a 64-character hex digest.');
  }
  const sha256 = sha256File(resolved);
  const shaMatches = expected === undefined || expected === sha256;

  let integrity = { ok: false, results: [] };
  let audit = { ok: false, verified: false, eventCount: 0, checkedEvents: 0, lastEventHash: null, headHash: null, firstBrokenReason: 'audit_not_checked' };
  let openError = null;
  let db = null;
  try {
    db = new DatabaseSync(resolved, { readOnly: true });
    try {
      const rows = db.prepare('PRAGMA integrity_check').all();
      const results = rows.map((row) => String(Object.values(row)[0] ?? '')).slice(0, 20);
      integrity = { ok: results.length === 1 && results[0].toLowerCase() === 'ok', results: results.map((line) => line.slice(0, 300)) };
    } catch (error) {
      integrity = { ok: false, results: [`integrity_check_error: ${errorCode(error, 'sqlite_error')}`] };
    }
    audit = verifyAuditChain(db);
  } catch (error) {
    openError = errorCode(error, 'backup_unreadable');
    if (integrity.ok) integrity = { ok: false, results: [`open_error: ${openError}`] };
  } finally {
    try {
      db?.close();
    } catch {
      // read-only handle close is best-effort
    }
  }

  let reason = null;
  if (!integrity.ok) reason = 'integrity_check_failed';
  else if (!audit.ok) reason = 'audit_query_failed';
  else if (!audit.verified) reason = audit.firstBrokenReason ?? 'audit_chain_failed';
  else if (!shaMatches) reason = 'sha256_mismatch';
  const verified = reason === null;

  return {
    verified,
    reason,
    file: path.basename(resolved),
    path: resolved,
    sizeBytes: stat.size,
    mtime: stat.mtime.toISOString(),
    createdAt: stat.mtime.toISOString(),
    sha256,
    ...(expected !== undefined ? { expectedSha256: expected } : {}),
    integrity,
    audit,
    ...(openError ? { openError } : {}),
    checkedAt: new Date().toISOString(),
  };
}

/* ---------------------------------- CLI ---------------------------------- */

const USAGE = [
  'Usage: node scripts/verify-backup.mjs <file|latest> [options]',
  '',
  'Options:',
  '  --sha256 <hex>       Expected SHA-256 of the backup file (from backup creation output).',
  '  --backup-dir <dir>   Backup directory used for "latest" (default: ASG_BACKUP_DIR or ./artifacts/backups).',
  '  --json               Print a single JSON result object.',
  '  --help               Show this help.',
  '',
  'Exit codes: 0 verified, 1 failed, 2 usage error. The backup is only read, never modified.',
].join('\n');

function parseArgs(argv) {
  const parsed = { positional: [], json: false, expectedSha256: undefined, backupDir: undefined, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') parsed.json = true;
    else if (arg === '--help' || arg === '-h') parsed.help = true;
    else if (arg === '--sha256') {
      parsed.expectedSha256 = argv[i + 1];
      i += 1;
    } else if (arg === '--backup-dir') {
      parsed.backupDir = argv[i + 1];
      i += 1;
    } else if (arg.startsWith('--')) {
      parsed.unknown = arg;
    } else {
      parsed.positional.push(arg);
    }
  }
  return parsed;
}

function humanReport(result) {
  const lines = [];
  lines.push(`Backup: ${result.path}`);
  lines.push(`Size: ${result.sizeBytes} bytes`);
  lines.push(`SHA-256: ${result.sha256}${result.expectedSha256 ? (result.expectedSha256 === result.sha256 ? ' (matches expected)' : ' (DOES NOT match expected)') : ''}`);
  lines.push(`Integrity check: ${result.integrity.ok ? 'ok' : `FAILED (${result.integrity.results.join('; ') || 'unknown'})`}`);
  if (result.audit.ok) {
    lines.push(
      `Audit chain: ${result.audit.verified ? 'ok' : 'FAILED'} — ${result.audit.eventCount} events, head ${result.audit.headHash}${result.audit.lastEventHash ? `, last ${result.audit.lastEventHash}` : ''}${result.audit.firstBrokenReason ? `, reason ${result.audit.firstBrokenReason}${result.audit.brokenAtEventId ? ` at ${result.audit.brokenAtEventId}` : ''}` : ''}`,
    );
  } else {
    lines.push(`Audit chain: FAILED — ${result.audit.firstBrokenReason ?? 'audit table could not be inspected'}`);
  }
  lines.push(`Result: ${result.verified ? 'VERIFIED' : `FAILED (${result.reason})`}`);
  return `${lines.join('\n')}\n`;
}

async function main(argv) {
  const args = parseArgs(argv);
  if (args.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  let result;
  if (args.unknown || args.positional.length > 1 || (args.positional.length === 0 && !args.help)) {
    if (args.json) process.stdout.write(`${JSON.stringify({ verified: false, reason: 'usage_error', error: args.unknown ? `Unknown option ${args.unknown}` : 'Provide exactly one backup path or "latest".' })}\n`);
    else process.stderr.write(`${args.unknown ? `Unknown option: ${args.unknown}\n` : 'Provide exactly one backup path or "latest".\n'}${USAGE}\n`);
    return 2;
  }
  if (args.expectedSha256 !== undefined && !/^[a-fA-F0-9]{64}$/.test(args.expectedSha256)) {
    if (args.json) process.stdout.write(`${JSON.stringify({ verified: false, reason: 'invalid_expected_sha256', error: '--sha256 must be a 64-character hex digest.' })}\n`);
    else process.stderr.write('--sha256 must be a 64-character hex digest.\n');
    return 2;
  }
  try {
    const backupPath = resolveBackupPath(args.positional[0] ?? 'latest', args.backupDir ?? process.env.ASG_BACKUP_DIR ?? './artifacts/backups');
    result = verifyBackupFile(backupPath, args.expectedSha256 !== undefined ? { expectedSha256: args.expectedSha256 } : {});
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (args.json) process.stdout.write(`${JSON.stringify({ verified: false, reason: 'backup_not_found', error: message })}\n`);
    else process.stderr.write(`Verification failed: ${message}\n`);
    return 1;
  }
  if (args.json) process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  else process.stdout.write(humanReport(result));
  return result.verified ? 0 : 1;
}

const isMain = Boolean(process.argv[1]) && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  main(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error) => {
      process.stderr.write(`Verification failed: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    });
}
