#!/usr/bin/env node
/**
 * PostgreSQL logical backup with SHA-256 manifest (no credentials in output).
 *   node scripts/pg-backup.mjs [--out <dir>] [--url <postgres-url>] [--json]
 *   node scripts/pg-backup.mjs --verify <backup.pgbackup.json> [--json]
 *
 * The dump is a portable JSON snapshot of every public base table + schema
 * migration list + audit summary. Restore only via scripts/pg-restore.mjs --confirm.
 * This is a project-level logical backup, not a replacement for WAL archiving/PITR.
 */
import 'dotenv/config';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import { redactPgUrl } from './lib/pg-migrations.mjs';

const args = process.argv.slice(2);
function option(name) {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}
const jsonMode = args.includes('--json');
const verifyFile = option('--verify');
const log = (obj, text) => { if (jsonMode) console.log(JSON.stringify(obj)); else console.log(text ?? JSON.stringify(obj)); };
function fail(message, code = 1) {
  if (jsonMode) console.log(JSON.stringify({ ok: false, error: message }));
  else console.error(`ERROR: ${message}`);
  process.exit(code);
}
function sha256File(file) { return createHash('sha256').update(readFileSync(file)).digest('hex'); }
function manifestPathFor(file) { return `${file}.manifest.json`; }

if (verifyFile) {
  const dumpFile = path.resolve(verifyFile);
  const manifestFile = option('--manifest') ? path.resolve(option('--manifest')) : manifestPathFor(dumpFile);
  if (!existsSync(dumpFile) || !existsSync(manifestFile)) fail('Backup file or manifest not found.');
  try {
    const manifest = JSON.parse(readFileSync(manifestFile, 'utf8'));
    const actual = sha256File(dumpFile);
    const dump = JSON.parse(readFileSync(dumpFile, 'utf8'));
    const ok = actual === manifest.sha256 && manifest.bytes === statSync(dumpFile).size && dump.format === 'asg-pg-logical-backup-v1';
    const tableCounts = Object.fromEntries(Object.entries(dump.tables ?? {}).map(([name, value]) => [name, value.rows?.length ?? 0]));
    const countsMatch = Object.entries(manifest.tables ?? {}).every(([name, count]) => tableCounts[name] === count);
    if (!ok || !countsMatch) fail(`Backup verification FAILED: shaMatch=${actual === manifest.sha256} sizeMatch=${manifest.bytes === statSync(dumpFile).size} countsMatch=${countsMatch}`);
    log({ ok: true, verified: true, file: path.basename(dumpFile), sha256: actual, bytes: statSync(dumpFile).size, tables: Object.keys(tableCounts).length, schemaMigrations: dump.schemaMigrations?.length ?? 0, audit: dump.audit, manifest: path.basename(manifestFile) }, `VERIFIED ${path.basename(dumpFile)} sha256=${actual} tables=${Object.keys(tableCounts).length}`);
    process.exit(0);
  } catch (error) {
    fail(`Backup verification failed: ${error.message}`);
  }
}

const url = option('--url') ?? process.env.ASG_POSTGRES_URL;
if (!url) fail('ASG_POSTGRES_URL (or --url) is required.', 2);
const outDir = path.resolve(option('--out') ?? process.env.ASG_PG_BACKUP_DIR ?? './artifacts/pg-backups');
mkdirSync(outDir, { recursive: true });
const stamp = new Date().toISOString().replace(/[:.]/g, '-');
let file = path.join(outDir, `asg-pg-${stamp}.pgbackup.json`);
for (let suffix = 2; existsSync(file) && suffix < 1000; suffix += 1) file = path.join(outDir, `asg-pg-${stamp}-${suffix}.pgbackup.json`);

const client = new pg.Client({ connectionString: url, connectionTimeoutMillis: 5000, statement_timeout: 30000 });
try {
  await client.connect();
  // Consistent snapshot across all table reads (PostgreSQL MVCC).
  await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
  const meta = (await client.query("SELECT current_database() AS db, current_user AS usr, version() AS version, now() AS ts")).rows[0];
  const tableRows = (await client.query("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY table_name")).rows;
  const tables = {};
  for (const { table_name: name } of tableRows) {
    const quoted = `"${name.replaceAll('"', '""')}"`;
    const res = await client.query(`SELECT * FROM ${quoted}`);
    tables[name] = { columns: res.fields.map((f) => f.name), rows: res.rows };
  }
  const migrations = existsSync(path.join('server/db/migrations-postgres')) && tables.schema_migrations
    ? tables.schema_migrations.rows.map((r) => r.version).sort()
    : [];
  const auditRow = tables.audit_events?.rows?.length
    ? { eventCount: tables.audit_events.rows.length, lastEventHash: tables.audit_events.rows[tables.audit_events.rows.length - 1].event_hash ?? null, lastEventId: tables.audit_events.rows[tables.audit_events.rows.length - 1].id ?? null }
    : { eventCount: 0, lastEventHash: null, lastEventId: null };
  const dump = {
    format: 'asg-pg-logical-backup-v1',
    version: '1.1.0',
    createdAt: new Date().toISOString(),
    source: { host: new URL(url).host, database: meta.db, serverVersion: String(meta.version).split(' ').slice(0, 2).join(' '), user: meta.usr },
    schemaMigrations: migrations,
    audit: auditRow,
    tables,
  };
  writeFileSync(file, JSON.stringify(dump), 'utf8');
  const bytes = statSync(file).size;
  const sha256 = sha256File(file);
  const manifest = {
    format: 'asg-pg-backup-manifest-v1',
    file: path.basename(file),
    createdAt: dump.createdAt,
    source: dump.source,
    bytes,
    sha256,
    schemaMigrations: migrations,
    tables: Object.fromEntries(Object.entries(tables).map(([name, value]) => [name, value.rows.length])),
    audit: auditRow,
  };
  const manifestFile = manifestPathFor(file);
  writeFileSync(manifestFile, JSON.stringify(manifest, null, 2), 'utf8');
  await client.query('COMMIT').catch(() => {});
  log({ ok: true, file, manifest: manifestFile, bytes, sha256, tables: Object.keys(tables).length, audit: auditRow, source: dump.source, targetRedacted: redactPgUrl(url) }, `PG backup created: ${file} (${bytes} bytes, sha256=${sha256}, ${Object.keys(tables).length} tables, audit events ${auditRow.eventCount}). Manifest: ${manifestFile}`);
} catch (error) {
  fail(`PostgreSQL backup failed: ${error.message}`);
} finally {
  await client.end().catch(() => {});
}
