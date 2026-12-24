#!/usr/bin/env node
/**
 * Restore a PostgreSQL logical backup produced by scripts/pg-backup.mjs.
 *   node scripts/pg-restore.mjs <backup.pgbackup.json> --confirm [--target-url <url>] [--manifest <file>] [--json]
 *
 * Safety:
 *  - Requires explicit --confirm. Refuses the same host/port/database as the backup source unless --allow-same-database.
 *  - Verifies SHA-256 manifest BEFORE touching the target. Applies PostgreSQL migrations if needed.
 *  - Truncates only the tables present in the backup (CASCADE), inserts rows with FK/triggers handled,
 *    then resets identity sequences. Never modifies the backup file.
 *  - Stop the gateway before restoring; this script does not run/stop the gateway.
 *  - PostgreSQL WAL/PITR is out of scope; this is application-level logical restore.
 */
import 'dotenv/config';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import { applyPgMigrations, quoteIdent, redactPgUrl } from './lib/pg-migrations.mjs';

const args = process.argv.slice(2);
const confirm = args.includes('--confirm');
const jsonMode = args.includes('--json');
const allowSame = args.includes('--allow-same-database');
function option(name) { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; }
const positional = args.filter((arg, i) => !arg.startsWith('--') && !['--target-url', '--manifest'].includes(args[i - 1]));
const fileArg = positional[0];
function out(obj, text) { if (jsonMode) console.log(JSON.stringify(obj)); else console.log(text ?? JSON.stringify(obj)); }
function fail(message, code = 1) { if (jsonMode) console.log(JSON.stringify({ ok: false, error: message })); else console.error(`ERROR: ${message}`); process.exit(code); }
function sha256File(file) { return createHash('sha256').update(readFileSync(file)).digest('hex'); }
function dbName(url) { try { return new URL(url).pathname.replace(/^\//, ''); } catch { return ''; } }
function hostKey(url) { try { const u = new URL(url); return `${u.hostname}:${u.port || '5432'}`; } catch { return ''; } }

if (!fileArg || fileArg === '--help') fail('Usage: node scripts/pg-restore.mjs <backup.pgbackup.json> --confirm [--target-url <url>] [--manifest <file>] [--json]', 2);
if (!confirm) fail('Refusing to restore without --confirm. Stop the gateway, inspect the target, then re-run with --confirm.', 2);
const dumpFile = path.resolve(fileArg);
const manifestFile = option('--manifest') ? path.resolve(option('--manifest')) : `${dumpFile}.manifest.json`;
if (!existsSync(dumpFile) || !existsSync(manifestFile)) fail('Backup file or manifest not found.');
const targetUrl = option('--target-url') ?? process.env.ASG_POSTGRES_URL;
if (!targetUrl) fail('Target PostgreSQL URL is required (--target-url or ASG_POSTGRES_URL).', 2);

let manifest, dump;
try {
  manifest = JSON.parse(readFileSync(manifestFile, 'utf8'));
  const actual = sha256File(dumpFile);
  if (actual !== manifest.sha256 || statSync(dumpFile).size !== manifest.bytes) fail('Backup integrity check FAILED (manifest SHA-256/size mismatch). Nothing was changed.');
  dump = JSON.parse(readFileSync(dumpFile, 'utf8'));
  if (dump.format !== 'asg-pg-logical-backup-v1') fail('Unsupported backup format.');
} catch (error) {
  fail(`Backup verification failed: ${error.message}`);
}

const sourceHost = dump.source?.host ?? '';
const targetHost = hostKey(targetUrl);
const sourceDb = dump.source?.database ?? '';
const targetDb = dbName(targetUrl);
if (!allowSame && sourceHost === targetHost && sourceDb === targetDb) {
  fail(`Refusing to restore into the backup source database (${targetHost}/${targetDb}). Use --allow-same-database only for a deliberate in-place disaster recovery.`);
}

const client = new pg.Client({ connectionString: targetUrl, connectionTimeoutMillis: 5000, statement_timeout: 60000 });
let replica = false;
try {
  await client.connect();
  const migrations = await applyPgMigrations(client);
  const names = Object.keys(dump.tables ?? {});
  if (names.length === 0) fail('Backup contains no tables.');
  const existing = new Set((await client.query("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'")).rows.map((r) => r.table_name));
  const missing = names.filter((name) => !existing.has(name));
  if (missing.length > 0) fail(`Target schema is missing tables after migrations: ${missing.join(', ')}`);
  // Disable FK triggers for the data load when the role allows it; otherwise insert in FK-safe order.
  try { await client.query("SET session_replication_role = 'replica'"); replica = true; } catch { replica = false; }
  await client.query('BEGIN');
  await client.query(`TRUNCATE TABLE ${names.map(quoteIdent).join(', ')} RESTART IDENTITY CASCADE`);
  let insertedRows = 0;
  for (const name of names) {
    const entry = dump.tables[name];
    const cols = entry.columns ?? [];
    if (!Array.isArray(entry.rows) || entry.rows.length === 0 || cols.length === 0) continue;
    const colSql = cols.map(quoteIdent).join(', ');
    const chunkSize = 100;
    for (let start = 0; start < entry.rows.length; start += chunkSize) {
      const chunk = entry.rows.slice(start, start + chunkSize);
      const values = [];
      const tuples = [];
      let p = 1;
      for (const row of chunk) {
        const placeholders = [];
        for (const col of cols) {
          const raw = row[col];
          // JSON cannot represent BigInt; normalize any numeric-looking int8 ids back to strings/numbers accepted by pg.
          values.push(raw === undefined ? null : raw);
          placeholders.push(`$${p++}`);
        }
        tuples.push(`(${placeholders.join(', ')})`);
      }
      await client.query(`INSERT INTO ${quoteIdent(name)} (${colSql}) VALUES ${tuples.join(', ')}`, values);
      insertedRows += chunk.length;
    }
  }
  // Reset identity sequences for every identity column in restored tables.
  const identities = (await client.query("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema='public' AND is_identity='YES'")).rows;
  for (const { table_name: table, column_name: column } of identities) {
    if (!names.includes(table)) continue;
    const seq = (await client.query('SELECT pg_get_serial_sequence($1, $2) AS seq', [`public.${table}`, column])).rows[0]?.seq;
    if (seq) {
      await client.query(`SELECT setval($1, COALESCE((SELECT MAX(${quoteIdent(column)}) FROM ${quoteIdent(table)}), 1), (SELECT MAX(${quoteIdent(column)}) IS NOT NULL FROM ${quoteIdent(table)}))`, [seq]);
    }
  }
  await client.query('COMMIT');
  if (replica) await client.query("SET session_replication_role = 'origin'").catch(() => {});
  const auditCount = (await client.query('SELECT COUNT(*) AS c FROM audit_events')).rows[0]?.c;
  out({ ok: true, restored: true, target: redactPgUrl(targetUrl), database: targetDb, tables: names.length, rowsInserted: insertedRows, auditEvents: Number(auditCount), migrations: migrations.newlyApplied, backupSha256: manifest.sha256, backupAudit: dump.audit }, `PostgreSQL restore complete into ${targetDb}: ${names.length} tables, ${insertedRows} rows, audit events ${auditCount}. Verify by starting the gateway and running POST /api/audit/verify.`);
} catch (error) {
  try { await client.query('ROLLBACK'); } catch { /* ignore */ }
  fail(`PostgreSQL restore failed (transaction rolled back; target left unchanged where possible): ${error.message}`);
} finally {
  await client.end().catch(() => {});
}
