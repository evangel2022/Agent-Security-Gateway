#!/usr/bin/env node
/**
 * Migrate an existing SQLite gateway database to a fresh PostgreSQL database.
 *   node scripts/sqlite-to-postgres.mjs <asg.sqlite> --target-url <postgres-url> --confirm [--json]
 *
 * - Target must be a NEW/empty PostgreSQL database (refuses non-empty target unless --force-empty).
 * - Runs PostgreSQL migrations, loads every application table from the SQLite file read-only,
 *   resets identity sequences and reports row/audit counts. Source file is never modified.
 * - Stop the gateway before migration. SQLite remains supported; this is a one-way data migration.
 */
import 'dotenv/config';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import pg from 'pg';
import { applyPgMigrations, quoteIdent, redactPgUrl } from './lib/pg-migrations.mjs';

const args = process.argv.slice(2);
const jsonMode = args.includes('--json');
const confirm = args.includes('--confirm');
const forceEmpty = args.includes('--force-empty');
function option(name) { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; }
const positional = args.filter((arg, i) => !arg.startsWith('--') && !['--target-url'].includes(args[i - 1]));
const sqliteFile = positional[0] ? path.resolve(positional[0]) : '';
const targetUrl = option('--target-url') ?? process.env.ASG_POSTGRES_URL;
function out(obj, text) { if (jsonMode) console.log(JSON.stringify(obj)); else console.log(text ?? JSON.stringify(obj)); }
function fail(message, code = 1) { if (jsonMode) console.log(JSON.stringify({ ok: false, error: message })); else console.error(`ERROR: ${message}`); process.exit(code); }

if (!sqliteFile || !existsSync(sqliteFile)) fail('Usage: node scripts/sqlite-to-postgres.mjs <asg.sqlite> --target-url <postgres-url> --confirm [--json]', 2);
if (!confirm) fail('Refusing to migrate without --confirm (the target PostgreSQL database will be populated).', 2);
if (!targetUrl) fail('Target PostgreSQL URL is required (--target-url or ASG_POSTGRES_URL).', 2);

let sqlite;
try {
  sqlite = new DatabaseSync(sqliteFile, { readOnly: true });
} catch (error) {
  fail(`Unable to open SQLite source read-only: ${error.message}`);
}
const sourceTables = sqlite.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name <> 'schema_migrations' ORDER BY name").all().map((r) => r.name);
if (sourceTables.length === 0) fail('SQLite source contains no application tables.');
const sourceData = {};
const sourceCounts = {};
for (const table of sourceTables) {
  const rows = sqlite.prepare(`SELECT * FROM ${quoteIdent(table)}`).all();
  const columns = rows.length > 0 ? Object.keys(rows[0]) : sqlite.prepare(`PRAGMA table_info(${quoteIdent(table)})`).all().map((c) => c.name);
  sourceData[table] = { columns, rows };
  sourceCounts[table] = rows.length;
}
const sourceAudit = sourceData.audit_events ? { eventCount: sourceData.audit_events.rows.length, lastEventHash: sourceData.audit_events.rows[sourceData.audit_events.rows.length - 1]?.event_hash ?? null } : null;
sqlite.close();

const client = new pg.Client({ connectionString: targetUrl, connectionTimeoutMillis: 5000, statement_timeout: 60000 });
let replica = false;
try {
  await client.connect();
  const targetDb = new URL(targetUrl).pathname.replace(/^\//, '');
  const existingTables = (await client.query("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'")).rows.map((r) => r.table_name);
  if (existingTables.length > 0 && !forceEmpty) {
    fail(`Target database "${targetDb}" is not empty (${existingTables.length} tables). Use a fresh PostgreSQL database for a clean one-way migration (or --force-empty to overwrite app tables).`);
  }
  const migrations = await applyPgMigrations(client);
  const pgTables = new Set((await client.query("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'")).rows.map((r) => r.table_name));
  const targets = sourceTables.filter((name) => pgTables.has(name));
  const skipped = sourceTables.filter((name) => !pgTables.has(name));
  try { await client.query("SET session_replication_role = 'replica'"); replica = true; } catch { replica = false; }
  await client.query('BEGIN');
  if (targets.length > 0) await client.query(`TRUNCATE TABLE ${targets.map(quoteIdent).join(', ')} RESTART IDENTITY CASCADE`);
  let inserted = 0;
  for (const table of targets) {
    const { rows, columns } = sourceData[table];
    if (!rows.length) continue;
    const colSql = columns.map(quoteIdent).join(', ');
    for (let start = 0; start < rows.length; start += 100) {
      const chunk = rows.slice(start, start + 100);
      const values = [];
      const tuples = [];
      let p = 1;
      for (const row of chunk) {
        const placeholders = [];
        for (const col of columns) { values.push(row[col] === undefined ? null : row[col]); placeholders.push(`$${p++}`); }
        tuples.push(`(${placeholders.join(', ')})`);
      }
      await client.query(`INSERT INTO ${quoteIdent(table)} (${colSql}) VALUES ${tuples.join(', ')}`, values);
      inserted += chunk.length;
    }
  }
  const identities = (await client.query("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema='public' AND is_identity='YES'")).rows;
  for (const { table_name: table, column_name: column } of identities) {
    if (!targets.includes(table)) continue;
    const seq = (await client.query('SELECT pg_get_serial_sequence($1, $2) AS seq', [`public.${table}`, column])).rows[0]?.seq;
    if (seq) await client.query(`SELECT setval($1, COALESCE((SELECT MAX(${quoteIdent(column)}) FROM ${quoteIdent(table)}), 1), (SELECT MAX(${quoteIdent(column)}) IS NOT NULL FROM ${quoteIdent(table)}))`, [seq]);
  }
  await client.query('COMMIT');
  if (replica) await client.query("SET session_replication_role = 'origin'").catch(() => {});
  const targetAudit = (await client.query('SELECT COUNT(*) AS c, (SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1) AS last_hash FROM audit_events')).rows[0];
  const auditMatches = !sourceAudit || (Number(targetAudit.c) === sourceAudit.eventCount && targetAudit.last_hash === sourceAudit.lastEventHash);
  const result = {
    ok: auditMatches, migrated: true, source: path.basename(sqliteFile), target: redactPgUrl(targetUrl),
    tables: targets.length, skippedTables: skipped, rowsInserted: inserted, migrations: migrations.newlyApplied,
    sourceAudit, targetAudit: { eventCount: Number(targetAudit.c), lastEventHash: targetAudit.last_hash }, auditMatches,
  };
  if (!auditMatches) fail(`Audit head/count mismatch after migration: ${JSON.stringify({ sourceAudit, targetAudit: result.targetAudit })}. Review before using the target.`);
  out(result, `SQLite → PostgreSQL migration complete: ${targets.length} tables, ${inserted} rows, audit ${sourceAudit?.eventCount ?? 0} events; head hash matches=${auditMatches}. Start the gateway on the target DB with the original admin credentials and run /api/audit/verify.`);
} catch (error) {
  try { await client.query('ROLLBACK'); } catch { /* ignore */ }
  fail(`SQLite → PostgreSQL migration failed (target transaction rolled back where possible): ${error.message}`);
} finally {
  await client.end().catch(() => {});
}
