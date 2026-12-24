/** Shared PostgreSQL migration runner for CLI scripts (pg-migrate / pg-restore). */
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

export const PG_MIGRATIONS_DIR = path.resolve('server/db/migrations-postgres');

export async function applyPgMigrations(client, { log = () => {} } = {}) {
  await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)');
  const applied = new Set((await client.query('SELECT version FROM schema_migrations')).rows.map((row) => row.version));
  const files = readdirSync(PG_MIGRATIONS_DIR).filter((name) => name.endsWith('.sql')).sort();
  const newlyApplied = [];
  for (const file of files) {
    if (applied.has(file)) continue;
    const sql = readFileSync(path.join(PG_MIGRATIONS_DIR, file), 'utf8');
    await client.query('BEGIN');
    try {
      await client.query(sql);
      await client.query('INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)', [file, new Date().toISOString()]);
      await client.query('COMMIT');
      newlyApplied.push(file);
      log(`applied ${file}`);
    } catch (error) {
      await client.query('ROLLBACK').catch(() => {});
      throw new Error(`PostgreSQL migration ${file} failed: ${error.message}`);
    }
  }
  return { appliedBefore: [...applied], newlyApplied, total: files.length };
}

export function redactPgUrl(url) {
  try {
    const parsed = new URL(url);
    parsed.username = parsed.username ? '***' : '';
    parsed.password = parsed.password ? '***' : '';
    return parsed.toString().replace(/\*\*\*:\*\*\*@/, '***@');
  } catch {
    return 'postgresql://[unparseable-url]';
  }
}

export function quoteIdent(name) {
  return `"${String(name).replaceAll('"', '""')}"`;
}
