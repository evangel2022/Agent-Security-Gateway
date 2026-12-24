/**
 * Applies pending SQL migrations to the configured SQLite database. The gateway
 * also runs migrations automatically at startup; this script supports explicit
 * deployment/migration steps and prints the resulting schema state.
 */
import 'dotenv/config';
import { existsSync, mkdirSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const dbPath = path.resolve(process.env.ASG_DB_PATH ?? './data/asg.sqlite');
if (dbPath !== ':memory:') mkdirSync(path.dirname(dbPath), { recursive: true });
const candidates = [path.resolve('dist-server/migrations'), path.resolve('server/db/migrations')];
const migrationsDir = candidates.find((dir) => existsSync(dir));
if (!migrationsDir) {
  console.error('No migrations directory found (looked for dist-server/migrations and server/db/migrations).');
  process.exit(1);
}
const db = new DatabaseSync(dbPath);
try {
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);');
  const applied = new Set(db.prepare('SELECT version FROM schema_migrations').all().map((row) => row.version));
  const files = readdirSync(migrationsDir).filter((name) => name.endsWith('.sql')).sort();
  const newlyApplied = [];
  for (const file of files) {
    if (applied.has(file)) continue;
    const sql = readFileSync(path.join(migrationsDir, file), 'utf8');
    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec(sql);
      db.prepare('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)').run(file, new Date().toISOString());
      db.exec('COMMIT');
      newlyApplied.push(file);
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }
  const integrity = db.prepare('PRAGMA integrity_check').get();
  console.log(`Database: ${dbPath}`);
  console.log(`Migrations directory: ${migrationsDir}`);
  console.log(`Applied now: ${newlyApplied.length ? newlyApplied.join(', ') : '(none — already current)'}`);
  console.log(`Schema migrations recorded: ${files.length}`);
  console.log(`Integrity check: ${JSON.stringify(integrity)}`);
} finally {
  db.close();
}
