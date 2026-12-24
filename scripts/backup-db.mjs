/**
 * Online SQLite backup using VACUUM INTO (consistent snapshot, safe while the gateway is running).
 * Writes artifacts/backups/asg-<timestamp>.sqlite and prints its SHA-256.
 */
import 'dotenv/config';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const dbPath = path.resolve(process.env.ASG_DB_PATH ?? './data/asg.sqlite');
if (!existsSync(dbPath)) {
  console.error(`Database not found: ${dbPath}`);
  process.exit(1);
}
const backupDir = path.resolve(process.env.ASG_BACKUP_DIR ?? './artifacts/backups');
mkdirSync(backupDir, { recursive: true });
const stamp = new Date().toISOString().replace(/[:.]/g, '-');
const destination = path.join(backupDir, `asg-${stamp}.sqlite`);
const db = new DatabaseSync(dbPath);
try {
  db.exec('PRAGMA busy_timeout = 5000;');
  const escaped = destination.replaceAll("'", "''");
  db.exec(`VACUUM INTO '${escaped}'`);
} finally {
  db.close();
}
const sha256 = createHash('sha256').update(readFileSync(destination)).digest('hex');
console.log(`Backup written: ${destination}`);
console.log(`SHA-256: ${sha256}`);
console.log('Restore steps: stop the gateway, move the current data/asg.sqlite aside (and any -wal/-shm), copy this file to ASG_DB_PATH, then start and run /health and POST /api/audit/verify.');
