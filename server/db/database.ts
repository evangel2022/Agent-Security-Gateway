import { DatabaseSync } from 'node:sqlite';
import { existsSync, mkdirSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AppConfig } from '../config';
import { PostgresAppDatabase } from './postgres-database';

type SqlValue = string | number | bigint | null | Uint8Array;

export interface RunResult {
  changes: number;
  lastInsertRowid: number | bigint;
}

export class AppDatabase {
  readonly raw: DatabaseSync;
  readonly backend: 'sqlite' | 'postgres' = 'sqlite';
  private txDepth = 0;
  readonly dbPath: string;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.raw = new DatabaseSync(dbPath);
    this.raw.exec('PRAGMA foreign_keys = ON;');
    this.raw.exec('PRAGMA busy_timeout = 5000;');
    if (dbPath !== ':memory:') {
      this.raw.exec('PRAGMA journal_mode = WAL;');
      this.raw.exec('PRAGMA synchronous = NORMAL;');
    }
    this.migrate();
  }

  private migrate(): void {
    const migrationsDir = join(dirname(fileURLToPath(import.meta.url)), 'migrations');
    this.raw.exec('CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);');
    const applied = new Set(
      (this.all<{ version: string }>('SELECT version FROM schema_migrations').map((row) => row.version)),
    );
    if (!existsSync(migrationsDir)) {
      throw new Error(`Database migrations directory not found: ${migrationsDir}`);
    }
    const files = readdirSync(migrationsDir)
      .filter((name) => name.endsWith('.sql'))
      .sort();
    for (const file of files) {
      if (applied.has(file)) continue;
      const sql = readFileSync(join(migrationsDir, file), 'utf8');
      this.tx(() => {
        this.raw.exec(sql);
        this.run('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', file, new Date().toISOString());
      });
    }
  }

  get<T>(sql: string, ...params: SqlValue[]): T | undefined {
    return this.raw.prepare(sql).get(...params) as T | undefined;
  }

  all<T>(sql: string, ...params: SqlValue[]): T[] {
    return this.raw.prepare(sql).all(...params) as T[];
  }

  run(sql: string, ...params: SqlValue[]): RunResult {
    const result = this.raw.prepare(sql).run(...params);
    return { changes: Number(result.changes), lastInsertRowid: result.lastInsertRowid };
  }

  exec(sql: string): void {
    this.raw.exec(sql);
  }

  /** Synchronous immediate transaction. Never hold across an await. */
  tx<T>(fn: () => T): T {
    if (this.txDepth > 0) {
      this.txDepth += 1;
      try {
        return fn();
      } finally {
        this.txDepth -= 1;
      }
    }
    this.raw.exec('BEGIN IMMEDIATE');
    this.txDepth = 1;
    try {
      const result = fn();
      this.raw.exec('COMMIT');
      return result;
    } catch (error) {
      try {
        this.raw.exec('ROLLBACK');
      } catch {
        // A failed rollback should not hide the primary failure.
      }
      throw error;
    } finally {
      this.txDepth = 0;
    }
  }

  close(): void {
    try {
      this.raw.close();
    } catch {
      // already closed
    }
  }
}

export function openDatabase(config: AppConfig): AppDatabase {
  if (config.dbBackend === 'postgres') {
    // PostgresAppDatabase exposes the identical synchronous get/all/run/exec/tx surface.
    return new PostgresAppDatabase(config) as unknown as AppDatabase;
  }
  return new AppDatabase(config.dbPath);
}
