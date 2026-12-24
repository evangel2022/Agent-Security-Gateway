import { Worker } from 'node:worker_threads';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AppConfig } from '../config';
import type { AppDatabase, RunResult } from './database';

/**
 * Synchronous PostgreSQL adapter with the same public surface as AppDatabase.
 * A worker thread owns the async `pg` pool; Atomics.wait bridges each call so
 * existing synchronous policy/approval/audit transactions keep their exact
 * semantics. PostgreSQL is selected with ASG_DB_BACKEND=postgres and
 * ASG_POSTGRES_URL; SQLite remains the default.
 */
export class PostgresAppDatabase {
  readonly backend = 'postgres' as const;
  readonly dbPath: string;
  readonly raw: unknown;
  private readonly worker: Worker;
  private readonly sab: SharedArrayBuffer;
  private readonly ctrl: Int32Array;
  private readonly data: Uint8Array;
  private readonly decoder = new TextDecoder();
  private txDepth = 0;
  private closed = false;
  private readonly requestTimeoutMs: number;

  constructor(config: AppConfig) {
    if (!config.postgresUrl) throw new Error('ASG_POSTGRES_URL is required for PostgreSQL backend.');
    this.dbPath = redactPostgresUrl(config.postgresUrl);
    this.requestTimeoutMs = Math.max(10_000, config.postgresStatementTimeoutMs + 5000);
    const workerPath = join(dirname(fileURLToPath(import.meta.url)), 'postgres-worker.mjs');
    if (!existsSync(workerPath)) {
      throw new Error(`PostgreSQL worker not found at ${workerPath}. Run the build (or keep server/db/postgres-worker.mjs beside the compiled server).`);
    }
    const bytes = 64 * 1024 * 1024;
    this.sab = new SharedArrayBuffer(bytes);
    this.ctrl = new Int32Array(this.sab, 0, 8);
    this.data = new Uint8Array(this.sab, 64);
    this.worker = new Worker(workerPath, {
      workerData: {
        sab: this.sab,
        url: config.postgresUrl,
        poolSize: config.postgresPoolSize,
        connectTimeoutMs: config.postgresConnectTimeoutMs,
        statementTimeoutMs: config.postgresStatementTimeoutMs,
      },
    });
    this.worker.unref();
    const ready = Atomics.wait(this.ctrl, 3, 0, Math.max(15_000, config.postgresConnectTimeoutMs + 8000));
    if (ready === 'timed-out' || Atomics.load(this.ctrl, 3) !== 1) {
      void this.worker.terminate();
      throw new Error('PostgreSQL connection timed out while starting the database bridge.');
    }
    // On initialization failure the worker wrote an error payload and signalled ready.
    if (Atomics.load(this.ctrl, 0) === 1) {
      const response = this.readResponse();
      void this.worker.terminate();
      throw new Error(`PostgreSQL is unavailable: ${String((response as { error?: { message?: string } })?.error?.message ?? 'connection failed')}`);
    }
    this.raw = { exec: (sql: string) => this.exec(sql), close: () => this.close() };
    this.migrate();
  }

  private readResponse(): unknown {
    const ok = Atomics.load(this.ctrl, 1) === 1;
    const length = Atomics.load(this.ctrl, 2);
    const bytes = this.data.slice(0, length);
    Atomics.store(this.ctrl, 0, 0);
    let parsed: unknown;
    try {
      parsed = JSON.parse(this.decoder.decode(bytes));
    } catch {
      throw new Error('Invalid response from PostgreSQL bridge worker.');
    }
    if (!ok) {
      const err = (parsed as { error?: { code?: string; message?: string } })?.error;
      const error = new Error(err?.message ?? 'PostgreSQL operation failed') as Error & { code?: string };
      if (err?.code) error.code = err.code;
      throw error;
    }
    return parsed;
  }

  private send<T>(op: string, payload: Record<string, unknown> = {}, timeoutMs = this.requestTimeoutMs): T {
    if (this.closed) throw new Error('PostgreSQL database is closed.');
    Atomics.store(this.ctrl, 0, 0);
    Atomics.store(this.ctrl, 1, 0);
    Atomics.store(this.ctrl, 2, 0);
    this.worker.postMessage({ op, ...payload });
    const status = Atomics.wait(this.ctrl, 0, 0, timeoutMs);
    if (status === 'timed-out' || Atomics.load(this.ctrl, 0) !== 1) {
      throw new Error(`PostgreSQL operation timed out after ${timeoutMs} ms (${op}).`);
    }
    return this.readResponse() as T;
  }

  private migrate(): void {
    const migrationsDir = join(dirname(fileURLToPath(import.meta.url)), 'migrations-postgres');
    this.exec('CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)');
    if (!existsSync(migrationsDir)) throw new Error(`PostgreSQL migrations directory not found: ${migrationsDir}`);
    const applied = new Set(this.all<{ version: string }>('SELECT version FROM schema_migrations').map((row) => row.version));
    const files = readdirSync(migrationsDir).filter((name) => name.endsWith('.sql')).sort();
    for (const file of files) {
      if (applied.has(file)) continue;
      const sql = readFileSync(join(migrationsDir, file), 'utf8');
      this.tx(() => {
        this.exec(sql);
        this.run('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', file, new Date().toISOString());
      });
    }
  }

  get<T>(sql: string, ...params: unknown[]): T | undefined {
    const result = this.send<{ row: T | null }>('get', { sql, params });
    return result.row ?? undefined;
  }

  all<T>(sql: string, ...params: unknown[]): T[] {
    return this.send<{ rows: T[] }>('all', { sql, params }).rows;
  }

  run(sql: string, ...params: unknown[]): RunResult {
    const result = this.send<{ changes: number; lastInsertRowid: number }>('run', { sql, params });
    return { changes: Number(result.changes ?? 0), lastInsertRowid: Number(result.lastInsertRowid ?? 0) };
  }

  exec(sql: string): void {
    this.send('exec', { sql }, Math.max(this.requestTimeoutMs, 60_000));
  }

  /** Synchronous transaction pinned to one pooled PostgreSQL connection. Same nesting semantics as SQLite. */
  tx<T>(fn: () => T): T {
    if (this.txDepth > 0) {
      this.txDepth += 1;
      try {
        return fn();
      } finally {
        this.txDepth -= 1;
      }
    }
    this.send('txBegin', {});
    this.txDepth = 1;
    try {
      const result = fn();
      this.send('txCommit', {});
      return result;
    } catch (error) {
      try {
        this.send('txRollback', {});
      } catch {
        // A failed rollback must not hide the primary failure.
      }
      throw error;
    } finally {
      this.txDepth = 0;
    }
  }

  ping(): boolean {
    try {
      const result = this.send<{ value: number }>('ping', {}, 5000);
      return Number(result.value) === 1;
    } catch {
      return false;
    }
  }

  stats(): { totalCount: number; idleCount: number; waitingCount: number; serverVersion: string | null; databaseName: string | null; dbSizeBytes: number | null } {
    try {
      return this.send<{ stats: { totalCount: number; idleCount: number; waitingCount: number; serverVersion: string | null; databaseName: string | null; dbSizeBytes: number | null } }>('stats', {}, 5000).stats;
    } catch {
      return { totalCount: 0, idleCount: 0, waitingCount: 0, serverVersion: null, databaseName: null, dbSizeBytes: null };
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      Atomics.store(this.ctrl, 0, 0);
      this.worker.postMessage({ op: 'close' });
      Atomics.wait(this.ctrl, 0, 0, 3000);
    } catch {
      // best effort; terminate below
    }
    try { void this.worker.terminate(); } catch { /* ignore */ }
  }
}

export function redactPostgresUrl(url: string): string {
  try {
    const parsed = new URL(url);
    parsed.username = parsed.username ? '***' : '';
    parsed.password = parsed.password ? '***' : '';
    return parsed.toString().replace(/\*\*\*:\*\*\*@/, '***@').replace(/\/$/, '');
  } catch {
    return 'postgresql://[unparseable-url]';
  }
}

/** Structural compatibility with AppDatabase for the existing synchronous service layer. */
export type GatewayDatabase = AppDatabase | PostgresAppDatabase;
