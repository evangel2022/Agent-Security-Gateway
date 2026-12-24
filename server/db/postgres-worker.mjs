/**
 * Synchronous PostgreSQL bridge worker for Agent Security Gateway V1.1.0.
 *
 * The gateway's service layer is intentionally synchronous (SQLite-style
 * get/all/run/tx). This worker owns the async `pg` pool and exposes it to the
 * main thread through a SharedArrayBuffer + Atomics.wait, preserving the exact
 * synchronous transaction semantics (including BEGIN/COMMIT/ROLLBACK around a
 * synchronous callback). Only one request is in flight at a time; this is a
 * single-node gateway and main-thread blocking is bounded by statement_timeout.
 *
 * No secrets are logged. SQL parameters use $1..$n in PostgreSQL; the bridge
 * translates the gateway's `?` placeholders and only the small set of SQLite
 * compatibility constructs that the codebase uses (`INSERT OR IGNORE`).
 */
import { parentPort, workerData } from 'node:worker_threads';
import pg from 'pg';

const { Pool, types } = pg;
// int8 (COUNT(*), BIGINT identity ids) -> JS number for parity with SQLite.
types.setTypeParser(20, (value) => Number.parseInt(value, 10));
types.setTypeParser(1700, (value) => Number.parseFloat(value));

const { sab, url, poolSize, connectTimeoutMs, statementTimeoutMs } = workerData;
const ctrl = new Int32Array(sab, 0, 8);
const data = new Uint8Array(sab, 64);
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function writeResponse(ok, payload) {
  let encoded;
  try {
    encoded = encoder.encode(JSON.stringify(payload));
  } catch (error) {
    encoded = encoder.encode(JSON.stringify({ error: { message: `Response serialization failed: ${error?.message ?? error}` } }));
    ok = false;
  }
  if (encoded.length > data.length) {
    encoded = encoder.encode(JSON.stringify({ error: { message: `Response too large for PostgreSQL bridge (${encoded.length} bytes > ${data.length}).` } }));
    ok = false;
  }
  data.set(encoded, 0);
  Atomics.store(ctrl, 1, ok ? 1 : 0);
  Atomics.store(ctrl, 2, encoded.length);
  Atomics.store(ctrl, 0, 1);
  Atomics.notify(ctrl, 0);
}

function signalReady(ok, error) {
  if (!ok) writeResponse(false, { error });
  Atomics.store(ctrl, 3, 1);
  Atomics.notify(ctrl, 3);
}

function translate(sql) {
  let text = String(sql);
  const trimmed = text.trimStart();
  const isInsertOrIgnore = /^INSERT\s+OR\s+IGNORE\s+INTO/i.test(trimmed);
  if (isInsertOrIgnore) text = text.replace(/^(\s*)INSERT\s+OR\s+IGNORE\s+INTO/i, '$1INSERT INTO');

  // Translate ? placeholders outside single/double quoted literals and comments.
  let out = '';
  let index = 0;
  let param = 0;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < text.length) {
        const c = text[i];
        out += c;
        if (c === quote) {
          if (text[i + 1] === quote) {
            out += text[i + 1];
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === '-' && text[i + 1] === '-') {
      while (i < text.length && text[i] !== '\n') { out += text[i]; i += 1; }
      continue;
    }
    if (ch === '?') {
      param += 1;
      out += `$${param}`;
      i += 1;
      continue;
    }
    out += ch;
    i += 1;
  }
  index = out.length;
  void index;
  if (isInsertOrIgnore && !/\bON\s+CONFLICT\b/i.test(out)) out = `${out.trimEnd()} ON CONFLICT DO NOTHING`;
  return out;
}

let pool;
let pinned = null;
let inTx = false;

async function handle(message) {
  const { op, sql, params = [] } = message;
  if (op === 'txBegin') {
    if (inTx) throw new Error('Nested PostgreSQL transaction bridge begin is not allowed.');
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      pinned = client;
      inTx = true;
      return { ok: true };
    } catch (error) {
      client.release();
      throw error;
    }
  }
  if (op === 'txCommit') {
    if (!inTx || !pinned) throw new Error('No active PostgreSQL transaction to commit.');
    try {
      await pinned.query('COMMIT');
      return { ok: true };
    } finally {
      pinned.release();
      pinned = null;
      inTx = false;
    }
  }
  if (op === 'txRollback') {
    if (!inTx || !pinned) return { ok: true };
    try {
      try { await pinned.query('ROLLBACK'); } catch { /* connection may be gone */ }
      return { ok: true };
    } finally {
      try { pinned.release(); } catch { /* ignore */ }
      pinned = null;
      inTx = false;
    }
  }
  if (op === 'exec') {
    if (/^\s*(BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)\b/i.test(sql)) throw new Error('Transaction control is managed by the bridge, not exec().');
    const client = pinned ?? pool;
    const res = await client.query(sql);
    return { ok: true, rowCount: Array.isArray(res) ? 0 : (res.rowCount ?? 0) };
  }
  if (op === 'query' || op === 'get' || op === 'all' || op === 'run') {
    const text = translate(sql);
    const client = pinned ?? pool;
    const res = await client.query(text, params);
    if (op === 'run') return { ok: true, changes: res.rowCount ?? 0, lastInsertRowid: 0 };
    if (op === 'get') return { ok: true, row: res.rows?.[0] ?? null };
    return { ok: true, rows: res.rows ?? [] };
  }
  if (op === 'ping') {
    const res = await pool.query('SELECT 1 AS ok');
    return { ok: true, value: res.rows?.[0]?.ok ?? 1 };
  }
  if (op === 'stats') {
    let serverVersion = null;
    let dbSizeBytes = null;
    let databaseName = null;
    try {
      const v = await pool.query('SELECT version() AS version, current_database() AS db, pg_database_size(current_database()) AS size');
      serverVersion = String(v.rows[0].version).split(' ').slice(0, 2).join(' ');
      databaseName = v.rows[0].db;
      dbSizeBytes = Number(v.rows[0].size);
    } catch { /* stats are best effort */ }
    return { ok: true, stats: { totalCount: pool.totalCount, idleCount: pool.idleCount, waitingCount: pool.waitingCount, serverVersion, databaseName, dbSizeBytes } };
  }
  if (op === 'close') {
    if (pinned) { try { await pinned.query('ROLLBACK'); } catch { /* ignore */ } try { pinned.release(); } catch { /* ignore */ } pinned = null; inTx = false; }
    await pool.end();
    return { ok: true, closing: true };
  }
  throw new Error(`Unsupported PostgreSQL bridge operation: ${String(op)}`);
}

parentPort.on('message', async (message) => {
  try {
    const result = await handle(message);
    if (result?.closing) {
      writeResponse(true, { ok: true });
      setImmediate(() => process.exit(0));
      return;
    }
    writeResponse(true, result);
  } catch (error) {
    const code = error?.code ? String(error.code) : undefined;
    let messageText = String(error?.message ?? error);
    // Defensive: never echo the connection URL/password into the main thread error.
    if (url) {
      messageText = messageText.replaceAll(url, '[postgres-url-redacted]');
      try {
        const parsed = new URL(url);
        if (parsed.password) messageText = messageText.replaceAll(decodeURIComponent(parsed.password), '[redacted]');
      } catch { /* ignore */ }
    }
    writeResponse(false, { error: { ...(code ? { code } : {}), message: messageText.slice(0, 500) } });
  }
});

(async () => {
  try {
    pool = new Pool({
      connectionString: url,
      max: Math.max(1, Number(poolSize) || 8),
      connectionTimeoutMillis: Math.max(250, Number(connectTimeoutMs) || 5000),
      statement_timeout: Math.max(500, Number(statementTimeoutMs) || 10000),
      query_timeout: Math.max(1000, (Number(statementTimeoutMs) || 10000) + 5000),
      idleTimeoutMillis: 30_000,
      application_name: 'agent-security-gateway',
    });
    pool.on('error', () => { /* pool errors surface through queries; never log connection secrets */ });
    await pool.query('SELECT 1');
    signalReady(true);
  } catch (error) {
    signalReady(false, { message: String(error?.message ?? error).replace(/postgres(?:ql)?:\/\/[^\s]+/gi, '[postgres-url-redacted]').slice(0, 400) });
    setTimeout(() => process.exit(1), 50);
  }
})();
