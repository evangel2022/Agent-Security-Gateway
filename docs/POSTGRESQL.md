# PostgreSQL 16 Backend

V1.1.0 adds PostgreSQL 16 as a supported persistence backend alongside SQLite. SQLite remains the default. PostgreSQL was verified against an isolated local PostgreSQL 16.16 (`postgres:16-alpine`) instance; external managed PostgreSQL, HA and PITR were not tested.

## Configuration

```dotenv
ASG_DB_BACKEND=postgres
ASG_POSTGRES_URL=postgres://asg:<strong-password>@127.0.0.1:55432/asg
ASG_POSTGRES_POOL_SIZE=8
ASG_POSTGRES_CONNECT_TIMEOUT_MS=5000
ASG_POSTGRES_STATEMENT_TIMEOUT_MS=10000
```

| Variable | Default | Notes |
|---|---|---|
| `ASG_DB_BACKEND` | `sqlite` | `sqlite` or `postgres`; invalid values fail config validation |
| `ASG_POSTGRES_URL` | — | Required for PostgreSQL; never logged or returned (ops status shows a redacted URL) |
| `ASG_POSTGRES_POOL_SIZE` | `8` | Connection pool maximum |
| `ASG_POSTGRES_CONNECT_TIMEOUT_MS` | `5000` | Connection timeout |
| `ASG_POSTGRES_STATEMENT_TIMEOUT_MS` | `10000` | Server-side statement timeout; bridge call timeout adds margin |

There is **no silent SQLite fallback** when PostgreSQL is selected: an unavailable database fails startup explicitly. For non-loopback connections use TLS (`sslmode=require` or stricter); the ops config check warns when a remote URL has no TLS mode. The connection URL is secrets-bearing; keep `.env` local.

## Quick start

```powershell
# Optional isolated local PostgreSQL (never expose this port publicly).
docker run -d --name asg-pg --label asg.project=agent-security-gateway `
  -p 127.0.0.1:55432:5432 `
  -e POSTGRES_USER=asg -e POSTGRES_PASSWORD='<strong-random-password>' -e POSTGRES_DB=asg `
  postgres:16-alpine

# Configure .env as above, then:
npm run pg:migrate     # optional; startup also applies pending migrations
npm run start
curl.exe -sS http://127.0.0.1:8787/health
```

The gateway applies pending migrations at startup, one transaction per migration. Migrations create tables, identity columns, indexes, append-only triggers and policy-version guards. First install is intended for a DB owner role; use a dedicated database and credentials.

## Design

The existing service layer is synchronous (`db.get/all/run/exec/tx`). Rather than rewrite every service to async, V1.1.0 uses a synchronous adapter with the same public surface:

- `server/db/postgres-database.ts` — `PostgresAppDatabase` implements the same methods as the SQLite adapter; `openDatabase()` selects it from config.
- `server/db/postgres-worker.mjs` — a worker thread owns the `pg` pool. Each call is bridged to the main thread with `SharedArrayBuffer` + `Atomics.wait`. One operation is in flight at a time, so DB calls serialize per gateway process (consistent with the single-node design).
- `tx()` pins one pooled client and issues `BEGIN`/`COMMIT`/`ROLLBACK`; nested `tx()` calls join the outer transaction. An error rolls back the whole transaction. This preserves atomic approval consumption, policy publishing and audit chaining.
- Placeholders `?` are translated to `$n` by a quote-aware scanner; `INSERT OR IGNORE` becomes `INSERT ... ON CONFLICT DO NOTHING`. `int8`/`numeric` results are parsed as JS numbers for SQLite parity.
- Identity lookup uses explicit queries for the two audit/detection insert sites that previously relied on SQLite `lastInsertRowid`; retention uses ISO timestamp comparison and `information_schema` instead of SQLite `datetime()` / `PRAGMA table_info` / `rowid`.

### Schema

- SQLite migrations remain the frozen source for shared schema; `scripts/generate-pg-migrations.mjs` generates `server/db/migrations-postgres/` with PostgreSQL identity columns, `DOUBLE PRECISION`, seed-expression translations and PostgreSQL trigger functions.
- Nine migrations: initial schema, indexes/append-only triggers, policy-version guard, RBAC seed, identity V1.1, providers, MCP, audit/ops, detection. PostgreSQL creates 48 tables including `schema_migrations`.
- Append-only enforcement is in the database: `BEFORE UPDATE/DELETE` triggers on `audit_events` and immutable policy-version triggers reject modification, including for the table owner/superuser. An attempted direct UPDATE/DELETE in the test suite fails.
- `schema_migrations` records applied files. `scripts/build-server.mjs` copies `migrations-postgres/` and `postgres-worker.mjs` next to `dist-server/index.mjs`; the packaged release includes them.

### Ops and health

`GET /health` and `/api/ops/status` work under PostgreSQL and report `backend: postgres`, engine/server version, database name, redacted connection identity and pool counts. `GET /api/ops/config-check` reports PostgreSQL configuration/TLS guidance without secrets. SQLite-specific online backup, backup verification and PRAGMA maintenance actions return `501 PG_BACKUP_CLI_ONLY` under PostgreSQL (and the console hides them).

## Backup, verify and restore

PostgreSQL uses application-level logical backup rather than SQLite `VACUUM INTO`:

```powershell
npm run pg:backup -- --out artifacts/pg-backups --json
# -> artifacts/pg-backups/asg-pg-<timestamp>.pgbackup.json + <file>.manifest.json

npm run pg:backup -- --verify artifacts/pg-backups/<file>.pgbackup.json --json

# Stop the gateway first. Restore into a separate fresh database:
npm run pg:restore -- artifacts/pg-backups/<file>.pgbackup.json --target-url "postgres://asg:<password>@127.0.0.1:55432/asg_restore" --confirm --json
```

**Backup:** opens a `REPEATABLE READ READ ONLY` snapshot, reads all public base tables, schema migration list and audit count/head, writes JSON and a sidecar manifest (file bytes, SHA-256, table row counts). It is a logical snapshot, not a `pg_dump` archive and not a substitute for PostgreSQL WAL archiving/PITR.

**Verify:** recomputes SHA-256/size against the manifest and checks the format/table counts; tampered copies are rejected.

**Restore:**

- Requires explicit `--confirm`; verifies the manifest before changing the target; applies missing migrations; refuses a non-migrated schema mismatch.
- Refuses to restore into the backup's source host/port/database unless `--allow-same-database` is explicitly passed (deliberate disaster recovery).
- Opens a target transaction, truncates only tables present in the backup (`RESTART IDENTITY CASCADE`), loads rows, resets identity sequences and commits. With a role that allows it, FK/trigger enforcement is suspended for the data load; otherwise insert ordering/FKs matter. Stop the gateway first.
- Does not modify the backup file. After restore, start the gateway and verify `/api/audit/verify` plus pending approvals/policies.

The V1.1.0 backup/restore rehearsal (automated and manual) verified: consistent backup of a live gateway, MANIFEST/SHA-256 verification, tamper refusal, source-restore guard, restore into a fresh database, audit chain validity after boot (including the post-restore login event), preserved pending approval, exactly-one execution after restored approval and replay rejection.

## SQLite → PostgreSQL migration

One-way migration for an existing SQLite database:

```powershell
# Stop the gateway first. Target must be a fresh PostgreSQL database.
npm run migrate:sqlite-to-pg -- data/asg.sqlite --target-url "postgres://asg:<password>@127.0.0.1:55432/asg" --confirm --json
```

- Opens the SQLite source read-only; applies PostgreSQL schema/migrations to the target.
- Refuses a non-empty target unless `--force-empty` is explicitly supplied.
- Loads all shared tables in one target transaction, resets identity sequences, and compares audit event count + head hash. If the head/count does not match, it reports failure.
- Preserves V1.0→V1.1 upgrade state: V1.0 admin is upgraded to `super_admin` at gateway start; all audit events remain verifiable. Verified in V1.1.0 with archived V1.0 and V1.1 SQLite databases.
- No PostgreSQL→SQLite downgrade tool is provided. Keep the SQLite source/backup for rollback.

## Verification scope

- Fresh install/migrations/seed/role bootstrap; config validation; explicit startup failure when PostgreSQL is unreachable.
- RBAC/CSRF and direct DB-layer append-only/policy-version trigger enforcement.
- Gateway policy, MCP discovery/search, approval → single execution → replay rejection, audit verify, ops backend reporting and redacted URL.
- Transaction rollback of settings + nested audit append; committed transactions; audit count/head unchanged on rollback.
- Eight concurrent chat requests, two concurrent redemptions of the same approval (one execution + one `APPROVAL_REPLAY`), audit chain verification and restart persistence.
- PostgreSQL logical backup/restore (audit chain + pending approval preserved), tamper/source guards; SQLite→PostgreSQL migration with audit count/head preserved and gateway verification.
- Manual/operational evidence: isolated container stop/start (readiness 503 during outage; login/chat fail closed with no model choices; after restart login/audit/chat recover); V1.0 and V1.1 SQLite backups migrated and verified on PostgreSQL.

## Limitations

- **Single node only.** No HA, replication, failover, clustering, connection proxy or leader election. In-process rate limits/archive scheduler are per gateway process. Do not run multiple gateway instances against one database expecting coordinated limits.
- The synchronous bridge serializes DB calls per gateway process. Performance numbers in README/CHANGELOG are SQLite only; PostgreSQL throughput was not benchmarked.
- **No WAL archiving / PITR / point-in-time restore / streaming replication.** Logical backup/restore is application-level and is not a full PostgreSQL backup strategy. Use your PostgreSQL operator tooling (`pg_dump`, WAL archiving, managed backups) for production-grade PITR if needed.
- Backup/restore is tested only for the supplied schema and local PostgreSQL 16.16. Large databases, long-running transactions, logical replication, custom extensions, RLS, event triggers and non-public schemas were not tested.
- Migration from SQLite is one-way and requires downtime. No PG→SQLite downgrade.
- Real external managed PostgreSQL (cloud IAM/auth, TLS certificate verification variants, network latency/failover) was not tested. Loopback PostgreSQL was tested without TLS; TLS config is operator responsibility.
- SQLite-only ops maintenance/backup HTTP endpoints intentionally return 501 under PostgreSQL; use CLI scripts. Restoration is never exposed over HTTP.
