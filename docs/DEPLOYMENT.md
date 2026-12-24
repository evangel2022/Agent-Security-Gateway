# Deployment & Operations

Scope: self-hosted single-node deployment of Agent Security Gateway V1.1.0. For the PostgreSQL adapter details see [PostgreSQL](POSTGRESQL.md); for the security model see [SECURITY.md](SECURITY.md).

## Requirements

- **OS:** Windows, macOS or Linux. Verified on Windows x64; runtime scripts are Node-based.
- **Node.js:** 22.5+ (built-in `node:sqlite`); verified on Node 26.13.0 and npm 11.20.0.
- **PostgreSQL (optional):** PostgreSQL 16+ (verified 16.16 in `postgres:16-alpine`). Docker is optional.
- **Browser:** current Chromium-based browser for the console and Playwright checks.
- **Network:** gateway binds loopback by default. A reverse proxy (nginx/Caddy or equivalent) is required for HTTPS exposure.
- **Public source release:** `agent-security-gateway-v1.1.0-public.zip` contains the tracked source, tests, configuration and public docs/images; it does **not** include `node_modules`, `dist/` or `.env`. Run `npm ci` and `npm run build` after extraction. A Git checkout follows the same steps.

## Install

### From the public source release archive

```powershell
expand-archive .\agent-security-gateway-v1.1.0-public.zip -DestinationPath .
cd .\agent-security-gateway-v1.1.0-public
npm ci                 # install dependencies from package-lock.json
npm run build          # build the console (dist/) and server (dist-server/)
npm run setup          # creates .env if absent (random secrets + admin password); never overwrites
npm run config-check   # validates env and probes local health (warnings are expected if not started)
npm run start          # http://127.0.0.1:8787
```

### From source

```powershell
npm ci
npm run build
npm run setup
npm run config-check
npm run start
```

Commands below work in both release and source layouts. `npm run setup` never prints generated secrets; read `ASG_ADMIN_USERNAME` / `ASG_ADMIN_PASSWORD` from the local `.env` to sign in. Do not commit `.env`.

## Configuration

The gateway reads `.env` (via `dotenv`) and process environment. Environment overrides `.env`. `npm run config-check` and `GET /api/ops/config-check` validate presence/length/shape only and never return secret values.

### Core variables

| Variable | Default | Purpose |
|---|---|---|
| `ASG_ENV` | `local` (`production` when `NODE_ENV=production`) | `local`, `test` or `production`; production applies stricter validation and higher-severity warnings |
| `ASG_HOST` / `ASG_PORT` | `127.0.0.1` / `8787` | Bind address/port; keep loopback behind a reverse proxy |
| `ASG_DATA_DIR` | `./data` | Local data directory |
| `ASG_DB_PATH` | `<dataDir>/asg.sqlite` | SQLite database path (ignored when PostgreSQL backend is selected) |
| `ASG_ADMIN_USERNAME` / `ASG_ADMIN_PASSWORD` | `admin` / required | Bootstrap administrator; password ≥12 chars in production |
| `ASG_SESSION_SECRET` / `ASG_API_KEY_PEPPER` | required, ≥32 chars | Session signing material / API-key hashing pepper; use 64-hex random values |
| `ASG_CREDENTIAL_KEY` | derived from pepper if absent | AES-256-GCM key material for provider/OIDC/MCP/TOTP secrets; set a dedicated 64-hex value in production |
| `ASG_SERVE_STATIC` / `ASG_STATIC_DIR` | `true` / `./dist` | Serve the built console |
| `ASG_PUBLIC_ORIGIN` | unset | Browser-facing origin, e.g. `https://asg.example.com`; HTTPS enables Secure cookies + HSTS |
| `ASG_TRUSTED_PROXIES` | empty | Comma-separated proxy IPs/CIDRs trusted for `X-Forwarded-For`; empty = trust none; wildcard rejected |
| `ASG_MAX_BODY_BYTES` | `1048576` | Request body cap |
| `ASG_MAX_CONCURRENCY` | `32` | In-flight request cap; excess returns 503 by design |
| `ASG_GATEWAY_RATE_PER_MIN` / `ASG_ADMIN_RATE_PER_MIN` | `600` / `1200` | In-process per-client/IP sliding-window limits; `0` disables |
| `ASG_APPROVAL_TTL_SECONDS` | `1800` | Approval expiry window |
| `ASG_AUDIT_RETENTION_DAYS` | `30` | Retention preview/purge window (audit events are never purged) |
| `ASG_NETWORK_ALLOWLIST` | `docs.asg.demo` | Allowed network targets for controlled web access |
| `ASG_BACKUP_DIR` | `./artifacts/backups` | SQLite backup directory |

### Upstream/provider and demo fixtures

| Variable | Local demo default | Production guidance |
|---|---|---|
| `ASG_UPSTREAM_BASE_URL` | `http://127.0.0.1:8092/v1` | Your OpenAI-compatible HTTPS endpoint |
| `ASG_UPSTREAM_API_KEY` | local mock placeholder | Your real provider key (never commit) |
| `ASG_UPSTREAM_TIMEOUT_MS` | `15000` | Set for your provider latency |
| `ASG_ENABLE_MOCK_UPSTREAM` / `ASG_MOCK_UPSTREAM_PORT` | `true` / `8092` | `false`; never expose mock upstream |
| `ASG_ENABLE_LOCAL_MCP` / `ASG_LOCAL_MCP_PORT` | `true` / `8093` | `false`; configure real MCP servers in the console or API |
| `ASG_ENABLE_MOCK_IDP` / `ASG_MOCK_IDP_PORT` | `true` / `8094` | `false`; configure a real OIDC provider |
| `ASG_ENABLE_MOCK_DETECTOR` / `ASG_MOCK_DETECTOR_PORT` | `true` / `8095` | `false`; optionally configure an authorized model-assisted endpoint |

The local `.env` created by `setup` mirrors `.env.example` and enables loopback fixtures. They are demos/regression fixtures, not production services.

### PostgreSQL and archive/alert variables

See [PostgreSQL](POSTGRESQL.md) for `ASG_DB_BACKEND=postgres`, `ASG_POSTGRES_URL`, `ASG_POSTGRES_POOL_SIZE`, `ASG_POSTGRES_CONNECT_TIMEOUT_MS`, `ASG_POSTGRES_STATEMENT_TIMEOUT_MS`.

| Variable | Default | Purpose |
|---|---|---|
| `ASG_AUDIT_ARCHIVE_DIR` | `artifacts/audit-archive` | Local sealed-batch archive root |
| `ASG_AUDIT_ARCHIVE_INTERVAL_SECONDS` | `0` | Periodic archive scheduler interval; `0` disables |
| `ASG_AUDIT_ALERT_WEBHOOK_URL` | unset | Optional HTTP endpoint for archive/anchor failure alerts (no secrets in payload) |
| `ASG_AUDIT_ANCHOR_URL` | unset | Optional external anchor endpoint receiving a batch digest |
| `ASG_AUDIT_ANCHOR_TIMEOUT_MS` | `1500` | Anchor request timeout |

## SQLite single node

1. Ensure `ASG_DB_BACKEND=sqlite` (default) and `ASG_DB_PATH` points to a local file (default `data/asg.sqlite`).
2. `npm run setup` / review `.env`; run `npm run config-check`.
3. Optional: `npm run db:migrate` (migrations also run automatically at startup).
4. Start: `npm run start` (after `npm run build`) or `npm run dev` (development).
5. Verify:

```powershell
npm run health
curl.exe -sS http://127.0.0.1:8787/health
curl.exe -sS http://127.0.0.1:8787/health/ready
```

6. Open `http://127.0.0.1:8787`, sign in with the bootstrap admin from `.env`, then enrol MFA and set your production policy.

SQLite uses WAL mode and append-only triggers. Only one gateway process should write to a given database file.

Run `npm run seed:demo` in a second terminal only for a local demo; it drives real API traffic and writes synthetic registry/demo data plus `data/demo-credentials.json`.

## TLS / HTTPS reverse proxy

The gateway itself serves loopback HTTP. Terminate TLS at an operator-managed reverse proxy; never expose port 8787 directly to untrusted networks.

```dotenv
ASG_ENV=production
ASG_HOST=127.0.0.1
ASG_PORT=8787
ASG_SERVE_STATIC=true
ASG_PUBLIC_ORIGIN=https://asg.example.com
ASG_TRUSTED_PROXIES=127.0.0.1
```

Proxy requirements:

- Forward `Host`; set `X-Forwarded-Proto`; **overwrite** `X-Forwarded-For` with the connecting client address (do not append untrusted input).
- Only list the actual proxy peer address(es) in `ASG_TRUSTED_PROXIES`. Wildcards/`*`/`all` are rejected. If empty, proxy headers are ignored and the client IP is the proxy address.
- Keep the gateway bound to loopback; only publish the proxy TLS listener.
- Terminate TLS 1.2/1.3, add HSTS (the gateway also emits HSTS when `ASG_PUBLIC_ORIGIN` is HTTPS), redirect HTTP→HTTPS, and set a body limit at least as large as `ASG_MAX_BODY_BYTES`.
- Do not add permissive CORS. Admin APIs are same-origin.

Templates: [`deploy/nginx/asg.conf.example`](../deploy/nginx/asg.conf.example) and [`deploy/Caddyfile.example`](../deploy/Caddyfile.example).

V1.1.0 was tested end-to-end with a real local Node HTTPS reverse proxy: self-signed test CA on loopback, Secure/HttpOnly/SameSite cookies, HSTS, CSRF/immutable Origin checks, gateway and MCP traffic through TLS, body limit 413, rate limit 429, trusted-proxy source IP, and untrusted-client `X-Forwarded-For` spoof rejection. The nginx/Caddy templates were **not executed** as separate binaries in this delivery; validate them in your ingress environment.

## PostgreSQL deployment

```powershell
# Example isolated container on loopback (use your own strong password).
docker run -d --name asg-pg --label asg.project=agent-security-gateway `
  -p 127.0.0.1:55432:5432 `
  -e POSTGRES_USER=asg -e POSTGRES_PASSWORD='<strong-random-password>' -e POSTGRES_DB=asg `
  postgres:16-alpine
```

```dotenv
ASG_DB_BACKEND=postgres
ASG_POSTGRES_URL=postgres://asg:<strong-random-password>@127.0.0.1:55432/asg
ASG_POSTGRES_POOL_SIZE=8
ASG_POSTGRES_CONNECT_TIMEOUT_MS=5000
ASG_POSTGRES_STATEMENT_TIMEOUT_MS=10000
```

```powershell
npm run pg:migrate    # optional; startup also applies pending migrations
npm run start
```

Use TLS (`sslmode=require` or stricter) for any non-loopback PostgreSQL connection; ops config check warns when a remote URL has no TLS mode. Set a dedicated database/role for the gateway; migrations create tables, triggers and functions and are intended for a DB owner during first install. See [PostgreSQL](POSTGRESQL.md) for adapter design, backup/restore, migration from SQLite and limits.

## Backup & restore

### SQLite

```powershell
npm run backup                         # online VACUUM INTO; prints SHA-256; artifacts/backups/asg-<timestamp>.sqlite
npm run verify-backup -- latest        # SHA-256 + integrity_check + audit chain; read-only
# Stop the gateway before restoring. The script preserves pre-restore files and refuses while the port is serving.
npm run restore-db -- latest --confirm --db .\data\asg.sqlite --port 8787
```

`restore-db` requires explicit `--confirm`; it verifies the backup, selects the latest when asked, preserves the replaced DB/WAL files under a pre-restore directory, and probes the gateway port to avoid restoring under a running process. Backups contain application data (password hashes, encrypted secrets, audit metadata) — protect them as sensitive files.

### PostgreSQL

```powershell
npm run pg:backup -- --out artifacts/pg-backups --json
npm run pg:backup -- --verify artifacts/pg-backups/<file>.pgbackup.json --json
# Stop the gateway, then restore to a separate fresh target database:
npm run pg:restore -- artifacts/pg-backups/<file>.pgbackup.json --target-url "postgres://asg:<password>@127.0.0.1:55432/asg_restore" --confirm --json
```

The PG backup is a consistent REPEATABLE READ logical snapshot of all public tables + audit head + migration list; the sidecar manifest records SHA-256 and row counts. Restore verifies the manifest before touching the target, applies migrations, loads data in a transaction, and refuses restoring into the source database unless `--allow-same-database` is explicitly passed. SQLite-only HTTP ops backup/verify actions return `501 PG_BACKUP_CLI_ONLY` under PostgreSQL. WAL archiving/PITR is not included.

### Rollback & upgrade

- Back up before upgrades or risky changes. Migrations are additive and run at startup.
- There is no in-place schema downgrade. Rollback = stop gateway → restore a verified backup (SQLite CLI or PG CLI) → start and verify `/api/audit/verify`, login, approvals and policies.
- SQLite→PostgreSQL migration is one-way:

```powershell
npm run migrate:sqlite-to-pg -- data/asg.sqlite --target-url "postgres://asg:<password>@127.0.0.1:55432/asg" --confirm --json
```

Use a fresh/empty target (or deliberate `--force-empty`). The source SQLite file is opened read-only and unchanged.

## Operations, monitoring & alerting

- `GET /health` — process/gateway status, version, database check, audit integrity, policies; `GET /health/ready` — readiness (503 when not ready).
- `GET /api/ops/status` (admin `ops.read`) — runtime, database backend/pool/redacted connection identity, disk, backups, audit, rate limits, provider/MCP health summaries.
- `GET /api/ops/config-check` — configuration checks without secret values; `GET /api/ops/metrics` — resource/operational metrics.
- `GET /api/audit/archive-status` — scheduler state, latest archive, pending events, anchor status, recent alerts and local-trust note.
- `POST /api/audit/archives/verify-continuity` — batch sequence, contiguous event ranges and archive hash chain; detects missing/duplicate/out-of-order batches or broken links.
- Archive scheduler: set `ASG_AUDIT_ARCHIVE_INTERVAL_SECONDS` (e.g. `3600` for hourly). Each tick archives new events; no-op when none. Anchor failure retains the local archive with `anchor_failed` and raises an alert; later batches can be anchored after recovery. Archive-creation failures are audited and alerted; no partial metadata row is kept.
- Alerts: `ASG_AUDIT_ALERT_WEBHOOK_URL` receives JSON `{service,type,error,at,batchNo?}` with no secrets; failures are recorded as `audit.archive_alert` and `audit.archive_alert_delivery_failed` audit events.
- Logging: application logs go to stdout/stderr; use your service manager for retention/rotation (no built-in log rotation or log shipping). Never enable debug logging of raw prompts/credentials.

Database outage behavior: readiness returns 503; login/chat fail closed with errors (no model choices); verify recovery after the database returns. Stop/restart the gateway only via your process manager; do not run `pg_restore`/restore while it is serving.

## Troubleshooting

| Symptom | Likely cause / action |
|---|---|
| `EADDRINUSE` on 8787/aux ports | Another gateway or service is using the port; stop it or set `ASG_PORT` / fixture ports |
| `Missing required configuration ASG_...` | `.env` missing/incomplete; run `npm run setup` or copy `.env.example` and fill placeholders |
| `config-check` warning "could not be reached" | Gateway is not running; start it first. Warnings for mock flags in production mean disable fixtures |
| Login returns 429 | Login rate limit or account lockout; wait or unlock via authorized admin (`/api/admin/users/.../unlock`) |
| Login returns 403 `MFA_ENROLLMENT_REQUIRED` | Required MFA policy is active and the account has not enrolled; an already-authenticated super-admin must relax the policy or the account must enrol first |
| OIDC login redirects to `/login?error=oidc_failed` | Check provider issuer/client credentials/redirect URI, IdP reachability, allowed domain/JIT role, and MFA policy (`amr` required for privileged roles under required policy). Details are in audit events |
| CSRF/Origin error behind TLS | Ensure `ASG_PUBLIC_ORIGIN` exactly matches browser origin and `ASG_TRUSTED_PROXIES` includes the proxy peer; proxy must send correct `Host`/`X-Forwarded-Proto` |
| Cookie not Secure / wrong client IP | Set `ASG_PUBLIC_ORIGIN=https://...` and `ASG_TRUSTED_PROXIES=<proxy IP>` |
| `503 CONCURRENCY_LIMIT` | In-flight cap reached; reduce load or raise `ASG_MAX_CONCURRENCY` with host capacity in mind |
| `503 BACKUP_FAILED` or disk-full error | Check backup directory writability and free space; failure is audited and no partial backup is kept; retry after recovery |
| `PG_BACKUP_CLI_ONLY` | Use `pg:backup`/`pg:restore` under PostgreSQL; SQLite backup APIs are not applicable |
| PostgreSQL connection failure | Verify container/service, port/firewall, URL credentials/database, TLS mode; startup fails explicitly (no SQLite fallback). `/health/ready` 503 while unavailable |
| PG tests skipped | `.env.pg-test` / `ASG_TEST_POSTGRES_ADMIN_URL` + `ASG_TEST_POSTGRES_BASE_URL` not configured; create an isolated test PG, never point at production |
| Restore refuses "source database" | PG restore target matches backup source; use a fresh target or deliberate `--allow-same-database` for disaster recovery |
| Demo credentials missing | Run `npm run seed:demo` while the gateway is running; credentials are local-only in `data/demo-credentials.json` |

For application-level limits and test evidence, see [CHANGELOG.md](../CHANGELOG.md) and [SECURITY.md](SECURITY.md).
