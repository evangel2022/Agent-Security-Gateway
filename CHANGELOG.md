# Changelog

All notable changes to Agent Security Gateway are recorded here. Public source release packages and their verification records are delivered alongside releases and are not tracked in Git. Versions follow `MAJOR.MINOR.PATCH` with pre-release suffixes where applicable.

## V1.1.0 Public Release — 2026-12-24

First public **Apache-2.0** release, published from a clean independent public Git history built from the audited V1.1.0 source tree.

### License & distribution

- Added the standard **Apache License 2.0** (`LICENSE`, Copyright 2026 Lei Meng), `NOTICE`, and `"license": "Apache-2.0"` in `package.json`. Third-party dependencies, fonts and icons remain under their own licenses and are not re-licensed by the project (`THIRD-PARTY-NOTICES.md`).
- New public source release package **`agent-security-gateway-v1.1.0-public.zip`** with `MANIFEST-1.1.0-PUBLIC.json`, `SHA256SUMS-1.1.0-PUBLIC.txt` and `PUBLIC-RELEASE-VERIFICATION.json`. It contains the complete application source, tests, public docs/images, configuration templates and lockfile; it excludes `node_modules`, build output, `.env`, runtime data, internal docs, prior release archives and audit artifacts. Install with `npm ci` and `npm run build` after extraction.
- Added `scripts/build-public-release.mjs` to build the public source archive from tracked Git files only.
- The clean public history is independent of the historical seven-commit development repository. The historical repository, its commits, pre-public release archives and internal evidence remain preserved locally by the author and are not part of the public repository.

### Changed for public release

- READMEs (English and Simplified Chinese), contributing guide and deployment guide updated for Apache-2.0 and source-package installation. No product features, dependency versions or runtime behaviour were changed for the public release.

## V1.1.0 — 2026-12-24

Final V1.1.0 delivery. Builds on V1.1.0-rc.1 and V1.0.0-rc.1.

### Added

- **PostgreSQL 16 backend** (`ASG_DB_BACKEND=postgres`, `ASG_POSTGRES_URL`): versioned PostgreSQL migrations (identity columns, append-only and policy-version triggers, seed config), synchronous worker-thread adapter with `get/all/run/exec/tx` parity and pinned-connection transactions, backend-aware health/ops/config checks and redacted connection identity.
- **PostgreSQL operations**: consistent REPEATABLE READ logical backup with SHA-256 manifest (`scripts/pg-backup.mjs`, verify mode), guarded restore into a target database (`scripts/pg-restore.mjs`, `--confirm`), migration CLI (`scripts/pg-migrate.mjs`) and one-way SQLite→PostgreSQL data migration (`scripts/sqlite-to-postgres.mjs`) preserving audit counts/head and pending approvals.
- **TLS reverse-proxy hardening**: `ASG_TRUSTED_PROXIES` explicit proxy IP/CIDR allowlist (wildcard rejected; empty = trust no proxy headers), correct `req.ip` use for rate limits and audit, HSTS when `ASG_PUBLIC_ORIGIN` is HTTPS, Secure cookies and Origin checks behind TLS; end-to-end local HTTPS reverse-proxy tests.
- **OIDC/MFA lifecycle**: SSO logout revocation; IdP-unavailable fail-closed behavior with local recovery; MFA policy mapping for SSO requiring an IdP `amr` MFA assertion for privileged roles under required-MFA policy, evaluated before JIT provisioning.
- **Audit operations**: periodic archive scheduler (`ASG_AUDIT_ARCHIVE_INTERVAL_SECONDS`), archive status endpoint (`GET /api/audit/archive-status`), archive continuity / missing-batch verification endpoint (`POST /api/audit/archives/verify-continuity`), failure alerts via audit events and optional `ASG_AUDIT_ALERT_WEBHOOK_URL`, anchor-failure retention and recovery to anchored batches.
- **Fault/rollback evidence**: PostgreSQL outage fail-closed + recovery; simulated ENOSPC backup failure (503, no partial file, `backup.failed` audit, recovery); V1.1 SQLite online-backup rollback rehearsal.
- **Console**: backend-aware Operations storage (PostgreSQL engine/pool/CLI guidance vs SQLite WAL), hides SQLite-only maintenance/backup actions under PostgreSQL; final V1.1.0 branding; selected UI copy no longer assumes SQLite.
- **Public repository & documentation**: complete English and Simplified Chinese READMEs, hand-authored architecture/request-flow diagrams, banner, real V1.1.0 console screenshots with provenance manifest, public architecture/deployment/usage/API/MCP/security/PostgreSQL docs, contributing/security policy, third-party notices, changelog. Internal development/audit artifacts were moved out of the public tree (preserved locally; not deleted from history).

### Changed

- Version bumped to `1.1.0` across runtime, CLI output, console copy, README and tests (old version assertions updated only for the final version).
- Default detection-evaluation artifact output moved to `artifacts/detection/detection-eval.json`; performance/tooling defaults moved under `artifacts/` so the public docs tree contains only public documentation.
- The public release builder packages tracked source only (no built artifacts, `node_modules`, internal docs, local data or release archives) and emits MANIFEST/SHA256SUMS alongside the ZIP (the legacy local runtime builder remains for historical packaging only).
- Added root npm scripts `config-check`, `verify-backup`, `restore-db`, `pg:migrate`, `pg:backup`, `pg:restore`, `migrate:sqlite-to-pg` so source checkouts and release instructions use the same commands.

### Fixed

- PostgreSQL migration compatibility for SQLite `INSERT OR IGNORE` and `strftime` seed expressions; portable identity lookup in audit/detection inserts; portable retention SQL (ISO timestamp comparison, `information_schema`, no `rowid` ordering).
- Ops service no longer reports SQLite-only storage semantics under PostgreSQL; SQLite-only backup/verify actions return `501 PG_BACKUP_CLI_ONLY` under PostgreSQL.
- OIDC SSO could not previously bypass required-MFA policy; privileged SSO roles now require an IdP MFA assertion.
- Console Operations no longer offers SQLite PRAGMA/WAL actions under PostgreSQL and displays accurate engine/server/pool data.
- Backup failure path now records a `backup.failed` audit event and never claims success.

### Verification

- Vitest: 295/295 tests (35 files); Playwright E2E: 16/16; lint/typecheck/build clean; dependency audit: 0 vulnerabilities against the public npm registry (the configured mirror lacks the audit endpoint; no config changed).
- PostgreSQL 16.16 in an isolated local container: 7/7 PostgreSQL-specific tests (core + backup/migration) plus manual outage/restore/migration rehearsals.
- TLS local Node HTTPS reverse proxy: 2/2 tests; OIDC lifecycle: 3/3; audit operations: 3/3; fault/rollback: 2/2.
- Performance (SQLite, local loopback): 396 requests / 7 scenarios, clean-chat p50 23.06 ms / p95 37.48 ms, 3,355-event chain verified in 54.49 ms. Visual QA: 18 captures, 0 overflow, 0 console errors.
- Historical pre-public sealed V1.1.0 artifact (retained locally by the author, not part of the public repository): 70,720,028 bytes, SHA-256 `a6aa9f81bdc7a2fa51ca1c556708e403086f8a263f73fdcc40f4326847cde504`; extracted smoke 22/22. Its internal evidence snapshot is superseded by the clean public source package.

### Known limitations

- Single-node only: no HA, replication, failover, WAL archiving/PITR or external managed-PostgreSQL testing.
- Real external Provider, real enterprise OIDC IdP, third-party remote MCP and an independent third-party audit anchor were **not tested/run** (no authorized credentials/services); local fixtures, a mock IdP and a local anchor endpoint were used.
- nginx/Caddy templates were not executed in V1.1.0; the TLS end-to-end test uses a local Node HTTPS reverse proxy.
- Real disk exhaustion and abrupt power loss were not tested; ENOSPC was simulated and PostgreSQL container stop/start tested.
- Remote MCP side effects cannot be rolled back; post-call audit failure withholds the result and marks the attempt for reconciliation.
- Detection accuracy is limited to a curated synthetic corpus (44 TP / 2 FP / 10 FN / 25 TN; precision 95.65%, recall 81.48%, F1 88.00%).
- No in-place schema downgrade; rollback is restore-from-backup. MFA policy defaults to `optional` for V1.0 compatibility.
- Project license in the public release: **Apache-2.0** (see `LICENSE`); third-party components remain under their own licenses.

## V1.1.0-rc.1 — 2026-12-24

Enterprise release candidate: multi-admin RBAC (7 roles / 38 permissions), TOTP MFA and recovery, OIDC SSO with JWKS validation and JIT provisioning, policy maker-checker, encrypted provider connections and routing, external MCP integration with real local MCP server and approval flow, extended audit verification, sealed archive batches/HMAC/optional anchor, retention cleanup, incident triage/evidence export, layered detection with optional model-assisted fail-closed classifier, ops health/backup/restore, console pages and E2E/visual QA. Evidence preserved in the local baseline archive; superseded by V1.1.0.

## V1.0.0-rc.1

Initial local security gateway: OpenAI-compatible relay, policy engine and default-deny controls, agent/model/tool/data-source registry, threat detection, mandatory approvals, incident management, append-only audit chain, backups, and the V1.0 console. Historical V1.0 release artifacts remain preserved in the delivery archive; superseded by V1.1.0.
