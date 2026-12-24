**English** · [简体中文](README.zh-CN.md)

![Agent Security Gateway — Enterprise Security Platform for AI Agents](docs/images/banner.svg)

# Agent Security Gateway

### Enterprise Security Platform for AI Agents

**V1.1.0** · Single-node security control and governance for AI agents, LLMs, MCP servers, tools and data.

**Author: Lei Meng** · **Email: [evangel2022@163.com](mailto:evangel2022@163.com)** · **License: [Apache-2.0](LICENSE)**

> **What this is:** a self-hosted control plane that sits between your AI agents and the models, MCP servers and tools they use. It decides what is allowed, pauses high-risk actions for human approval, inspects prompts and outputs, and records a tamper-evident audit trail.
>
> **What it is not:** a hosted SaaS, a multi-node HA cluster, or a claim that external providers/identity systems have been certified. See [Known limitations & verification status](#known-limitations--verification-status) before production use. Local demo fixtures are clearly labelled and must be disabled for production.

## Why Agent Security Gateway?

AI agents are useful precisely because they can act — call models, read internal notes, create tickets, export data. That is also where enterprise risk appears. V1.1.0 maps each practical pain point to a real, implemented control:

| Enterprise pain point | Implemented control in V1.1.0 |
|---|---|
| Agents have uncontrolled permissions | Server-side **Policy Engine** with default-deny evaluation, agent/model/tool allowlists, risk and data-classification conditions; every request is evaluated before execution |
| MCP and tools introduce unknown risk | Gateway-mediated **MCP tool plane**: tool discovery, allowlist by tool ID/namespace, argument-schema checks, target-resource validation; undeclared or non-allowlisted tools never execute |
| Prompt injection reaches the model or tools | Deterministic and heuristic prompt-injection detection plus policy rules; blocked requests never call the upstream model or tool |
| Sensitive data leaks through prompts, outputs or tool calls | Credential and PII detection, redaction and output blocking; sensitive values are replaced or withheld before release and are not written to metadata audit |
| High-risk actions lack a human check | Distinct **detection → enforcement** model; high-risk tool calls pause for a bound, single-use human approval, consumed atomically before the remote call |
| No trustworthy record of what happened | Hash-linked SHA-256 **audit chain**, request → decision → threat → incident → approval → execution traceability, append-only DB triggers, sealed archive batches and evidence export |
| Identity governance is missing | Multi-admin **RBAC** (7 roles, 38 permissions), TOTP **MFA**, **OIDC SSO**, CSRF/Origin protection, session revocation and maker-checker policy changes |
| Production operations are an afterthought | **SQLite** default and **PostgreSQL 16** backend, TLS reverse-proxy support with trusted-proxy handling, online/logical backups + guarded restore, archive scheduling/alerts and ops health endpoints |

Every capability above is enforced **server-side** in the running V1.1.0 gateway. The console exposes state and safe actions; hiding a button is never the security boundary.

## Product tour

Real captures from the running V1.1.0 production build (`http://127.0.0.1:8787`) against the local synthetic demo dataset. No mock-ups, edited UI, credentials or local filesystem paths appear in these screenshots. Provenance and hashes: [`docs/images/screenshot-manifest.json`](docs/images/screenshot-manifest.json).

| Command Center — posture, live gateway metrics and policy coverage | Agent profile — models, MCP servers, tools and access footprint |
|---|---|
| ![Command Center](docs/images/console-overview.png) | ![Agent profile](docs/images/agent-profile.png) |

| Threat Detection — observed signals vs. applied enforcement | Approvals — bound human decision for a high-risk tool call |
|---|---|
| ![Threat Detection](docs/images/threat-decisions.png) | ![Approvals](docs/images/approval-queue.png) |

| Policy Changes — maker-checker with immutable versions | Incident investigation — linked signals, triage and evidence |
|---|---|
| ![Policy Changes](docs/images/policy-maker-checker.png) | ![Incident investigation](docs/images/incident-investigation.png) |

| Audit Archive & Retention — chain checks, sealed batches, archive actions | MCP Registry — gateway-mediated external MCP servers |
|---|---|
| ![Audit Archive](docs/images/audit-integrity.png) | ![MCP Registry](docs/images/mcp-registry.png) |

More screens: [SSO & MFA](docs/images/sso-mfa.png) · full list in [`docs/images/`](docs/images/).

## System architecture

![Architecture](docs/images/architecture.svg)

The gateway is a **single Node.js process** behind an operator-managed TLS reverse proxy. It owns identity and access, policy and detection, the approval engine, the MCP gateway/client, provider adapters, output inspection, audit/incident evidence and persistence (SQLite or PostgreSQL 16). External LLM providers, remote MCP servers and an OIDC identity provider are integrated over HTTP(S); optional audit-anchor and alert endpoints receive evidence/alerts.

Read more: [Architecture](docs/ARCHITECTURE.md).

## How a request is secured

![Request security control flow](docs/images/request-security-flow.svg)

1. **Authenticate** the agent API key (or admin session + CSRF for admin routes); apply rate limits, body-size caps and bounded concurrency.
2. **Evaluate** default-deny policy and detection layers server-side. Failures in security dependencies return an error — never an implicit allow.
3. **Enforce**: deny before any upstream/tool call; redact or block sensitive output; or pause for a **bound approval** on high-risk tools.
4. **Execute safely**: for MCP tools, validate allowlist/schema/target and consume the approval once before calling the real MCP server. Provider and MCP calls have timeouts and no automatic success-retry semantics.
5. **Inspect output**, then append hash-linked audit events and link decisions, threats, incidents, approvals and executions. Archive batches can be sealed and optionally anchored.

Full walkthrough: [Security model](docs/SECURITY.md) · [Usage guide](docs/USAGE.md).

## Core features

- **OpenAI-compatible gateway** — `POST /v1/chat/completions` (JSON and SSE; SSE is safety-buffered so time-to-first-byte equals full generation + inspection), explicit model→provider routing, fail-closed disabled/unavailable providers.
- **MCP tool plane** — Streamable HTTP at `/mcp`; real MCP client handshake/discovery; tool calls only through the gateway; allowlist, argument schema and target validation; approval consumption and output inspection.
- **Layered detection** — deterministic + heuristic rules (prompt injection, tool misuse, excessive privilege, credential exposure, PII/DLP, malicious URLs, unsafe output), plus an optional model-assisted classifier that is additive and fails closed when enabled and unavailable. Detection is never the sole blocking boundary.
- **Policy & approvals** — immutable published policy versions, allow/deny/redact/approval actions, risk-based mandatory approval for high-risk tools, bound single-use approvals, maker-checker policy changes (self-approval blocked; super-admin emergency publish is explicit and audited).
- **Identity** — 7 admin roles / 38 permissions enforced on APIs, TOTP MFA (RFC 6238, recovery codes, required-MFA policy), OIDC SSO (PKCE, state, nonce, RS256/JWKS, issuer/audience/expiry validation, JIT role + allowed domains), session revocation, lockout and CSRF/Origin checks.
- **Audit & incidents** — SHA-256 hash chain with extended checks, append-only DB triggers, retention preview + guarded purge that never deletes audit events, incident triage (false positive, merge, redacted evidence export), archive batches with manifest/HMAC, optional external anchor and alert webhook, archive continuity checks.
- **Persistence & operations** — SQLite WAL (default) or PostgreSQL 16 (`ASG_DB_BACKEND=postgres`), migrations, synchronous transactional adapter parity, PG append-only triggers, online/logical backup + verification + guarded restore, ops status/config check/metrics, rate limits and bounded concurrency.
- **Console** — dark enterprise console covering Command Center, Threat Detection, Incidents, Audit Logs, Agent Inventory, Providers, MCP Registry, Policies, Policy Changes, Approvals, Admins & Roles, SSO & MFA, Detection Engine, Audit Archive, Operations & Health. Desktop and mobile captures are part of QA.

## Tech stack

| Layer | Technology |
|---|---|
| Runtime | Node.js 22+ (verified on Node 26.13.0), TypeScript, ESM |
| HTTP API | Express 5, Zod validation, `jose` for OIDC/JWT, `pg` for PostgreSQL |
| Persistence | built-in `node:sqlite` (WAL) or PostgreSQL 16; additive SQL migrations; append-only triggers |
| Console | React 19, Vite 7, React Router 7, Lucide icons, Fontsource Inter + JetBrains Mono |
| Security | AES-256-GCM credential encryption, scrypt password hashing, TOTP, CSRF tokens, Origin checks, sliding-window rate limits |
| Quality | Vitest (295 tests), Playwright E2E (16 tests) and visual/QA capture, ESLint, TypeScript strict checks, `npm audit` |

## Quick start

### Requirements

- **OS:** Windows, macOS or Linux. Verified on Windows x64; runtime scripts are Node-based.
- **Node.js:** 22.5+ with `node:sqlite` (verified: Node 26.13.0) and npm 11+.
- **PostgreSQL (optional):** PostgreSQL 16+ (verified: 16.16 in `postgres:16-alpine`). Docker is optional and only needed for the example container.
- **Browser:** a current Chromium-based browser for the console and Playwright checks.
- **No external AI/identity account is required for the local demo.** The demo upstream, local notes MCP server, OIDC mock IdP and mock detector are test fixtures, not production services.

### Option A — from the public source release package

```powershell
# 1. Extract agent-security-gateway-v1.1.0-public.zip, then open a terminal in the extracted folder.
cd agent-security-gateway-v1.1.0-public

# 2. Install dependencies from the included lockfile and build the console + server.
npm ci
npm run build

# 3. Create your local .env with random secrets and a random admin password (never overwrites an existing .env).
npm run setup

# 4. Validate configuration (never prints secret values). If the gateway is not running yet, reachability checks are warnings.
npm run config-check

# 5. Start the gateway + built console on loopback: http://127.0.0.1:8787
npm run start
```

Open `http://127.0.0.1:8787` and sign in with `ASG_ADMIN_USERNAME` / `ASG_ADMIN_PASSWORD` from your local `.env`. The public V1.1.0 release is a **source distribution** (the full application source, tests, configuration and lockfile, plus public docs/images) — it does not bundle `node_modules` or `dist`, so the one-time `npm ci` and `npm run build` steps are required. Option B uses a Git checkout instead of the extracted archive; the steps after checkout are the same. Run `npm test` if you also want to execute the automated test suite.

```powershell
# In a second terminal, while the gateway is running: generate a realistic synthetic demo dataset through real APIs.
npm run seed:demo
# Demo operator passwords are written only to data/demo-credentials.json (local, gitignored, never shipped).
```

### Option B — from source

```powershell
git clone https://github.com/evangel2022/Agent-Security-Gateway.git
cd Agent-Security-Gateway
npm ci                 # installs runtime + dev/test dependencies
npm run build          # builds the web console (dist/) and server (dist-server/)
npm run setup          # creates .env if absent
npm run config-check
npm run start          # optionally: npm run dev for the Vite dev server + API watcher
```

Optional local demo: with the gateway running, run `npm run seed:demo` in another terminal. The demo enables loopback fixtures (`ASG_ENABLE_MOCK_UPSTREAM`, `ASG_ENABLE_LOCAL_MCP`, `ASG_ENABLE_MOCK_IDP`, `ASG_ENABLE_MOCK_DETECTOR`) from the generated local `.env`. Do **not** enable those flags in production.

### Stop

Press `Ctrl+C` in the gateway terminal. Keep `.env`, `data/` and `artifacts/` local — they are gitignored and excluded from releases.

## Deployment options

| Mode | When to use | Start here |
|---|---|---|
| **SQLite single node** | Local workstation, demo, small single-node deployment | [Deployment guide](docs/DEPLOYMENT.md#sqlite-single-node) |
| **PostgreSQL 16** | Durable database service, backup/restore via logical backup, larger operational footprint | [PostgreSQL guide](docs/POSTGRESQL.md) |
| **TLS / HTTPS reverse proxy** | Any non-loopback exposure | [Deployment guide — TLS](docs/DEPLOYMENT.md#tls--https-reverse-proxy) and `deploy/nginx/asg.conf.example`, `deploy/Caddyfile.example` |
| **Backup & restore** | Before upgrades, before policy changes, and as a scheduled control | [Deployment guide — backup & restore](docs/DEPLOYMENT.md#backup--restore) |

**Production minimum:** `ASG_ENV=production`, loopback bind (`ASG_HOST=127.0.0.1`), server-side TLS termination at a trusted reverse proxy, `ASG_PUBLIC_ORIGIN=https://your-host`, `ASG_TRUSTED_PROXIES=<proxy IP>`, strong random `ASG_SESSION_SECRET`, `ASG_API_KEY_PEPPER`, `ASG_CREDENTIAL_KEY` (64-hex each) and admin password (≥12 chars), all mock/local fixtures disabled, real upstream configured with a real key. `ASG_HOST` non-loopback is refused as a recommendation and warned in ops config checks; keep the gateway private behind the proxy.

```dotenv
# Production example — replace every placeholder; never commit this file.
ASG_ENV=production
ASG_HOST=127.0.0.1
ASG_PORT=8787
ASG_SERVE_STATIC=true
ASG_PUBLIC_ORIGIN=https://asg.example.com
ASG_TRUSTED_PROXIES=127.0.0.1
ASG_ADMIN_USERNAME=admin
ASG_ADMIN_PASSWORD=<strong-unique-password>
ASG_SESSION_SECRET=<64-hex-random>
ASG_API_KEY_PEPPER=<64-hex-random>
ASG_CREDENTIAL_KEY=<64-hex-random>
ASG_ENABLE_MOCK_UPSTREAM=false
ASG_ENABLE_LOCAL_MCP=false
ASG_ENABLE_MOCK_IDP=false
ASG_ENABLE_MOCK_DETECTOR=false
ASG_UPSTREAM_BASE_URL=https://api.your-provider.example/v1
ASG_UPSTREAM_API_KEY=<your-provider-key>
ASG_DB_BACKEND=sqlite
```

The nginx/Caddy templates were reviewed and shipped; the V1.1.0 automated TLS test uses a real local Node HTTPS reverse proxy. Validate the templates in your own ingress environment, and make sure the proxy overwrites `X-Forwarded-For` instead of trusting client-supplied values.

## Connect an agent, a model and MCP tools

### 1. Create an agent API key

In the console: **Agent Inventory → Atlas Research Copilot (or your agent) → API Keys → Create key**. The plaintext key is shown once; only its hash is stored. In the local demo, Atlas has ID `agt-7f3a91`; a model is `mdl-gpt52`. Keys can be rotated/revoked from the same page; all actions are audited.

### 2. Call the OpenAI-compatible gateway

```bash
curl -sS http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer <AGENT_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"model":"mdl-gpt52","messages":[{"role":"user","content":"Give me a one-line status update."}]}'
```

A policy-blocked prompt returns HTTP `403` with a `POLICY_BLOCKED` error and never reaches the model. Streaming (`"stream":true`) is supported; SSE is buffered until inspection completes.

### 3. Call the gateway-mediated MCP endpoint

```bash
curl -sS http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer <AGENT_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

`notes.create` is a high-risk write tool. A first call returns a pending-approval error and performs **no** remote side effect. Approve it in **Approvals** (or via the API) after reviewing the bound digest/preview, then retry with the **same arguments** and the approval header:

```bash
curl -sS http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer <AGENT_API_KEY>" \
  -H "Content-Type: application/json" \
  -H "X-ASG-Approval-Id: <APPROVAL_ID>" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes.create","arguments":{"title":"Access review follow-up","body":"Prepared for Q1 access review.","targetResource":"notes://local"}}}'
```

Approvals are bound to the request identity, tool, target, argument digest and policy version, expire, and are consumed exactly once before the remote call. Replays return `APPROVAL_REPLAY`; changed arguments or targets are rejected. See [Usage](docs/USAGE.md), [API reference](docs/API.md) and [MCP integration](docs/MCP-INTEGRATION.md).

## Using policies, approvals, traces and audit

- **Policies:** **Security Policies** shows the live policy matrix and versions. Policy authors submit changes through **Policy Changes**; a different eligible admin approves them. Published versions are immutable; self-approval is rejected; stale base versions are rejected. Super-admin direct publish remains an explicit, audited emergency path.
- **Approvals:** **Approvals** shows the bound request/trace/tool/parameter digest/target and the single-use approval queue. Approving records a decision — the paused agent must retry; approval never executes the tool by itself.
- **Trace & incidents:** **Activity & Audit Logs**, **Threat Detection** and **Incidents** link requests, decisions, threats, approvals and executions. Open an incident for the investigation view: false-positive marking, duplicate merge, notes, and redacted evidence export with a SHA-256 manifest.
- **Audit integrity:** **Audit Archive & Retention** verifies chain continuity, creates sealed archive batches (manifest + HMAC) with optional external anchoring, and supports guarded retention cleanup without ever deleting audit events. Schedule archives with `ASG_AUDIT_ARCHIVE_INTERVAL_SECONDS`; monitor via `GET /api/audit/archive-status`; check batch continuity via `POST /api/audit/archives/verify-continuity`; send failure alerts to a local/HTTP webhook via `ASG_AUDIT_ALERT_WEBHOOK_URL`.

See [Usage guide](docs/USAGE.md) and [Security model](docs/SECURITY.md) for operator procedures and boundaries.

## Backup, restore and upgrade

```powershell
# SQLite (default): create/verify backups while running.
npm run backup
npm run verify-backup -- latest
# Stop the gateway, then restore with explicit confirmation and pre-restore preservation.
npm run restore-db -- latest --confirm --db .\data\asg.sqlite --port 8787

# PostgreSQL: logical backup with SHA-256 manifest; restore to a separate target (or deliberate same DB).
npm run pg:backup -- --out artifacts/pg-backups --json
npm run pg:backup -- --verify artifacts/pg-backups/<file>.pgbackup.json --json
npm run pg:restore -- artifacts/pg-backups/<file>.pgbackup.json --target-url "postgres://asg:<password>@127.0.0.1:55432/asg_restore" --confirm --json
```

Upgrades apply additive migrations on startup; back up first. There is no in-place schema downgrade — rollback is restore from a verified backup while the gateway is stopped. SQLite remains the default; migrating an existing SQLite database to PostgreSQL is a one-way operation:

```powershell
npm run migrate:sqlite-to-pg -- data/asg.sqlite --target-url "postgres://asg:<password>@127.0.0.1:55432/asg" --confirm --json
```

Details, recovery steps and troubleshooting: [Deployment](docs/DEPLOYMENT.md), [PostgreSQL](docs/POSTGRESQL.md).

## Known limitations & verification status

V1.1.0 is verified locally and on isolated loopback services. It is honest about what was **not** tested:

| Area | Status |
|---|---|
| Core gateway, policy, MCP, approvals, RBAC, MFA, audit, SQLite | Verified by automated suites (295 tests, 16 E2E) |
| PostgreSQL 16 backend | Verified on isolated PostgreSQL 16.16 container: migrations, RBAC, MCP approval flow, transaction rollback, concurrency, restart, backup/restore, SQLite→PG migration |
| TLS reverse proxy | Verified end-to-end with a real local Node HTTPS terminator; nginx/Caddy templates were **not executed** |
| Real external Provider | **Not run** — no authorized credentials; zero external AI calls. Local OpenAI-compatible fixture verified |
| Real enterprise OIDC IdP | **Not tested** — mock IdP protocol/lifecycle/MFA mapping verified |
| Third-party remote MCP over TLS | **Not tested** — isolated local real MCP server verified |
| Independent third-party audit anchor | **Not tested** — local anchor endpoint, failure alerts and recovery verified; host-admin tamper resistance is not claimed without an independent trust root |
| High availability / replication / PITR | **Not implemented** — single-node only; no HA claim |
| Real disk exhaustion / abrupt power loss | **Not tested** — ENOSPC backup failure was simulated; PostgreSQL container stop/start tested |
| Detection accuracy | Curated 81-case synthetic corpus: 44 TP / 2 FP / 10 FN / 25 TN (precision 95.65%, recall 81.48%, F1 88.00%); not production accuracy |
| Full V1.0 binary rollback | Not rehearsed; rollback is restore-from-backup (V1.1 SQLite rollback and PG logical restore rehearsed) |

Additional boundaries: remote MCP side effects cannot be rolled back; if post-call audit persistence fails, the response is withheld, success is not claimed and the attempt is marked for reconciliation. MFA policy defaults to `optional` for V1.0 compatibility; production operators should enrol MFA and choose a required policy. Keep `ASG_ENV=production` and never expose demo fixtures or the literal `.env` secrets. Full details: [Security model](docs/SECURITY.md), [PostgreSQL limits](docs/POSTGRESQL.md#limitations), [Changelog](CHANGELOG.md).

## Documentation

| Document | Contents |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Components, trust boundaries, data flows, persistence and external integrations |
| [Deployment](docs/DEPLOYMENT.md) | Requirements, install, SQLite/PostgreSQL/TLS deployment, backup/restore, upgrades, troubleshooting |
| [PostgreSQL](docs/POSTGRESQL.md) | PostgreSQL schema/adapter design, env vars, migration, backup/restore and limits |
| [Usage guide](docs/USAGE.md) | Admin console walkthrough: RBAC/MFA/OIDC, API keys, policies, approvals, traces, incidents, audit |
| [API reference](docs/API.md) | Admin, gateway and MCP endpoints, auth/CSRF, error shapes and example flows |
| [MCP integration](docs/MCP-INTEGRATION.md) | MCP protocol flow, tool IDs, approvals, failure semantics and tests |
| [Security model](docs/SECURITY.md) | Threat model, controls, secrets, fail-closed behavior and limits |
| [Changelog](CHANGELOG.md) | V1.1.0 changes, fixes and known limitations |
| [Contributing](CONTRIBUTING.md) | Local development, test commands, contribution checks |
| [Security policy](SECURITY.md) | How to report a vulnerability responsibly |
| [Third-party notices](THIRD-PARTY-NOTICES.md) | Production dependency license inventory |
| [Screenshots](docs/images/screenshot-manifest.json) | Public image provenance and hashes |

The V1.1.0 Public Release source package (`agent-security-gateway-v1.1.0-public.zip`) is built from this repository's public `main` commit and delivered alongside `MANIFEST-1.1.0-PUBLIC.json`, `SHA256SUMS-1.1.0-PUBLIC.txt` and `PUBLIC-RELEASE-VERIFICATION.json`. Release artifacts are distributed separately and are not tracked in Git; build from this repository or verify the public archive against those records. Historical pre-public sealed archives (including internal review evidence) are retained locally by the author and are not part of the public repository or its release package.

## Author & contact

**Author:** Lei Meng
**Email:** [evangel2022@163.com](mailto:evangel2022@163.com)

For security reports, please email rather than opening a public issue with exploit details — see [SECURITY.md](SECURITY.md).

## License

This project is licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE). Copyright 2026 Lei Meng.

Third-party dependencies, fonts and icons remain under their own licenses and are **not** re-licensed by the project's Apache-2.0 license — see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) and [NOTICE](NOTICE). No third-party certification or compliance approval is claimed.
