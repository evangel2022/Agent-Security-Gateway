# API Reference

Base URL: `http://127.0.0.1:8787` (or your `ASG_PUBLIC_ORIGIN` behind TLS).

This is the HTTP API used by the console, agents and scripts. It is not a versioned public SDK and may evolve in minor releases; the authoritative implementation is the Express route layer under `server/`.

## Conventions

- **Agent/gateway APIs** (`/v1/...`, `/mcp`) use `Authorization: Bearer <agent API key>`.
- **Admin APIs** (`/api/...`) use the `asg_session` HttpOnly cookie. Mutating admin requests require `X-ASG-CSRF` equal to the session CSRF token (from login or `GET /api/auth/me`) and, when `Origin` is present, a same-origin or `ASG_PUBLIC_ORIGIN` match.
- **JSON** request/response bodies (`Content-Type: application/json`). MCP uses JSON-RPC 2.0 over HTTP.
- **Errors:** admin/agent errors are usually `{"error":{"code":"...","message":"...","details"?:...}}`; MCP errors are JSON-RPC errors with `error.code` and optional `error.data.code`/`error.data.approvalId`.
- Status codes: `400` validation, `401` unauthenticated, `403` RBAC/CSRF/Origin/policy/approval, `404`, `409` conflict/stale, `413` body too large, `429` rate/account lock, `500` unexpected, `503` fail-closed dependency/concurrency/backup/audit.
- `GET /health` and `GET /health/ready` are unauthenticated health probes; all `/api/*` admin data requires an authenticated, authorized session unless noted.

## Authentication, sessions and identity

| Method & path | Auth / permission | Notes |
|---|---|---|
| `POST /api/auth/login` | public | `{username,password}` → session cookie + `{authenticated,user,csrfToken,expiresAt}`, or `{mfaRequired:true,challengeToken,expiresAt}` with no session when MFA applies |
| `POST /api/auth/mfa` | public challenge | `{challengeToken, code}` or `{challengeToken, recoveryCode}` → session |
| `GET /api/auth/me` | session | Current user, permissions, CSRF token; `{authenticated:false}` when unauthenticated |
| `POST /api/auth/logout` | session + CSRF | Revokes session and clears cookie |
| `GET /api/auth/oidc/providers` | public | Enabled SSO provider names/IDs for the login screen |
| `GET /api/auth/oidc/:id/start` | public | Starts OIDC Authorization Code + PKCE; redirects to IdP |
| `GET /api/auth/oidc/:id/callback` | public | Validates state/nonce/ID token; creates session and redirects to `/`, or `/login?error=oidc_failed` |
| `GET/POST/PATCH/DELETE` `/api/sso/providers[/:id]` | `users.read` / `users.write` (+CSRF) | OIDC provider configuration; client secret write-only/encrypted; delete = disable |
| `POST /api/sso/providers/:id/test` | `users.read` + CSRF | Discovery/JWKS test |
| `GET /api/account/mfa`, `POST /api/account/mfa/setup|enable|disable`, `POST /api/account/password` | self, session + CSRF | TOTP setup/activation/recovery codes/disable; password change revokes other sessions |
| `GET /api/admin/users`, `POST /api/admin/users` | `users.read` / `users.write` | List/create admins (temporary password returned once) |
| `PATCH /api/admin/users/:id` | `users.write` | Role/display name/status updates; session revocation rules apply |
| `POST /api/admin/users/:id/disable|enable|reset-password|revoke-sessions|unlock` | `users.write` | Lifecycle/security actions, audited |
| `GET /api/rbac/roles`, `PATCH /api/rbac/roles/:key` | `roles.read` / `roles.write` | Role catalog; only `super_admin` edits non-super-admin permissions |
| `GET /api/bootstrap` | session | Console bootstrap data (user, policies, counts, labels, permissions) |

## Agents, API keys and providers

| Method & path | Auth / permission | Notes |
|---|---|---|
| `GET /api/agents/...`, `GET /api/bootstrap` | `assets.read` / session | Agent inventory and asset views (legacy V1.0 asset APIs are permission-gated) |
| `POST /api/agents/:agentId/keys` | `agents.write` (+CSRF) | Create agent API key; body `{name?, scopes?, expiresAt?}`; plaintext returned once |
| `GET /api/keys`, `POST /api/keys/:id/disable|enable|revoke|rotate` | key permissions (+CSRF) | Key lifecycle; revoke/rotate audited |
| `GET /api/providers`, `GET /api/provider-calls` | `providers.read` | Provider connections and call metadata (never secrets) |
| `POST/PATCH /api/providers/...`, `POST /api/providers/:providerId/test` | `providers.write` (+CSRF) | Configure/update provider connection (write-only encrypted key), health test |
| `POST /api/mcp-servers/:id/discover|test` | `mcp.write` / `mcp.test` (+CSRF) | Discover/sync MCP tools or run handshake |
| `GET/POST/PATCH /api/mcp-servers[/:id]` | `mcp.read` / `mcp.write` | Registry of external MCP servers; bearer tokens write-only/encrypted |

Exact permission keys for each route are defined in `server/security/rbac.ts` and enforced by route middleware.

## Gateway API (agents)

### `POST /v1/chat/completions`

OpenAI-compatible chat completions. Headers: `Authorization: Bearer <agent API key>`, `Content-Type: application/json`.

```json
{
  "model": "mdl-gpt52",
  "messages": [{"role": "user", "content": "Provide a short status update."}],
  "stream": false
}
```

- `200` — completion from the explicitly routed provider, after output inspection/redaction as applicable.
- `403` — policy/detection/approval block (e.g. `POLICY_BLOCKED`); no upstream call.
- `401/429/503` — auth, rate limit, concurrency or fail-closed dependency failure.
- `stream: true` — SSE; buffered until full generation + inspection.

`GET /v1/models` lists models available to the caller. Legacy per-agent chat routes exist for V1.0 compatibility and remain policy/audit enforced.

### `POST /mcp`

JSON-RPC 2.0 Streamable HTTP for gateway-mediated MCP. See [MCP integration](MCP-INTEGRATION.md).

```json
{"jsonrpc":"2.0","id":1,"method":"tools/list"}
```

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes.search","arguments":{"query":"gateway","maxResults":2,"targetResource":"notes://local"}}}
```

High-risk tools require an approved, bound approval; retry with `X-ASG-Approval-Id: <id>` and identical arguments.

## Policies and approvals

| Method & path | Auth / permission | Notes |
|---|---|---|
| `GET /api/policies` | `policies.read` | Policy matrix, versions and current state |
| `POST /api/policies/:id/draft` | `policies.write` | Draft a policy change (normal maker-checker path) |
| `POST /api/policies/:id/publish`, `POST /api/policies/:id/rollback` | `policies.write` | Super-admin emergency/direct path and version rollback; audited |
| `POST /api/policies/simulate` | `policies.read` | Simulate the live evaluator without executing |
| `GET/POST /api/policy-change-requests`, `GET /api/policy-change-requests/:id` | `policies.read` / `policies.write` | Maker-checker queue/status |
| `POST /api/policy-change-requests/:id/decision` | `policies.approve` + `approvals.decide` | `{decision:"approved"|"denied", note}`; requester ≠ approver; stale versions rejected |
| `GET /api/approvals`, `GET /api/approvals/:id` | `approvals.read` | Human approval queue and bound preview |
| `POST /api/approvals/:id/preview` | `approvals.read` + CSRF | Bound decision preview |
| `POST /api/approvals/:id/decision` | `approvals.decide` + CSRF | `{decision:"approved"|"denied", note?}`; approval does not execute the tool |
| `POST /api/approvals/:id/assign` | `approvals.write` + CSRF | Explicit, audited reassignment; requester identity not allowed |

## Audit, incidents, detection and retention

| Method & path | Auth / permission | Notes |
|---|---|---|
| `GET /api/audit` | `audit.read` | Filterable audit events |
| `POST /api/audit/verify` | `audit.verify` + CSRF | Recomputes chain; returns verification result and event counts |
| `GET /api/audit/export` | `audit.export` | Export events (`from`, `to`, `format=json|jsonl`); export is audited |
| `POST /api/audit/archive` | `audit.archive` + CSRF | Seal new events into a batch (JSONL + manifest + HMAC); optional `label` |
| `GET /api/audit/archives`, `GET /api/audit/archives/:id` | `audit.read` | List/detail sealed batches |
| `POST /api/audit/archives/:id/verify` | `audit.verify` + CSRF | Verify files/manifest/HMAC/chain relation |
| `POST /api/audit/archives/verify-continuity` | `audit.verify` + CSRF | Metadata-only continuity check: sequence, ranges, hash links, missing/duplicate batches |
| `GET /api/audit/archive-status` | `audit.read` | Scheduler/anchor/pending/alerts/trust status |
| `GET/POST /api/incidents`, `GET/PATCH /api/incidents/:id` | `incidents.read` / `incidents.write` | Incident register/investigation |
| `POST /api/incidents/:id/false-positive` | `incidents.write` + CSRF | `{falsePositive,reason}`; reason required when true |
| `POST /api/incidents/:id/merge` | `incidents.write` + CSRF | `{intoIncidentId}`; moves threats/notes, marks source resolved/merged |
| `GET /api/incidents/:id/evidence-export` | `incidents.export` (+CSRF as applicable) | Redacted evidence JSON with SHA-256 manifest; export audited |
| `GET /api/detection/overview`, `POST /api/detection/evaluate-corpus` | `detection.read` / `detection.test` | Layer status, evaluation results/artifacts |
| `PATCH /api/detection/config`, `POST /api/detection/test` | `detection.write` / `detection.test` | Model-assisted configuration and live test |
| `POST /api/retention/preview`, `POST /api/retention/purge` | `retention.read` / `retention.write` | Preview then guarded purge; audit events never purged |
| `GET /api/retention/runs` | `retention.read` | Past retention actions |

## Operations and settings

| Method & path | Auth / permission | Notes |
|---|---|---|
| `GET /health`, `GET /health/ready` | public | Liveness/readiness; health includes DB check, audit integrity, version |
| `GET /api/ops/status` | `ops.read` | Runtime, database backend/pool/redacted URL, disk, backups, audit, rate limits, health summaries |
| `GET /api/ops/config-check` | `ops.read` | Configuration findings without secrets |
| `GET /api/ops/metrics` | `ops.read` | Resource/operational metrics |
| `GET /api/ops/backups` | `ops.read` | Backup listing (SQLite; PG entries if present) |
| `POST /api/ops/backups` | `ops.backup` + CSRF | SQLite online backup; `501 PG_BACKUP_CLI_ONLY` under PostgreSQL |
| `POST /api/ops/backups/verify` | `ops.backup` + CSRF | SQLite backup verification; `501` under PostgreSQL |
| `POST /api/ops/maintenance` | `ops.maintenance` + CSRF | SQLite maintenance actions; hidden for PostgreSQL |
| `GET/PATCH /api/settings` | `settings.read` / `settings.write` | Console settings such as `mfaPolicy`, logging preferences, retention/audit access settings (validated; secrets never returned) |

## Example: admin session → API key (PowerShell / curl)

```bash
# 1) Login, storing the cookie jar. Use your own local admin password; never paste real secrets into shared logs.
curl -sS -c asg.cookies -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<admin-password>"}' \
  http://127.0.0.1:8787/api/auth/login

# The response contains csrfToken. Use it for admin mutations.
curl -sS -b asg.cookies -H "Content-Type: application/json" \
  -H "X-ASG-CSRF: <csrf-token>" \
  -d '{"name":"my-agent-key"}' \
  http://127.0.0.1:8787/api/agents/agt-7f3a91/keys

# The response contains plaintext exactly once. Use it as the bearer key.
curl -sS http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer <agent-api-key>" -H "Content-Type: application/json" \
  -d '{"model":"mdl-gpt52","messages":[{"role":"user","content":"Hello"}]}'
```

Delete `asg.cookies` after use; it is gitignored (`*.cookies`). For console-first workflows, create keys in the UI instead.

## Error codes (selected)

`UNAUTHENTICATED`, `FORBIDDEN`, `SUPER_ADMIN_REQUIRED`, `CSRF_TOKEN_INVALID`, `ORIGIN_INVALID`, `ACCOUNT_LOCKED`, `LOGIN_RATE_LIMITED`, `MFA_ENROLLMENT_REQUIRED`, `OIDC_MFA_REQUIRED`, `POLICY_BLOCKED`, `POLICY_VERSION_STALE`, `SELF_APPROVAL_FORBIDDEN`, `APPROVAL_REPLAY`, `APPROVAL_EXPIRED`, `RATE_LIMITED`, `CONCURRENCY_LIMIT`, `BACKUP_FAILED`, `PG_BACKUP_CLI_ONLY`, `INTERNAL_ERROR`.

MCP JSON-RPC errors include pending approval (`-32010` with `error.data.approvalId`) and codes such as `APPROVAL_REPLAY`, `TOOL_NOT_ALLOWED`, `INVALID_PARAMS`, `TARGET_NOT_ALLOWED`. Treat codes as machine-readable hints, not as a stable public API guarantee across major versions.
