# Architecture

Agent Security Gateway V1.1.0 is a **single-node** security control plane for AI-agent traffic. It is deliberately one Node.js process with one database, so every policy, approval, audit and execution decision can be made and recorded transactionally without distributed coordination. It is not a multi-node HA system.

![System architecture](images/architecture.svg)

## 1. Trust boundaries

| Boundary | Inside / trusted | Outside / untrusted |
|---|---|---|
| Browser → reverse proxy | `ASG_PUBLIC_ORIGIN`, `ASG_TRUSTED_PROXIES` | Operator manages TLS, HSTS, certificates and `X-Forwarded-For` overwrite |
| Reverse proxy → gateway | Loopback HTTP (`ASG_HOST=127.0.0.1:8787`) | Gateway does not terminate TLS itself |
| Agent → gateway | Agent API key (HMAC-hashed at rest), scopes, allowlists | Agent is never trusted to enforce policy or approvals |
| Gateway → LLM provider / remote MCP | Explicit allowlisted destinations, URL/egress checks, timeouts | Remote tools and providers are external systems; remote side effects are not transactional |
| Admin → admin API | Session cookie + CSRF token + Origin check + RBAC permission | UI hiding is not a security control |
| Gateway → database | SQLite file or PostgreSQL 16; append-only triggers | Database backup/restore is an operator responsibility |
| Anchor / alert endpoints | Optional outbound HTTP(S); independent trust only if separately operated | Without an independent anchor, host-admin tamper resistance is not claimed |

## 2. Components

### Ingress and edge guards

- Loopback HTTP server; TLS termination is delegated to a reverse proxy (nginx/Caddy templates shipped).
- `ASG_TRUSTED_PROXIES`: explicit IP/CIDR allowlist for Express `trust proxy`. Empty means trust no proxy headers; `*`/`true`/`all` are rejected. This determines `req.ip` for rate limiting and audit `source_ip`.
- `ASG_PUBLIC_ORIGIN`: expected browser-facing origin; enables `Secure` cookies and Origin validation; the gateway also emits HSTS when it is HTTPS.
- Body-size limit (`ASG_MAX_BODY_BYTES`), bounded concurrency (`ASG_MAX_CONCURRENCY`), gateway/admin sliding-window rate limits and login-specific limits.

### Identity and access

- Admin sessions: 256-bit random tokens, SHA-256-hashed at rest, `HttpOnly; SameSite=Strict; Secure` (when public origin is HTTPS), expiry and revocation.
- Seven built-in roles and 38 permissions, enforced by middleware on every admin API. `super_admin` has wildcard `*`.
- TOTP MFA: RFC 6238 SHA-1/6 digits/30 s; encrypted pending/active secrets; one-time recovery codes; short-lived single-use login challenges; policy `optional | required_privileged | required_all`.
- OIDC SSO: Authorization Code + PKCE S256; single-use state and nonce; RS256 ID token verification via JWKS; issuer, audience, expiry and token checks; subject/email/username account linking with conflict checks; optional JIT provisioning to one configured non-`super_admin` role plus allowed email domains.
- MFA policy mapping for SSO: when a role requires MFA under the active policy, an SSO login must carry an IdP `amr` MFA assertion (`mfa`, `otp`, `hwk`, `swk`, `pin`); this is checked before JIT provisioning. Local password login requires TOTP enrolment.
- CSRF token + same-origin/public-origin validation on admin mutations; login lockout/rate-limit; self-protection for the last active `super_admin`.

### Policy engine

- Default-deny evaluation for agent/model/tool/route, risk and data-classification conditions.
- Actions: `allow`, `deny`, `redact`, `approval`.
- Published policy versions are immutable snapshots; only the `is_current` marker changes (enforced by DB trigger). The policy engine evaluates the live published version.
- Policy changes use maker-checker: a different eligible admin (`policies.approve` + `approvals.decide`) must decide; self-approval and stale base versions are rejected. Super-admin direct publish remains an explicit, audited emergency path for V1.0 compatibility.

### Detection and output guard

- Deterministic + heuristic layers: prompt injection, jailbreak, tool misuse, excessive privilege, credential exposure, PII/DLP, malicious URLs, parameter tampering, unsafe model/tool output.
- Optional model-assisted classifier: additive only, configured local/mock or OpenAI-compatible endpoint; when enabled and unavailable it fails closed.
- Curated corpus evaluation is available in the console; it is a synthetic regression set, not a production accuracy claim.
- Output inspection runs before releasing model/tool responses; SSE is safety-buffered. Metadata-only logging is the default (no full prompt/response persistence).
- Detection is never the only blocking boundary: policies, mandatory approvals, RBAC/CSRF, audit and DLP remain independent.

### Human approval engine

- High-risk tool calls (for example external `notes.create`) require approval regardless of allow-policy edits.
- An approval is bound to the requesting agent/identity, request/trace, tool, target resource, canonical argument digest and policy version.
- An approver must be an active admin; assignment to the requester identity is forbidden; reassignment is explicit and audited.
- Approval decision and single-use consumption are recorded atomically. Consumption happens **before** the remote call; replay, expiry, denial, tampering or changed arguments are rejected without side effects.
- Approving records a decision; it never executes the tool. The agent must retry with the same bound parameters.

### MCP gateway and client

- `/mcp` exposes JSON-RPC Streamable HTTP to agents. The gateway performs `initialize`, `tools/list` and `tools/call` to registered remote MCP servers through its own MCP client.
- Tool IDs are deterministic (`tls-notes-search`, etc.); allowlists operate at tool/namespace level; arguments are validated against the imported schema; target resources are validated against allowed patterns.
- The shipped local Notes MCP server (separate HTTP server on loopback) is a real MCP server for local verification, not a production service. Third-party remote MCP servers over TLS are not tested.
- Remote calls have deadlines, no redirects, optional bearer token (encrypted at rest) and no automatic retry-as-success.

### Provider adapters and model routing

- OpenAI-compatible upstream; explicit model → provider connection routing; encrypted provider API keys (AES-256-GCM), write-only APIs and masked hints.
- Health probes and call metadata; disabled or unavailable providers fail closed with no silent fallback.
- External Provider integration was not run in this delivery (no authorized credentials); a local OpenAI-compatible mock upstream is available for demo/regression only.

### Audit, incidents and evidence

- Audit events are hash-linked with SHA-256 over a stable field set; DB triggers reject UPDATE/DELETE and policy-version mutation on both SQLite and PostgreSQL.
- Chain verification checks duplicate IDs/hashes, sequence gaps, missing first rows, hash mismatch and tampered fields; V1.0 chains remain verifiable.
- Request → decision → threat → incident → approval → execution linkage is preserved in audit fields and incident evidence.
- Incidents support triage, false-positive marking, duplicate merge and redacted evidence export with a SHA-256 manifest.
- Archive batches contain JSONL events + manifest + HMAC, chain to the previous batch, can be verified and optionally anchored to an external URL. Retention never deletes audit events. Optional scheduler, archive continuity endpoint and alert webhook are included.

### Persistence

- **SQLite** (default): built-in `node:sqlite`, WAL mode, additive migrations, append-only triggers, online `VACUUM INTO` backups, integrity verification and guarded restore CLI.
- **PostgreSQL 16** (`ASG_DB_BACKEND=postgres`): worker-thread bridge exposes the same synchronous `get/all/run/exec/tx` API to services; a pinned pooled connection implements `BEGIN/COMMIT/ROLLBACK`; migrations create identity columns, triggers and functions. See [PostgreSQL](POSTGRESQL.md).
- Both backends are single-node persistence; there is no replication or HA.

## 3. Request lifecycle (summary)

1. Ingress/auth: Agent API key or admin session; rate/body/concurrency guards; trace/request IDs.
2. Policy evaluation + detection. Failures in dependencies → error (fail closed).
3. Decision: deny (no call), redact/inspect output, allow, or require approval.
4. For MCP: allowlist/schema/target validation → approval (if required) → atomic consumption → remote call.
5. For Provider: explicit model route → upstream call (timeout, no retry) → output guard.
6. Append audit events; link threats/incidents/executions; return response or structured error.
7. Optionally seal archive batches and anchor/alert.

See [Request security control flow](images/request-security-flow.svg) and [Security model](SECURITY.md).

## 4. Single-node properties and limits

- In-process rate limits, concurrency counters and archive scheduler are per process. Do not run multiple gateway instances against the same database expecting distributed coordination.
- PostgreSQL provides transactional DB durability, not gateway HA. No failover, replication, WAL archiving or PITR tooling is included.
- Remote MCP tool side effects cannot be rolled back. If post-call audit persistence fails, the gateway withholds the result, claims no success and records that the remote side effect may have occurred.
- Local demo fixtures (mock upstream, local Notes MCP, mock OIDC IdP, mock detector) must not be enabled in production.
