# Security Model

Scope: Agent Security Gateway **V1.1.0**, a single-node gateway for OpenAI-compatible agent traffic, gateway-mediated MCP tools, human approvals, audit and console administration.

This document describes the implemented controls and their limits. It is not a certification, penetration-test report or warranty. For vulnerability reporting, see [SECURITY.md](../SECURITY.md).

## 1. Security objectives

- Only authenticated, authorized and policy-permitted agent actions execute.
- High-risk tool actions require a bound, single-use human approval consumed before any remote call.
- Prompt/response/tool content is inspected; sensitive data is redacted or blocked before release.
- Every material action is attributable and recorded in an append-only, hash-linked audit chain.
- Security-dependency failures (policy, detection, database, audit, approvals) do not fail open.
- Operator identity and access use server-enforced RBAC, MFA, OIDC, CSRF/Origin and session controls.

## 2. Controls

### Identity and session security

- **RBAC:** 7 built-in roles and 38 permissions enforced on admin APIs. Built-in roles: `super_admin`, `security_admin`, `policy_admin`, `approver`, `security_analyst`, `auditor`, `read_only`. `super_admin` has `*`.
- **Admin lifecycle:** create with one-time temporary password, role/status changes, disable/enable, password reset, unlock, revoke sessions, self password change. Guards prevent self-disable/self-demotion and removal of the last active super-admin; only super-admin manages super-admin/security-admin grants. Role/status/password changes revoke sessions. Password hashes and MFA secrets are never returned.
- **Sessions:** 256-bit random tokens, SHA-256 hashed at rest, `HttpOnly; SameSite=Strict`, `Secure` when `ASG_PUBLIC_ORIGIN` is HTTPS; expiry and revocation. Login has a stricter rate-limit and DB-backed lockout after repeated failures; unlock is available to authorized admins.
- **CSRF/Origin:** admin mutations require `X-ASG-CSRF` equal to the session token and, when `Origin` is present, a same-origin or configured `ASG_PUBLIC_ORIGIN` match. Cross-origin mutations are rejected.
- **TOTP MFA:** RFC 6238 SHA-1 / 6 digits / 30 s with ±1 window. Pending and active secrets are encrypted with `ASG_CREDENTIAL_KEY`; recovery codes are hashed and returned once; login challenges are short-lived and single-use. Policy: `optional` (default) / `required_privileged` / `required_all`. Under a required policy, an unenrolled account receives `MFA_ENROLLMENT_REQUIRED` and no session.
- **OIDC SSO:** Authorization Code + PKCE S256; single-use hashed state, nonce bound to state; ID token verified via JWKS RS256 with issuer, audience, expiry and signature checks; subject/email/username matching with conflict protections; JIT provisioning only with a configured non-`super_admin` role and allowed email domains. Client secrets are encrypted and write-only. Failures redirect to `/login?error=oidc_failed` with audit and no session.
- **MFA policy mapping for SSO:** under `required_privileged` / `required_all`, an SSO login for a role requiring MFA must present an IdP MFA assertion in the `amr` claim (`mfa`, `otp`, `hwk`, `swk`, `pin`). This is checked before JIT provisioning. Local TOTP is the password-login path. If the IdP makes no MFA assertion, SSO fails closed with `OIDC_MFA_REQUIRED`. A super-admin can relax the policy after authenticating.
- **Agent API keys:** random keys shown once; HMAC-hashed at rest; scopes, allowlists, expiry and revocation enforced; key lifecycle actions audited.
- **Maker-checker:** policy changes require a different eligible admin (`policies.approve` + `approvals.decide`); self-approval is rejected; stale base versions are rejected; `policy_admin` cannot decide. The V1.0 super-admin direct publish path remains an explicit, audited emergency mechanism.

### Credentials and cryptography

- Provider API keys, SSO client secrets, MCP bearer tokens, TOTP secrets and OIDC PKCE verifiers are encrypted with **AES-256-GCM** using key material from `ASG_CREDENTIAL_KEY` (set a dedicated 64-hex key in production; fallback derivation from `ASG_API_KEY_PEPPER` exists for compatibility).
- Secrets are write-only: list/read APIs return masked hints only; secrets are not written to logs, audit events, exports or console state.
- `.env`, `data/`, `artifacts/`, local certificates/keys, demo credentials and test results are excluded from Git and release artifacts.
- Session tokens and API keys are never logged. Passwords are hashed with scrypt.

### Policy, detection and execution

- **Default deny:** requests are evaluated against the live published policy; a missing/unknown policy outcome or policy lookup failure does not allow execution.
- **Mandatory approval:** high-risk tools require a human approval independent of allow rules. Approval is bound to agent/identity, request/trace, tool, target, canonical argument digest and policy version.
- **Consume-before-call:** approvals are consumed atomically before the remote tool call. Replay, expiry, denial, tampering and changed arguments are rejected without side effects. Approving does not execute.
- **MCP safety:** only gateway-registered tools execute; allowlist by tool/namespace; imported argument schemas and target-resource patterns are validated; remote calls use timeouts, no redirects and no retry-as-success.
- **Provider safety:** explicit model→provider routes; disabled/unavailable providers fail closed; upstream URL validation blocks unsupported schemes, credentialed URLs and unsafe destinations; local HTTP is restricted to loopback; no silent fallback.
- **Detection layers:** deterministic + heuristic prompt/response/tool inspection and optional model-assisted classifier. If enabled and unavailable, the model-assisted layer fails closed. Detection is not the only blocking boundary.
- **Output guard:** PII/credential detection and redaction or blocking before release. Metadata-only audit logging is the default; full prompts/responses are not persisted. SSE is safety-buffered.

### Audit and evidence

- Audit events form a SHA-256 hash chain (`prev_hash` + event fields). SQLite and PostgreSQL triggers reject UPDATE/DELETE of audit events and mutation of policy snapshots (except `is_current`).
- Verification detects hash mismatch, duplicate IDs/hashes, sequence gaps, missing first rows and tampered fields. V1.0 hash payloads remain verifiable.
- Request → decision → threat → incident → approval → execution linkage is recorded; incident evidence export is redacted and hashed.
- Archive batches contain JSONL events + manifest + HMAC, chain to the previous batch and can be verified. Optional anchor URL and alert webhook are available.
- Retention never deletes audit events. It can purge eligible old threats/incidents/notes/requests/etc. only after preview and explicit confirmation, and records a `retention.purged` audit event.

### Fail-closed behavior

- Policy/detection/database/audit dependency failure → error response; no success claim, no upstream/tool call when the failure occurs before execution.
- Audit failure during an approved execution rolls back the execution record, approval consumption and side-effect attempt where the local transaction permits; remote MCP side effects cannot be rolled back.
- Post-call remote audit failure: the response is withheld, no success is claimed, and the attempt is marked for reconciliation with the possibility that the remote action occurred.
- Approval consumption failure prevents execution.
- Database outage (tested with PostgreSQL): `/health/ready` returns 503; login/chat return errors without model choices; service recovers after the database returns.
- Backup failure (simulated ENOSPC): 503, no partial file, no success event, audited `backup.failed`.

### Network and deployment

- Default bind is loopback (`127.0.0.1`); TLS termination is delegated to a reverse proxy. `ASG_PUBLIC_ORIGIN` sets the browser-facing origin; HSTS is emitted when it is HTTPS.
- `ASG_TRUSTED_PROXIES` is an explicit IP/CIDR allowlist; wildcard values are rejected. If empty, proxy headers are not trusted. Only proxies in the list may supply client IP via `X-Forwarded-For`; proxies must overwrite client-supplied values.
- Body-size limit, bounded concurrency, gateway/admin rate limits, login rate limit/lockout, no wildcard CORS.
- `ASG_ENV=production` enables production safeguards; mock upstream/local MCP/mock IdP/mock detector are local test fixtures and must be disabled.

## 3. Security red lines

All 20 red lines were verified in the V1.1.0 local/isolated test scope:

1. Unauthorized access does not succeed.
2. Unauthorized/undeclared tools do not execute.
3. High-risk approval bypass is blocked.
4. Approval is invalidated by changed parameters/target/tool.
5. Expired/consumed/replayed approvals are rejected.
6. Provider/agent credentials never appear in logs/audit/responses.
7. Policy/security dependency failure does not fail open.
8. Request→decision→threat→incident→audit→execution traceability is preserved.
9. Detection is not the sole blocking boundary and fails closed.
10. Frontend hiding cannot bypass backend authorization.
11. Restart/upgrade does not silently lose policy/identity/audit state.
12. Audit failure is never reported as success.
13. RBAC is enforced on APIs, not just the UI.
14. Approval separation-of-duties / self-approval bypass is blocked.
15. Audit tampering is detected.
16. SSRF/egress bypass is blocked.
17. OIDC token validation bypass is blocked.
18. Provider credential encryption/access boundary holds.
19. PostgreSQL transaction/concurrency consistency holds.
20. Database recovery preserves audit-chain and approval-state consistency.

These are test-scope results, not an independent security certification.

## 4. Explicit limitations

- **Single node:** no HA, replication, failover, WAL archiving or PITR. In-process rate limits and scheduler are per process.
- **Real external Provider, enterprise OIDC IdP, third-party remote MCP, independent third-party anchor:** not run/tested in this delivery (no authorized external credentials/services). Local OpenAI-compatible fixture, mock OIDC IdP, isolated local real MCP server and local anchor endpoint were used.
- **TLS:** verified with a real local Node HTTPS reverse proxy; nginx/Caddy templates were not executed. Certificates and proxy hardening are operator responsibilities.
- **Remote MCP side effects** cannot be rolled back; post-call audit failure limitation applies.
- **Detection accuracy:** curated synthetic 81-case corpus (44 TP / 2 FP / 10 FN / 25 TN; precision 95.65%, recall 81.48%, F1 88.00%); misses remain for heuristic-only/obfuscated content. Do not rely on detection alone.
- **Disk/power failures:** real disk exhaustion and abrupt power loss not tested; ENOSPC simulated, PostgreSQL container outage tested. Backups are application-level; SQLite backup is online `VACUUM INTO`, PostgreSQL backup is logical JSON snapshot.
- **MFA default `optional`:** for V1.0 compatibility. Enrol MFA and set a required policy in production. Be aware that unenrolled accounts under a required policy cannot sign in until enrolment/relaxation; plan enrolment before enforcement.
- **No schema downgrade:** rollback is restore-from-backup; full V1.0 binary rollback was not rehearsed.
- **Host administration:** without an independently operated anchor/trusted store, a host administrator who controls database, archive and keys can rewrite evidence. Local HMAC/archive is not a hardware root of trust.
- **Demo fixtures and labels:** supplied mock services and synthetic registry data are for demonstration and regression only.

For deployment controls see [Deployment](DEPLOYMENT.md); for operational behaviour see [Usage](USAGE.md).
