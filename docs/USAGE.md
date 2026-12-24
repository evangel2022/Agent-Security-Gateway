# Usage Guide

This guide covers the V1.1.0 console and common operator workflows. For endpoint-level details see [API](API.md); for deployment see [Deployment](DEPLOYMENT.md).

## 1. Sign in

1. Open the console (`http://127.0.0.1:8787` by default, or your HTTPS `ASG_PUBLIC_ORIGIN`).
2. Sign in with the bootstrap admin credentials from your local `.env`.
3. If the account has MFA enabled, enter the 6-digit TOTP code or a recovery code in the second step.
4. If OIDC providers are configured and enabled, use the SSO button on the login screen. A failed SSO attempt redirects to `/login?error=oidc_failed`; no session is created.

The bootstrap/admin password is never displayed in the UI. For local demos, `data/demo-credentials.json` contains synthetic demo operator passwords; it is local-only and excluded from Git/release.

## 2. Identity administration

### Admins & Roles

Open **Administration → Admins & Roles**.

- Create additional administrators with a generated temporary password shown once.
- Change role, display name, status (enable/disable), reset password, unlock, revoke sessions.
- Inspect the role catalog and permissions. Roles are enforced by backend middleware on API calls.

Built-in roles:

| Role | Typical use |
|---|---|
| `super_admin` | Full administration, including role management and super-admin grants; emergency policy publish path |
| `security_admin` | Security operations, incidents, approvals and policy review within granted permissions |
| `policy_admin` | Draft and submit policy changes; cannot approve its own request or decide policy changes unless separately granted |
| `approver` | Decide bound approvals / policy changes when granted the corresponding permissions |
| `security_analyst` | Investigation, threat/incident triage and evidence work |
| `auditor` | Read audit/evidence and export within permissions; no write access |
| `read_only` | Read-only console/API views |

Protective rules: only `super_admin` manages super-admin/security-admin grants; self-disable/self-demotion and removing the last active super-admin are blocked; changing role/status/password revokes sessions.

### MFA

Open **Administration → SSO & MFA → My MFA & policy**.

1. Enrol TOTP (authenticator app) and confirm a current code. Recovery codes are shown once — store them securely.
2. Choose the policy: `optional` (default for V1.0 compatibility), `required_privileged`, or `required_all`.
3. **Plan enrolment before enforcing a required policy.** An unenrolled account covered by the policy receives `MFA_ENROLLMENT_REQUIRED` and no session. An authenticated super-admin can relax the policy if needed.
4. Under a required policy, privileged SSO logins must carry an IdP MFA assertion (`amr` containing `mfa`, `otp`, `hwk`, `swk` or `pin`). Local TOTP covers password login.

Do not lock out all administrators: keep a recovery path and an up-to-date super-admin. Demo accounts are for local use only.

### OIDC SSO

Open **Administration → SSO & MFA → Single sign-on (OIDC)**.

1. Add a provider: name, issuer URL, client ID, client secret, allowed email domains, optional JIT auto-provision role (non-`super_admin`), enabled flag.
2. Register the computed redirect URI shown by the form (`<ASG_PUBLIC_ORIGIN>/api/auth/oidc/<provider-id>/callback`) with your IdP.
3. Use **Test discovery** to verify issuer metadata/JWKS reachability. Client secrets are write-only and encrypted at rest.
4. Sign in via the SSO button. JIT provisioning requires a configured role, an allowed email domain and a verified email; existing accounts link by subject/email/username with conflict checks.
5. **The shipped local mock IdP is a test fixture, not an enterprise IdP.** A real enterprise IdP has not been tested in this delivery; validate against your IdP before production.

## 3. Agent API keys and gateway access

### Create and manage keys

1. Open **Asset Management → Agent Inventory** and select an agent (demo: **Atlas Research Copilot**, `agt-7f3a91`).
2. Use the API keys section to create a key. The plaintext key is shown **once**; only an HMAC hash is stored.
3. Assign scopes/expiry as offered; revoke unused keys. To rotate, create a new key, update the client, then revoke the old key.
4. All key actions are audited; the plaintext is not persisted or shown again.

### Send requests

The gateway is OpenAI-compatible:

```bash
curl -sS http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer <AGENT_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{"model":"mdl-gpt52","messages":[{"role":"user","content":"Provide a short status update."}]}'
```

- Allowed request → response from the configured provider route, subject to output inspection/redaction.
- Policy-blocked request → HTTP 403 / structured error; no upstream call.
- `"stream": true` → SSE; output is buffered until full generation + inspection complete.
- Provider unavailable/disabled/unsafe destination → fail closed; no silent fallback.

## 4. MCP tools and approvals

### Discover and call tools

1. Open **Enterprise → MCP Registry**. Register a remote MCP server (endpoint, transport, optional encrypted bearer token, timeout), then **Discover & sync tools** / **Handshake test**.
2. Discovered tools are imported with deterministic IDs and appear in the registry.
3. Agents call only `POST /mcp` with their gateway API key; there is no direct agent path to a remote MCP server.

Demonstration tools: `tls-notes-search`, `tls-notes-read`, `tls-notes-create`, `tls-notes-delete` (the underlying `notes.delete` is restricted/not allowlisted; `notes.create` requires approval).

### Approval lifecycle

1. Call `notes.create` without approval → JSON-RPC pending approval error; **no remote write occurs**.
2. Open **Security Control → Approvals**. The row shows requester, tool, risk, bound digest/target and expiry. Open it to review the binding preview.
3. Approve or deny with a note (RBAC + CSRF enforced). Approval records a decision; it does not execute the tool.
4. The agent retries with the **same parameters and target** and the `X-ASG-Approval-Id` header. The approval is consumed atomically **before** the remote call; a successful result is recorded.
5. Changed arguments/target, expiry, denial, tampering, or a second attempt are rejected; replays report `APPROVAL_REPLAY`. Recovery after a failed remote call requires a new approval.

Failure behavior: a remote timeout/failure is recorded as a failed execution with no success claim and no automatic success-retry. If post-call audit persistence fails, the result is withheld, the approval remains consumed, and the attempt is marked for reconciliation because the remote side effect may have occurred.

Precise JSON-RPC shapes and failure codes: [MCP integration](MCP-INTEGRATION.md).

## 5. Policies and policy changes

Open **Security Control → Security Policies** to review the live policy matrix, conditions, actions and versions.

- Actions: `allow`, `deny`, `redact`, `approval`. Default behaviour is deny when no allow applies.
- High-risk approval is a mandatory boundary independent of allow rules.

To change policy:

1. A policy author submits a change request through **Security Policies → Policy Changes** (or the maker-checker page) with a change note; option fields may include conditions/actions/version.
2. A **different** eligible admin (`policies.approve` + `approvals.decide`) reviews and approves/denies in **Policy Changes**. Self-approval is rejected (`SELF_APPROVAL_FORBIDDEN`); stale base versions are rejected (`POLICY_VERSION_STALE`).
3. Approval applies a new immutable policy version and moves the `is_current` marker; the change and both operators are audited.
4. `super_admin` direct publish remains available as an explicit audited emergency path. It is not the normal workflow.

V1.1 policy changes are audited and versioned; rollback is achieved by publishing a new version based on a prior snapshot, not by editing history.

## 6. Threat detection, traces, incidents and audit

### Threat Detection

Shows alerts from real gateway detections and separates **Detection observed** from **Enforcement applied** (`blocked`, `pending approval`, `redacted`, `logged`, `approved + executed`). Filter by attack type/agent/outcome and open linked incidents/traces.

### Activity & Audit Logs

Search/filter request, decision, approval, admin and system events. Entries link to request/trace/incident IDs. Use **Verify chain** / the audit verify endpoint to confirm integrity. Audit events are append-only and are never deleted by retention cleanup.

### Incidents

Open **Security Operations → Incidents**; select a case to open the investigation view.

- Review linked threats, identities, request/trace timeline and evidence.
- Mark a false positive with a required reason; merge a duplicate into a surviving incident (moves linked evidence, marks the source resolved); add handling notes.
- Export redacted evidence (JSON) with a SHA-256 manifest; raw secrets are not included.

Note: the incident list KPI strip is a summary widget; use the register/search for the complete case count. Case data and triage actions are real gateway records.

### Audit Archive & Retention

Open **Enterprise → Audit Archive & Retention**.

- **Verify chain** checks the current audit hash chain and extended integrity conditions.
- **Create archive batch** seals all events after the previous archived ID into JSONL + manifest + HMAC and chains the batch. **Verify archive** recomputes file/manifest/HMAC/continuity.
- Optional external anchor: configure `ASG_AUDIT_ANCHOR_URL`; failure retains the archive with `anchor_failed`. Local HMAC alone does not resist a host administrator — use an independently operated anchor/store if that threat matters.
- Periodic scheduling: `ASG_AUDIT_ARCHIVE_INTERVAL_SECONDS`; monitor `/api/audit/archive-status`; continuity check at `POST /api/audit/archives/verify-continuity`; alerts via `ASG_AUDIT_ALERT_WEBHOOK_URL`.
- **Retention preview & guarded cleanup** purges eligible old threats/incidents/notes/requests/etc. only after preview + explicit confirmation; audit events are protected and the purge is audited.

## 7. Providers and model routing

Open **Asset Management → Model Providers**.

- Providers expose masked API key hints only; enter a new key to replace it (write-only, AES-256-GCM encrypted). Test health and view call metadata.
- Register/route models to a specific provider connection. Disabled/unavailable connections fail closed; there is no silent fallback.
- The local demo provider points to the loopback mock upstream; real external Provider integration has not been run with real credentials.

## 8. Detection engine

Open **Enterprise → Detection Engine** to see the enabled layers, recent corpus evaluation, per-category results and honest misses. The optional model-assisted classifier is additive and fail-closed when enabled and unavailable. Corpus metrics are from a curated synthetic set, not production accuracy. Evaluation artifacts are written under `artifacts/detection/` when requested.

## 9. Operations & Health

Open **Administration → Operations & Health** (or use ops APIs) for:

- Runtime/storage: database backend, SQLite WAL or PostgreSQL engine/server/pool, disk, backups.
- Configuration validation warnings (never secret values).
- Backup/verify actions (SQLite only; PostgreSQL uses CLI backup/restore; SQLite-only actions are hidden/501 under PG).
- Audit status, rate limits, provider/MCP health summaries.

See [Deployment — operations](DEPLOYMENT.md#operations-monitoring--alerting) for endpoints and alerts.

## 10. Daily operator checklist (suggested)

1. Confirm `/health/ready` and `/api/audit/verify`; review any archive/anchor alerts.
2. Review pending approvals and policy changes; ensure a second eligible approver is available.
3. Review high/critical incidents and failed executions; check provider/MCP errors.
4. Confirm nightly/periodic backups and periodically test restore into a separate target.
5. Review admin accounts, MFA enrolment and API-key age/revocation; remove unused access.
6. Keep the host, Node.js, dependencies and reverse proxy patched; review `npm audit` and dependency notices.
