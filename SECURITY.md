# Security Policy

## Reporting a vulnerability

Please report suspected security vulnerabilities **privately by email** to:

**Lei Meng — [evangel2022@163.com](mailto:evangel2022@163.com)**

Include the affected version (`1.1.0`), a concise description, reproduction steps or a proof of concept, and the potential impact. Do **not** open a public GitHub issue containing exploit details, credentials, private keys or personal data. Do not test against systems or accounts you do not own or have explicit permission to test.

This is an unfunded, single-maintainer local project; there is no bug bounty, SLA, PGP key or security team. You will receive an acknowledgement when practical. Please allow reasonable time for triage and a fix before public disclosure.

## Supported versions

| Version | Security support |
|---|---|
| 1.1.0 | Current release; security fixes are considered for this line |
| 1.1.0-rc.1 and earlier | Superseded; upgrade to 1.1.0 before production use |

## Scope and security model

In scope: the gateway HTTP API, admin console, policy/detection/approval/MCP/audit logic, credential handling, session/CSRF/MFA/OIDC controls, database adapters (SQLite/PostgreSQL) and bundled scripts.

Out of scope: your reverse proxy/TLS configuration, external LLM providers, external MCP servers, external OIDC identity providers, host OS/network security, and third-party dependencies (report those upstream). The shipped mock upstream, local Notes MCP, mock OIDC IdP and mock detector are **test/demo fixtures** and must be disabled in production.

The full threat model, controls, fail-closed behavior and known limitations are documented in [docs/SECURITY.md](docs/SECURITY.md). Read [Known limitations & verification status](README.md#known-limitations--verification-status) before exposing the gateway.

## Handling secrets in reports

Never include real API keys, passwords, session tokens, private keys or personal data in a report. If a credential may have been exposed, describe the type and location and rotate/revoke it; do not send the secret value.
