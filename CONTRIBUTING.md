# Contributing

Thanks for your interest in Agent Security Gateway. This is a security-sensitive project; small, focused changes with clear reasoning and tests are easiest to review.

## Before you start

- Open an issue (or email the author for security-sensitive topics; see [SECURITY.md](SECURITY.md)) before large behavioural changes.
- Do not include real credentials, personal data, local `.env` files, database dumps, certificates or audit evidence from real deployments in issues, commits or pull requests.
- The project is licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE). By submitting a contribution you agree that it may be distributed under that license. Do not add third-party code, fonts, images or other assets unless their license is compatible and properly attributed; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Local development

```powershell
npm ci
npm run build
npm run setup      # only if .env is absent; generates local random secrets (never commit)
npm run start
```

Run the main checks before opening a pull request:

```powershell
npm run lint
npm run typecheck
npm test
npx playwright test --reporter=list
```

Additional optional suites:

- `npm run test:v11` — V1.1 enterprise identity, providers, MCP, audit, operations and detection tests.
- `npm run test:v110` — V1.1.0 additions. PostgreSQL parity tests read `.env.pg-test` (or environment variables `ASG_TEST_POSTGRES_ADMIN_URL` and `ASG_TEST_POSTGRES_BASE_URL`) and skip cleanly when no test PostgreSQL is configured. Never point them at a real database: the harness creates/drops uniquely named `asg_test_*` databases. TLS tests generate ephemeral loopback certificates at runtime.
- `npm run test:perf` — local performance regression (uses an isolated temp DB; results are not production benchmarks).
- Visual capture: `npm run test:visual:v11` with a running demo console (writes screenshots under `artifacts/screenshots/v1.1` unless `ASG_SCREENSHOT_OUT` is set; do not overwrite `docs/images` without review).

## Expectations for changes

- Preserve the security invariants: default deny, approval binding/single-use, CSRF/Origin checks, RBAC enforcement server-side, audit append-only, fail-closed dependencies, no credentials in logs/responses.
- Add or update tests for behavioural changes. Do not weaken or delete existing security tests to make a change pass.
- Do not commit `.env`, `data/`, `artifacts/`, `release/`, local certificates, demo credentials, test databases or generated build output (`dist/`, `dist-server/`).
- Public screenshots must come from the real running console and must not reveal secrets, credentials or local filesystem paths. Update `docs/images/screenshot-manifest.json` when adding public images.
- Keep README (English and Simplified Chinese) and relevant public docs in sync when commands, configuration or behaviour change.
- Do not rewrite Git history or commit generated release archives.

## Commit and pull request style

- Use a concise imperative subject and explain the security/behavioural rationale in the body.
- Keep commits scoped; separate documentation from behaviour changes where practical.
- State which commands/tests you actually ran and any that you could not run.

## Building the public release package

The V1.1.0 public distribution is a source archive built from tracked Git files only. From a clean `main` checkout after committing:

```powershell
node scripts/build-public-release.mjs --out <empty-output-directory>
```

It refuses to overwrite existing release files, rejects tracked files outside the public whitelist (`.env`, runtime data, internal docs, prior archives, certificates, DB files, etc.), and writes the ZIP plus `MANIFEST-1.1.0-PUBLIC.json` and `SHA256SUMS-1.1.0-PUBLIC.txt`. The generated archive is not committed; extraction testing and the `PUBLIC-RELEASE-VERIFICATION.json` record are performed separately before publishing.

## Reporting

Security reports: [SECURITY.md](SECURITY.md). General questions/bugs: open a GitHub issue with a minimal, non-sensitive reproduction.
