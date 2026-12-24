# Third-Party Dependency Notices — Agent Security Gateway V1.1.0

Generated from the installed production dependency tree in `package-lock.json` (all packages reachable without devDependencies). The Agent Security Gateway project itself is licensed under the **Apache License, Version 2.0** (see `LICENSE` and `NOTICE`). Third-party dependencies, fonts and icons are **not** re-licensed by that license; each remains under its own terms. Review each dependency's license text in `node_modules/<name>/` or its published package before redistribution. Development/test dependencies (`vitest`, `playwright`, `typescript`, `eslint`, `vite`, `selfsigned`, `tsx`, `@types/*`, etc.) are not bundled into the source distribution; their source/tests and lockfile are present for reproducibility.

| Package | Version | License (declared) |
|---|---|---|
| @fontsource-variable/inter | 5.3.2 | OFL-1.1 |
| @fontsource-variable/jetbrains-mono | 5.3.1 | OFL-1.1 |
| @types/react | 19.3.4 | MIT |
| accepts | 2.0.0 | MIT |
| body-parser | 2.4.0 | MIT |
| bytes | 3.1.2 | MIT |
| call-bind-apply-helpers | 1.0.2 | MIT |
| call-bound | 1.0.4 | MIT |
| content-disposition | 2.0.1 | MIT |
| content-type | 2.1.0 | MIT |
| cookie | 1.1.1 | MIT |
| cookie-signature | 1.2.2 | MIT |
| csstype | 3.2.4 | MIT |
| debug | 4.4.3 | MIT |
| depd | 2.0.0 | MIT |
| dotenv | 18.0.10 | BSD-2-Clause |
| dunder-proto | 1.0.1 | MIT |
| ee-first | 1.1.1 | MIT |
| encodeurl | 2.0.3 | MIT |
| es-define-property | 1.0.1 | MIT |
| es-errors | 1.3.0 | MIT |
| es-object-atoms | 1.1.2 | MIT |
| escape-html | 1.0.3 | MIT |
| etag | 1.8.1 | MIT |
| express | 5.3.0 | MIT |
| express/node_modules/cookie | 0.7.2 | MIT |
| finalhandler | 2.1.1 | MIT |
| forwarded | 0.2.0 | MIT |
| fresh | 2.0.0 | MIT |
| function-bind | 1.1.2 | MIT |
| get-intrinsic | 1.3.0 | MIT |
| get-proto | 1.0.1 | MIT |
| gopd | 1.2.0 | MIT |
| has-symbols | 1.1.0 | MIT |
| hasown | 2.0.4 | MIT |
| http-errors | 2.0.1 | MIT |
| iconv-lite | 0.7.3 | MIT |
| inherits | 2.0.4 | ISC |
| ipaddr.js | 1.9.1 | MIT |
| is-promise | 4.0.0 | MIT |
| jose | 6.3.1 | MIT |
| lucide-react | 0.468.0 | ISC |
| math-intrinsics | 1.1.0 | MIT |
| media-typer | 1.1.1 | MIT |
| merge-descriptors | 2.0.0 | MIT |
| mime-db | 1.54.0 | MIT |
| mime-types | 3.0.2 | MIT |
| ms | 2.1.3 | MIT |
| negotiator | 1.1.0 | MIT |
| object-inspect | 1.14.0 | MIT |
| on-finished | 2.4.2 | MIT |
| once | 1.4.0 | ISC |
| parseurl | 1.3.3 | MIT |
| path-to-regexp | 8.4.2 | MIT |
| pg | 8.16.3 | MIT |
| pg-cloudflare | 1.4.1 | MIT |
| pg-connection-string | 2.14.1 | MIT |
| pg-int8 | 1.0.1 | ISC |
| pg-pool | 3.14.0 | MIT |
| pg-protocol | 1.16.1 | MIT |
| pg-types | 2.2.0 | MIT |
| pgpass | 1.0.5 | MIT |
| postgres-array | 2.0.0 | MIT |
| postgres-bytea | 1.0.1 | MIT |
| postgres-date | 1.0.7 | MIT |
| postgres-interval | 1.2.0 | MIT |
| proxy-addr | 2.0.8 | MIT |
| qs | 6.17.2 | BSD-3-Clause |
| range-parser | 1.3.0 | MIT |
| raw-body | 3.0.2 | MIT |
| react | 19.3.1 | MIT |
| react-dom | 19.3.1 | MIT |
| react-router | 7.18.8 | MIT |
| react-router-dom | 7.18.8 | MIT |
| router | 2.3.0 | MIT |
| safer-buffer | 2.1.2 | MIT |
| scheduler | 0.28.0 | MIT |
| send | 1.2.1 | MIT |
| serve-static | 2.2.1 | MIT |
| set-cookie-parser | 2.7.3 | MIT |
| setprototypeof | 1.2.0 | ISC |
| side-channel | 1.1.1 | MIT |
| side-channel-list | 1.0.1 | MIT |
| side-channel-map | 1.0.1 | MIT |
| side-channel-weakmap | 1.0.2 | MIT |
| split2 | 4.2.0 | ISC |
| statuses | 2.0.2 | MIT |
| toidentifier | 1.0.1 | MIT |
| type-is | 2.1.0 | MIT |
| unpipe | 1.0.0 | MIT |
| vary | 1.1.2 | MIT |
| wrappy | 1.0.2 | ISC |
| xtend | 4.0.2 | MIT |
| zod | 4.6.7 | MIT |

Notes:

- `selfsigned` (devDependency) is used only by the local TLS E2E test to generate ephemeral loopback certificates; `@types/pg` is a devDependency.
- No dependency license text is modified. This table is an inventory, not legal advice. The project's Apache-2.0 license does not override or replace any third-party license.
- The `pg` PostgreSQL client is now a runtime dependency used by `server/db/postgres-worker.mjs` and the PG CLI scripts.
