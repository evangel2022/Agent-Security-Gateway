# MCP Integration

Agent Security Gateway mediates MCP tool execution: agents call the gateway at `/mcp`; the gateway performs the real MCP handshake and `tools/call` against a registered remote MCP server. There is no agent path that bypasses gateway policy, approval, output inspection or audit.

## Flow

```text
Agent (Bearer key) ── POST /mcp (JSON-RPC / Streamable HTTP) ──▶ Gateway
  auth, scope, rate limit
  tool discovery/allowlist, argument schema, target pattern
  policy engine (allow/deny/redact/approval)
  high-risk: bound approval (single-use, consumed BEFORE remote call)
  audit intent/decision/approval
        │
        ▼
  Gateway MCP client ── initialize → notifications/initialized → tools/call ──▶ Remote MCP server
        │  timeout, no redirects, optional encrypted bearer token, no success-retry
        ▼
  output inspection/redaction/blocking → audit outcome → JSON-RPC response
```

## Shipped local MCP server (test/demo fixture)

The repository includes a **real** MCP Streamable HTTP server for local verification, not a production tool:

- Entry: `server/mcp-upstream-server.ts` / standalone `server/mcp-upstream-entry.ts`; built standalone file `dist-server/mcp-upstream.mjs`.
- When `ASG_ENABLE_LOCAL_MCP=true`, the gateway starts it on `ASG_LOCAL_MCP_PORT` (default `8093`), loopback only. In a production deployment set `ASG_ENABLE_LOCAL_MCP=false` and disable local demo fixtures.
- The local notes MCP server persists notes in a local JSON store under the data directory. It is clearly marked "local isolated" in the console.
- Third-party remote MCP servers over TLS were **not tested** in this delivery. The client supports Streamable HTTP endpoints with optional bearer auth and TLS validation; validate vendor-specific schemas/auth flows in your environment.

## Tools

Discovery imports deterministic tool IDs:

| MCP tool | Gateway/registry ID | Type | Risk | Approval |
|---|---|---|---|---|
| `notes.search` | `tls-notes-search` | Read | low | no (subject to policy) |
| `notes.read` | `tls-notes-read` | Read | low | no (subject to policy) |
| `notes.create` | `tls-notes-create` | Write | high | **yes — mandatory** |
| `notes.delete` | `tls-notes-delete` | Write | high | **restricted / not allowlisted** for agents |

`notes.delete` may be discovered and shown in the registry, but no demo agent is allowlisted for it; calls are denied before execution. The allowlists, schema and target patterns are enforced server-side and cannot be relaxed by UI state.

### Example: discover and search

```bash
# Agent API key created in the console for an agent such as Atlas (demo: agt-7f3a91).
curl -sS http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer <AGENT_API_KEY>" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

curl -sS http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer <AGENT_API_KEY>" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"notes.search","arguments":{"query":"gateway","maxResults":2,"targetResource":"notes://local"}}}'
```

### Example: approval-gated write

```bash
# 1) First attempt — no approval yet. No remote write occurs.
curl -sS http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer <AGENT_API_KEY>" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"notes.create","arguments":{"title":"Access review follow-up","body":"Prepared for Q1 access review.","targetResource":"notes://local"}}}'
# → JSON-RPC error (pending approval, code -32010) with error.data.approvalId

# 2) Approve in the console (Approvals) or POST /api/approvals/<id>/decision with an admin session + CSRF.
#    Review the bound request/trace/tool/argument digest/target/policy version first.

# 3) Retry with identical arguments and the approval header.
curl -sS http://127.0.0.1:8787/mcp \
  -H "Authorization: Bearer <AGENT_API_KEY>" -H "Content-Type: application/json" \
  -H "X-ASG-Approval-Id: <APPROVAL_ID>" \
  -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"notes.create","arguments":{"title":"Access review follow-up","body":"Prepared for Q1 access review.","targetResource":"notes://local"}}}'
```

Approving does not execute the tool. Approval is consumed atomically before the remote call; a second attempt returns `APPROVAL_REPLAY`. Changing arguments/target, using an expired/denied approval, or reusing a stale approval is rejected without a remote call.

## Failure semantics

| Situation | Behavior |
|---|---|
| Tool not allowlisted / unknown | Denied before execution; audited; no remote call |
| Invalid argument schema or target pattern | Rejected before approval/execution; approval (if any) not consumed |
| Pending approval | JSON-RPC pending error; no remote call; approval state recorded |
| Approval approved, then remote server unavailable/timeout | Approval **consumed**, execution recorded failed, no success claim, no automatic success-retry; new approval required for retry |
| Remote call returns error | Recorded as failed execution; error returned; audited |
| Post-call audit persistence failure | Result withheld, success not claimed; attempt marked that the remote side effect may have occurred; approval remains consumed |
| Replay / tampered / expired approval | Rejected before remote call; approval not executed |
| Tool result contains sensitive data | Inspected; redacted or blocked under output guard; redaction metadata recorded without raw secrets |

Remote MCP side effects are outside the gateway's transaction boundary and cannot be rolled back. This is an explicit limitation.

## Registry API (admin)

| Method & path | Permission | Purpose |
|---|---|---|
| `GET /api/mcp-servers` | `mcp.read` | Registry, tool inventory and health/error status |
| `POST /api/mcp-servers` | `mcp.write` | Register an external MCP server (endpoint, transport, optional bearer token write-only/encrypted, timeout) |
| `PATCH /api/mcp-servers/:id` | `mcp.write` | Update endpoint/auth/timeout/enabled |
| `POST /api/mcp-servers/:id/discover` | `mcp.write` | Run handshake + `tools/list` and import tools |
| `POST /api/mcp-servers/:id/test` | `mcp.test` | Handshake/health test |
| `GET /api/mcp-servers/:id/tools` | `mcp.read` | Imported tools |

`POST /api/mcp-servers/:id/call` / `execute` routes are admin/test surfaces and do not bypass the same policy/approval/audit engine; agent tool execution should use `/mcp`. Console **MCP Registry** provides discover/sync, handshake, endpoint editing and tool inspection.

## Verification scope

- Local isolated **real MCP server** + real gateway MCP client handshake, discovery, search/read/create, bearer auth, persistence/restart, timeouts/cancellation, approval binding/replay/tamper, post-call audit failure and concurrency are covered by the test suite.
- Third-party remote MCP over TLS (vendor schemas, OAuth flows, large payloads) was **not contacted** in this delivery. Test against your own MCP server before production use.
- The local Notes MCP server is a test/demo fixture and must be disabled in production (`ASG_ENABLE_LOCAL_MCP=false`).
