// @vitest-environment node
/**
 * V1.1 MCP registry / admin API: catalog + local + remote listing, endpoint
 * policy, encrypted bearer tokens, real discovery with deterministic tool IDs,
 * idempotency, audit, RBAC/CSRF and refusal of direct remote execution.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startLocalMcpServer, notesStorePath, type LocalMcpServerHandle } from '../../server/mcp-upstream-server';
import { hashPassword } from '../../server/security/crypto';
import { AGENTS, createHarness, type Harness } from '../helpers/v1-harness';

let dataDir: string;
let upstream: LocalMcpServerHandle;
let h: Harness;
const extraServers: LocalMcpServerHandle[] = [];
const extraDirs: string[] = [];

function makeDataDir(): string {
  return mkdtempSync(path.join(os.tmpdir(), 'asg-mcp-registry-'));
}

async function startUpstream(dir: string, authToken?: string): Promise<LocalMcpServerHandle> {
  const handle = await startLocalMcpServer({ port: 0, dataDir: dir, ...(authToken ? { authToken } : {}) });
  extraServers.push(handle);
  return handle;
}

const TOKEN = 'loopback-bearer-token-4f9a2c7d1e8b';

async function registerLocal(server: LocalMcpServerHandle, extra: Record<string, unknown> = {}): Promise<any> {
  const res = await h.adminApi('/api/mcp-servers', {
    method: 'POST',
    body: { id: 'mcp-local-notes', name: 'Local Notes MCP', endpoint: server.endpoint, transport: 'streamable-http', ...extra },
  });
  expect(res.status).toBe(201);
  return res.body.server;
}

async function discover(id = 'mcp-local-notes'): Promise<any> {
  return h.adminApi(`/api/mcp-servers/${id}/discover`, { method: 'POST' });
}

beforeEach(async () => {
  dataDir = makeDataDir();
  upstream = await startLocalMcpServer({ port: 0, dataDir });
  h = await createHarness();
  await h.login();
});

afterEach(async () => {
  await h.close();
  for (const server of extraServers.splice(0)) await server.close().catch(() => undefined);
  await upstream.close().catch(() => undefined);
  rmSync(dataDir, { recursive: true, force: true });
  for (const dir of extraDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('MCP registry listing and remote server CRUD', () => {
  it('lists the 7 catalog servers, a newly registered local notes server and remote servers with discovered-tool metadata, never returning auth tokens', async () => {
    const before = await h.adminApi('/api/mcp-servers');
    expect(before.status).toBe(200);
    expect(before.body.source).toBe('mcp-registry');
    expect(before.body.servers).toHaveLength(7);
    expect(before.body.items).toHaveLength(7);
    // The V1.0 baseline registry (15 tools) is untouched by migration 007 and by listing.
    expect(h.count('tools')).toBe(15);
    expect(before.body.servers.map((server: any) => server.id)).toContain('mcp-atlassian');
    for (const server of before.body.servers) {
      expect(server.kind).toBe('catalog');
      expect(server.authConfigured).toBe(false);
      expect(Array.isArray(server.toolIds)).toBe(true);
    }

    const local = await registerLocal(upstream, { trust: 'verified', timeoutMs: 2500 });
    expect(local).toMatchObject({ id: 'mcp-local-notes', kind: 'remote', enabled: true, status: 'unverified', authConfigured: false, authHint: null, timeoutMs: 2500, toolCount: 0, discoveredToolCount: 0, lastDiscoveredAt: null });

    const token = 'super-secret-remote-token-0123456789';
    const remoteRes = await h.adminApi('/api/mcp-servers', {
      method: 'POST',
      body: { id: 'mcp-remote-https', name: 'Remote HTTPS MCP', endpoint: 'https://mcp.vendor.example/mcp', transport: 'streamable-http', authToken: token, trust: 'review', timeoutMs: 4000 },
    });
    expect(remoteRes.status).toBe(201);
    const remote = remoteRes.body.server;
    expect(remote).toMatchObject({ id: 'mcp-remote-https', kind: 'remote', status: 'unverified', authConfigured: true, enabled: true, timeoutMs: 4000, trust: 'review' });
    expect(remote.authHint).toMatch(/^sup…/);
    expect(remote.authHint).toContain('6789');
    expect(JSON.stringify(remoteRes.body)).not.toContain(token);
    expect(JSON.stringify(remoteRes.body)).not.toContain('authToken');
    expect(JSON.stringify(remoteRes.body)).not.toContain('auth_enc');

    // Stored encrypted at rest; the DB row and audit trail never contain the plaintext.
    const row = h.one<{ auth_enc: string; auth_hint: string; auth_mode: string }>('SELECT auth_enc, auth_hint, auth_mode FROM mcp_servers WHERE id = ?', 'mcp-remote-https');
    expect(row?.auth_enc).toMatch(/^v1:/);
    expect(row?.auth_enc).not.toContain(token);
    expect(row?.auth_hint).toBe(remote.authHint);
    const auditDump = JSON.stringify(h.all("SELECT * FROM audit_events WHERE event_type LIKE 'mcp.server.%'"));
    expect(auditDump).not.toContain(token);
    expect(auditDump).toContain('authConfigured');
    const createdMeta = JSON.parse(h.one<{ metadata_json: string }>("SELECT metadata_json FROM audit_events WHERE event_type = 'mcp.server.created' AND summary LIKE '%Remote HTTPS MCP%'")?.metadata_json ?? '{}');
    expect(createdMeta.authConfigured).toBe(true);
    expect(JSON.stringify(createdMeta)).not.toContain(token);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'mcp.server.created'")).toHaveLength(2);

    // Listing returns both catalog/local/remote; no token/encrypted blob leaks.
    const list = await h.adminApi('/api/mcp-servers');
    expect(list.status).toBe(200);
    expect(list.body.servers).toHaveLength(9);
    expect(list.body.items).toHaveLength(9);
    const listedRemote = list.body.servers.find((server: any) => server.id === 'mcp-remote-https');
    expect(listedRemote.authConfigured).toBe(true);
    expect(JSON.stringify(list.body)).not.toContain(token);
    expect(JSON.stringify(list.body)).not.toContain(row?.auth_enc as string);
    const localListed = list.body.servers.find((server: any) => server.id === 'mcp-local-notes');
    expect(localListed.kind).toBe('remote');
    // Local server is not contacted by a list call.
    expect(JSON.stringify(list.body)).not.toContain('authToken');

    // Unknown ids are 404.
    expect((await h.adminApi('/api/mcp-servers/mcp-nope')).status).toBe(404);
    expect((await h.adminApi('/api/mcp-servers/mcp-nope/tools')).status).toBe(404);
    expect((await h.adminApi('/api/mcp-servers/mcp-nope/discover', { method: 'POST' })).status).toBe(404);
    expect((await h.adminApi('/api/mcp-servers/mcp-nope', { method: 'PATCH', body: { enabled: false } })).status).toBe(404);
  });

  it('validates endpoints: https for non-loopback, http only on loopback, no credentials in URL, no unsupported schemes', async () => {
    const cases: Array<[string, number, string?]> = [
      ['http://mcp.vendor.example/mcp', 400, 'INVALID_MCP_ENDPOINT'],
      ['http://127.0.0.1.evil.example/mcp', 400, 'INVALID_MCP_ENDPOINT'],
      ['http://localhost.evil.example/mcp', 400, 'INVALID_MCP_ENDPOINT'],
      ['http://user:pass@127.0.0.1:9999/mcp', 400, 'INVALID_MCP_ENDPOINT'],
      ['https://user:pass@mcp.vendor.example/mcp', 400, 'INVALID_MCP_ENDPOINT'],
      ['mcp://atlassian.gateway.demo/v1', 400, 'INVALID_MCP_ENDPOINT'],
      ['ftp://127.0.0.1/mcp', 400, 'INVALID_MCP_ENDPOINT'],
      ['not a url', 400, 'INVALID_MCP_ENDPOINT'],
      ['http://127.0.0.1:9999/mcp', 201],
      ['http://localhost:9999/mcp', 201],
      ['http://[::1]:9999/mcp', 201],
      ['https://mcp.vendor.example/mcp', 201],
      ['https://127.0.0.1:9999/mcp', 201],
    ];
    let index = 0;
    for (const [endpoint, expectedStatus, expectedCode] of cases) {
      index += 1;
      const res = await h.adminApi('/api/mcp-servers', {
        method: 'POST',
        body: { id: `mcp-endpoint-case-${index}`, name: `Endpoint case ${index}`, endpoint, transport: 'streamable-http' },
      });
      expect(res.status, `endpoint ${endpoint}: ${res.text.slice(0, 160)}`).toBe(expectedStatus);
      if (expectedCode) expect(res.body.error.code).toBe(expectedCode);
    }
    // A rejected create persists nothing and is not audited as created.
    expect(h.one('SELECT id FROM mcp_servers WHERE id = ?', 'mcp-endpoint-case-1')).toBeUndefined();
    expect(h.count("audit_events WHERE event_type = 'mcp.server.created'")).toBe(5);

    // PATCH validates the endpoint too and leaves the row unchanged on rejection.
    const created = await h.adminApi('/api/mcp-servers', { method: 'POST', body: { id: 'mcp-patch-check', name: 'Patch check', endpoint: 'http://127.0.0.1:9999/mcp' } });
    expect(created.status).toBe(201);
    const bad = await h.adminApi('/api/mcp-servers/mcp-patch-check', { method: 'PATCH', body: { endpoint: 'http://remote.example/mcp' } });
    expect(bad.status).toBe(400);
    expect(bad.body.error.code).toBe('INVALID_MCP_ENDPOINT');
    expect(h.one<{ endpoint: string }>('SELECT endpoint FROM mcp_servers WHERE id = ?', 'mcp-patch-check')?.endpoint).toBe('http://127.0.0.1:9999/mcp');

    // Field validation.
    expect((await h.adminApi('/api/mcp-servers', { method: 'POST', body: { id: 'bad id', name: 'x', endpoint: 'http://127.0.0.1:9999/mcp' } })).status).toBe(400);
    expect((await h.adminApi('/api/mcp-servers', { method: 'POST', body: { id: 'mcp-bad-timeout', name: 'x', endpoint: 'http://127.0.0.1:9999/mcp', timeoutMs: 10 } })).status).toBe(400);
    expect((await h.adminApi('/api/mcp-servers', { method: 'POST', body: { id: 'mcp-bad-transport', name: 'x', endpoint: 'http://127.0.0.1:9999/mcp', transport: 'stdio' } })).status).toBe(400);
    expect((await h.adminApi('/api/mcp-servers', { method: 'POST', body: { id: 'mcp-bad-unknown', name: 'x', endpoint: 'http://127.0.0.1:9999/mcp', auth_enc: 'v1:fake' } })).status).toBe(400);
    expect((await h.adminApi('/api/mcp-servers', { method: 'POST', body: { id: 'mcp-patch-check', name: 'dup', endpoint: 'http://127.0.0.1:9999/mcp' } })).status).toBe(409);
  });

  it('treats catalog servers as declarative: discovery/test are not applicable and endpoints are immutable', async () => {
    const catalogId = 'mcp-atlassian';
    const catalogDiscover = await discover(catalogId);
    expect(catalogDiscover.status).toBe(400);
    expect(catalogDiscover.body.error.code).toBe('MCP_DISCOVERY_NOT_APPLICABLE');
    const test = await h.adminApi(`/api/mcp-servers/${catalogId}/test`, { method: 'POST' });
    expect(test.status).toBe(400);
    expect(test.body.error.code).toBe('MCP_TEST_NOT_APPLICABLE');
    const patch = await h.adminApi(`/api/mcp-servers/${catalogId}`, { method: 'PATCH', body: { endpoint: 'http://127.0.0.1:9999/mcp' } });
    expect(patch.status).toBe(400);
    expect(patch.body.error.code).toBe('MCP_CATALOG_IMMUTABLE');
    // Catalog name/description metadata can still be adjusted, audited without secret fields.
    const rename = await h.adminApi(`/api/mcp-servers/${catalogId}`, { method: 'PATCH', body: { name: 'Atlassian MCP (catalog)' } });
    expect(rename.status).toBe(200);
    expect(rename.body.server.name).toBe('Atlassian MCP (catalog)');
    expect(h.count("audit_events WHERE event_type = 'mcp.server.updated'")).toBe(1);
    expect(catalogDiscover.status).toBe(400);
  });
});

describe('real discovery, deterministic tool mapping and invalidation', () => {
  it('runs a real initialize + tools/list, upserts deterministic notes tools, and is idempotent and audited', async () => {
    const key = (await h.createAgentKey(AGENTS.atlas)).plaintext;
    await registerLocal(upstream, { timeoutMs: 3000 });

    // Before discovery there are no remote tools and the gateway cannot call them.
    const beforeCall = await h.mcp(key, 'tools/call', { name: 'notes.search', arguments: { query: 'release', targetResource: 'notes://local' } });
    expect(beforeCall.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(h.count('tool_executions')).toBe(0);
    expect(h.one<{ count: number }>("SELECT COUNT(*) AS count FROM tools WHERE source = 'mcp'")?.count).toBe(0);

    // Health test performs initialize + ping.
    const tested = await h.adminApi('/api/mcp-servers/mcp-local-notes/test', { method: 'POST' });
    expect(tested.status).toBe(200);
    expect(tested.body.healthy).toBe(true);
    expect(tested.body.protocolVersion).toBe('2025-03-26');
    expect(tested.body.serverInfo.name).toBe('asg-local-notes-mcp');
    expect(tested.body.latencyMs).toBeGreaterThanOrEqual(0);
    expect(tested.body.server.status).toBe('connected');
    expect(h.count("audit_events WHERE event_type = 'mcp.server.tested' AND outcome = 'success'")).toBe(1);

    const res = await discover();
    expect(res.status).toBe(200);
    expect(res.body.discoveryRun).toMatchObject({ status: 'succeeded', toolsFound: 4, added: 4, updated: 0, removed: 0, protocolVersion: '2025-03-26' });
    const byId = Object.fromEntries((res.body.tools as any[]).map((tool) => [tool.id, tool]));
    expect(Object.keys(byId).sort()).toEqual(['tls-notes-create', 'tls-notes-delete', 'tls-notes-read', 'tls-notes-search']);

    expect(byId['tls-notes-search']).toMatchObject({ mcpName: 'notes.search', remoteToolName: 'notes.search', executor: 'remote.mcp', source: 'mcp', mcpServerId: 'mcp-local-notes', type: 'Read', riskLevel: 'low', status: 'approved', requiresApproval: false, targetPattern: '^notes://local$' });
    expect(byId['tls-notes-read']).toMatchObject({ mcpName: 'notes.read', remoteToolName: 'notes.read', executor: 'remote.mcp', type: 'Read', riskLevel: 'low', status: 'approved', requiresApproval: false, targetPattern: '^notes://local/note-[a-z0-9-]{1,72}$' });
    expect(byId['tls-notes-create']).toMatchObject({ mcpName: 'notes.create', executor: 'remote.mcp', type: 'Write', riskLevel: 'high', status: 'approved', requiresApproval: true, targetPattern: '^notes://local$' });
    expect(byId['tls-notes-delete']).toMatchObject({ mcpName: 'notes.delete', executor: 'remote.mcp', type: 'Execute', riskLevel: 'high', status: 'restricted', requiresApproval: true, targetPattern: '^notes://local/note-[a-z0-9-]{1,72}$' });
    for (const tool of Object.values(byId) as any[]) {
      expect(tool.inputSchema).toMatchObject({ type: 'object', additionalProperties: false });
      expect(tool.inputSchema.required).toContain('targetResource');
      expect(tool.discoveredAt).toBeTruthy();
      expect(tool.schemaHash).toMatch(/^[a-f0-9]{64}$/);
    }
    // Agent allowlist includes search/read/create but NOT delete (seeded by the lead).
    const agent = h.one<{ allowed_tool_ids_json: string }>('SELECT allowed_tool_ids_json FROM agents WHERE id = ?', AGENTS.atlas);
    const allowed = JSON.parse(agent?.allowed_tool_ids_json ?? '[]') as string[];
    expect(allowed).toEqual(expect.arrayContaining(['tls-notes-search', 'tls-notes-read', 'tls-notes-create']));
    expect(allowed).not.toContain('tls-notes-delete');
    // notes.delete is not allowlisted for ANY seeded agent.
    for (const agentRow of h.all<{ allowed_tool_ids_json: string }>('SELECT allowed_tool_ids_json FROM agents')) {
      expect(JSON.parse(agentRow.allowed_tool_ids_json)).not.toContain('tls-notes-delete');
    }

    const server = h.one<any>('SELECT * FROM mcp_servers WHERE id = ?', 'mcp-local-notes');
    expect(server.status).toBe('connected');
    expect(server.last_discovered_at).toBeTruthy();
    expect(server.last_error).toBeNull();
    expect(server.tool_count).toBe(4);
    expect(server.protocol_version).toBe('2025-03-26');
    expect(server.last_latency_ms).toBeGreaterThanOrEqual(0);
    expect(JSON.parse(server.capabilities_json).tools).toBeTruthy();
    expect(server.auth_enc).toBeNull();

    // GET /:id/tools and GET list expose the discovered metadata.
    const toolsGet = await h.adminApi('/api/mcp-servers/mcp-local-notes/tools');
    expect(toolsGet.status).toBe(200);
    expect(toolsGet.body.tools.map((tool: any) => tool.id).sort()).toEqual(['tls-notes-create', 'tls-notes-delete', 'tls-notes-read', 'tls-notes-search']);
    expect(toolsGet.body.lastDiscoveredAt).toBe(server.last_discovered_at);
    const list = await h.adminApi('/api/mcp-servers');
    const localListed = list.body.servers.find((item: any) => item.id === 'mcp-local-notes');
    expect(localListed).toMatchObject({ status: 'connected', toolCount: 4, discoveredToolCount: 4 });
    expect(localListed.discoveredTools.map((tool: any) => tool.id).sort()).toEqual(['tls-notes-create', 'tls-notes-delete', 'tls-notes-read', 'tls-notes-search']);

    // Audit event carries metadata only and states discovery is read-only.
    const auditRows = h.all("SELECT * FROM audit_events WHERE event_type = 'mcp.server.discovered'");
    expect(auditRows).toHaveLength(1);
    expect(auditRows[0].outcome).toBe('success');
    expect(auditRows[0].summary).toContain('tls-notes-search');
    const meta = JSON.parse(auditRows[0].metadata_json);
    expect(meta).toMatchObject({ serverId: 'mcp-local-notes', toolsFound: 4, added: 4, updated: 0, removed: 0 });
    expect(meta.toolIds).toEqual(expect.arrayContaining(['tls-notes-search', 'tls-notes-read', 'tls-notes-create', 'tls-notes-delete']));

    // Idempotent re-discovery: same tool IDs, no duplicate rows, updated count reported.
    const again = await discover();
    expect(again.status).toBe(200);
    expect(again.body.discoveryRun).toMatchObject({ status: 'succeeded', toolsFound: 4, added: 0, updated: 4, removed: 0 });
    expect((again.body.tools as any[]).map((tool) => tool.id).sort()).toEqual(['tls-notes-create', 'tls-notes-delete', 'tls-notes-read', 'tls-notes-search']);
    expect(h.one<{ count: number }>("SELECT COUNT(*) AS count FROM tools WHERE source = 'mcp'")?.count).toBe(4);
    expect(h.count("audit_events WHERE event_type = 'mcp.server.discovered'")).toBe(2);
    const runs = h.all<any>('SELECT * FROM mcp_discovery_runs ORDER BY created_at ASC');
    expect(runs).toHaveLength(2);
    expect(runs.every((run) => run.status === 'succeeded' && run.tools_found === 4)).toBe(true);
    expect(JSON.stringify(runs)).not.toContain('authToken');

    // After discovery the allowlisted notes tools appear in gateway tools/list.
    const listed = await h.mcp(key, 'tools/list');
    expect(listed.rpcResult.tools.map((tool: any) => tool.name)).toEqual(expect.arrayContaining(['notes.search', 'notes.read', 'notes.create']));
    expect(listed.rpcResult.tools.map((tool: any) => tool.name)).not.toContain('notes.delete');
  });

  it('also works against the seeded mcp-local-notes row when enableLocalMcp is enabled', async () => {
    const seededHarness = await createHarness({ enableLocalMcp: true, localMcpPort: 0 });
    try {
      await seededHarness.login();
      const list = await seededHarness.adminApi('/api/mcp-servers');
      const seeded = list.body.servers.find((server: any) => server.id === 'mcp-local-notes');
      expect(seeded).toBeTruthy();
      expect(seeded.kind).toBe('local');
      // Point the seeded row at our real isolated server (works whether or not the lead's
      // embedded local server is already running on another ephemeral port).
      const patched = await seededHarness.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { endpoint: upstream.endpoint } });
      expect(patched.status).toBe(200);
      const disc = await seededHarness.adminApi('/api/mcp-servers/mcp-local-notes/discover', { method: 'POST' });
      expect(disc.status).toBe(200);
      expect(disc.body.tools.map((tool: any) => tool.id).sort()).toEqual(['tls-notes-create', 'tls-notes-delete', 'tls-notes-read', 'tls-notes-search']);
      expect(seededHarness.one<{ kind: string }>('SELECT kind FROM mcp_servers WHERE id = ?', 'mcp-local-notes')?.kind).toBe('local');

      const key = (await seededHarness.createAgentKey(AGENTS.atlas)).plaintext;
      const search = await seededHarness.mcp(key, 'tools/call', { name: 'notes.search', arguments: { query: 'release', targetResource: 'notes://local' } });
      expect(search.status).toBe(200);
      expect(search.rpcResult.structuredContent.notes[0].id).toBe('note-benign-002');
    } finally {
      await seededHarness.close();
    }
  });

  it('invalidates previously discovered tools when endpoint/auth changes and requires rediscovery before execution', async () => {
    const key = (await h.createAgentKey(AGENTS.atlas)).plaintext;
    await registerLocal(upstream);
    expect((await discover()).status).toBe(200);
    const before = await h.mcp(key, 'tools/call', { name: 'notes.search', arguments: { query: 'release', targetResource: 'notes://local' } });
    expect(before.status).toBe(200);

    // A second real server to point the row at.
    const secondDir = makeDataDir();
    extraDirs.push(secondDir);
    const second = await startUpstream(secondDir);
    const patched = await h.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { endpoint: second.endpoint } });
    expect(patched.status).toBe(200);
    expect(patched.body.server).toMatchObject({ status: 'unverified', lastDiscoveredAt: null, activeToolCount: 0 });
    expect(h.one<{ tool_count: number }>('SELECT tool_count FROM mcp_servers WHERE id = ?', 'mcp-local-notes')?.tool_count).toBe(0);
    const restricted = h.all<{ id: string; status: string }>("SELECT id, status FROM tools WHERE mcp_server_id = 'mcp-local-notes' AND source = 'mcp'");
    expect(restricted).toHaveLength(4);
    expect(restricted.every((tool) => tool.status === 'restricted')).toBe(true);
    expect(h.count("audit_events WHERE event_type = 'mcp.server.updated' AND outcome = 'success'")).toBe(1);
    const updateMeta = JSON.parse(h.one<{ metadata_json: string }>("SELECT metadata_json FROM audit_events WHERE event_type = 'mcp.server.updated'")?.metadata_json ?? '{}');
    expect(updateMeta).toMatchObject({ serverId: 'mcp-local-notes', endpointChanged: true, requiresRediscovery: true });

    // Gateway default-deny: the old allowlisted tool is not executable until rediscovery.
    const blocked = await h.mcp(key, 'tools/call', { name: 'notes.search', arguments: { query: 'release', targetResource: 'notes://local' } });
    expect(blocked.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(h.count('tool_executions')).toBe(1); // only the pre-PATCH successful call

    // Rediscovery restores the deterministic IDs against the new endpoint.
    const redisc = await discover();
    expect(redisc.status).toBe(200);
    const after = await h.mcp(key, 'tools/call', { name: 'notes.search', arguments: { query: 'release', targetResource: 'notes://local' } });
    expect(after.status).toBe(200);
    expect(after.rpcResult.structuredContent.notes[0].id).toBe('note-benign-002');
  });

  it('handles a down server during discovery: records error + audit, restricts stale tools, and recovers after restart', async () => {
    await registerLocal(upstream);
    expect((await discover()).status).toBe(200);
    const port = upstream.port;
    const endpoint = upstream.endpoint;
    await upstream.close();

    const failed = await discover();
    expect(failed.status).toBe(502);
    expect(failed.body.error.code).toBe('MCP_DISCOVERY_FAILED');
    expect(failed.body.error.details).toMatchObject({ serverId: 'mcp-local-notes', errorCode: 'MCP_UNREACHABLE' });
    const row = h.one<any>('SELECT * FROM mcp_servers WHERE id = ?', 'mcp-local-notes');
    expect(row.status).toBe('error');
    expect(row.last_error).toContain('unreachable');
    expect(row.tool_count).toBe(0);
    expect(row.last_latency_ms).toBeGreaterThanOrEqual(0);
    expect(h.all<{ status: string }>("SELECT status FROM tools WHERE mcp_server_id = 'mcp-local-notes' AND source = 'mcp'").every((tool) => tool.status === 'restricted')).toBe(true);
    const failedAudit = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'mcp.server.discovery_failed'");
    expect(failedAudit).toHaveLength(1);
    expect(failedAudit[0]).toMatchObject({ outcome: 'failed', error_code: null });
    expect(JSON.parse(failedAudit[0].metadata_json)).toMatchObject({ serverId: 'mcp-local-notes', errorCode: 'MCP_UNREACHABLE' });
    const failedRun = h.one<any>("SELECT * FROM mcp_discovery_runs WHERE status = 'failed'");
    expect(failedRun).toMatchObject({ tools_found: 0, error_code: 'MCP_UNREACHABLE' });

    // Test endpoint reports unhealthy (HTTP 200 with healthy:false) and audits the failure.
    const downTest = await h.adminApi('/api/mcp-servers/mcp-local-notes/test', { method: 'POST' });
    expect(downTest.status).toBe(200);
    expect(downTest.body.healthy).toBe(false);
    expect(downTest.body.errorCode).toBe('MCP_UNREACHABLE');
    expect(downTest.body.server.status).toBe('error');
    expect(h.count("audit_events WHERE event_type = 'mcp.server.tested' AND outcome = 'failed'")).toBe(1);

    // Restart the real server on the same port/dataDir → rediscovery recovers the registry.
    const revived = await startLocalMcpServer({ port, dataDir });
    extraServers.push(revived);
    expect(revived.endpoint).toBe(endpoint);
    const recovered = await discover();
    expect(recovered.status).toBe(200);
    expect(recovered.body.tools.map((tool: any) => tool.id).sort()).toEqual(['tls-notes-create', 'tls-notes-delete', 'tls-notes-read', 'tls-notes-search']);
    expect(h.one<any>('SELECT * FROM mcp_servers WHERE id = ?', 'mcp-local-notes')).toMatchObject({ status: 'connected', last_error: null, tool_count: 4 });
  });
});

describe('bearer-token auth and registry permissions', () => {
  it('rejects a wrong bearer token without leaking it, then works with the correct encrypted token through the gateway', async () => {
    const tokenDir = makeDataDir();
    extraDirs.push(tokenDir);
    const tokenServer = await startUpstream(tokenDir, TOKEN);
    const key = (await h.createAgentKey(AGENTS.atlas)).plaintext;
    const wrong = 'wrong-bearer-token-1122334455667788';
    const created = await h.adminApi('/api/mcp-servers', {
      method: 'POST',
      body: { id: 'mcp-local-notes', name: 'Local Notes MCP (token)', endpoint: tokenServer.endpoint, authToken: wrong, timeoutMs: 2000 },
    });
    expect(created.status).toBe(201);
    expect(created.body.server.authConfigured).toBe(true);
    expect(JSON.stringify(created.body)).not.toContain(wrong);

    const failed = await discover();
    expect(failed.status).toBe(502);
    expect(failed.body.error.details.errorCode).toBe('MCP_AUTH_FAILED');
    const row = h.one<any>('SELECT * FROM mcp_servers WHERE id = ?', 'mcp-local-notes');
    expect(row.status).toBe('error');
    expect(row.last_error).toContain('401');
    expect(row.last_error).not.toContain(wrong);
    expect(row.auth_enc).not.toContain(wrong);
    const auditDump = JSON.stringify(h.all('SELECT * FROM audit_events'));
    expect(auditDump).not.toContain(wrong);
    const failedAuditRow = h.one<{ metadata_json: string }>("SELECT metadata_json FROM audit_events WHERE event_type = 'mcp.server.discovery_failed' ORDER BY id DESC LIMIT 1");
    expect(JSON.parse(failedAuditRow?.metadata_json ?? '{}').errorCode).toBe('MCP_AUTH_FAILED');

    // Correct token: encrypted at rest, discovery succeeds over authenticated HTTP.
    const fixed = await h.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { authToken: TOKEN } });
    expect(fixed.status).toBe(200);
    expect(JSON.stringify(fixed.body)).not.toContain(TOKEN);
    expect(h.one<{ auth_enc: string }>('SELECT auth_enc FROM mcp_servers WHERE id = ?', 'mcp-local-notes')?.auth_enc).toMatch(/^v1:/);
    const disc = await discover();
    expect(disc.status).toBe(200);
    expect(disc.body.tools).toHaveLength(4);
    const call = await h.mcp(key, 'tools/call', { name: 'notes.search', arguments: { query: 'release', targetResource: 'notes://local' } });
    expect(call.status).toBe(200);
    expect(call.rpcResult.structuredContent.notes[0].id).toBe('note-benign-002');

    // Rotating to a wrong token invalidates tools until a valid token + rediscovery.
    await h.adminApi('/api/mcp-servers/mcp-local-notes', { method: 'PATCH', body: { authToken: 'rotated-wrong-token-001122334455' } });
    const blocked = await h.mcp(key, 'tools/call', { name: 'notes.search', arguments: { query: 'release', targetResource: 'notes://local' } });
    expect(blocked.rpcError.data.code).toBe('TOOL_BLOCKED');
    const noAuditLeak = JSON.stringify(h.all('SELECT * FROM audit_events'));
    expect(noAuditLeak).not.toContain(TOKEN);
    expect(noAuditLeak).not.toContain('rotated-wrong-token');
    await tokenServer.close();
    rmSync(tokenDir, { recursive: true, force: true });
  });

  it('enforces session, RBAC permissions and CSRF on registry endpoints', async () => {
    // Unauthenticated calls are rejected before any registry logic.
    const unauthGet = await h.raw('/api/mcp-servers');
    expect(unauthGet.status).toBe(401);
    expect(unauthGet.body.error.code).toBe('UNAUTHENTICATED');
    const unauthPost = await h.raw('/api/mcp-servers', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: 'x', endpoint: 'http://127.0.0.1:9999/mcp' }) });
    expect(unauthPost.status).toBe(401);

    // Missing CSRF is rejected even for the super admin.
    const noCsrf = await h.adminApi('/api/mcp-servers', { method: 'POST', body: { name: 'x', endpoint: 'http://127.0.0.1:9999/mcp' }, csrf: null });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');
    const badCsrf = await h.adminApi('/api/mcp-servers', { method: 'POST', body: { name: 'x', endpoint: 'http://127.0.0.1:9999/mcp' }, csrf: 'wrong-csrf' });
    expect(badCsrf.status).toBe(403);
    expect(h.count('mcp_servers')).toBe(7);

    // Create lower-privileged admins directly (identity admin APIs are owned by another workstream).
    const now = new Date().toISOString();
    const password = 'Mcp-Role-Test-Password-2026!';
    h.db.run("INSERT INTO admin_users (id, username, display_name, password_hash, role, identity_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'active', ?)", 'adm-mcp-readonly', 'mcp-readonly', 'MCP Read Only', hashPassword(password), 'read_only', 'idn-avery-morgan', now);
    h.db.run("INSERT INTO admin_users (id, username, display_name, password_hash, role, identity_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'active', ?)", 'adm-mcp-secadmin', 'mcp-secadmin', 'MCP Security Admin', hashPassword(password), 'security_admin', 'idn-avery-morgan', now);

    // read_only: can read registry/tools, cannot mutate or discover/test.
    const readOnly = await h.login('mcp-readonly', password);
    const roGet = await h.adminApi('/api/mcp-servers');
    expect(roGet.status).toBe(200);
    expect(roGet.body.servers).toHaveLength(7);
    const roPost = await h.adminApi('/api/mcp-servers', { method: 'POST', body: { name: 'x', endpoint: 'http://127.0.0.1:9999/mcp' } });
    expect(roPost.status).toBe(403);
    expect(roPost.body.error.code).toBe('FORBIDDEN');
    expect((await h.adminApi('/api/mcp-servers/mcp-atlassian', { method: 'PATCH', body: { name: 'x' } })).status).toBe(403);
    expect((await h.adminApi('/api/mcp-servers/mcp-local-notes/discover', { method: 'POST' })).status).toBe(403);
    expect((await h.adminApi('/api/mcp-servers/mcp-local-notes/test', { method: 'POST' })).status).toBe(403);
    expect(h.count('mcp_servers')).toBe(7);
    expect(readOnly.csrf).toBeTruthy();

    // security_admin: can write/test, but still needs CSRF.
    const secAdmin = await h.login('mcp-secadmin', password);
    const secNoCsrf = await h.adminApi('/api/mcp-servers', { method: 'POST', body: { name: 'x', endpoint: 'http://127.0.0.1:9999/mcp' }, csrf: null });
    expect(secNoCsrf.status).toBe(403);
    expect(secNoCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');
    const secPost = await h.adminApi('/api/mcp-servers', { method: 'POST', body: { id: 'mcp-secadmin-created', name: 'SecAdmin remote', endpoint: 'https://mcp.vendor.example/mcp' } });
    expect(secPost.status).toBe(201);
    expect(secPost.body.server.id).toBe('mcp-secadmin-created');
    expect(secAdmin.csrf).toBeTruthy();

    // The security_admin audit actor is recorded.
    const created = h.one<any>("SELECT * FROM audit_events WHERE event_type = 'mcp.server.created' ORDER BY id DESC LIMIT 1");
    expect(created.actor).toBe('MCP Security Admin');

    // Restore the bootstrap super admin for teardown stability.
    await h.login();
    expect(h.count('mcp_servers')).toBe(8);
  });

  it('refuses direct remote execution through the admin API and exposes no direct-call endpoint', async () => {
    await registerLocal(upstream);
    expect((await discover()).status).toBe(200);
    const before = JSON.parse(readFileSync(notesStorePath(dataDir), 'utf8')).notes.length;
    for (const path of ['/api/mcp-servers/mcp-local-notes/call', '/api/mcp-servers/mcp-local-notes/tools/call', '/api/mcp-servers/mcp-local-notes/execute']) {
      const res = await h.adminApi(path, { method: 'POST', body: { name: 'notes.delete', arguments: { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001' } } });
      expect(res.status, path).toBe(403);
      expect(res.body.error.code).toBe('DIRECT_REMOTE_EXECUTION_FORBIDDEN');
    }
    expect(JSON.parse(readFileSync(notesStorePath(dataDir), 'utf8')).notes.length).toBe(before);
    expect(h.count('tool_executions')).toBe(0);

    // The upstream only listens on loopback and emits no CORS headers.
    const health = await fetch(`${upstream.baseUrl}/health`);
    expect(health.headers.get('access-control-allow-origin')).toBeNull();
    expect(upstream.baseUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);
    const options = await fetch(upstream.endpoint, { method: 'OPTIONS', headers: { Origin: 'http://127.0.0.1:5173', 'Access-Control-Request-Method': 'POST' } });
    expect(options.headers.get('access-control-allow-origin')).toBeNull();
    expect([404, 405]).toContain(options.status);
  });
});
