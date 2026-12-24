// @vitest-environment node
/**
 * V1.1 external MCP server: real Streamable HTTP JSON-RPC handshake, session
 * semantics, bearer auth, tool execution/persistence and the gateway MCP client
 * (timeouts, cancellation, unreachable server). No gateway is used here; these
 * tests prove the upstream server is genuinely callable over HTTP.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startLocalMcpServer, notesStorePath, LOCAL_MCP_TOOLS, type LocalMcpServerHandle } from '../../server/mcp-upstream-server';
import { callRemoteTool, discoverRemoteTools, McpClientError, testMcpConnection, validateMcpEndpoint } from '../../server/services/mcp-client';

let dataDir: string;
let servers: LocalMcpServerHandle[] = [];

function makeDataDir(): string {
  return mkdtempSync(path.join(os.tmpdir(), 'asg-mcp-server-'));
}

async function start(port: number | undefined, dir: string, authToken?: string): Promise<LocalMcpServerHandle> {
  const handle = await startLocalMcpServer({ port, dataDir: dir, ...(authToken ? { authToken } : {}) });
  servers.push(handle);
  return handle;
}

function notesOnDisk(dir: string): any[] {
  const parsed = JSON.parse(readFileSync(notesStorePath(dir), 'utf8'));
  return parsed.notes as any[];
}

async function rawRpc(
  baseUrl: string,
  method: string,
  params: Record<string, unknown> | undefined,
  options: { sessionId?: string; authToken?: string; id?: number | string; rawBody?: string; methodOverride?: string } = {},
): Promise<{ status: number; headers: Headers; text: string; body: any }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' };
  if (options.sessionId) headers['Mcp-Session-Id'] = options.sessionId;
  if (options.authToken) headers.Authorization = `Bearer ${options.authToken}`;
  const payload = options.rawBody ?? JSON.stringify({ jsonrpc: '2.0', id: options.id ?? 1, method, ...(params !== undefined ? { params } : {}) });
  const response = await fetch(`${baseUrl}/mcp`, { method: options.methodOverride ?? 'POST', headers, body: payload });
  const text = await response.text();
  let body: any;
  try {
    body = text ? JSON.parse(text) : undefined;
  } catch {
    body = undefined;
  }
  return { status: response.status, headers: response.headers, text, body };
}

async function initialize(baseUrl: string, authToken?: string): Promise<string> {
  const res = await rawRpc(baseUrl, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vitest-raw', version: '1.0' } }, { authToken });
  expect(res.status).toBe(200);
  const sessionId = res.headers.get('mcp-session-id');
  expect(sessionId).toMatch(/^mcp_/);
  const note = await rawRpc(baseUrl, 'notifications/initialized', undefined, { sessionId: sessionId ?? undefined, authToken, rawBody: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) });
  expect(note.status).toBe(202);
  return sessionId as string;
}

afterEach(async () => {
  for (const server of servers.splice(0)) {
    await server.close().catch(() => undefined);
  }
  if (dataDir && existsSync(dataDir)) rmSync(dataDir, { recursive: true, force: true });
});

describe('local notes MCP server (real Streamable HTTP)', () => {
  it('serves health, performs a real initialize/session handshake, and exposes four notes tools', async () => {
    dataDir = makeDataDir();
    const server = await start(0, dataDir);
    expect(server.port).toBeGreaterThan(0);
    expect(server.baseUrl).toBe(`http://127.0.0.1:${server.port}`);
    expect(server.endpoint).toBe(`${server.baseUrl}/mcp`);

    const health = await fetch(`${server.baseUrl}/health`);
    expect(health.status).toBe(200);
    const healthBody = (await health.json()) as any;
    expect(healthBody).toMatchObject({ status: 'ok', service: 'asg-local-notes-mcp', tools: 4, notes: 5, authRequired: false, transport: 'streamable-http' });
    // No CORS headers: a browser origin cannot read the loopback server directly.
    expect(health.headers.get('access-control-allow-origin')).toBeNull();

    // initialize issues an Mcp-Session-Id and negotiates the protocol.
    const init = await rawRpc(server.baseUrl, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vitest-raw', version: '1.0' } }, { id: 7 });
    expect(init.status).toBe(200);
    expect(init.headers.get('access-control-allow-origin')).toBeNull();
    expect(init.body.jsonrpc).toBe('2.0');
    expect(init.body.id).toBe(7);
    expect(init.body.result.protocolVersion).toBe('2025-03-26');
    expect(init.body.result.serverInfo).toMatchObject({ name: 'asg-local-notes-mcp', version: '1.1.0' });
    expect(init.body.result.capabilities.tools).toBeTruthy();
    const sessionId = init.headers.get('mcp-session-id');
    expect(sessionId).toMatch(/^mcp_[a-f0-9]+$/);

    // Session is required for every non-initialize request and must be initialized.
    const noSession = await rawRpc(server.baseUrl, 'tools/list', {});
    expect(noSession.status).toBe(400);
    expect(noSession.body.error.code).toBe(-32000);
    expect(noSession.body.error.data.code).toBe('INVALID_SESSION');
    const notInitialized = await rawRpc(server.baseUrl, 'tools/list', {}, { sessionId: sessionId as string });
    expect(notInitialized.status).toBe(400);
    expect(notInitialized.body.error.data.code).toBe('SESSION_NOT_INITIALIZED');

    const note = await rawRpc(server.baseUrl, 'notifications/initialized', undefined, { sessionId: sessionId as string, rawBody: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) });
    expect(note.status).toBe(202);
    expect(note.text).toBe('');

    const ping = await rawRpc(server.baseUrl, 'ping', {}, { sessionId: sessionId as string });
    expect(ping.status).toBe(200);
    expect(ping.body).toEqual({ jsonrpc: '2.0', id: 1, result: {} });

    const list = await rawRpc(server.baseUrl, 'tools/list', {}, { sessionId: sessionId as string });
    expect(list.status).toBe(200);
    const tools = list.body.result.tools as any[];
    expect(tools.map((tool) => tool.name).sort()).toEqual(['notes.create', 'notes.delete', 'notes.read', 'notes.search']);
    for (const tool of tools) {
      expect(typeof tool.description).toBe('string');
      expect(tool.description.length).toBeGreaterThan(20);
      expect(tool.inputSchema.type).toBe('object');
      expect(tool.inputSchema.required).toContain('targetResource');
      expect(tool.inputSchema.properties.targetResource.pattern).toMatch(/^\^notes:\/\/local/);
    }
    // The local server's advertised tool list is the source of truth used for discovery.
    expect(tools.map((tool) => tool.name).sort()).toEqual(LOCAL_MCP_TOOLS.map((tool) => tool.name).sort());
    expect(notesOnDisk(dataDir)).toHaveLength(5);

    // JSON-RPC error handling: unknown method, unknown tool, invalid params, invalid JSON, batch.
    const unknownMethod = await rawRpc(server.baseUrl, 'resources/list', {}, { sessionId: sessionId as string });
    expect(unknownMethod.status).toBe(200);
    expect(unknownMethod.body.error.code).toBe(-32601);
    const unknownTool = await rawRpc(server.baseUrl, 'tools/call', { name: 'shell.exec', arguments: { targetResource: 'notes://local' } }, { sessionId: sessionId as string });
    expect(unknownTool.status).toBe(200);
    expect(unknownTool.body.error.code).toBe(-32602);
    expect(unknownTool.body.error.data.code).toBe('UNKNOWN_TOOL');
    const invalidParams = await rawRpc(server.baseUrl, 'tools/call', { name: 'notes.search', arguments: { query: 'release', maxResults: 9 } }, { sessionId: sessionId as string });
    expect(invalidParams.status).toBe(200);
    expect(invalidParams.body.error.code).toBe(-32602);
    expect(invalidParams.body.error.data.code).toBe('INVALID_PARAMS');
    const missingTarget = await rawRpc(server.baseUrl, 'tools/call', { name: 'notes.read', arguments: { noteId: 'note-benign-001' } }, { sessionId: sessionId as string });
    expect(missingTarget.body.error.code).toBe(-32602);
    const badJson = await rawRpc(server.baseUrl, '', undefined, { rawBody: '{not-json', sessionId: sessionId as string });
    expect(badJson.status).toBe(400);
    expect(badJson.body.error.code).toBe(-32700);
    const batch = await rawRpc(server.baseUrl, '', undefined, { rawBody: JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'ping' }]) });
    expect(batch.status).toBe(400);
    expect(batch.body.error.code).toBe(-32600);

    // GET is not offered (no SSE); JSON-RPC as a notification without id is rejected for tools/call.
    const get = await fetch(`${server.baseUrl}/mcp`, { method: 'GET' });
    expect(get.status).toBe(405);
    expect(get.headers.get('allow')).toContain('POST');
    const notificationCall = await rawRpc(server.baseUrl, 'tools/call', { name: 'notes.delete', arguments: { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001' } }, { sessionId: sessionId as string, rawBody: JSON.stringify({ jsonrpc: '2.0', method: 'tools/call', params: { name: 'notes.delete', arguments: {} } }) });
    expect(notificationCall.status).toBe(400);
    expect(notificationCall.body.error.code).toBe(-32600);
    expect(notesOnDisk(dataDir)).toHaveLength(5);

    // DELETE terminates the session; the old session id is no longer accepted.
    const del = await fetch(`${server.baseUrl}/mcp`, { method: 'DELETE', headers: { 'Mcp-Session-Id': sessionId as string } });
    expect(del.status).toBe(204);
    const afterDelete = await rawRpc(server.baseUrl, 'tools/list', {}, { sessionId: sessionId as string });
    expect(afterDelete.status).toBe(400);
  });

  it('enforces optional bearer auth on every /mcp request and never echoes the token', async () => {
    dataDir = makeDataDir();
    const token = 'notes-loopback-token-0123456789abcdef';
    const server = await start(0, dataDir, token);

    const health = await fetch(`${server.baseUrl}/health`).then((res) => res.json() as Promise<any>);
    expect(health.authRequired).toBe(true);

    const noToken = await rawRpc(server.baseUrl, 'initialize', { protocolVersion: '2025-03-26' });
    expect(noToken.status).toBe(401);
    expect(noToken.headers.get('www-authenticate')).toContain('Bearer');
    expect(noToken.body.error.code).toBe(-32001);
    expect(noToken.text).not.toContain(token);

    const wrong = await rawRpc(server.baseUrl, 'initialize', { protocolVersion: '2025-03-26' }, { authToken: 'wrong-token-0123456789abcdef' });
    expect(wrong.status).toBe(401);
    expect(wrong.text).not.toContain(token);

    const sessionId = await initialize(server.baseUrl, token);
    const list = await rawRpc(server.baseUrl, 'tools/list', {}, { sessionId });
    expect(list.status).toBe(401);
    const listAuthed = await rawRpc(server.baseUrl, 'tools/list', {}, { sessionId, authToken: token });
    expect(listAuthed.status).toBe(200);
    expect(listAuthed.body.result.tools).toHaveLength(4);
    expect(listAuthed.text).not.toContain(token);

    const delNoAuth = await fetch(`${server.baseUrl}/mcp`, { method: 'DELETE', headers: { 'Mcp-Session-Id': sessionId } });
    expect(delNoAuth.status).toBe(401);

    // The gateway MCP client: auth failure is classified, a valid token performs a real discovery.
    await expect(discoverRemoteTools({ endpoint: server.endpoint, authToken: 'wrong-token-0123456789abcdef', timeoutMs: 1000 })).rejects.toMatchObject({ category: 'auth', code: 'MCP_AUTH_FAILED' });
    const discovered = await discoverRemoteTools({ endpoint: server.endpoint, authToken: token, timeoutMs: 2000 });
    expect(discovered.sessionId).toMatch(/^mcp_/);
    expect(discovered.protocolVersion).toBe('2025-03-26');
    expect(discovered.tools.map((tool) => tool.name).sort()).toEqual(['notes.create', 'notes.delete', 'notes.read', 'notes.search']);
    const tested = await testMcpConnection({ endpoint: server.endpoint, authToken: token, timeoutMs: 2000 });
    expect(tested.healthy).toBe(true);
    expect(tested.latencyMs).toBeGreaterThanOrEqual(0);
  }, 15000);

  it('executes search/read/create/delete over real HTTP, validates targets and persists notes across restarts', async () => {
    dataDir = makeDataDir();
    const server = await start(0, dataDir);
    const endpoint = server.endpoint;

    const discovered = await discoverRemoteTools({ endpoint, timeoutMs: 2000 });
    expect(discovered.tools).toHaveLength(4);

    const search = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.search', args: { query: 'release', maxResults: 3, targetResource: 'notes://local' } });
    expect(search.isError).toBe(false);
    expect(search.structuredContent).toMatchObject({ count: 1, totalMatched: 1, targetResource: 'notes://local' });
    expect((search.structuredContent as any).notes[0]).toMatchObject({ id: 'note-benign-002', title: 'Release readiness — gateway v1.1' });
    expect(search.text).toContain('note-benign-002');

    const read = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.read', args: { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-001' } });
    expect(read.isError).toBe(false);
    expect((read.structuredContent as any).note.title).toBe('Gateway onboarding checklist');

    // A targetResource that does not match the note id is refused as a tool-level error.
    const mismatch = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.read', args: { noteId: 'note-benign-001', targetResource: 'notes://local/note-benign-002' } });
    expect(mismatch.isError).toBe(true);
    expect((mismatch.structuredContent as any).error.code).toBe('TARGET_MISMATCH');
    // Missing note → isError result (not a transport failure and not a JSON-RPC error).
    const missing = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.read', args: { noteId: 'note-does-not-exist', targetResource: 'notes://local/note-does-not-exist' } });
    expect(missing.isError).toBe(true);
    expect((missing.structuredContent as any).error.code).toBe('NOTE_NOT_FOUND');
    expect(missing.text).toContain('was not found in the local notes workspace');

    // notes.create inserts a persistent note and returns the generated id.
    const before = notesOnDisk(dataDir).length;
    const created = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.create', args: { title: 'Gateway test note', body: 'Created by the real MCP client test.', targetResource: 'notes://local' } });
    expect(created.isError).toBe(false);
    const createdId = (created.structuredContent as any).note.id;
    expect(createdId).toMatch(/^note-[a-z0-9-]+$/);
    expect(notesOnDisk(dataDir)).toHaveLength(before + 1);
    const found = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.search', args: { query: 'Gateway test note', targetResource: 'notes://local' } });
    expect((found.structuredContent as any).notes.map((note: any) => note.id)).toContain(createdId);
    const readCreated = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.read', args: { noteId: createdId, targetResource: `notes://local/${createdId}` } });
    expect((readCreated.structuredContent as any).note.body).toBe('Created by the real MCP client test.');

    // Restart on the SAME port with the same dataDir: the note is still there and discovery still works.
    const port = server.port;
    await server.close();
    servers = servers.filter((item) => item !== server);
    const restarted = await start(port, dataDir);
    expect(restarted.endpoint).toBe(endpoint);
    const afterRestart = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.read', args: { noteId: createdId, targetResource: `notes://local/${createdId}` } });
    expect(afterRestart.isError).toBe(false);
    expect((afterRestart.structuredContent as any).note.title).toBe('Gateway test note');

    // notes.delete removes the note and persists the removal.
    const deleted = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.delete', args: { noteId: createdId, targetResource: `notes://local/${createdId}` } });
    expect(deleted.isError).toBe(false);
    expect((deleted.structuredContent as any)).toMatchObject({ deleted: true, noteId: createdId });
    expect(notesOnDisk(dataDir).map((note) => note.id)).not.toContain(createdId);
    const readDeleted = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.read', args: { noteId: createdId, targetResource: `notes://local/${createdId}` } });
    expect(readDeleted.isError).toBe(true);
    expect((readDeleted.structuredContent as any).error.code).toBe('NOTE_NOT_FOUND');
  });

  it('handles concurrent calls and honors delay markers; client timeouts/cancellation abort without side effects', async () => {
    dataDir = makeDataDir();
    const server = await start(0, dataDir);
    const endpoint = server.endpoint;

    // Concurrent calls with delay markers must overlap rather than serialize.
    const startedAt = Date.now();
    const results = await Promise.all(
      Array.from({ length: 6 }, () =>
        callRemoteTool({ endpoint, timeoutMs: 4000, name: 'notes.search', args: { query: `release delay:200`, targetResource: 'notes://local' } }),
      ),
    );
    const elapsed = Date.now() - startedAt;
    expect(results.every((result) => !result.isError && (result.structuredContent as any).notes[0].id === 'note-benign-002')).toBe(true);
    // 6 sequential 200ms waits would take >=1200ms; concurrent handling finishes well below that.
    expect(elapsed).toBeLessThan(1100);

    // Client-side timeout: classified, no result, server remains healthy afterwards.
    let timeoutError: unknown;
    try {
      await callRemoteTool({ endpoint, timeoutMs: 150, name: 'notes.search', args: { query: 'release delay:800', targetResource: 'notes://local' } });
    } catch (error) {
      timeoutError = error;
    }
    expect(timeoutError).toBeInstanceOf(McpClientError);
    expect((timeoutError as McpClientError).category).toBe('timeout');
    expect((timeoutError as McpClientError).code).toBe('MCP_TIMEOUT');
    const healthyAfterTimeout = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.search', args: { query: 'release', targetResource: 'notes://local' } });
    expect(healthyAfterTimeout.isError).toBe(false);

    // A timed-out create must not commit a note once the client has aborted.
    const countBefore = notesOnDisk(dataDir).length;
    await expect(
      callRemoteTool({ endpoint, timeoutMs: 150, name: 'notes.create', args: { title: 'Aborted note delay:700', body: 'Must not be persisted after abort.', targetResource: 'notes://local' } }),
    ).rejects.toMatchObject({ category: 'timeout', code: 'MCP_TIMEOUT' });
    await new Promise((resolve) => setTimeout(resolve, 850));
    expect(notesOnDisk(dataDir)).toHaveLength(countBefore);

    // External AbortSignal cancellation (client library level).
    const controller = new AbortController();
    const cancelTimer = setTimeout(() => controller.abort(), 100);
    const cancelStart = Date.now();
    let cancelError: unknown;
    try {
      await callRemoteTool({ endpoint, timeoutMs: 5000, signal: controller.signal, name: 'notes.search', args: { query: 'release delay:1200', targetResource: 'notes://local' } });
    } catch (error) {
      cancelError = error;
    } finally {
      clearTimeout(cancelTimer);
    }
    expect(Date.now() - cancelStart).toBeLessThan(900);
    expect(cancelError).toBeInstanceOf(McpClientError);
    expect((cancelError as McpClientError).category).toBe('cancelled');
    expect((cancelError as McpClientError).code).toBe('MCP_CANCELLED');
    const healthyAfterCancel = await callRemoteTool({ endpoint, timeoutMs: 2000, name: 'notes.search', args: { query: 'release', targetResource: 'notes://local' } });
    expect(healthyAfterCancel.isError).toBe(false);
  }, 20000);

  it('validates endpoint policy (https non-loopback, http loopback only, no credentials) and reports unreachable servers', async () => {
    expect(validateMcpEndpoint('http://127.0.0.1:8093/mcp')).toMatchObject({ ok: true, loopback: true });
    expect(validateMcpEndpoint('http://localhost:8093/mcp')).toMatchObject({ ok: true, loopback: true });
    expect(validateMcpEndpoint('http://[::1]:8093/mcp')).toMatchObject({ ok: true, loopback: true });
    expect(validateMcpEndpoint('https://mcp.example.test/mcp')).toMatchObject({ ok: true, loopback: false });
    expect(validateMcpEndpoint('https://127.0.0.1:8093/mcp')).toMatchObject({ ok: true, loopback: true });
    for (const bad of [
      'http://mcp.example.test/mcp',
      'http://127.0.0.1.evil.example/mcp',
      'http://user:pass@127.0.0.1:8093/mcp',
      'https://user:pass@mcp.example.test/mcp',
      'mcp://atlassian.gateway.demo/v1',
      'ftp://127.0.0.1/mcp',
      'ws://127.0.0.1:8093/mcp',
      'not-a-url',
      '',
    ]) {
      const result = validateMcpEndpoint(bad);
      expect(result.ok, `expected ${bad} to be rejected`).toBe(false);
    }

    dataDir = makeDataDir();
    // Find a free port, close it, then attempt a real call to a server that is not listening.
    const probe = await startLocalMcpServer({ port: 0, dataDir });
    const deadPort = probe.port;
    await probe.close();
    servers = servers.filter((item) => item !== probe);
    const deadEndpoint = `http://127.0.0.1:${deadPort}/mcp`;
    await expect(discoverRemoteTools({ endpoint: deadEndpoint, timeoutMs: 1200 })).rejects.toMatchObject({ category: 'unreachable', code: 'MCP_UNREACHABLE' });
    await expect(callRemoteTool({ endpoint: deadEndpoint, timeoutMs: 1200, name: 'notes.search', args: { query: 'release', targetResource: 'notes://local' } })).rejects.toMatchObject({ category: 'unreachable' });

    // A plain HTTP server that is not an MCP endpoint yields a protocol error, not a crash.
    const http = await import('node:http');
    const fake = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html>not mcp</html>');
    });
    await new Promise<void>((resolve) => fake.listen(0, '127.0.0.1', () => resolve()));
    const fakePort = (fake.address() as { port: number }).port;
    try {
      await expect(discoverRemoteTools({ endpoint: `http://127.0.0.1:${fakePort}/mcp`, timeoutMs: 1200 })).rejects.toMatchObject({ category: 'protocol' });
    } finally {
      await new Promise<void>((resolve) => fake.close(() => resolve()));
    }
  });

  it('refuses to start with a corrupt notes store (fail closed)', async () => {
    dataDir = makeDataDir();
    const file = notesStorePath(dataDir);
    const { writeFileSync, mkdirSync } = await import('node:fs');
    mkdirSync(dataDir, { recursive: true });
    writeFileSync(file, '{not valid json', 'utf8');
    await expect(startLocalMcpServer({ port: 0, dataDir })).rejects.toThrow(/not valid JSON/);
  });
});
