/**
 * V1.1 MCP Streamable HTTP client (JSON-RPC 2.0) used by the gateway registry
 * and the remote tool execution path.
 *
 * The client performs a real MCP handshake for every operation:
 *   initialize -> notifications/initialized -> (ping | tools/list | tools/call)
 * It tracks `Mcp-Session-Id` when the server issues one, supports optional
 * bearer auth, honors an overall deadline and an external abort signal, does
 * not follow redirects (SSRF guard) and caps response size. There are no
 * automatic retries: a failed remote call is reported as failed.
 */
import type { JsonSchema } from '../security/validation';

export const MCP_PROTOCOL_VERSION = '2025-03-26';
export const MCP_CLIENT_NAME = 'agent-security-gateway-mcp-client';
export const MCP_CLIENT_VERSION = '1.1.0';
export const MCP_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
export const MCP_DEFAULT_TIMEOUT_MS = 5_000;
export const MCP_MIN_TIMEOUT_MS = 100;
export const MCP_MAX_TIMEOUT_MS = 30_000;

export type McpErrorCategory =
  | 'endpoint'
  | 'timeout'
  | 'cancelled'
  | 'unreachable'
  | 'auth'
  | 'http'
  | 'protocol'
  | 'rpc'
  | 'too_large';

export class McpClientError extends Error {
  readonly code: string;
  readonly category: McpErrorCategory;
  readonly httpStatus?: number;
  readonly rpcCode?: number;
  readonly details?: Record<string, unknown>;

  constructor(code: string, category: McpErrorCategory, message: string, options: { httpStatus?: number; rpcCode?: number; details?: Record<string, unknown> } = {}) {
    super(message);
    this.name = 'McpClientError';
    this.code = code;
    this.category = category;
    this.httpStatus = options.httpStatus;
    this.rpcCode = options.rpcCode;
    this.details = options.details;
  }
}

/* --------------------------- Endpoint validation -------------------------- */

export interface EndpointValidationOk {
  ok: true;
  endpoint: string;
  hostname: string;
  loopback: boolean;
  protocol: 'http:' | 'https:';
}

export interface EndpointValidationError {
  ok: false;
  code: string;
  message: string;
}

function isLoopbackIpv4(host: string): boolean {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return false;
  const octets = match.slice(1).map(Number);
  if (octets.some((value) => value < 0 || value > 255)) return false;
  return octets[0] === 127;
}

export function isLoopbackMcpHost(hostname: string): boolean {
  const raw = hostname.trim().toLowerCase().replace(/\.$/, '');
  const host = raw.replace(/^\[|\]$/g, '');
  return host === 'localhost' || host === '::1' || host === '0:0:0:0:0:0:0:1' || isLoopbackIpv4(host);
}

/**
 * Registry endpoint policy: HTTPS for any non-loopback host; plain HTTP is
 * accepted only for loopback hosts. Credentials in the URL, fragments and
 * non-HTTP(S) schemes are rejected. No DNS resolution or outbound call occurs
 * here; this is a syntactic policy check performed before any connection.
 */
export function validateMcpEndpoint(raw: unknown): EndpointValidationOk | EndpointValidationError {
  if (typeof raw !== 'string') return { ok: false, code: 'ENDPOINT_REQUIRED', message: 'endpoint must be a string URL.' };
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, code: 'ENDPOINT_REQUIRED', message: 'endpoint is required.' };
  if (trimmed.length > 2048) return { ok: false, code: 'ENDPOINT_TOO_LONG', message: 'endpoint is too long.' };
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, code: 'ENDPOINT_INVALID', message: 'endpoint is not a valid URL.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, code: 'ENDPOINT_SCHEME', message: 'Only https:// (or http:// on loopback) MCP endpoints are supported.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'ENDPOINT_CREDENTIALS', message: 'Credentials must not be embedded in the endpoint URL; use the write-only authToken field.' };
  }
  if (parsed.hash) {
    return { ok: false, code: 'ENDPOINT_FRAGMENT', message: 'Endpoint URL must not contain a fragment.' };
  }
  if (!parsed.hostname) {
    return { ok: false, code: 'ENDPOINT_INVALID', message: 'endpoint must include a hostname.' };
  }
  const loopback = isLoopbackMcpHost(parsed.hostname);
  if (parsed.protocol === 'http:' && !loopback) {
    return { ok: false, code: 'ENDPOINT_TLS_REQUIRED', message: 'Plain http:// is allowed only for loopback MCP servers; use https:// for remote hosts.' };
  }
  return { ok: true, endpoint: parsed.toString(), hostname: parsed.hostname, loopback, protocol: parsed.protocol };
}

/* ------------------------------ Shared types ------------------------------ */

export interface McpServerInfo {
  name?: string;
  version?: string;
  title?: string;
  [key: string]: unknown;
}

export interface McpRemoteTool {
  name: string;
  title?: string;
  description: string;
  inputSchema: JsonSchema & Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface McpSessionInfo {
  sessionId: string | null;
  protocolVersion: string;
  capabilities: Record<string, unknown>;
  serverInfo: McpServerInfo;
  instructions?: string;
}

export interface McpOperationOptions {
  endpoint: string;
  authToken?: string | null;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export interface McpDiscoveryResult extends McpSessionInfo {
  tools: McpRemoteTool[];
  latencyMs: number;
}

export interface McpTestResult extends McpSessionInfo {
  healthy: true;
  latencyMs: number;
}

export interface McpToolCallResult extends McpSessionInfo {
  output: unknown;
  text: string;
  content: unknown[];
  structuredContent?: unknown;
  isError: boolean;
  latencyMs: number;
}

interface RpcRequest {
  jsonrpc: '2.0';
  id: number;
  method: string;
  params?: Record<string, unknown>;
}

interface RpcResponse {
  jsonrpc?: unknown;
  id?: unknown;
  result?: unknown;
  error?: { code?: unknown; message?: unknown; data?: unknown };
}

const TOOL_NAME_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;

/** Overall deadline + external abort. One instance covers the whole operation. */
class OperationDeadline {
  private readonly controller = new AbortController();
  private readonly timer: NodeJS.Timeout;
  private readonly external?: AbortSignal;
  private readonly onExternalAbort?: () => void;
  readonly startedAt = Date.now();
  readonly timeoutMs: number;
  timedOut = false;
  cancelled = false;

  constructor(timeoutMs: number, external?: AbortSignal) {
    this.timeoutMs = timeoutMs;
    this.external = external;
    this.onExternalAbort = () => {
      this.cancelled = true;
      this.controller.abort();
    };
    this.timer = setTimeout(() => {
      this.timedOut = true;
      this.controller.abort();
    }, Math.max(1, timeoutMs));
    this.timer.unref?.();
    if (external) {
      if (external.aborted) {
        this.cancelled = true;
        this.controller.abort();
      } else {
        external.addEventListener('abort', this.onExternalAbort, { once: true });
      }
    }
  }

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  get elapsedMs(): number {
    return Date.now() - this.startedAt;
  }

  get aborted(): boolean {
    return this.controller.signal.aborted;
  }

  /** Classify an unknown fetch error using the deadline state. */
  classify(error: unknown, fallback: string): McpClientError {
    if (error instanceof McpClientError) return error;
    if (this.timedOut) return new McpClientError('MCP_TIMEOUT', 'timeout', `Remote MCP operation exceeded the ${this.timeoutMs}ms timeout.`);
    if (this.cancelled || this.external?.aborted) return new McpClientError('MCP_CANCELLED', 'cancelled', 'Remote MCP operation was cancelled by the gateway client.');
    const cause = (error as { cause?: { code?: string; message?: string } } | undefined)?.cause;
    const causeCode = cause?.code ?? '';
    if (causeCode === 'ECONNREFUSED' || causeCode === 'ENOTFOUND' || causeCode === 'EHOSTUNREACH' || causeCode === 'ECONNRESET' || causeCode === 'ETIMEDOUT' || causeCode === 'UND_ERR_CONNECT_TIMEOUT' || causeCode === 'UND_ERR_SOCKET') {
      return new McpClientError('MCP_UNREACHABLE', 'unreachable', `Remote MCP server is unreachable (${causeCode}).`);
    }
    const message = error instanceof Error ? error.message : String(error);
    if (/redirect/i.test(message)) {
      return new McpClientError('MCP_REDIRECT_BLOCKED', 'unreachable', 'Remote MCP server attempted an HTTP redirect; redirects are not followed.');
    }
    return new McpClientError('MCP_UNREACHABLE', 'unreachable', fallback || `Remote MCP server is unreachable${message ? `: ${message.slice(0, 120)}` : '.'}`);
  }

  dispose(): void {
    clearTimeout(this.timer);
    if (this.external && this.onExternalAbort) this.external.removeEventListener('abort', this.onExternalAbort);
  }
}

function normalizeTimeout(timeoutMs: number | undefined): number {
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs)) return MCP_DEFAULT_TIMEOUT_MS;
  return Math.max(MCP_MIN_TIMEOUT_MS, Math.min(MCP_MAX_TIMEOUT_MS, Math.round(timeoutMs)));
}

function authHeaders(authToken: string | null | undefined): Record<string, string> {
  return authToken ? { Authorization: `Bearer ${authToken}` } : {};
}

function buildHeaders(sessionId: string | null | undefined, authToken: string | null | undefined, extra: Record<string, string> = {}): Record<string, string> {
  return {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
    'MCP-Protocol-Version': MCP_PROTOCOL_VERSION,
    ...authHeaders(authToken),
    ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
    ...extra,
  };
}

/** Extract the JSON-RPC response matching `id` from a JSON or SSE body. */
function parseRpcPayload(text: string, expectedId: number, contentType: string): RpcResponse {
  const trimmed = text.trim();
  if (!trimmed) throw new McpClientError('MCP_EMPTY_RESPONSE', 'protocol', 'Remote MCP server returned an empty response.');
  if (contentType.includes('text/event-stream')) {
    const events = trimmed.split(/\r?\n\r?\n/);
    for (const event of events) {
      const data = event
        .split(/\r?\n/)
        .filter((line) => line.startsWith('data:'))
        .map((line) => line.slice(5).trim())
        .join('\n');
      if (!data) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(data);
      } catch {
        continue;
      }
      const candidates = Array.isArray(parsed) ? parsed : [parsed];
      for (const candidate of candidates) {
        if (candidate && typeof candidate === 'object' && (candidate as RpcResponse).id === expectedId) return candidate as RpcResponse;
      }
    }
    throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', 'SSE response did not contain a JSON-RPC response for the request id.');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', 'Remote MCP server returned a non-JSON response.');
  }
  const candidates = Array.isArray(parsed) ? parsed : [parsed];
  for (const candidate of candidates) {
    if (candidate && typeof candidate === 'object' && (candidate as RpcResponse).id === expectedId) return candidate as RpcResponse;
  }
  throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', 'Remote MCP server response did not match the JSON-RPC request id.');
}

function rpcErrorFromResponse(response: RpcResponse, httpStatus: number): McpClientError {
  const error = response.error ?? {};
  const rpcCode = typeof error.code === 'number' ? error.code : undefined;
  const message = typeof error.message === 'string' && error.message ? error.message.slice(0, 300) : `Remote MCP server returned JSON-RPC error ${String(error.code ?? 'unknown')}.`;
  return new McpClientError('MCP_RPC_ERROR', 'rpc', message, {
    httpStatus,
    rpcCode,
    details: { rpcCode, remoteMessage: message },
  });
}

async function postRpc(
  deadline: OperationDeadline,
  endpoint: string,
  payload: RpcRequest,
  options: { sessionId?: string | null; authToken?: string | null },
): Promise<{ message: RpcResponse; httpStatus: number; headers: Headers }> {
  if (deadline.aborted) throw deadline.classify(new Error('aborted'), 'Remote MCP operation aborted.');
  let response: Response;
  try {
    response = await fetch(endpoint, {
      method: 'POST',
      headers: buildHeaders(options.sessionId, options.authToken),
      body: JSON.stringify(payload),
      redirect: 'error',
      signal: deadline.signal,
    });
  } catch (error) {
    throw deadline.classify(error, 'Remote MCP server request failed before a response was received.');
  }
  let buffer: ArrayBuffer;
  try {
    buffer = await response.arrayBuffer();
  } catch (error) {
    throw deadline.classify(error, 'Remote MCP server response was interrupted.');
  }
  if (buffer.byteLength > MCP_MAX_RESPONSE_BYTES) {
    throw new McpClientError('MCP_RESPONSE_TOO_LARGE', 'too_large', `Remote MCP response exceeded ${MCP_MAX_RESPONSE_BYTES} bytes and was rejected.`, { httpStatus: response.status });
  }
  const text = Buffer.from(buffer).toString('utf8');
  const contentType = response.headers.get('content-type') ?? '';
  if (response.status === 401 || response.status === 403) {
    throw new McpClientError('MCP_AUTH_FAILED', 'auth', `Remote MCP server rejected gateway authentication (HTTP ${response.status}).`, { httpStatus: response.status });
  }
  if (!response.ok) {
    let remoteMessage = '';
    try {
      const parsed = JSON.parse(text) as RpcResponse;
      if (parsed?.error && typeof parsed.error.message === 'string') remoteMessage = parsed.error.message.slice(0, 200);
    } catch {
      // non-JSON error body; never echo raw body
    }
    throw new McpClientError('MCP_HTTP_ERROR', 'http', `Remote MCP server returned HTTP ${response.status}${remoteMessage ? `: ${remoteMessage}` : '.'}`, {
      httpStatus: response.status,
    });
  }
  const message = parseRpcPayload(text, payload.id, contentType);
  return { message, httpStatus: response.status, headers: response.headers };
}

async function sendNotification(
  deadline: OperationDeadline,
  endpoint: string,
  method: string,
  options: { sessionId?: string | null; authToken?: string | null },
): Promise<void> {
  if (deadline.aborted) throw deadline.classify(new Error('aborted'), 'Remote MCP operation aborted.');
  let response: Response;
  try {
    response = await fetch(endpoint, {
      method: 'POST',
      headers: buildHeaders(options.sessionId, options.authToken),
      body: JSON.stringify({ jsonrpc: '2.0', method }),
      redirect: 'error',
      signal: deadline.signal,
    });
  } catch (error) {
    throw deadline.classify(error, 'Remote MCP notification failed before a response was received.');
  }
  // Drain the (usually empty) body so sockets are released promptly.
  try {
    await response.arrayBuffer();
  } catch {
    // best effort
  }
  if (response.status === 401 || response.status === 403) {
    throw new McpClientError('MCP_AUTH_FAILED', 'auth', `Remote MCP server rejected gateway authentication (HTTP ${response.status}).`, { httpStatus: response.status });
  }
  if (!response.ok) {
    throw new McpClientError('MCP_HTTP_ERROR', 'http', `Remote MCP server rejected notifications/initialized with HTTP ${response.status}.`, { httpStatus: response.status });
  }
}

/** Best-effort session termination; never throws and never affects the operation result. */
async function closeRemoteSession(endpoint: string, authToken: string | null | undefined, sessionId: string | null): Promise<void> {
  if (!sessionId) return;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 300);
  timer.unref?.();
  try {
    await fetch(endpoint, {
      method: 'DELETE',
      headers: { ...authHeaders(authToken), 'Mcp-Session-Id': sessionId },
      redirect: 'error',
      signal: controller.signal,
    });
  } catch {
    // Session cleanup is best effort only.
  } finally {
    clearTimeout(timer);
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function parseInitializeResult(raw: unknown): Omit<McpSessionInfo, 'sessionId'> {
  const result = asRecord(raw);
  if (!result) throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', 'initialize result was not an object.');
  const protocolVersion = typeof result.protocolVersion === 'string' ? result.protocolVersion : MCP_PROTOCOL_VERSION;
  const capabilities = asRecord(result.capabilities) ?? {};
  const serverInfoRaw = asRecord(result.serverInfo) ?? {};
  const serverInfo: McpServerInfo = {
    ...(typeof serverInfoRaw.name === 'string' ? { name: serverInfoRaw.name.slice(0, 120) } : {}),
    ...(typeof serverInfoRaw.version === 'string' ? { version: serverInfoRaw.version.slice(0, 60) } : {}),
    ...(typeof serverInfoRaw.title === 'string' ? { title: serverInfoRaw.title.slice(0, 160) } : {}),
  };
  return {
    protocolVersion,
    capabilities,
    serverInfo,
    ...(typeof result.instructions === 'string' ? { instructions: result.instructions.slice(0, 2000) } : {}),
  };
}

function sessionIdFrom(headers: Headers): string | null {
  const raw = headers.get('mcp-session-id');
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256 || !/^[A-Za-z0-9._:-]+$/.test(trimmed)) {
    throw new McpClientError('MCP_INVALID_SESSION', 'protocol', 'Remote MCP server returned an invalid Mcp-Session-Id header.');
  }
  return trimmed;
}

/** Perform initialize + notifications/initialized and return the negotiated session. */
async function initializeSession(
  deadline: OperationDeadline,
  endpoint: string,
  authToken: string | null | undefined,
): Promise<McpSessionInfo> {
  const initializePayload: RpcRequest = {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: MCP_CLIENT_NAME, version: MCP_CLIENT_VERSION },
    },
  };
  let initResponse: Awaited<ReturnType<typeof postRpc>>;
  try {
    initResponse = await postRpc(deadline, endpoint, initializePayload, { authToken });
  } catch (error) {
    // A pooled keep-alive socket can be reset by a server restart between operations. Retrying the
    // read-only initialize handshake once on a stale-socket reset is safe; tools/call is NEVER retried.
    const staleSocket = error instanceof McpClientError && error.category === 'unreachable' && /ECONNRESET|UND_ERR_SOCKET|socket hang up|other side closed/i.test(error.message);
    if (!staleSocket || deadline.aborted) throw error;
    initResponse = await postRpc(deadline, endpoint, initializePayload, { authToken });
  }
  const { message, headers, httpStatus } = initResponse;
  if (message.error) throw rpcErrorFromResponse(message, httpStatus);
  const parsed = parseInitializeResult(message.result);
  const sessionId = sessionIdFrom(headers);
  await sendNotification(deadline, endpoint, 'notifications/initialized', { sessionId, authToken });
  return { sessionId, ...parsed };
}

function parseTools(raw: unknown): McpRemoteTool[] {
  const result = asRecord(raw);
  if (!result || !Array.isArray(result.tools)) {
    throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', 'tools/list result did not include a tools array.');
  }
  if (result.tools.length > 200) {
    throw new McpClientError('MCP_TOO_MANY_TOOLS', 'protocol', 'Remote MCP server advertised more than 200 tools; discovery refused.');
  }
  const seen = new Set<string>();
  const tools: McpRemoteTool[] = [];
  for (const entry of result.tools) {
    const record = asRecord(entry);
    if (!record || typeof record.name !== 'string' || !TOOL_NAME_PATTERN.test(record.name)) {
      throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', 'Remote MCP server advertised a tool with an invalid name.');
    }
    if (seen.has(record.name)) {
      throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', `Remote MCP server advertised duplicate tool name "${record.name}".`);
    }
    seen.add(record.name);
    const schema = asRecord(record.inputSchema);
    if (!schema || (schema.type !== undefined && schema.type !== 'object')) {
      throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', `Remote tool "${record.name}" has an unsupported inputSchema (object schema required).`);
    }
    if (JSON.stringify(schema).length > 32_768) {
      throw new McpClientError('MCP_TOOL_SCHEMA_TOO_LARGE', 'protocol', `Remote tool "${record.name}" has an inputSchema larger than 32KB; discovery refused.`);
    }
    const annotations = asRecord(record.annotations);
    tools.push({
      name: record.name,
      ...(typeof record.title === 'string' ? { title: record.title.slice(0, 160) } : {}),
      description: typeof record.description === 'string' ? record.description.slice(0, 2000) : '',
      inputSchema: schema as McpRemoteTool['inputSchema'],
      ...(annotations ? { annotations } : {}),
    });
  }
  return tools;
}

/** Real initialize + tools/list discovery. Throws McpClientError on any failure. */
export async function discoverRemoteTools(options: McpOperationOptions): Promise<McpDiscoveryResult> {
  const timeoutMs = normalizeTimeout(options.timeoutMs);
  const deadline = new OperationDeadline(timeoutMs, options.signal);
  let session: McpSessionInfo | null = null;
  try {
    session = await initializeSession(deadline, options.endpoint, options.authToken);
    const { message, httpStatus } = await postRpc(deadline, options.endpoint, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, { sessionId: session.sessionId, authToken: options.authToken });
    if (message.error) throw rpcErrorFromResponse(message, httpStatus);
    const tools = parseTools(message.result);
    return { ...session, tools, latencyMs: deadline.elapsedMs };
  } finally {
    if (session?.sessionId) void closeRemoteSession(options.endpoint, options.authToken, session.sessionId);
    deadline.dispose();
  }
}

/** Real initialize + ping health check. Throws McpClientError on failure. */
export async function testMcpConnection(options: McpOperationOptions): Promise<McpTestResult> {
  const timeoutMs = normalizeTimeout(options.timeoutMs);
  const deadline = new OperationDeadline(timeoutMs, options.signal);
  let session: McpSessionInfo | null = null;
  try {
    session = await initializeSession(deadline, options.endpoint, options.authToken);
    const { message, httpStatus } = await postRpc(deadline, options.endpoint, { jsonrpc: '2.0', id: 2, method: 'ping', params: {} }, { sessionId: session.sessionId, authToken: options.authToken });
    if (message.error) throw rpcErrorFromResponse(message, httpStatus);
    return { ...session, healthy: true, latencyMs: deadline.elapsedMs };
  } finally {
    if (session?.sessionId) void closeRemoteSession(options.endpoint, options.authToken, session.sessionId);
    deadline.dispose();
  }
}

/**
 * Real initialize + notifications/initialized + tools/call. A JSON-RPC error
 * or transport failure throws McpClientError; a tool-level error is returned
 * with `isError: true` so the gateway can record the failed execution.
 */
export async function callRemoteTool(options: McpOperationOptions & { name: string; args: Record<string, unknown> }): Promise<McpToolCallResult> {
  const timeoutMs = normalizeTimeout(options.timeoutMs);
  const deadline = new OperationDeadline(timeoutMs, options.signal);
  let session: McpSessionInfo | null = null;
  try {
    session = await initializeSession(deadline, options.endpoint, options.authToken);
    const { message, httpStatus } = await postRpc(
      deadline,
      options.endpoint,
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: options.name, arguments: options.args } },
      { sessionId: session.sessionId, authToken: options.authToken },
    );
    if (message.error) throw rpcErrorFromResponse(message, httpStatus);
    const result = asRecord(message.result);
    if (!result) throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', 'tools/call result was not an object.');
    const content = Array.isArray(result.content) ? result.content : [];
    const hasStructured = result.structuredContent !== undefined;
    if (!hasStructured && content.length === 0) {
      throw new McpClientError('MCP_INVALID_RESPONSE', 'protocol', 'tools/call result contained neither content nor structuredContent.');
    }
    const text = content
      .map((item) => {
        const record = asRecord(item);
        return record && record.type === 'text' && typeof record.text === 'string' ? record.text : '';
      })
      .filter(Boolean)
      .join('\n');
    let output: unknown;
    if (hasStructured) {
      output = result.structuredContent;
    } else if (text) {
      try {
        output = JSON.parse(text);
      } catch {
        output = { text };
      }
    } else {
      output = { content };
    }
    return {
      ...session,
      output,
      text,
      content,
      ...(hasStructured ? { structuredContent: result.structuredContent } : {}),
      isError: result.isError === true,
      latencyMs: deadline.elapsedMs,
    };
  } finally {
    if (session?.sessionId) void closeRemoteSession(options.endpoint, options.authToken, session.sessionId);
    deadline.dispose();
  }
}

/** Best-effort DELETE of a remote MCP session (used by callers that own a session directly). */
export async function terminateRemoteSession(endpoint: string, authToken: string | null | undefined, sessionId: string | null): Promise<void> {
  await closeRemoteSession(endpoint, authToken, sessionId);
}

export const mcpClientInternals = {
  normalizeTimeout,
  closeRemoteSession,
};
