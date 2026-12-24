/**
 * V1.1 MCP server registry: catalog/local/remote listing, remote server CRUD
 * with encrypted bearer tokens, real discovery (initialize + tools/list) and
 * health testing. All mutations are audited (metadata only; tokens never
 * appear in audit, list or read responses).
 */
import { randomBytes } from 'node:crypto';
import type { AppConfig } from '../config';
import type { AppDatabase } from '../db/database';
import type { AuditService } from './audit-service';
import { badRequest, conflict, notFound, serviceUnavailable, HttpError } from '../http/errors';
import { decryptSecret, encryptSecret, secretHint } from '../security/secrets';
import { redactForStorage, sha256Hex } from '../security/validation';
import {
  discoverRemoteTools,
  McpClientError,
  testMcpConnection,
  validateMcpEndpoint,
  MCP_DEFAULT_TIMEOUT_MS,
  MCP_MAX_TIMEOUT_MS,
  MCP_MIN_TIMEOUT_MS,
  type McpRemoteTool,
} from './mcp-client';

export type McpServerKind = 'catalog' | 'local' | 'remote';
export type McpToolType = 'Read' | 'Write' | 'Execute';
export type McpToolStatus = 'approved' | 'restricted' | 'review';
export type McpRiskLevel = 'critical' | 'high' | 'medium' | 'low';

export interface McpServerRow {
  id: string;
  name: string;
  description: string;
  endpoint: string;
  transport: string;
  auth_mode: string;
  status: string;
  trust: string;
  risk_level: McpRiskLevel;
  version: string;
  capabilities_json: string;
  last_seen: string | null;
  enabled: number;
  kind: string;
  auth_enc: string | null;
  auth_hint: string | null;
  timeout_ms: number;
  last_discovered_at: string | null;
  last_error: string | null;
  tool_count: number;
  updated_at: string | null;
  last_latency_ms: number | null;
  protocol_version: string | null;
}

export interface McpToolRow {
  id: string;
  name: string;
  mcp_name: string;
  description: string;
  type: McpToolType;
  server: string;
  mcp_server_id: string | null;
  risk_level: McpRiskLevel;
  status: McpToolStatus;
  auth_mode: string;
  owner: string;
  scope: string;
  policy_id: string | null;
  executor: string;
  requires_approval: number;
  input_schema_json: string;
  target_pattern: string;
  version: string;
  created_at: string;
  updated_at: string;
  source: string;
  remote_tool_name: string | null;
  mcp_discovered_at: string | null;
  mcp_schema_hash: string | null;
}

export interface RegistryActor {
  name: string;
  identityId?: string | null;
}

interface KnownToolMetadata {
  id: string;
  name: string;
  type: McpToolType;
  risk: McpRiskLevel;
  requiresApproval: boolean;
  status: McpToolStatus;
  policyId: string;
  targetPattern: string;
}

/**
 * Deterministic IDs for the designated local notes MCP server (mcp-local-notes).
 * These are the IDs the seeded Atlas agent allowlist references. Any OTHER
 * server gets namespaced tool IDs/names and is therefore never implicitly
 * allowlisted — a remote server cannot hijack an allowlisted tool by
 * advertising the same tool name.
 */
const LOCAL_NOTES_TOOL_METADATA: Record<string, KnownToolMetadata> = {
  'notes.search': { id: 'tls-notes-search', name: 'Notes Search', type: 'Read', risk: 'low', requiresApproval: false, status: 'approved', policyId: 'pol-tool-allow', targetPattern: '^notes://local$' },
  'notes.read': { id: 'tls-notes-read', name: 'Notes Read', type: 'Read', risk: 'low', requiresApproval: false, status: 'approved', policyId: 'pol-tool-allow', targetPattern: '^notes://local/note-[a-z0-9-]{1,72}$' },
  'notes.create': { id: 'tls-notes-create', name: 'Notes Create', type: 'Write', risk: 'high', requiresApproval: true, status: 'approved', policyId: 'pol-tool-01', targetPattern: '^notes://local$' },
  'notes.delete': { id: 'tls-notes-delete', name: 'Notes Delete', type: 'Execute', risk: 'high', requiresApproval: true, status: 'restricted', policyId: 'pol-tool-01', targetPattern: '^notes://local/note-[a-z0-9-]{1,72}$' },
};

const TRUST_VALUES = ['verified', 'review', 'untrusted'];
const RISK_VALUES: McpRiskLevel[] = ['critical', 'high', 'medium', 'low'];
const STATUS_VALUES = ['connected', 'unverified', 'error', 'review', 'degraded', 'disconnected'];
const SERVER_ID_PATTERN = /^[a-z0-9][a-z0-9-]{2,48}$/;
const TOOL_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{2,79}$/;
const DEFAULT_TARGET_PATTERN = '^[a-z][a-z0-9+.-]*://[A-Za-z0-9._~:/?#\\[\\]@!$&\'()*+,;=-]+$';

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function slug(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function parseJsonSafe<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function compilePattern(pattern: unknown): string | null {
  if (typeof pattern !== 'string' || !pattern || pattern.length > 300) return null;
  try {
    new RegExp(pattern);
    return pattern;
  } catch {
    return null;
  }
}

/** Resolve the effective kind; the seeded local notes row defaults to 'local'. */
export function resolveServerKind(row: Pick<McpServerRow, 'id' | 'kind'>): McpServerKind {
  if (row.kind === 'local' || row.kind === 'remote') return row.kind;
  if (row.id === 'mcp-local-notes') return 'local';
  return 'catalog';
}

/** A server is usable for discovery/test/gateway execution only when enabled and not a catalog stub. */
export function isMcpServerUsable(row: Pick<McpServerRow, 'id' | 'kind' | 'enabled' | 'endpoint'> | null | undefined): boolean {
  if (!row) return false;
  if (row.enabled === 0) return false;
  const kind = resolveServerKind(row);
  return (kind === 'local' || kind === 'remote') && Boolean(row.endpoint);
}

export function decryptServerAuth(row: Pick<McpServerRow, 'auth_enc'> | null | undefined, config: Pick<AppConfig, 'credentialKey'>): string | undefined {
  if (!row?.auth_enc) return undefined;
  try {
    const token = decryptSecret(row.auth_enc, config.credentialKey);
    return token || undefined;
  } catch {
    throw new McpClientError('MCP_AUTH_DECRYPT_FAILED', 'auth', 'Stored MCP auth token could not be decrypted; re-enter the token.');
  }
}

function sanitizeErrorText(message: string): string {
  return String(redactForStorage(message.slice(0, 500))).slice(0, 300);
}

/** Bound remote-provided capability metadata before it is stored or audited. */
function sanitizeCapabilities(value: unknown): unknown {
  const record = asRecord(value);
  if (!record) return {};
  try {
    if (JSON.stringify(record).length <= 4000) return record;
  } catch {
    return {};
  }
  return { truncated: true, keys: Object.keys(record).slice(0, 20) };
}

function httpStatusForDiscoveryError(error: unknown): number {
  if (error instanceof McpClientError) return error.category === 'timeout' ? 504 : 502;
  return 502;
}

function errorCodeForDiscoveryError(error: unknown): string {
  return error instanceof McpClientError ? error.code : 'MCP_DISCOVERY_FAILED';
}

export interface McpDiscoveryRunRow {
  id: string;
  server_id: string;
  trigger: string;
  status: 'succeeded' | 'failed';
  tools_found: number;
  added_tools: number;
  updated_tools: number;
  removed_tools: number;
  protocol_version: string | null;
  server_info_json: string | null;
  latency_ms: number | null;
  error_code: string | null;
  error_message: string | null;
  actor: string | null;
  created_at: string;
}

interface PlannedTool {
  id: string;
  name: string;
  mcpName: string;
  description: string;
  type: McpToolType;
  risk: McpRiskLevel;
  status: McpToolStatus;
  requiresApproval: boolean;
  policyId: string;
  targetPattern: string;
  remoteName: string;
  schemaJson: string;
  schemaHash: string;
}

function planTools(server: McpServerRow, remoteTools: McpRemoteTool[]): PlannedTool[] {
  const serverId = server.id;
  const isLocalNotes = serverId === 'mcp-local-notes';
  const planned: PlannedTool[] = [];
  const seenIds = new Set<string>();
  const seenMcpNames = new Set<string>();
  for (const remote of remoteTools) {
    const known = isLocalNotes ? LOCAL_NOTES_TOOL_METADATA[remote.name] : undefined;
    const annotations = remote.annotations ?? {};
    const lowerName = remote.name.toLowerCase();
    let id: string;
    let mcpName: string;
    let name: string;
    let type: McpToolType;
    let risk: McpRiskLevel;
    let status: McpToolStatus;
    let requiresApproval: boolean;
    let policyId: string;
    let targetPattern: string;
    if (known) {
      id = known.id;
      mcpName = remote.name;
      name = known.name;
      type = known.type;
      risk = known.risk;
      status = known.status;
      requiresApproval = known.requiresApproval;
      policyId = known.policyId;
      targetPattern = known.targetPattern;
    } else {
      // Non-designated servers are namespaced so they can never match another
      // server's allowlisted tool name (default deny).
      const namespacedName = `${serverId}.${remote.name}`;
      const baseId = `tls-${slug(serverId)}-${slug(remote.name)}`;
      id = baseId.length <= 72 ? baseId : `${baseId.slice(0, 61)}-${sha256Hex(`${serverId}:${remote.name}`).slice(0, 8)}`;
      mcpName = namespacedName;
      name = typeof remote.title === 'string' && remote.title.trim() ? remote.title.trim().slice(0, 120) : remote.name;
      const readOnly = annotations.readOnlyHint === true;
      const destructive = annotations.destructiveHint === true;
      if (destructive || /(^|[._-])(delete|remove|destroy|drop|purge|exec|execute|run|shell|admin)([._-]|$)/.test(lowerName)) {
        type = 'Execute';
      } else if (readOnly || /^(get|read|list|search|find|query|lookup|fetch|describe|show|count)/.test(lowerName)) {
        type = 'Read';
      } else {
        type = 'Write';
      }
      risk = type === 'Execute' ? 'high' : type === 'Write' ? 'high' : annotations.openWorldHint === true ? 'medium' : 'low';
      requiresApproval = type !== 'Read';
      status = type === 'Read' ? 'approved' : type === 'Write' ? 'review' : 'restricted';
      policyId = requiresApproval ? 'pol-tool-01' : 'pol-tool-allow';
      const schemaForTarget = asRecord(remote.inputSchema);
      const props = asRecord(schemaForTarget?.properties);
      const targetSchema = asRecord(props?.targetResource);
      targetPattern = compilePattern(targetSchema?.pattern) ?? DEFAULT_TARGET_PATTERN;
    }
    if (!TOOL_ID_PATTERN.test(id)) {
      id = `tls-${sha256Hex(`${serverId}:${remote.name}`).slice(0, 24)}`;
    }
    if (seenIds.has(id)) {
      id = `${id.slice(0, 60)}-${sha256Hex(`${serverId}:${remote.name}:id`).slice(0, 8)}`;
    }
    if (seenMcpNames.has(mcpName) || mcpName.length > 120) {
      mcpName = `${mcpName.slice(0, 100)}-${sha256Hex(`${serverId}:${remote.name}:name`).slice(0, 6)}`;
    }
    seenIds.add(id);
    seenMcpNames.add(mcpName);
    const schemaJson = JSON.stringify(remote.inputSchema);
    planned.push({
      id,
      name: name.slice(0, 120),
      mcpName,
      description: remote.description || `Remote MCP tool ${remote.name} on ${server.name}.`,
      type,
      risk,
      status,
      requiresApproval,
      policyId,
      targetPattern,
      remoteName: remote.name,
      schemaJson,
      schemaHash: sha256Hex(schemaJson),
    });
  }
  return planned;
}

export interface RegistryDeps {
  db: AppDatabase;
  config: AppConfig;
  audit: AuditService;
}

export class McpServerRegistry {
  private readonly db: AppDatabase;
  private readonly config: AppConfig;
  private readonly audit: AuditService;

  constructor(deps: RegistryDeps) {
    this.db = deps.db;
    this.config = deps.config;
    this.audit = deps.audit;
  }

  /* -------------------------------- Reads -------------------------------- */

  getRow(id: string): McpServerRow | undefined {
    return this.db.get<McpServerRow>('SELECT * FROM mcp_servers WHERE id = ?', id);
  }

  listRows(): McpServerRow[] {
    return this.db.all<McpServerRow>('SELECT * FROM mcp_servers ORDER BY CASE WHEN id = ? THEN 0 ELSE 1 END, name ASC', 'mcp-local-notes');
  }

  toolRowsForServer(serverId: string): McpToolRow[] {
    return this.db.all<McpToolRow>('SELECT * FROM tools WHERE mcp_server_id = ? ORDER BY name ASC', serverId);
  }

  private serializeToolSummary(row: McpToolRow): Record<string, unknown> {
    return {
      id: row.id,
      name: row.name,
      mcpName: row.mcp_name,
      remoteToolName: row.remote_tool_name ?? null,
      description: row.description,
      type: row.type,
      riskLevel: row.risk_level,
      status: row.status,
      requiresApproval: Boolean(row.requires_approval),
      source: row.source ?? 'catalog',
      executor: row.executor,
      mcpServerId: row.mcp_server_id,
      targetPattern: row.target_pattern,
      policyId: row.policy_id,
    };
  }

  serializeToolFull(row: McpToolRow): Record<string, unknown> {
    return {
      ...this.serializeToolSummary(row),
      inputSchema: parseJsonSafe<unknown>(row.input_schema_json, null),
      schemaHash: row.mcp_schema_hash ?? null,
      discoveredAt: row.mcp_discovered_at ?? null,
      updatedAt: row.updated_at ?? null,
    };
  }

  serializeServer(row: McpServerRow): Record<string, unknown> {
    const tools = this.toolRowsForServer(row.id);
    const discovered = tools.filter((tool) => tool.source === 'mcp');
    const kind = resolveServerKind(row);
    const capabilities = parseJsonSafe<unknown>(row.capabilities_json, []);
    return {
      id: row.id,
      name: row.name,
      description: row.description,
      endpoint: row.endpoint,
      transport: row.transport,
      authMode: row.auth_mode,
      status: row.status,
      trust: row.trust,
      riskLevel: row.risk_level,
      version: row.version,
      enabled: row.enabled !== 0,
      kind,
      authConfigured: Boolean(row.auth_enc),
      authHint: row.auth_enc ? row.auth_hint ?? null : null,
      timeoutMs: Number(row.timeout_ms ?? MCP_DEFAULT_TIMEOUT_MS),
      lastSeen: row.last_seen ?? null,
      lastDiscoveredAt: row.last_discovered_at ?? null,
      lastError: row.last_error ?? null,
      lastLatencyMs: row.last_latency_ms ?? null,
      toolCount: tools.length,
      discoveredToolCount: discovered.length,
      activeToolCount: tools.filter((tool) => tool.status === 'approved').length,
      capabilities,
      protocolVersion: row.protocol_version ?? null,
      updatedAt: row.updated_at ?? null,
      toolIds: tools.map((tool) => tool.id),
      tools: tools.map((tool) => this.serializeToolSummary(tool)),
      discoveredTools: discovered.map((tool) => this.serializeToolSummary(tool)),
    };
  }

  listServers(): { items: Array<Record<string, unknown>>; servers: Array<Record<string, unknown>> } {
    const servers = this.listRows().map((row) => this.serializeServer(row));
    // `items` mirrors the legacy console shape additively so older consumers keep working.
    const items = servers.map((server) => ({
      id: server.id,
      name: server.name,
      description: server.description,
      endpoint: server.endpoint,
      transport: server.transport,
      authMode: server.authMode,
      status: server.status,
      trust: server.trust,
      riskLevel: server.riskLevel,
      toolIds: server.toolIds,
      lastSeen: server.lastSeen,
      version: server.version,
      capabilities: server.capabilities,
      enabled: server.enabled,
      kind: server.kind,
      authConfigured: server.authConfigured,
      authHint: server.authHint,
      timeoutMs: server.timeoutMs,
      toolCount: server.toolCount,
      lastDiscoveredAt: server.lastDiscoveredAt,
      lastError: server.lastError,
      lastLatencyMs: server.lastLatencyMs,
      protocolVersion: server.protocolVersion,
      updatedAt: server.updatedAt,
      discoveredTools: server.discoveredTools,
    }));
    return { items, servers };
  }

  getServer(id: string): Record<string, unknown> {
    const row = this.getRow(id);
    if (!row) throw notFound('MCP_SERVER_NOT_FOUND', 'MCP server not found.');
    return this.serializeServer(row);
  }

  listServerTools(serverId: string): { serverId: string; kind: McpServerKind; lastDiscoveredAt: string | null; tools: Array<Record<string, unknown>> } {
    const row = this.getRow(serverId);
    if (!row) throw notFound('MCP_SERVER_NOT_FOUND', 'MCP server not found.');
    const tools = this.toolRowsForServer(serverId).map((tool) => this.serializeToolFull(tool));
    return { serverId, kind: resolveServerKind(row), lastDiscoveredAt: row.last_discovered_at ?? null, tools };
  }

  /* ------------------------------- Auditing ------------------------------ */

  private appendAudit(
    eventType: string,
    action: string,
    summary: string,
    outcome: 'success' | 'failed',
    actor: RegistryActor,
    metadata: Record<string, unknown>,
  ): void {
    const now = new Date().toISOString();
    this.audit.append({
      event_type: eventType,
      stage: 'system',
      action,
      summary: summary.slice(0, 500),
      outcome,
      actor: actor.name || 'MCP Registry',
      identity_id: actor.identityId ?? null,
      request_timestamp: now,
      route: '/api/mcp-servers',
      timestamp: now,
      metadata_json: JSON.stringify(redactForStorage(metadata)),
    });
  }

  /* ------------------------------ Validation ----------------------------- */

  private parseCommonFields(body: Record<string, unknown>): {
    name?: string;
    description?: string;
    endpoint?: string;
    authToken?: string | null;
    enabled?: boolean;
    timeoutMs?: number;
    trust?: string;
    status?: string;
    riskLevel?: McpRiskLevel;
  } {
    const out: ReturnType<McpServerRegistry['parseCommonFields']> = {};
    if (body.name !== undefined) {
      if (typeof body.name !== 'string' || body.name.trim().length < 1 || body.name.trim().length > 120) {
        throw badRequest('INVALID_MCP_SERVER_NAME', 'name must be a string between 1 and 120 characters.');
      }
      out.name = body.name.trim();
    }
    if (body.description !== undefined) {
      if (typeof body.description !== 'string' || body.description.length > 500) {
        throw badRequest('INVALID_MCP_SERVER_DESCRIPTION', 'description must be a string of at most 500 characters.');
      }
      out.description = body.description.trim();
    }
    if (body.endpoint !== undefined) {
      const validation = validateMcpEndpoint(body.endpoint);
      if (!validation.ok) throw badRequest('INVALID_MCP_ENDPOINT', `${validation.message} (${validation.code})`);
      out.endpoint = validation.endpoint;
    }
    if (body.authToken !== undefined) {
      if (body.authToken === null || body.authToken === '') {
        out.authToken = null;
      } else if (typeof body.authToken === 'string') {
        const token = body.authToken.trim();
        if (token.length > 4096) throw badRequest('INVALID_MCP_AUTH_TOKEN', 'authToken is too long (max 4096 characters).');
        out.authToken = token || null;
      } else {
        throw badRequest('INVALID_MCP_AUTH_TOKEN', 'authToken must be a string, or null/empty to clear it.');
      }
    }
    if (body.enabled !== undefined) {
      if (typeof body.enabled !== 'boolean') throw badRequest('INVALID_MCP_SERVER_ENABLED', 'enabled must be a boolean.');
      out.enabled = body.enabled;
    }
    if (body.timeoutMs !== undefined) {
      if (typeof body.timeoutMs !== 'number' || !Number.isInteger(body.timeoutMs) || body.timeoutMs < MCP_MIN_TIMEOUT_MS || body.timeoutMs > MCP_MAX_TIMEOUT_MS) {
        throw badRequest('INVALID_MCP_TIMEOUT', `timeoutMs must be an integer between ${MCP_MIN_TIMEOUT_MS} and ${MCP_MAX_TIMEOUT_MS}.`);
      }
      out.timeoutMs = body.timeoutMs;
    }
    if (body.trust !== undefined) {
      if (typeof body.trust !== 'string' || !TRUST_VALUES.includes(body.trust)) {
        throw badRequest('INVALID_MCP_TRUST', `trust must be one of: ${TRUST_VALUES.join(', ')}.`);
      }
      out.trust = body.trust;
    }
    if (body.status !== undefined) {
      if (typeof body.status !== 'string' || !STATUS_VALUES.includes(body.status)) {
        throw badRequest('INVALID_MCP_STATUS', `status must be one of: ${STATUS_VALUES.join(', ')}.`);
      }
      out.status = body.status;
    }
    if (body.riskLevel !== undefined) {
      if (typeof body.riskLevel !== 'string' || !RISK_VALUES.includes(body.riskLevel as McpRiskLevel)) {
        throw badRequest('INVALID_MCP_RISK_LEVEL', `riskLevel must be one of: ${RISK_VALUES.join(', ')}.`);
      }
      out.riskLevel = body.riskLevel as McpRiskLevel;
    }
    return out;
  }

  /* -------------------------------- Create ------------------------------- */

  createServer(bodyInput: unknown, actor: RegistryActor): Record<string, unknown> {
    const body = asRecord(bodyInput);
    if (!body) throw badRequest('INVALID_MCP_SERVER', 'Request body must be a JSON object.');
    const allowedKeys = ['id', 'name', 'description', 'endpoint', 'transport', 'authToken', 'enabled', 'timeoutMs', 'trust', 'riskLevel'];
    const unknownKeys = Object.keys(body).filter((key) => !allowedKeys.includes(key));
    if (unknownKeys.length) throw badRequest('INVALID_MCP_SERVER', `Unexpected field(s): ${unknownKeys.slice(0, 6).join(', ')}.`);
    if (body.name === undefined) throw badRequest('INVALID_MCP_SERVER_NAME', 'name is required.');
    if (body.endpoint === undefined) throw badRequest('INVALID_MCP_ENDPOINT', 'endpoint is required.');
    const parsed = this.parseCommonFields(body);
    if (!parsed.name || !parsed.endpoint) throw badRequest('INVALID_MCP_SERVER', 'name and endpoint are required.');
    const serverName = parsed.name;
    const serverEndpoint = parsed.endpoint;
    if (body.transport !== undefined) {
      const transport = typeof body.transport === 'string' ? body.transport.trim().toLowerCase() : '';
      if (transport !== 'streamable-http' && transport !== 'streamable http' && transport !== 'streamable_http') {
        throw badRequest('INVALID_MCP_TRANSPORT', 'Only transport "streamable-http" is supported.');
      }
    }
    let id: string;
    if (body.id !== undefined) {
      if (typeof body.id !== 'string' || !SERVER_ID_PATTERN.test(body.id)) {
        throw badRequest('INVALID_MCP_SERVER_ID', 'id must match ^[a-z0-9][a-z0-9-]{2,48}$.');
      }
      if (this.getRow(body.id)) throw conflict('MCP_SERVER_EXISTS', `MCP server "${body.id}" already exists.`);
      id = body.id;
    } else {
      do {
        id = `mcp-${randomBytes(5).toString('hex')}`;
      } while (this.getRow(id));
    }
    const now = new Date().toISOString();
    const timeoutMs = parsed.timeoutMs ?? MCP_DEFAULT_TIMEOUT_MS;
    const trust = parsed.trust ?? 'review';
    const riskLevel = parsed.riskLevel ?? 'medium';
    const enabled = parsed.enabled === false ? 0 : 1;
    const description = parsed.description ?? 'Remote MCP server registered through the V1.1 MCP registry.';
    const authEnc = parsed.authToken ? encryptSecret(parsed.authToken, this.config.credentialKey) : null;
    const authHint = parsed.authToken ? secretHint(parsed.authToken) : null;
    const authMode = parsed.authToken ? 'Bearer token (encrypted at rest)' : 'Gateway-managed';
    try {
      this.db.tx(() => {
        this.db.run(
          `INSERT INTO mcp_servers (id, name, description, endpoint, transport, auth_mode, status, trust, risk_level, version, capabilities_json, last_seen, enabled, kind, auth_enc, auth_hint, timeout_ms, last_discovered_at, last_error, tool_count, updated_at, last_latency_ms, protocol_version)
           VALUES (?, ?, ?, ?, 'streamable-http', ?, 'unverified', ?, ?, 'v1.1.0', '[]', NULL, ?, 'remote', ?, ?, ?, NULL, NULL, 0, ?, NULL, NULL)`,
          id,
          serverName,
          description,
          serverEndpoint,
          authMode,
          trust,
          riskLevel,
          enabled,
          authEnc,
          authHint,
          timeoutMs,
          now,
        );
        this.appendAudit(
          'mcp.server.created',
          'MCP server registered',
          `Administrator registered remote MCP server "${serverName}" (${id}) at ${serverEndpoint}; bearer auth ${parsed.authToken ? 'configured (encrypted)' : 'not configured'}; enabled=${enabled === 1}; timeoutMs=${timeoutMs}. Discovery has not run yet.`,
          'success',
          actor,
          { serverId: id, endpoint: serverEndpoint, authConfigured: Boolean(authEnc), enabled: enabled === 1, timeoutMs, trust, kind: 'remote' },
        );
      });
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw serviceUnavailable('MCP_SERVER_PERSISTENCE_FAILED', 'MCP server could not be persisted and audited; no server was created.');
    }
    return this.getServer(id);
  }

  /* -------------------------------- Update ------------------------------- */

  updateServer(id: string, bodyInput: unknown, actor: RegistryActor): Record<string, unknown> {
    const body = asRecord(bodyInput);
    if (!body) throw badRequest('INVALID_MCP_SERVER_UPDATE', 'Request body must be a JSON object.');
    const row = this.getRow(id);
    if (!row) throw notFound('MCP_SERVER_NOT_FOUND', 'MCP server not found.');
    const kind = resolveServerKind(row);
    if (body.transport !== undefined) {
      const transport = typeof body.transport === 'string' ? body.transport.trim().toLowerCase() : '';
      if (transport !== 'streamable-http' && transport !== 'streamable http' && transport !== 'streamable_http') {
        throw badRequest('INVALID_MCP_TRANSPORT', 'Only transport "streamable-http" is supported.');
      }
    }
    if (kind === 'catalog') {
      const disallowed = ['endpoint', 'authToken', 'timeoutMs'].filter((key) => body[key] !== undefined);
      if (disallowed.length) {
        throw badRequest('MCP_CATALOG_IMMUTABLE', 'Built-in catalog servers are declarative; endpoint/authToken/timeoutMs cannot be changed. Register a remote server instead.');
      }
    }
    const allowedKeys = ['name', 'description', 'endpoint', 'transport', 'authToken', 'enabled', 'timeoutMs', 'trust', 'status', 'riskLevel'];
    const unknownKeys = Object.keys(body).filter((key) => !allowedKeys.includes(key));
    if (unknownKeys.length) throw badRequest('INVALID_MCP_SERVER_UPDATE', `Unexpected field(s): ${unknownKeys.slice(0, 6).join(', ')}.`);
    const parsed = this.parseCommonFields(body);
    const now = new Date().toISOString();
    const changedFields: string[] = [];
    const sets: string[] = [];
    const params: Array<string | number | null> = [];

    if (parsed.name !== undefined && parsed.name !== row.name) {
      sets.push('name = ?');
      params.push(parsed.name);
      changedFields.push('name');
    }
    if (parsed.description !== undefined && parsed.description !== row.description) {
      sets.push('description = ?');
      params.push(parsed.description);
      changedFields.push('description');
    }
    if (parsed.enabled !== undefined && (parsed.enabled ? 1 : 0) !== row.enabled) {
      sets.push('enabled = ?');
      params.push(parsed.enabled ? 1 : 0);
      changedFields.push('enabled');
    }
    if (parsed.timeoutMs !== undefined && parsed.timeoutMs !== row.timeout_ms) {
      sets.push('timeout_ms = ?');
      params.push(parsed.timeoutMs);
      changedFields.push('timeoutMs');
    }
    if (parsed.trust !== undefined && parsed.trust !== row.trust) {
      sets.push('trust = ?');
      params.push(parsed.trust);
      changedFields.push('trust');
    }
    if (parsed.riskLevel !== undefined && parsed.riskLevel !== row.risk_level) {
      sets.push('risk_level = ?');
      params.push(parsed.riskLevel);
      changedFields.push('riskLevel');
    }
    if (parsed.status !== undefined && parsed.status !== row.status) {
      sets.push('status = ?');
      params.push(parsed.status);
      changedFields.push('status');
    }

    let endpointChanged = false;
    let authChanged = false;
    let requiresRediscovery = false;
    if (parsed.endpoint !== undefined && parsed.endpoint !== row.endpoint) {
      sets.push('endpoint = ?');
      params.push(parsed.endpoint);
      endpointChanged = true;
      requiresRediscovery = true;
      changedFields.push('endpoint');
    }
    if (parsed.authToken !== undefined) {
      const nextEnc = parsed.authToken ? encryptSecret(parsed.authToken, this.config.credentialKey) : null;
      if (nextEnc !== (row.auth_enc ?? null)) {
        sets.push('auth_enc = ?', 'auth_hint = ?', 'auth_mode = ?');
        params.push(nextEnc, parsed.authToken ? secretHint(parsed.authToken) : null, parsed.authToken ? 'Bearer token (encrypted at rest)' : 'Gateway-managed');
        authChanged = true;
        requiresRediscovery = true;
        changedFields.push('authToken');
      }
    }
    if (requiresRediscovery) {
      // Changing the endpoint or the auth token invalidates previously discovered tools:
      // they are restricted until an admin re-runs discovery against the new target.
      sets.push("status = CASE WHEN ? IS NOT NULL THEN ? ELSE 'unverified' END", 'last_error = NULL', 'last_discovered_at = NULL', 'tool_count = 0', 'protocol_version = NULL', 'last_latency_ms = NULL');
      params.push(parsed.status ?? null, parsed.status ?? 'unverified');
      if (!changedFields.includes('status')) changedFields.push('status');
    }
    if (sets.length === 0) return this.serializeServer(row);
    sets.push('updated_at = ?');
    params.push(now);
    try {
      this.db.tx(() => {
        if (requiresRediscovery) {
          this.db.run("UPDATE tools SET status = 'restricted', updated_at = ? WHERE mcp_server_id = ? AND source = 'mcp'", now, id);
        }
        this.db.run(`UPDATE mcp_servers SET ${sets.join(', ')} WHERE id = ?`, ...params, id);
        this.appendAudit(
          'mcp.server.updated',
          'MCP server updated',
          `Administrator updated MCP server "${id}"; changed fields: ${changedFields.join(', ') || 'none'}. ${requiresRediscovery ? 'Endpoint/auth changed: previously discovered tools were restricted and rediscovery is required before any remote execution.' : ''}`.trim(),
          'success',
          actor,
          { serverId: id, changedFields, endpointChanged, authChanged, requiresRediscovery, enabled: parsed.enabled ?? row.enabled !== 0 },
        );
      });
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw serviceUnavailable('MCP_SERVER_PERSISTENCE_FAILED', 'MCP server update could not be persisted and audited; no change was applied.');
    }
    return this.getServer(id);
  }

  /* -------------------------------- Test --------------------------------- */

  async testServer(id: string, actor: RegistryActor, options: { signal?: AbortSignal } = {}): Promise<Record<string, unknown>> {
    const row = this.getRow(id);
    if (!row) throw notFound('MCP_SERVER_NOT_FOUND', 'MCP server not found.');
    const kind = resolveServerKind(row);
    if (kind === 'catalog') {
      throw badRequest('MCP_TEST_NOT_APPLICABLE', 'Built-in catalog servers are declarative and have no live endpoint to test.');
    }
    const endpointCheck = validateMcpEndpoint(row.endpoint);
    if (!endpointCheck.ok) throw badRequest('INVALID_MCP_ENDPOINT', `${endpointCheck.message} (${endpointCheck.code})`);
    let authToken: string | undefined;
    try {
      authToken = decryptServerAuth(row, this.config);
    } catch (error) {
      const message = sanitizeErrorText(error instanceof Error ? error.message : 'auth token decryption failed');
      this.recordTestFailure(row, message, actor, { errorCode: 'MCP_AUTH_DECRYPT_FAILED' });
      return { healthy: false, server: this.getServer(id), latencyMs: 0, errorCode: 'MCP_AUTH_DECRYPT_FAILED', error: message };
    }
    const startedAt = Date.now();
    try {
      const result = await testMcpConnection({ endpoint: row.endpoint, authToken, timeoutMs: Number(row.timeout_ms), signal: options.signal });
      const now = new Date().toISOString();
      const safeCapabilities = sanitizeCapabilities(result.capabilities);
      try {
        this.db.tx(() => {
          this.db.run(
            "UPDATE mcp_servers SET status = 'connected', last_seen = ?, last_error = NULL, capabilities_json = ?, protocol_version = ?, last_latency_ms = ?, updated_at = ? WHERE id = ?",
            now,
            JSON.stringify(safeCapabilities),
            result.protocolVersion,
            result.latencyMs,
            now,
            id,
          );
          this.appendAudit(
            'mcp.server.tested',
            'MCP server health test passed',
            `MCP handshake + ping succeeded for "${row.name}" (${id}) in ${result.latencyMs}ms; protocol=${result.protocolVersion}; server=${result.serverInfo?.name ?? 'unknown'}. No tool was executed.`,
            'success',
            actor,
            { serverId: id, healthy: true, latencyMs: result.latencyMs, protocolVersion: result.protocolVersion, serverInfo: result.serverInfo, capabilities: safeCapabilities },
          );
        });
      } catch (error) {
        if (error instanceof HttpError) throw error;
        throw serviceUnavailable('AUDIT_UNAVAILABLE', 'MCP test result could not be audited; no success is reported.');
      }
      return {
        healthy: true,
        server: this.getServer(id),
        latencyMs: result.latencyMs,
        protocolVersion: result.protocolVersion,
        serverInfo: result.serverInfo,
        capabilities: result.capabilities,
      };
    } catch (error) {
      if (error instanceof HttpError) throw error;
      const code = error instanceof McpClientError ? error.code : 'MCP_TEST_FAILED';
      const message = sanitizeErrorText(error instanceof Error ? error.message : 'MCP health test failed');
      this.recordTestFailure(row, message, actor, { errorCode: code, latencyMs: Date.now() - startedAt });
      return { healthy: false, server: this.getServer(id), latencyMs: Date.now() - startedAt, errorCode: code, error: message };
    }
  }

  private recordTestFailure(row: McpServerRow, message: string, actor: RegistryActor, extra: { errorCode: string; latencyMs?: number }): void {
    const now = new Date().toISOString();
    try {
      this.db.tx(() => {
        this.db.run("UPDATE mcp_servers SET status = 'error', last_error = ?, last_latency_ms = ?, updated_at = ? WHERE id = ?", message, extra.latencyMs ?? null, now, row.id);
        this.appendAudit(
          'mcp.server.tested',
          'MCP server health test failed',
          `MCP handshake/ping failed for "${row.name}" (${row.id}): ${message} No tool was executed and no registry success is reported.`,
          'failed',
          actor,
          { serverId: row.id, healthy: false, errorCode: extra.errorCode, latencyMs: extra.latencyMs ?? null },
        );
      });
    } catch {
      // Failure remains reported to the caller even if old error evidence could not be updated.
    }
  }

  /* ------------------------------ Discovery ------------------------------ */

  async discoverServer(id: string, actor: RegistryActor, options: { signal?: AbortSignal } = {}): Promise<Record<string, unknown>> {
    const row = this.getRow(id);
    if (!row) throw notFound('MCP_SERVER_NOT_FOUND', 'MCP server not found.');
    const kind = resolveServerKind(row);
    if (kind === 'catalog') {
      throw badRequest('MCP_DISCOVERY_NOT_APPLICABLE', 'Built-in catalog servers are declarative and cannot be discovered. Register a remote server or use the local notes server.');
    }
    const endpointCheck = validateMcpEndpoint(row.endpoint);
    if (!endpointCheck.ok) throw badRequest('INVALID_MCP_ENDPOINT', `${endpointCheck.message} (${endpointCheck.code})`);
    const startedAt = Date.now();
    let authToken: string | undefined;
    try {
      authToken = decryptServerAuth(row, this.config);
    } catch (error) {
      const message = sanitizeErrorText(error instanceof Error ? error.message : 'auth token decryption failed');
      this.recordDiscoveryFailure(row, actor, { code: 'MCP_AUTH_DECRYPT_FAILED', message }, Date.now() - startedAt);
      throw new HttpError(502, 'MCP_DISCOVERY_FAILED', `MCP discovery failed: ${message}`, { details: { serverId: id, errorCode: 'MCP_AUTH_DECRYPT_FAILED' } });
    }

    let remoteResult: Awaited<ReturnType<typeof discoverRemoteTools>>;
    try {
      remoteResult = await discoverRemoteTools({ endpoint: row.endpoint, authToken, timeoutMs: Number(row.timeout_ms), signal: options.signal });
    } catch (error) {
      const pkg = {
        code: errorCodeForDiscoveryError(error),
        message: sanitizeErrorText(error instanceof Error ? error.message : 'MCP discovery failed'),
      };
      const latency = Date.now() - startedAt;
      this.recordDiscoveryFailure(row, actor, pkg, latency);
      throw new HttpError(httpStatusForDiscoveryError(error), 'MCP_DISCOVERY_FAILED', `MCP discovery failed for "${row.name}": ${pkg.message}`, {
        details: { serverId: id, errorCode: pkg.code, category: error instanceof McpClientError ? error.category : 'unknown', latencyMs: latency },
      });
    }

    const planned = planTools(row, remoteResult.tools);
    const now = new Date().toISOString();
    const runId = `mcpdisc-${randomBytes(6).toString('hex')}`;
    const safeCapabilities = sanitizeCapabilities(remoteResult.capabilities);
    let added = 0;
    let updated = 0;
    let removed = 0;
    const actorLabel = actor.name || 'MCP Registry';
    try {
      this.db.tx(() => {
        // Guard against a concurrent endpoint/auth change while discovery was in flight: the
        // results belong to the old target and must never be marked executable against a new one.
        const current = this.db.get<McpServerRow>('SELECT * FROM mcp_servers WHERE id = ?', id);
        if (!current || current.endpoint !== row.endpoint || (current.auth_enc ?? null) !== (row.auth_enc ?? null)) {
          throw new Error('MCP server configuration changed during discovery; results were discarded. Re-run discovery.');
        }
        const existingById = new Map(this.db.all<McpToolRow>('SELECT * FROM tools WHERE mcp_server_id = ?', id).map((tool) => [tool.id, tool]));
        const plannedIds = new Set(planned.map((tool) => tool.id));
        for (const plan of planned) {
          const existing = this.db.get<McpToolRow>('SELECT * FROM tools WHERE id = ?', plan.id);
          if (existing && existing.mcp_server_id !== id) {
            throw new Error(`Tool id ${plan.id} is already owned by another server.`);
          }
          const nameConflict = this.db.get<{ id: string; mcp_server_id: string | null }>('SELECT id, mcp_server_id FROM tools WHERE mcp_name = ? AND id <> ?', plan.mcpName, plan.id);
          if (nameConflict) {
            throw new Error(`Remote tool name ${plan.mcpName} conflicts with an existing registered tool.`);
          }
          const scope = `${row.name} · remote MCP tool ${plan.remoteName} via Streamable HTTP`;
          const existed = Boolean(existing);
          this.db.run(
            `INSERT INTO tools (id, name, mcp_name, description, type, server, mcp_server_id, risk_level, status, auth_mode, owner, scope, policy_id, executor, requires_approval, input_schema_json, target_pattern, version, created_at, updated_at, source, remote_tool_name, mcp_discovered_at, mcp_schema_hash)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Gateway-managed', 'MCP Registry', ?, ?, 'remote.mcp', ?, ?, ?, 'v1.1.0', ?, ?, 'mcp', ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               mcp_name = excluded.mcp_name,
               description = excluded.description,
               type = excluded.type,
               server = excluded.server,
               mcp_server_id = excluded.mcp_server_id,
               risk_level = excluded.risk_level,
               status = excluded.status,
               owner = excluded.owner,
               scope = excluded.scope,
               policy_id = excluded.policy_id,
               executor = excluded.executor,
               requires_approval = excluded.requires_approval,
               input_schema_json = excluded.input_schema_json,
               target_pattern = excluded.target_pattern,
               version = excluded.version,
               updated_at = excluded.updated_at,
               source = 'mcp',
               remote_tool_name = excluded.remote_tool_name,
               mcp_discovered_at = excluded.mcp_discovered_at,
               mcp_schema_hash = excluded.mcp_schema_hash`,
            plan.id,
            plan.name,
            plan.mcpName,
            plan.description,
            plan.type,
            row.name,
            id,
            plan.risk,
            plan.status,
            scope,
            plan.policyId,
            plan.requiresApproval ? 1 : 0,
            plan.schemaJson,
            plan.targetPattern,
            now,
            now,
            plan.remoteName,
            now,
            plan.schemaHash,
          );
          if (existed) updated += 1;
          else added += 1;
        }
        // Tools previously discovered from this server that are no longer advertised
        // are restricted (never silently deleted; approvals may reference them).
        for (const existing of existingById.values()) {
          if (existing.source === 'mcp' && !plannedIds.has(existing.id) && existing.status !== 'restricted') {
            this.db.run("UPDATE tools SET status = 'restricted', updated_at = ? WHERE id = ?", now, existing.id);
            removed += 1;
          }
        }
        this.db.run(
          "UPDATE mcp_servers SET kind = ?, status = 'connected', last_seen = ?, last_discovered_at = ?, last_error = NULL, tool_count = ?, capabilities_json = ?, protocol_version = ?, last_latency_ms = ?, updated_at = ? WHERE id = ?",
          kind,
          now,
          now,
          planned.length,
          JSON.stringify(safeCapabilities),
          remoteResult.protocolVersion,
          remoteResult.latencyMs,
          now,
          id,
        );
        this.db.run(
          `INSERT INTO mcp_discovery_runs (id, server_id, trigger, status, tools_found, added_tools, updated_tools, removed_tools, protocol_version, server_info_json, latency_ms, error_code, error_message, actor, created_at)
           VALUES (?, ?, 'admin_discover', 'succeeded', ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)`,
          runId,
          id,
          planned.length,
          added,
          updated,
          removed,
          remoteResult.protocolVersion,
          JSON.stringify(remoteResult.serverInfo ?? {}),
          remoteResult.latencyMs,
          actorLabel,
          now,
        );
        this.appendAudit(
          'mcp.server.discovered',
          'MCP server discovery completed',
          `MCP discovery succeeded for "${row.name}" (${id}): ${planned.length} tool(s) from ${remoteResult.serverInfo?.name ?? 'remote server'} (${remoteResult.protocolVersion}); added=${added}, updated=${updated}, restricted/stale=${removed}; ids: ${planned.map((tool) => tool.id).join(', ') || 'none'}. Discovery is read-only against the remote server; tools still require agent allowlist, policy and approval at call time.`,
          'success',
          actor,
          {
            serverId: id,
            runId,
            toolsFound: planned.length,
            added,
            updated,
            removed,
            toolIds: planned.map((tool) => tool.id),
            remoteToolNames: planned.map((tool) => tool.remoteName),
            protocolVersion: remoteResult.protocolVersion,
            serverInfo: remoteResult.serverInfo,
            capabilities: safeCapabilities,
            latencyMs: remoteResult.latencyMs,
          },
        );
      });
    } catch (error) {
      if (error instanceof HttpError) throw error;
      const message = sanitizeErrorText(error instanceof Error ? error.message : 'tool registry persistence failed');
      try {
        this.recordDiscoveryFailure(row, actor, { code: 'MCP_TOOL_REGISTRY_FAILED', message }, Date.now() - startedAt);
      } catch {
        // best effort
      }
      throw new HttpError(502, 'MCP_DISCOVERY_FAILED', `MCP discovery could not persist discovered tools: ${message}`, {
        details: { serverId: id, errorCode: 'MCP_TOOL_REGISTRY_FAILED' },
      });
    }
    return {
      server: this.getServer(id),
      tools: this.listServerTools(id).tools,
      discoveryRun: {
        id: runId,
        status: 'succeeded',
        toolsFound: planned.length,
        added,
        updated,
        removed,
        protocolVersion: remoteResult.protocolVersion,
        latencyMs: remoteResult.latencyMs,
      },
    };
  }

  private recordDiscoveryFailure(row: McpServerRow, actor: RegistryActor, failure: { code: string; message: string }, latencyMs: number): void {
    const now = new Date().toISOString();
    const runId = `mcpdisc-${randomBytes(6).toString('hex')}`;
    try {
      this.db.tx(() => {
        // A failed rediscovery keeps the server in error state; previously discovered tools are
        // restricted so a reachable-but-changed server is never silently trusted.
        this.db.run("UPDATE tools SET status = 'restricted', updated_at = ? WHERE mcp_server_id = ? AND source = 'mcp'", now, row.id);
        this.db.run("UPDATE mcp_servers SET status = 'error', last_error = ?, last_latency_ms = ?, tool_count = 0, updated_at = ? WHERE id = ?", failure.message, latencyMs, now, row.id);
        this.db.run(
          `INSERT INTO mcp_discovery_runs (id, server_id, trigger, status, tools_found, added_tools, updated_tools, removed_tools, protocol_version, server_info_json, latency_ms, error_code, error_message, actor, created_at)
           VALUES (?, ?, 'admin_discover', 'failed', 0, 0, 0, 0, NULL, NULL, ?, ?, ?, ?, ?)`,
          runId,
          row.id,
          latencyMs,
          failure.code,
          failure.message,
          actor.name || 'MCP Registry',
          now,
        );
        this.appendAudit(
          'mcp.server.discovery_failed',
          'MCP server discovery failed',
          `MCP discovery failed for "${row.name}" (${row.id}): ${failure.message} (${failure.code}). No tools were registered or executed; previously discovered tools for this server were restricted.`,
          'failed',
          actor,
          { serverId: row.id, runId, errorCode: failure.code, latencyMs, toolsFound: 0 },
        );
      });
    } catch {
      // The caller still gets a fail-closed discovery error even if evidence persistence failed.
    }
  }
}
