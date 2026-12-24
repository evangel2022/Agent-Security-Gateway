import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import type { AuditService, AuditEventRow } from './audit-service';
import { buildTraceTimeline } from './audit-service';
import type { PolicyService } from './policy-service';
import type { ApprovalService } from './approval-service';
import type { IncidentService } from './incident-service';
import type { AuthService } from './identity-service';
import { readSettings } from './settings-service';

type RangeId = '1h' | '24h' | '7d' | '30d';

export interface ConsoleDeps {
  db: AppDatabase;
  config: AppConfig;
  policies: PolicyService;
  approvals: ApprovalService;
  incidents: IncidentService;
  audit: AuditService;
  auth: AuthService;
}

interface RequestRow {
  request_id: string;
  trace_id: string;
  protocol: string;
  endpoint: string;
  route_id: string | null;
  agent_id: string | null;
  identity_id: string | null;
  model_id: string | null;
  tool_id: string | null;
  timestamp: string;
  decision_id: string | null;
  outbound_decision_id: string | null;
  execution_status: string;
  http_status: number | null;
  error_code: string | null;
  latency_ms: number | null;
  source_ip: string | null;
  approval_id: string | null;
  streaming: number;
  metadata_json: string | null;
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[index].toFixed(1));
}

function parseJson<T>(text: string | null | undefined, fallback: T): T {
  if (!text) return fallback;
  try {
    return JSON.parse(text) as T;
  } catch {
    return fallback;
  }
}

export function serializeAuditRow(row: AuditEventRow): Record<string, unknown> {
  return {
    id: row.event_id,
    timestamp: row.timestamp,
    eventType: row.event_type,
    action: row.action,
    summary: row.summary,
    stage: row.stage,
    actor: row.actor,
    agentId: row.agent_id ?? 'system',
    identityId: row.identity_id ?? '',
    traceId: row.trace_id ?? '',
    requestId: row.request_id ?? '',
    decisionId: row.decision_id ?? '',
    policyId: row.policy_id ?? undefined,
    threatId: row.threat_id ?? undefined,
    incidentId: row.incident_id ?? undefined,
    toolId: row.tool_id ?? undefined,
    approvalId: row.approval_id ?? undefined,
    outcome: row.outcome,
    latencyMs: row.latency_ms ?? 0,
    route: row.route ?? '',
    sourceIp: row.source_ip ?? '',
    redaction: row.redaction,
    detectionResult: row.detection_result,
    enforcementResult: row.enforcement_result,
    executionResult: row.execution_result,
    errorCode: row.error_code,
    requestTimestamp: row.request_timestamp,
    eventHash: row.event_hash,
    prevHash: row.prev_hash,
    metadata: parseJson<Record<string, unknown> | null>(row.metadata_json, null),
  };
}

function rangeConfig(range: RangeId): { ms: number; buckets: number; label: string; descriptor: string } {
  switch (range) {
    case '1h':
      return { ms: 3_600_000, buckets: 12, label: 'Last 1 hour', descriptor: '1h · 5-minute buckets · live gateway records' };
    case '24h':
      return { ms: 86_400_000, buckets: 12, label: 'Last 24 hours', descriptor: '24h · 2-hour buckets · live gateway records' };
    case '7d':
      return { ms: 7 * 86_400_000, buckets: 7, label: 'Last 7 days', descriptor: '7d · daily buckets · live gateway records' };
    case '30d':
      return { ms: 30 * 86_400_000, buckets: 10, label: 'Last 30 days', descriptor: '30d · 3-day buckets · live gateway records' };
  }
}

function formatBucketLabel(time: number, range: RangeId, mode: 'time' | 'date'): string {
  const date = new Date(time);
  try {
    if (mode === 'time') {
      return new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', hour12: false }).format(date);
    }
    return new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Shanghai', month: '2-digit', day: '2-digit' }).format(date);
  } catch {
    return `${date.getUTCHours().toString().padStart(2, '0')}:${date.getUTCMinutes().toString().padStart(2, '0')}`;
  }
}

function deltaText(current: number, previous: number): string {
  if (current === 0 && previous === 0) return '—';
  if (previous === 0) return 'new';
  const delta = Math.round(((current - previous) / previous) * 100);
  return `${delta >= 0 ? '+' : ''}${delta}%`;
}

function countRequestsBetween(db: AppDatabase, from: string, to: string): number {
  return db.get<{ count: number }>("SELECT COUNT(*) AS count FROM requests WHERE timestamp >= ? AND timestamp < ? AND protocol IN ('openai.chat.completions','mcp.tools.call')", from, to)?.count ?? 0;
}

function threatCountsBetween(db: AppDatabase, from: string, to: string): { threats: number; sensitive: number; unauthorized: number } {
  const threats = db.all<{ attack_type: string }>('SELECT attack_type FROM threats WHERE timestamp >= ? AND timestamp < ?', from, to);
  return {
    threats: threats.length,
    sensitive: threats.filter((item) => item.attack_type === 'Sensitive Data Leakage' || item.attack_type === 'Credential Exposure').length,
    unauthorized: threats.filter((item) => ['Unauthorized Tool Invocation', 'Excessive Privilege', 'Unauthorized Resource Access', 'Parameter Tampering'].includes(item.attack_type)).length,
  };
}

function blockedBetween(db: AppDatabase, from: string, to: string): number {
  return db.get<{ count: number }>("SELECT COUNT(*) AS count FROM requests WHERE timestamp >= ? AND timestamp < ? AND execution_status = 'blocked'", from, to)?.count ?? 0;
}

export function buildDashboard(db: AppDatabase, rangeInput: string | undefined): Record<string, unknown> {
  const range: RangeId = rangeInput === '1h' || rangeInput === '7d' || rangeInput === '30d' ? rangeInput : '24h';
  const config = rangeConfig(range);
  const now = Date.now();
  const start = now - config.ms;
  const previousStart = start - config.ms;
  const from = new Date(start).toISOString();
  const to = new Date(now).toISOString();
  const prevFrom = new Date(previousStart).toISOString();
  const prevTo = from;
  const current = {
    inspected: countRequestsBetween(db, from, to),
    blocked: blockedBetween(db, from, to),
    ...threatCountsBetween(db, from, to),
  };
  const previous = {
    inspected: countRequestsBetween(db, prevFrom, prevTo),
    blocked: blockedBetween(db, prevFrom, prevTo),
    ...threatCountsBetween(db, prevFrom, prevTo),
  };

  const bucketMs = config.ms / config.buckets;
  const series = Array.from({ length: config.buckets }, (_, index) => ({
    label: formatBucketLabel(start + index * bucketMs, range, range === '1h' || range === '24h' ? 'time' : 'date'),
    inspected: 0,
    threats: 0,
    blocked: 0,
    sensitive: 0,
    unauthorized: 0,
  }));
  for (const request of db.all<{ timestamp: string; execution_status: string }>("SELECT timestamp, execution_status FROM requests WHERE timestamp >= ? AND timestamp < ? AND protocol IN ('openai.chat.completions','mcp.tools.call')", from, to)) {
    const time = Date.parse(request.timestamp);
    const index = Math.min(config.buckets - 1, Math.max(0, Math.floor((time - start) / bucketMs)));
    series[index].inspected += 1;
    if (request.execution_status === 'blocked') series[index].blocked += 1;
  }
  for (const threat of db.all<{ timestamp: string; attack_type: string }>('SELECT timestamp, attack_type FROM threats WHERE timestamp >= ? AND timestamp < ?', from, to)) {
    const time = Date.parse(threat.timestamp);
    const index = Math.min(config.buckets - 1, Math.max(0, Math.floor((time - start) / bucketMs)));
    series[index].threats += 1;
    if (threat.attack_type === 'Sensitive Data Leakage' || threat.attack_type === 'Credential Exposure') series[index].sensitive += 1;
    if (['Unauthorized Tool Invocation', 'Excessive Privilege', 'Unauthorized Resource Access', 'Parameter Tampering'].includes(threat.attack_type)) series[index].unauthorized += 1;
  }

  const decisionRows = db.all<{ action: string; count: number }>('SELECT action, COUNT(*) AS count FROM decisions WHERE timestamp >= ? AND timestamp < ? GROUP BY action', from, to);
  const decisionCount = (action: string): number => decisionRows.find((row) => row.action === action)?.count ?? 0;
  const decisionMix = {
    allowed: decisionCount('allow'),
    redacted: decisionCount('redact'),
    approval: decisionCount('approval'),
    blocked: decisionCount('deny'),
  };

  const openIncidents = db.all<{ severity: string; status: string }>("SELECT severity, status FROM incidents WHERE status != 'resolved'");
  const policyRows = db.all<{ enabled: number }>('SELECT enabled FROM policies');
  const enabledPolicies = policyRows.filter((row) => row.enabled).length;
  const policyHealth = policyRows.length ? Math.round((enabledPolicies / policyRows.length) * 100) : 0;
  const settings = readSettings(db);
  const pendingApprovals = db.get<{ count: number }>("SELECT COUNT(*) AS count FROM approvals WHERE status = 'pending' AND expires_at > ?", to)?.count ?? 0;
  const expiredApprovals = db.get<{ count: number }>("SELECT COUNT(*) AS count FROM approvals WHERE status = 'expired'")?.count ?? 0;
  const pendingHigh = db.get<{ count: number }>("SELECT COUNT(*) AS count FROM approvals WHERE status = 'pending' AND expires_at > ? AND risk_level IN ('high','critical')", to)?.count ?? 0;
  const score = Math.max(0, Math.min(100, 100 - openIncidents.filter((item) => item.severity === 'critical').length * 12 - openIncidents.filter((item) => item.severity === 'high').length * 6 - openIncidents.filter((item) => item.severity === 'medium').length * 2 - expiredApprovals * 4));
  const previousScore = Math.max(0, Math.min(100, 100 - previous.threats * 2));
  const postureLabel = openIncidents.length === 0 ? (current.inspected === 0 ? 'Ready — awaiting traffic' : 'Controlled') : score >= 80 ? 'Controlled' : score >= 60 ? 'Needs attention' : 'At risk';
  const redactedThreatCount = db.get<{ count: number }>("SELECT COUNT(*) AS count FROM threats WHERE timestamp >= ? AND timestamp < ? AND enforcement_result = 'redacted'", from, to)?.count ?? 0;
  const enforcementRate = current.threats > 0 ? Math.round(((current.blocked + redactedThreatCount) / current.threats) * 100) : 100;
  const seriesNonZero = series.some((point) => point.inspected > 0 || point.threats > 0);

  return {
    id: range,
    label: config.label,
    descriptor: config.descriptor,
    metrics: current,
    deltas: {
      inspected: deltaText(current.inspected, previous.inspected),
      threats: deltaText(current.threats, previous.threats),
      blocked: deltaText(current.blocked, previous.blocked),
      sensitive: deltaText(current.sensitive, previous.sensitive),
      unauthorized: deltaText(current.unauthorized, previous.unauthorized),
    },
    posture: {
      score,
      label: postureLabel,
      trend: score - previousScore,
      subscores: [
        { label: 'Policy coverage', value: policyHealth, note: `${enabledPolicies} of ${policyRows.length} executable policies enabled; default deny on` },
        { label: 'Enforcement rate', value: enforcementRate, note: current.threats > 0 ? `${current.threats} detections recorded in window; blocked/redacted outcomes counted separately` : 'No threats recorded in this window' },
        { label: 'Audit integrity', value: settings.auditIntegrityStatus === 'verified' ? 100 : 40, note: settings.auditIntegrityStatus === 'verified' ? `${settings.auditSealedEvents} events sealed; chain verified ${settings.auditLastVerifiedAt || 'at boot'}` : 'Audit chain requires verification' },
        { label: 'Approval hygiene', value: expiredApprovals === 0 ? 100 : Math.max(0, 100 - expiredApprovals * 10), note: `${pendingApprovals} pending approval${pendingApprovals === 1 ? '' : 's'} (${pendingHigh} high/critical); ${expiredApprovals} expired` },
      ],
    },
    decisionMix,
    policyHealth,
    series,
    generatedAt: to,
    source: 'live-local-gateway-sqlite',
    note: seriesNonZero ? undefined : 'No gateway traffic has been recorded in this window yet. Metrics are not populated with P0 demo figures.',
  };
}

function buildSecurityActivity(db: AppDatabase): Array<Record<string, unknown>> {
  const events = db.all<AuditEventRow>('SELECT * FROM audit_events ORDER BY id DESC LIMIT 10');
  return events.map((event) => {
    const kind = event.event_type.startsWith('policy.') || event.event_type === 'settings.updated' ? 'policy' : event.event_type.startsWith('approval.') ? 'approval' : event.event_type.startsWith('agent.auth') || event.event_type.startsWith('api_key.') || event.event_type.startsWith('admin.login') ? 'identity' : /threat|incident|blocked|enforcement/.test(event.event_type) || event.outcome === 'blocked' || event.outcome === 'flagged' ? 'detection' : 'system';
    const severity = event.outcome === 'blocked' || event.outcome === 'failed' ? 'high' : event.outcome === 'flagged' || event.outcome === 'pending' ? 'medium' : undefined;
    const href = event.incident_id
      ? `/incidents/${event.incident_id}`
      : event.approval_id
        ? '/approvals'
        : event.event_type.startsWith('policy.') || event.event_type === 'settings.updated'
          ? '/policies'
          : event.event_type.startsWith('api_key.') || event.event_type.startsWith('agent.auth')
            ? '/identity'
            : event.event_type.startsWith('admin.login')
              ? '/audit'
              : '/audit';
    return {
      id: event.event_id,
      timestamp: event.timestamp,
      kind,
      title: event.action,
      detail: event.summary,
      href,
      ...(severity ? { severity } : {}),
    };
  });
}

function buildNotifications(db: AppDatabase): Array<Record<string, unknown>> {
  const items: Array<Record<string, unknown>> = [];
  for (const approval of db.all<{ id: string; title: string; risk_level: string; expires_at: string; created_at: string; agent_id: string }>("SELECT id, title, risk_level, expires_at, created_at, agent_id FROM approvals WHERE status = 'pending' AND expires_at > ? ORDER BY expires_at ASC LIMIT 4", new Date().toISOString())) {
    items.push({
      id: `notif-${approval.id}`,
      title: 'Approval required',
      detail: `${approval.id}: ${approval.title}`,
      timestamp: approval.created_at,
      severity: approval.risk_level,
      href: '/approvals',
      read: false,
    });
  }
  for (const incident of db.all<{ id: string; title: string; severity: string; updated_at: string }>("SELECT id, title, severity, updated_at FROM incidents WHERE status IN ('open','investigating') ORDER BY updated_at DESC LIMIT 4")) {
    items.push({
      id: `notif-${incident.id}`,
      title: 'Open incident',
      detail: `${incident.id.toUpperCase()}: ${incident.title}`,
      timestamp: incident.updated_at,
      severity: incident.severity,
      href: `/incidents/${incident.id}`,
      read: false,
    });
  }
  return items.sort((a, b) => String(b.timestamp).localeCompare(String(a.timestamp))).slice(0, 6);
}

export function buildBootstrap(deps: ConsoleDeps, user: Record<string, unknown>): Record<string, unknown> {
  const { db, config } = deps;
  const now = new Date().toISOString();
  const since24h = new Date(Date.now() - 86_400_000).toISOString();
  const settings = readSettings(db);
  const policyRows = deps.policies.listRows();
  const enabledPolicyIds = policyRows.filter((row) => row.enabled).map((row) => row.id);
  const policyViews = policyRows.map((row) => deps.policies.serializePolicy(row));
  const approvalViews = deps.approvals.listRows().map((row) => deps.approvals.serialize(row));
  const threatRows = deps.incidents.listThreatRows(1000);
  const threatViews = threatRows.map((row) => deps.incidents.serializeThreat(row));
  const incidentViews = deps.incidents.listIncidents().map((row) => deps.incidents.serializeIncident(row));
  const auditRows = deps.audit.list(2000);
  const auditViews = auditRows.map(serializeAuditRow);
  const traceTimelines: Record<string, unknown> = {};
  const traceGroups = new Map<string, AuditEventRow[]>();
  for (const event of auditRows) {
    if (!event.trace_id) continue;
    if (!['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'].includes(event.stage)) continue;
    const list = traceGroups.get(event.trace_id) ?? [];
    list.push(event);
    traceGroups.set(event.trace_id, list);
  }
  for (const [traceId, events] of traceGroups) traceTimelines[traceId] = buildTraceTimeline(events);

  const agentRows = db.all<Record<string, unknown>>('SELECT * FROM agents ORDER BY name ASC');
  const routeRows = db.all<Record<string, unknown>>('SELECT * FROM gateway_routes ORDER BY id ASC');
  const toolRows = db.all<Record<string, unknown>>('SELECT * FROM tools ORDER BY name ASC');
  const modelRows = db.all<Record<string, unknown>>('SELECT * FROM models ORDER BY name ASC');
  const providerRows = db.all<Record<string, unknown>>('SELECT * FROM providers ORDER BY name ASC');
  const mcpRows = db.all<Record<string, unknown>>('SELECT * FROM mcp_servers ORDER BY name ASC');
  const sourceRows = db.all<Record<string, unknown>>('SELECT * FROM data_sources ORDER BY name ASC');
  const identityRows = db.all<Record<string, unknown>>('SELECT * FROM identities ORDER BY display_name ASC');
  const bindingRows = db.all<Record<string, unknown>>('SELECT * FROM role_bindings ORDER BY id ASC');
  const nodeRows = db.all<Record<string, unknown>>('SELECT * FROM gateway_nodes ORDER BY id ASC');
  const requests = db.all<RequestRow>('SELECT * FROM requests');
  const last24Requests = requests.filter((request) => request.timestamp >= since24h);
  const threatsByAgent = new Map<string, number>();
  for (const threat of threatRows) threatsByAgent.set(threat.agent_id, (threatsByAgent.get(threat.agent_id) ?? 0) + 1);

  const agents = agentRows.map((row) => {
    const agentRequests = last24Requests.filter((request) => request.agent_id === row.id);
    const latest = requests.filter((request) => request.agent_id === row.id).sort((a, b) => b.timestamp.localeCompare(a.timestamp))[0];
    return {
      id: row.id,
      name: row.name,
      description: row.description,
      owner: { name: row.owner_name, team: row.owner_team },
      framework: row.framework,
      runtime: row.runtime,
      version: row.version,
      modelProvider: row.model_provider,
      modelIds: JSON.parse(String(row.allowed_model_ids_json)),
      toolIds: JSON.parse(String(row.allowed_tool_ids_json)),
      mcpServerIds: JSON.parse(String(row.mcp_server_ids_json)),
      dataSourceIds: JSON.parse(String(row.data_source_ids_json)),
      identityId: row.identity_id,
      policyIds: enabledPolicyIds,
      riskLevel: row.risk_level,
      riskScore: row.risk_score,
      lastActivity: latest?.timestamp ?? String(row.updated_at),
      status: row.status === 'suspended' ? 'review' : row.status,
      environment: row.environment,
      deployment: row.deployment,
      tags: JSON.parse(String(row.tags_json)),
      requests24h: agentRequests.length,
      blocked24h: agentRequests.filter((request) => request.execution_status === 'blocked').length,
      findings: threatsByAgent.get(String(row.id)) ?? 0,
      isLiveTraffic: true,
    };
  });

  const models = modelRows.map((row) => {
    const modelRequests = last24Requests.filter((request) => request.model_id === row.id && request.latency_ms !== null);
    const latencies = modelRequests.map((request) => Number(request.latency_ms)).filter((value) => Number.isFinite(value));
    return {
      id: row.id,
      name: row.name,
      providerId: row.provider_id,
      provider: row.provider,
      family: row.family,
      modality: row.modality,
      contextWindow: row.context_window,
      riskLevel: row.risk_level,
      status: row.status,
      agentIds: agentRows.filter((agent) => (JSON.parse(String(agent.allowed_model_ids_json)) as string[]).includes(String(row.id))).map((agent) => agent.id),
      requests24h: modelRequests.length,
      avgLatencyMs: latencies.length ? Math.round(latencies.reduce((sum, value) => sum + value, 0) / latencies.length) : 0,
      costTier: row.cost_tier,
      region: row.region,
      updatedAt: row.updated_at,
    };
  });

  const providers = providerRows.map((row) => {
    const providerModelIds = modelRows.filter((model) => model.provider_id === row.id).map((model) => String(model.id));
    const providerRequests = last24Requests.filter((request) => request.model_id && providerModelIds.includes(request.model_id));
    const latencies = providerRequests.map((request) => Number(request.latency_ms)).filter((value) => Number.isFinite(value) && value > 0);
    return {
      id: row.id,
      name: row.name,
      shortName: row.short_name,
      status: row.status,
      dataProcessing: row.data_processing,
      region: row.region,
      riskLevel: row.risk_level,
      approved: Boolean(row.approved),
      requests24h: providerRequests.length,
      avgLatencyMs: latencies.length ? Math.round(latencies.reduce((sum, value) => sum + value, 0) / latencies.length) : 0,
      notes: row.notes,
    };
  });

  const tools = toolRows.map((row) => {
    const toolRequests = requests.filter((request) => request.tool_id === row.id);
    const latest = toolRequests.sort((a, b) => b.timestamp.localeCompare(a.timestamp))[0];
    return {
      id: row.id,
      name: row.name,
      mcpName: row.mcp_name,
      description: row.description,
      type: row.type,
      server: row.server,
      mcpServerId: row.mcp_server_id,
      riskLevel: row.risk_level,
      status: row.status,
      authMode: row.auth_mode,
      owner: row.owner,
      agentIds: agentRows.filter((agent) => (JSON.parse(String(agent.allowed_tool_ids_json)) as string[]).includes(String(row.id))).map((agent) => agent.id),
      calls24h: toolRequests.filter((request) => request.timestamp >= since24h).length,
      lastInvoked: latest?.timestamp ?? null,
      scope: row.scope,
      policyId: row.policy_id ?? '',
      requiresApproval: Boolean(row.requires_approval),
      inputSchema: parseJson(String(row.input_schema_json), {}),
      executable: true,
      runtimeSource: 'live-local-mcp-gateway',
    };
  });

  const mcpServers = mcpRows.map((row) => ({
    id: row.id,
    name: row.name,
    description: row.description,
    endpoint: row.endpoint,
    transport: row.transport,
    authMode: row.auth_mode,
    status: row.status,
    trust: row.trust,
    riskLevel: row.risk_level,
    toolIds: toolRows.filter((tool) => tool.mcp_server_id === row.id).map((tool) => tool.id),
    agentIds: agentRows.filter((agent) => (JSON.parse(String(agent.mcp_server_ids_json)) as string[]).includes(String(row.id))).map((agent) => agent.id),
    lastSeen: row.last_seen ?? now,
    version: row.version,
    // Legacy console (V1.0 ToolsMcp) expects a string[] of capabilities; V1.1 MCP discovery
    // stores the negotiated capability object on the same row. Normalize for backward compatibility.
    capabilities: (() => {
      try {
        const parsed = JSON.parse(String(row.capabilities_json));
        return Array.isArray(parsed) ? parsed : [];
      } catch {
        return [];
      }
    })(),
  }));

  const dataSources = sourceRows.map((row) => ({
    id: row.id,
    name: row.name,
    description: row.description,
    type: row.type,
    connector: row.connector,
    classification: row.classification,
    classificationLevel: row.classification_level,
    sensitivity: row.sensitivity,
    records: row.records,
    owner: row.owner,
    agentIds: agentRows.filter((agent) => (JSON.parse(String(agent.data_source_ids_json)) as string[]).includes(String(row.id))).map((agent) => agent.id),
    status: row.status,
    lastScan: row.last_scan ?? now,
    retentionDays: row.retention_days,
    policyIds: ['pol-data-01', 'pol-data-02'],
    region: row.region,
  }));

  const identities = identityRows.map((row) => ({
    id: row.id,
    displayName: row.display_name,
    principal: row.principal,
    type: row.type,
    agentId: row.agent_id ?? undefined,
    owner: row.owner,
    role: row.role,
    authMethod: row.auth_method,
    credentialHint: row.credential_hint,
    scopes: JSON.parse(String(row.scopes_json)),
    riskLevel: row.risk_level,
    lastAuthenticated: row.last_authenticated ?? '',
    status: row.status,
    attestation: row.attestation,
    policyIds: JSON.parse(String(row.policy_ids_json)),
    expiresAt: row.expires_at ?? undefined,
    mfa: Boolean(row.mfa),
  }));

  const roleBindings = bindingRows.map((row) => ({
    id: row.id,
    role: row.role,
    description: row.description,
    principal: row.principal,
    identityId: row.identity_id,
    scope: row.scope,
    grantedBy: row.granted_by,
    grantedAt: row.granted_at,
    expiresAt: row.expires_at,
    status: row.status,
    permissions: JSON.parse(String(row.permissions_json)),
  }));

  const routes = routeRows.map((row) => {
    const routeRequests = requests.filter((request) => request.route_id === row.id);
    const last24 = routeRequests.filter((request) => request.timestamp >= since24h);
    const latencies = last24.map((request) => Number(request.latency_ms ?? 0)).filter((value) => value > 0);
    const errors = last24.filter((request) => ['failed', 'timeout', 'rejected'].includes(request.execution_status)).length;
    return {
      id: row.id,
      name: row.name,
      path: row.path,
      method: row.method,
      upstream: row.upstream,
      providerId: row.provider_id,
      modelId: row.model_id,
      agentId: row.agent_id,
      policyIds: JSON.parse(String(row.policy_ids_json)),
      rateLimit: row.rate_limit,
      authMode: row.auth_mode,
      tls: row.tls,
      status: row.status,
      requests24h: last24.length,
      p95Ms: percentile(latencies, 95),
      errorRate: last24.length ? Number(((errors / last24.length) * 100).toFixed(2)) : 0,
      nodeId: row.node_id,
      lastUpdated: row.last_updated,
    };
  });

  const nodes = nodeRows.map((row) => {
    const nodeRequests = requests.filter((request) => request.route_id && routeRows.some((route) => route.id === request.route_id && route.node_id === row.id));
    const lastMinute = nodeRequests.filter((request) => Date.parse(request.timestamp) >= Date.now() - 60_000).length;
    const latencies = nodeRequests.filter((request) => request.latency_ms !== null).map((request) => Number(request.latency_ms));
    return {
      id: row.id,
      name: row.name,
      city: row.city,
      region: row.region,
      provider: row.provider,
      version: row.version,
      status: row.status,
      uptimePct: row.uptime_pct,
      cpuPct: row.cpu_pct,
      memoryPct: row.memory_pct,
      requestsPerMin: lastMinute,
      p95Ms: percentile(latencies, 95),
      lastHeartbeat: row.last_heartbeat,
      ip: row.ip,
      routeIds: routeRows.filter((route) => route.node_id === row.id).map((route) => route.id),
      tls: row.tls,
      zone: row.zone,
      healthNote: row.health_note ?? undefined,
    };
  });

  return {
    meta: {
    schemaVersion: 'v1.1.0',
      generatedAt: now,
      env: config.env,
      mode: 'live-local-rc',
      provenance: {
        registry: 'configured-demo-registry',
        runtime: 'live-local-gateway-records',
        registryNote: 'Agents, models, tools, data connectors and role bindings are synthetic configuration seeded for this RC. They drive real local policy enforcement.',
        runtimeNote: 'Requests, decisions, threats, incidents, audits, approvals, tool executions and API key metadata are generated by real gateway activity against this local backend.',
        mockUpstream: config.enableMockUpstream,
        externalAiServices: false,
        productionData: false,
      },
      runtime: {
        gatewayLive: true,
        singleNode: true,
        defaultDeny: true,
        failClosed: true,
        nodeId: 'node-local-01',
        upstreamMode: config.enableMockUpstream ? 'built-in-mock-upstream' : 'configured-openai-compatible-upstream',
        auditIntegrity: settings.auditIntegrityStatus,
        algorithm: 'SHA-256 hash chain + append-only triggers',
        dataPath: config.dbPath,
      },
      counts: {
        agents: agents.length,
        models: models.length,
        tools: tools.length,
        policies: policyViews.length,
        identities: identities.length,
        requests: requests.length,
        threats: threatViews.length,
        incidents: incidentViews.length,
        auditEvents: db.get<{ count: number }>('SELECT COUNT(*) AS count FROM audit_events')?.count ?? auditViews.length,
        approvals: approvalViews.length,
      },
      labels: {
        liveRuntime: 'LIVE LOCAL',
        registry: 'DEMO REGISTRY',
        runtimeSource: 'Real gateway activity · local SQLite',
        registrySource: 'Synthetic configured inventory',
      },
    },
    user,
    agents,
    models,
    providers,
    tools,
    mcpServers,
    dataSources,
    identities,
    roleBindings,
    policies: policyViews,
    approvals: approvalViews,
    threats: threatViews,
    incidents: incidentViews,
    auditLogs: auditViews,
    // Additive V1.1 alias: some consumers/tests refer to the audit collection as auditEvents.
    auditEvents: auditViews,
    traceTimelines,
    gatewayRoutes: routes,
    gatewayNodes: nodes,
    settings,
    apiKeys: deps.auth.listKeys(),
    dashboard: buildDashboard(db, '24h'),
    securityActivity: buildSecurityActivity(db),
    notifications: buildNotifications(db),
    dashboardRangeOrder: ['1h', '24h', '7d', '30d'],
  };
}
