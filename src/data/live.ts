/* -------------------------------------------------------------------------- */
/*  Live data bindings fed by GET /api/bootstrap (via DataProvider).           */
/*                                                                             */
/*  These are ES module live bindings: pages import the arrays and lookups     */
/*  exactly as they did with the P0 seed data, but the values are replaced by  */
/*  real backend records. DataProvider re-renders consumers after each refresh.*/
/*                                                                             */
/*  Registry records (agents, models, tools, data sources, identities, role    */
/*  bindings, routes) are synthetic configured inventory from the backend      */
/*  (DEMO REGISTRY). Runtime records (threats, incidents, audit, approvals,    */
/*  policy hits, dashboard metrics) are real local gateway activity.           */
/* -------------------------------------------------------------------------- */

import type {
  ActivityItem,
  Agent,
  ApiKey,
  Approval,
  AuditLog,
  BootstrapData,
  ConsoleSettings,
  DashboardRange,
  DataSource,
  GatewayNode,
  GatewayRoute,
  Identity,
  Incident,
  McpServer,
  Model,
  NotificationItem,
  Policy,
  PolicyCategory,
  Provider,
  RoleBinding,
  ThreatEvent,
  TimelineStep,
  TimeRangeId,
  Tool,
} from '../types';

export const POLICY_CATEGORIES: PolicyCategory[] = [
  'Identity Policy',
  'Model Access Policy',
  'Tool Access Policy',
  'Data Protection Policy',
  'Prompt Security Policy',
  'Network Policy',
  'Content Safety Policy',
  'Execution Policy',
];

export const EMPTY_SETTINGS: ConsoleSettings = {
  promptResponseLogging: 'metadata',
  credentialRedaction: true,
  piiDetection: true,
  sensitiveDataMasking: true,
  logRetentionDays: 30,
  auditAccessControl: 'least_privilege',
  auditIntegrityStatus: 'verified',
  auditLastVerifiedAt: '',
  auditSealedEvents: 0,
  auditChainHash: '',
  defaultDeny: true,
};

export const EMPTY_DASHBOARD: DashboardRange = {
  id: '24h',
  label: 'Last 24 hours',
  descriptor: '24h · 2-hour buckets · live gateway records',
  metrics: { inspected: 0, threats: 0, blocked: 0, sensitive: 0, unauthorized: 0 },
  deltas: { inspected: '—', threats: '—', blocked: '—', sensitive: '—', unauthorized: '—' },
  posture: {
    score: 100,
    label: 'Ready — awaiting traffic',
    trend: 0,
    subscores: [
      { label: 'Policy coverage', value: 0, note: 'Loading policy coverage' },
      { label: 'Enforcement rate', value: 100, note: 'No threats recorded in this window' },
      { label: 'Audit integrity', value: 100, note: 'Loading audit integrity' },
      { label: 'Approval hygiene', value: 100, note: 'Loading approvals' },
    ],
  },
  decisionMix: { allowed: 0, redacted: 0, approval: 0, blocked: 0 },
  policyHealth: 0,
  series: [],
  source: 'live-local-gateway-sqlite',
};

export const RANGE_ORDER: TimeRangeId[] = ['1h', '24h', '7d', '30d'];

/* ----------------------------- live collections --------------------------- */
export let agents: Agent[] = [];
export let models: Model[] = [];
export let providers: Provider[] = [];
export let tools: Tool[] = [];
export let mcpServers: McpServer[] = [];
export let dataSources: DataSource[] = [];
export let identities: Identity[] = [];
export let roleBindings: RoleBinding[] = [];
export let policies: Policy[] = [];
export let approvals: Approval[] = [];
export let threats: ThreatEvent[] = [];
export let incidents: Incident[] = [];
export let auditLogs: AuditLog[] = [];
export let gatewayRoutes: GatewayRoute[] = [];
export let gatewayNodes: GatewayNode[] = [];
export let apiKeys: ApiKey[] = [];
export let securityActivity: ActivityItem[] = [];
export let notifications: NotificationItem[] = [];
export let traceTimelines: Record<string, TimelineStep[]> = {};
export let traceIncidentMap: Record<string, string> = {};
export let dashboardRanges: Record<TimeRangeId, DashboardRange> = {
  '1h': { ...EMPTY_DASHBOARD, id: '1h', label: 'Last 1 hour' },
  '24h': { ...EMPTY_DASHBOARD, id: '24h', label: 'Last 24 hours' },
  '7d': { ...EMPTY_DASHBOARD, id: '7d', label: 'Last 7 days' },
  '30d': { ...EMPTY_DASHBOARD, id: '30d', label: 'Last 30 days' },
};
export let dashboardRangeOrder: TimeRangeId[] = [...RANGE_ORDER];
export let policyCategories: PolicyCategory[] = [...POLICY_CATEGORIES];
export let settings: ConsoleSettings = { ...EMPTY_SETTINGS };
export let meta: BootstrapData['meta'] | null = null;

/* ------------------------------- live lookups ----------------------------- */
export const agentById = new Map<string, Agent>();
export const modelById = new Map<string, Model>();
export const providerById = new Map<string, Provider>();
export const toolById = new Map<string, Tool>();
export const policyById = new Map<string, Policy>();
export const identityById = new Map<string, Identity>();
export const threatById = new Map<string, ThreatEvent>();
export const incidentById = new Map<string, Incident>();
export const nodeById = new Map<string, GatewayNode>();
export const routeById = new Map<string, GatewayRoute>();
export const approvalById = new Map<string, Approval>();
export const mcpServerById = new Map<string, McpServer>();

function fill<K, V>(map: Map<K, V>, rows: Array<{ id: K } & V>): void {
  map.clear();
  for (const row of rows) map.set(row.id, row);
}

function cloneDashboard(range: DashboardRange): DashboardRange {
  return {
    ...range,
    metrics: { ...range.metrics },
    deltas: { ...range.deltas },
    posture: { ...range.posture, subscores: range.posture.subscores.map((item) => ({ ...item })) },
    decisionMix: { ...range.decisionMix },
    series: range.series.map((point) => ({ ...point })),
  };
}

/**
 * Replace every live binding with a fresh bootstrap snapshot.
 * Passing null clears the store (logout / session expired).
 */
export function applyBootstrap(data: BootstrapData | null): void {
  if (!data) {
    agents = [];
    models = [];
    providers = [];
    tools = [];
    mcpServers = [];
    dataSources = [];
    identities = [];
    roleBindings = [];
    policies = [];
    approvals = [];
    threats = [];
    incidents = [];
    auditLogs = [];
    gatewayRoutes = [];
    gatewayNodes = [];
    apiKeys = [];
    securityActivity = [];
    notifications = [];
    traceTimelines = {};
    traceIncidentMap = {};
    dashboardRanges = {
      '1h': { ...EMPTY_DASHBOARD, id: '1h', label: 'Last 1 hour' },
      '24h': { ...EMPTY_DASHBOARD, id: '24h', label: 'Last 24 hours' },
      '7d': { ...EMPTY_DASHBOARD, id: '7d', label: 'Last 7 days' },
      '30d': { ...EMPTY_DASHBOARD, id: '30d', label: 'Last 30 days' },
    };
    dashboardRangeOrder = [...RANGE_ORDER];
    policyCategories = [...POLICY_CATEGORIES];
    settings = { ...EMPTY_SETTINGS };
    meta = null;
    for (const map of [
      agentById,
      modelById,
      providerById,
      toolById,
      policyById,
      identityById,
      threatById,
      incidentById,
      nodeById,
      routeById,
      approvalById,
      mcpServerById,
    ] as Array<Map<string, unknown>>) {
      map.clear();
    }
    return;
  }

  agents = data.agents;
  models = data.models;
  providers = data.providers;
  tools = data.tools;
  mcpServers = data.mcpServers;
  dataSources = data.dataSources;
  identities = data.identities;
  roleBindings = data.roleBindings;
  policies = data.policies;
  approvals = data.approvals;
  threats = data.threats;
  incidents = data.incidents;
  auditLogs = data.auditLogs;
  gatewayRoutes = data.gatewayRoutes;
  gatewayNodes = data.gatewayNodes;
  apiKeys = data.apiKeys ?? [];
  securityActivity = data.securityActivity ?? [];
  notifications = data.notifications ?? [];
  traceTimelines = data.traceTimelines ?? {};
  dashboardRangeOrder = data.dashboardRangeOrder?.length ? data.dashboardRangeOrder : [...RANGE_ORDER];
  policyCategories = [...new Set([...POLICY_CATEGORIES, ...data.policies.map((policy) => policy.category)])];
  settings = { ...EMPTY_SETTINGS, ...data.settings };
  meta = data.meta;

  const incidentByTrace: Record<string, string> = {};
  for (const threat of data.threats) {
    if (threat.traceId && threat.incidentId) incidentByTrace[threat.traceId] = threat.incidentId;
  }
  for (const log of data.auditLogs) {
    if (log.traceId && log.incidentId) incidentByTrace[log.traceId] = log.incidentId;
  }
  for (const incident of data.incidents) {
    for (const traceId of incident.traceIds) {
      if (traceId && !incidentByTrace[traceId]) incidentByTrace[traceId] = incident.id;
    }
  }
  traceIncidentMap = incidentByTrace;

  dashboardRanges = {
    '1h': cloneDashboard({ ...data.dashboard, id: '1h', label: 'Last 1 hour' }),
    '24h': cloneDashboard(data.dashboard),
    '7d': cloneDashboard({ ...data.dashboard, id: '7d', label: 'Last 7 days' }),
    '30d': cloneDashboard({ ...data.dashboard, id: '30d', label: 'Last 30 days' }),
  };

  fill(agentById, data.agents);
  fill(modelById, data.models);
  fill(providerById, data.providers);
  fill(toolById, data.tools);
  fill(policyById, data.policies);
  fill(identityById, data.identities);
  fill(threatById, data.threats);
  fill(incidentById, data.incidents);
  fill(nodeById, data.gatewayNodes);
  fill(routeById, data.gatewayRoutes);
  fill(approvalById, data.approvals);
  fill(mcpServerById, data.mcpServers);
}

export function applyDashboard(range: DashboardRange): void {
  dashboardRanges = { ...dashboardRanges, [range.id]: cloneDashboard(range) };
}

export function setLiveApproval(approval: Approval): void {
  approvals = approvals.map((item) => (item.id === approval.id ? approval : item));
  approvalById.set(approval.id, approval);
}

export function setLivePolicies(next: Policy[]): void {
  policies = next;
  fill(policyById, next);
}

export function setLiveSettings(next: ConsoleSettings): void {
  settings = { ...EMPTY_SETTINGS, ...next };
}

export function setLiveIncident(incident: Incident): void {
  incidents = incidents.map((item) => (item.id === incident.id ? incident : item));
  incidentById.set(incident.id, incident);
}

export function setLiveApiKeys(next: ApiKey[]): void {
  apiKeys = next;
}

export function setLiveAuditLogs(next: AuditLog[]): void {
  auditLogs = next;
  const incidentByTrace: Record<string, string> = { ...traceIncidentMap };
  for (const log of next) {
    if (log.traceId && log.incidentId) incidentByTrace[log.traceId] = log.incidentId;
  }
  traceIncidentMap = incidentByTrace;
}

export function setLiveMeta(next: BootstrapData['meta']): void {
  meta = next;
}
