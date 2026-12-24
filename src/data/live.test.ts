import { beforeEach, describe, expect, it } from 'vitest';
import * as live from './live';
import type { BootstrapData } from '../types';

function buildBootstrap(): BootstrapData {
  return {
    meta: {
      schemaVersion: 'v1.0.0-rc.1',
      generatedAt: '2026-12-24T10:00:00.000Z',
      env: 'local',
      mode: 'live-local-rc',
      provenance: {
        registry: 'configured-demo-registry',
        runtime: 'live-local-gateway-records',
        registryNote: 'synthetic config',
        runtimeNote: 'real gateway activity',
        mockUpstream: true,
        externalAiServices: false,
        productionData: false,
      },
      runtime: {
        gatewayLive: true,
        singleNode: true,
        defaultDeny: true,
        failClosed: true,
        nodeId: 'node-local-01',
        upstreamMode: 'built-in-mock-upstream',
        auditIntegrity: 'verified',
        algorithm: 'SHA-256',
      },
      counts: { agents: 1, threats: 1, incidents: 1 },
      labels: {
        liveRuntime: 'LIVE LOCAL',
        registry: 'DEMO REGISTRY',
        runtimeSource: 'Real gateway activity · local SQLite',
        registrySource: 'Synthetic configured inventory',
      },
    },
    user: {
      id: 'adm-1',
      username: 'admin',
      displayName: 'Avery Morgan',
      name: 'Avery Morgan',
      role: 'security_admin',
      identityId: 'idn-avery-morgan',
    },
    agents: [
      {
        id: 'agt-1',
        name: 'Atlas Research Copilot',
        description: '',
        owner: { name: 'Elena', team: 'Research' },
        framework: 'LangGraph',
        runtime: 'Python',
        version: 'v1',
        modelProvider: 'OpenAI',
        modelIds: ['mdl-1'],
        toolIds: ['tls-1'],
        mcpServerIds: [],
        dataSourceIds: [],
        identityId: 'idn-1',
        policyIds: ['pol-1'],
        riskLevel: 'high',
        riskScore: 86,
        lastActivity: '2026-12-24T09:59:00.000Z',
        status: 'active',
        environment: 'Production',
        deployment: 'local',
        tags: [],
        requests24h: 2,
        blocked24h: 1,
        findings: 1,
        isLiveTraffic: true,
      },
    ],
    models: [],
    providers: [],
    tools: [],
    mcpServers: [],
    dataSources: [],
    identities: [],
    roleBindings: [],
    policies: [],
    approvals: [],
    threats: [
      {
        id: 'thr-1',
        title: 'Prompt injection blocked',
        summary: 'Blocked',
        attackType: 'Prompt Injection',
        agentId: 'agt-1',
        identityId: 'idn-1',
        severity: 'high',
        confidence: 0.9,
        policyId: 'pol-1',
        detectionResult: 'detected',
        enforcementResult: 'blocked',
        evidenceRef: 'evd-1',
        timestamp: '2026-12-24T09:59:00.000Z',
        traceId: 'trc-1',
        requestId: 'req-1',
        decisionId: 'dec-1',
        incidentId: 'inc-1',
        evidence: [],
        detector: 'prompt-injection',
        route: '/v1/chat/completions',
      },
    ],
    incidents: [
      {
        id: 'inc-1',
        title: 'Prompt injection',
        summary: 'Blocked',
        severity: 'high',
        status: 'open',
        owner: 'Maya Chen',
        createdAt: '2026-12-24T09:59:00.000Z',
        updatedAt: '2026-12-24T09:59:00.000Z',
        agentId: 'agt-1',
        identityId: 'idn-1',
        threatIds: ['thr-1'],
        policyIds: ['pol-1'],
        requestIds: ['req-1'],
        traceIds: ['trc-1'],
        decisionIds: ['dec-1'],
        evidenceRefs: ['evd-1'],
        impact: '',
        affectedAssets: [],
        recommendedActions: [],
        timeline: [],
      },
    ],
    auditLogs: [
      {
        id: 'log-1',
        timestamp: '2026-12-24T09:59:00.000Z',
        eventType: 'gateway.request.received',
        action: 'Request received',
        summary: 'Request received',
        stage: 'request',
        actor: 'Gateway Runtime',
        agentId: 'agt-1',
        identityId: 'idn-1',
        traceId: 'trc-1',
        requestId: 'req-1',
        decisionId: '',
        outcome: 'success',
        latencyMs: 1,
        route: '/v1/chat/completions',
        sourceIp: '127.0.0.1',
        redaction: 'metadata_only',
      },
    ],
    traceTimelines: {
      'trc-1': [
        {
          step: 1,
          key: 'request',
          label: 'Agent request initiated',
          timestamp: '2026-12-24T09:59:00.000Z',
          status: 'completed',
          actor: 'Gateway Runtime',
          detail: 'Received',
          refLabel: 'Request ID',
          refId: 'req-1',
        },
      ],
    },
    gatewayRoutes: [],
    gatewayNodes: [],
    settings: {
      promptResponseLogging: 'metadata',
      credentialRedaction: true,
      piiDetection: true,
      sensitiveDataMasking: true,
      logRetentionDays: 30,
      auditAccessControl: 'least_privilege',
      auditIntegrityStatus: 'verified',
      auditLastVerifiedAt: '',
      auditSealedEvents: 1,
      auditChainHash: 'abc',
      defaultDeny: true,
    },
    apiKeys: [],
    dashboard: {
      id: '24h',
      label: 'Last 24 hours',
      descriptor: '24h',
      metrics: { inspected: 2, threats: 1, blocked: 1, sensitive: 0, unauthorized: 0 },
      deltas: { inspected: 'new', threats: 'new', blocked: 'new', sensitive: '—', unauthorized: '—' },
      posture: { score: 94, label: 'Controlled', trend: 0, subscores: [] },
      decisionMix: { allowed: 1, redacted: 0, approval: 0, blocked: 1 },
      policyHealth: 100,
      series: [],
      generatedAt: '2026-12-24T10:00:00.000Z',
      source: 'live-local-gateway-sqlite',
    },
    securityActivity: [],
    notifications: [],
    dashboardRangeOrder: ['1h', '24h', '7d', '30d'],
  };
}

describe('live bootstrap data bindings', () => {
  beforeEach(() => {
    live.applyBootstrap(null);
  });

  it('populates live collections, lookup maps and trace/incident correlations', () => {
    live.applyBootstrap(buildBootstrap());

    expect(live.agents).toHaveLength(1);
    expect(live.threats).toHaveLength(1);
    expect(live.agentById.get('agt-1')?.name).toBe('Atlas Research Copilot');
    expect(live.threatById.get('thr-1')?.traceId).toBe('trc-1');
    expect(live.incidentById.get('inc-1')?.status).toBe('open');
    expect(live.traceTimelines['trc-1']).toHaveLength(1);
    expect(live.traceIncidentMap['trc-1']).toBe('inc-1');
    expect(live.settings.defaultDeny).toBe(true);
    expect(live.meta?.labels.liveRuntime).toBe('LIVE LOCAL');
    expect(live.dashboardRanges['24h'].metrics.inspected).toBe(2);
    expect(live.dashboardRangeOrder).toEqual(['1h', '24h', '7d', '30d']);
  });

  it('clears every live binding and lookup when the session ends', () => {
    live.applyBootstrap(buildBootstrap());
    expect(live.agentById.size).toBe(1);

    live.applyBootstrap(null);

    expect(live.agents).toEqual([]);
    expect(live.threats).toEqual([]);
    expect(live.agentById.size).toBe(0);
    expect(live.threatById.size).toBe(0);
    expect(live.traceTimelines).toEqual({});
    expect(live.traceIncidentMap).toEqual({});
    expect(live.meta).toBeNull();
    expect(live.dashboardRanges['24h'].metrics.inspected).toBe(0);
  });

  it('updates a single dashboard range without discarding the others', () => {
    live.applyBootstrap(buildBootstrap());
    live.applyDashboard({ ...buildBootstrap().dashboard, id: '1h', label: 'Last 1 hour', metrics: { inspected: 9, threats: 0, blocked: 0, sensitive: 0, unauthorized: 0 } });

    expect(live.dashboardRanges['1h'].metrics.inspected).toBe(9);
    expect(live.dashboardRanges['24h'].metrics.inspected).toBe(2);
  });
});
