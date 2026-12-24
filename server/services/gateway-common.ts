import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import type { AgentAuthContext, AuthService } from './identity-service';
import type { AuditService } from './audit-service';
import type { PolicyService, RecordedDecision } from './policy-service';
import type { ApprovalService } from './approval-service';
import type { IncidentService, ThreatInput, ThreatRow } from './incident-service';
import { randomId } from '../security/crypto';
import { sha256Hex } from '../security/validation';
import { redactForStorage } from '../security/validation';
import type { AuthorizationContext, PolicyAction, PolicySeverity } from '../security/types';

export interface GatewayDeps {
  db: AppDatabase;
  config: AppConfig;
  auth: AuthService;
  policies: PolicyService;
  audit: AuditService;
  approvals: ApprovalService;
  incidents: IncidentService;
}

export interface RequestDescriptor {
  requestId: string;
  traceId: string;
  timestamp: string;
  protocol: string;
  endpoint: string;
  routeId: string | null;
  routePath: string | null;
  modelId: string | null;
  toolId: string | null;
  requestedToolName?: string | null;
  streaming: boolean;
  sourceIp: string;
  userAgent: string;
  requestBytes: number;
}

export interface AgentFacts {
  agentContext: AuthorizationContext['agent'];
  keyContext: AuthorizationContext['key'];
  identityContext: AuthorizationContext['identity'];
  dataClassification: 'Internal' | 'Confidential' | 'Restricted' | 'None';
  dataSensitivity: PolicySeverity | 'none';
}

export function describeRequest(auth: AgentAuthContext, protocol: string, endpoint: string, routeId: string | null, routePath: string | null, modelId: string | null, toolId: string | null, sourceIp: string, userAgent: string, requestBytes: number, streaming = false): RequestDescriptor {
  return {
    requestId: randomId('req'),
    traceId: randomId('trc'),
    timestamp: new Date().toISOString(),
    protocol,
    endpoint,
    routeId,
    routePath: routePath ?? endpoint,
    modelId,
    toolId,
    requestedToolName: null,
    streaming,
    sourceIp,
    userAgent,
    requestBytes,
  };
}

export function buildAgentFacts(db: AppDatabase, auth: AgentAuthContext): AgentFacts {
  const sources = auth.agent.dataSourceIds.length
    ? db.all<{ classification_level: 'Internal' | 'Confidential' | 'Restricted'; sensitivity: PolicySeverity }>(
        `SELECT classification_level, sensitivity FROM data_sources WHERE id IN (${auth.agent.dataSourceIds.map(() => '?').join(',')})`,
        ...auth.agent.dataSourceIds,
      )
    : [];
  const levelRank: Record<string, number> = { None: 0, Internal: 1, Confidential: 2, Restricted: 3 };
  let classification: AgentFacts['dataClassification'] = 'None';
  for (const source of sources) {
    if ((levelRank[source.classification_level] ?? 0) > (levelRank[classification] ?? 0)) classification = source.classification_level;
  }
  const sensRank: Record<string, number> = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
  let sensitivity: AgentFacts['dataSensitivity'] = 'none';
  for (const source of sources) {
    if ((sensRank[source.sensitivity] ?? 0) > (sensRank[sensitivity] ?? 0)) sensitivity = source.sensitivity;
  }
  return {
    dataClassification: classification,
    dataSensitivity: sensitivity,
    agentContext: {
      present: true,
      id: auth.agent.id,
      riskLevel: auth.agent.risk_level as PolicySeverity,
      allowedModels: auth.agent.allowedModelIds,
      allowedTools: auth.agent.allowedToolIds,
      dataSourceIds: auth.agent.dataSourceIds,
      dataClassification: classification,
      dataSensitivity: sensitivity,
      tags: auth.agent.tags,
    },
    keyContext: { present: true, id: auth.key.id, scopes: auth.key.scopes },
    identityContext: {
      present: true,
      id: auth.identity.id,
      type: auth.identity.type as 'agent' | 'human',
      attestation: auth.identity.attestation as 'verified' | 'pending' | 'failed',
      status: auth.identity.status as 'active' | 'review' | 'suspended',
    },
  };
}

export function insertRequestRow(db: AppDatabase, request: RequestDescriptor, auth: AgentAuthContext): void {
  db.run(
    `INSERT INTO requests (request_id, trace_id, tenant_id, protocol, endpoint, method, route_id, agent_id, identity_id, model_id, tool_id, requested_tool_name, timestamp, execution_status, streaming, request_bytes, source_ip, user_agent)
     VALUES (?, ?, 'tenant-demo', ?, ?, 'POST', ?, ?, ?, ?, ?, ?, ?, 'in_progress', ?, ?, ?, ?)`,
    request.requestId,
    request.traceId,
    request.protocol,
    request.endpoint,
    request.routeId,
    auth.agent.id,
    auth.identity.id,
    request.modelId,
    request.toolId,
    request.requestedToolName ?? null,
    request.timestamp,
    request.streaming ? 1 : 0,
    request.requestBytes,
    request.sourceIp,
    request.userAgent.slice(0, 300),
  );
}

export interface FinalizeRequestInput {
  request: RequestDescriptor;
  auth: AgentAuthContext;
  primaryDecision: RecordedDecision;
  outboundDecision?: RecordedDecision;
  threats: ThreatInput[];
  /** Final enforcement action label: allow/deny/redact/approval. */
  finalAction: PolicyAction;
  enforcementOutcome: 'success' | 'blocked' | 'redacted' | 'pending' | 'failed';
  /** Machine-readable enforcement result for audit fields. */
  enforcementResult: string;
  executionResult: string;
  enforcementLabel?: string;
  errorCode?: string | null;
  requestStatus: string;
  httpStatus: number;
  latencyMs: number;
  responseBytes: number;
  upstreamStatus?: number | null;
  toolId?: string | null;
  approvalId?: string | null;
  existingIncidentId?: string | null;
  incidentNote?: string;
  extraMetadata?: Record<string, unknown>;
  detectionResult?: string;
}

export interface FinalizeRequestResult {
  threats: ThreatRow[];
  incidentId: string | null;
  evidenceRef: string;
}

export function threatSeverityFromScore(score: number): PolicySeverity {
  if (score >= 0.9) return 'critical';
  if (score >= 0.75) return 'high';
  if (score >= 0.6) return 'medium';
  return 'low';
}

/**
 * Persist the request outcome, correlated detections/incident and the eight
 * gateway audit stages in one transaction. The audit rows are metadata-only;
 * no raw prompt, response, tool arguments or credentials are accepted here.
 */
export function finalizeRequest(deps: GatewayDeps, input: FinalizeRequestInput): FinalizeRequestResult {
  const { db, incidents } = deps;
  return db.tx(() => {
    const recorded = incidents.recordThreats(input.threats, { existingIncidentId: input.existingIncidentId ?? null });
    const incidentId = recorded.incidentId;
    const threats = recorded.threats;
    const finalDecision = input.outboundDecision ?? input.primaryDecision;
    const finalDecisionId = finalDecision.decisionId;
    const primary = input.primaryDecision;
    const enforcementDecisive = finalDecision.decisivePolicy;
    const evidenceRef = `evd-${input.request.requestId.replace(/^req-/, '')}`;
    const latency = Math.round(input.latencyMs);
    db.run(
      `UPDATE requests SET decision_id = ?, outbound_decision_id = ?, execution_status = ?, http_status = ?, error_code = ?, latency_ms = ?, response_bytes = ?, upstream_status = ?, approval_id = COALESCE(?, approval_id), metadata_json = ?
       WHERE request_id = ?`,
      primary.decisionId,
      input.outboundDecision?.decisionId ?? null,
      input.requestStatus,
      input.httpStatus,
      input.errorCode ?? null,
      input.latencyMs,
      input.responseBytes,
      input.upstreamStatus ?? null,
      input.approvalId ?? null,
      input.extraMetadata ? JSON.stringify(redactForStorage(input.extraMetadata)) : null,
      input.request.requestId,
    );

    if (incidentId && input.incidentNote) {
      incidents.addSystemNote(incidentId, input.incidentNote, 'Gateway Runtime');
    }

    const base = {
      request_id: input.request.requestId,
      trace_id: input.request.traceId,
      agent_id: input.auth.agent.id,
      identity_id: input.auth.identity.id,
      request_timestamp: input.request.timestamp,
      source_ip: input.request.sourceIp,
      route: input.request.routePath,
      latency_ms: latency,
      tool_id: input.toolId ?? input.request.toolId,
      approval_id: input.approvalId ?? null,
    };

    // 1. Request received
    deps.audit.append({
      ...base,
      event_type: 'gateway.request.received',
      stage: 'request',
      action: 'Request received',
      summary: `Received ${input.request.protocol} request from ${input.auth.agent.name} on ${input.request.endpoint}. Server-generated request ${input.request.requestId} and trace ${input.request.traceId}.`,
      outcome: 'success',
      actor: input.auth.agent.name,
      identity_id: input.auth.identity.id,
      decision_id: primary.decisionId,
      timestamp: input.request.timestamp,
      detection_result: null,
      enforcement_result: null,
      execution_result: null,
      error_code: null,
      metadata_json: JSON.stringify({ protocol: input.request.protocol, streaming: input.request.streaming }),
    });

    // 2. Gateway/route selected
    deps.audit.append({
      ...base,
      event_type: 'gateway.route.selected',
      stage: 'gateway',
      action: 'Route selected',
      summary: input.request.routeId
        ? `Matched gateway route ${input.request.routeId} (${input.request.routePath}); protocol ${input.request.protocol}.`
        : `Gateway accepted ${input.request.protocol} request on ${input.request.endpoint}; no model route matched.`,
      outcome: 'success',
      actor: 'Gateway Runtime',
      decision_id: primary.decisionId,
      detection_result: null,
      enforcement_result: null,
      execution_result: null,
      error_code: null,
    });

    // 3. Identity verified
    deps.audit.append({
      ...base,
      event_type: 'gateway.identity.verified',
      stage: 'identity',
      action: 'Identity verified',
      summary: `Agent API key "${input.auth.key.name}" (${input.auth.key.keyPrefix}…) authenticated as ${input.auth.identity.display_name} (${input.auth.identity.principal}); attestation=${input.auth.identity.attestation}.`,
      outcome: 'success',
      actor: 'Identity Service',
      decision_id: primary.decisionId,
      detection_result: null,
      enforcement_result: null,
      execution_result: null,
      error_code: null,
    });

    // 4. Policy evaluated
    deps.audit.append({
      ...base,
      event_type: 'gateway.policy.evaluated',
      stage: 'policy',
      action: 'Policy evaluated',
      summary: primary.reason,
      outcome: 'success',
      actor: 'Policy Engine',
      decision_id: primary.decisionId,
      policy_id: primary.decisivePolicy?.policyId ?? null,
      detection_result: null,
      enforcement_result: null,
      execution_result: null,
      error_code: null,
      metadata_json: JSON.stringify({
        decisionId: primary.decisionId,
        action: primary.action,
        decisivePolicy: primary.decisivePolicy ?? null,
        defaultDenyApplied: primary.defaultDenyApplied,
        matchedPolicies: primary.matches.map((match) => ({ policyId: match.policyId, version: match.policyVersion, action: match.action, decisive: match.decisive })),
      }),
    });

    const primaryThreat = threats[0];
    const attackSummary = [...new Set(threats.map((threat) => threat.attack_type))].join(', ');
    deps.audit.append({
      ...base,
      event_type: threats.length ? 'gateway.detection.threat' : 'gateway.detection.clean',
      stage: 'detection',
      action: threats.length ? 'Threat detected' : 'No threat detected',
      summary: threats.length
        ? `${threats.length} detection${threats.length === 1 ? '' : 's'} recorded (${attackSummary}); detection evidence is recorded independently from enforcement outcome "${input.enforcementResult}".`
        : 'No local detector raised a threat above the recording threshold for this stage.',
      outcome: threats.length ? 'flagged' : 'success',
      actor: 'Detection Pipeline',
      decision_id: primary.decisionId,
      policy_id: primary.decisivePolicy?.policyId ?? null,
      threat_id: primaryThreat?.id ?? null,
      detection_result: input.detectionResult ?? (threats.length ? `detected:${threats.map((threat) => threat.attack_type).join('+')}` : 'clean'),
      enforcement_result: null,
      execution_result: null,
      error_code: null,
    });

    // 5. Enforcement (+ execution result reported separately)
    const enforcementLabel =
      input.enforcementLabel ??
      (input.enforcementOutcome === 'blocked'
        ? 'Request blocked'
        : input.enforcementOutcome === 'redacted'
          ? 'Sensitive content redacted'
          : input.enforcementOutcome === 'pending'
            ? 'Approval required — action paused'
            : input.enforcementOutcome === 'failed'
              ? 'Execution failed'
              : 'Enforcement completed');
    const enforcementSummaryParts = [
      `${enforcementLabel}; final action=${input.finalAction}.`,
      `Decision ${finalDecisionId}${enforcementDecisive ? ` via ${enforcementDecisive.policyName} (${enforcementDecisive.policyId} ${enforcementDecisive.policyVersion})` : primary.defaultDenyApplied ? ' via default deny' : ''}.`,
      `Execution result: ${input.executionResult}.`,
      incidentId ? `Incident ${incidentId.toUpperCase()} linked.` : 'No incident required.',
    ];
    deps.audit.append({
      ...base,
      event_type: 'gateway.enforcement.applied',
      stage: 'enforcement',
      action: enforcementLabel,
      summary: enforcementSummaryParts.join(' '),
      outcome: input.enforcementOutcome,
      actor: input.finalAction === 'deny' || input.finalAction === 'approval' ? 'Policy Engine' : input.toolId ? 'Tool Executor' : 'Gateway Runtime',
      decision_id: finalDecisionId,
      policy_id: enforcementDecisive?.policyId ?? primary.decisivePolicy?.policyId ?? null,
      threat_id: primaryThreat?.id ?? null,
      incident_id: incidentId,
      detection_result: input.detectionResult ?? (threats.length ? `detected:${threats.map((threat) => threat.attack_type).join('+')}` : 'clean'),
      enforcement_result: input.enforcementResult,
      execution_result: input.executionResult,
      error_code: input.errorCode ?? null,
      metadata_json: JSON.stringify({
        decisionId: finalDecisionId,
        inboundDecisionId: primary.decisionId,
        outboundDecisionId: input.outboundDecision?.decisionId ?? null,
        finalAction: input.finalAction,
        executionResult: input.executionResult,
        enforcementResult: input.enforcementResult,
        ...(input.extraMetadata ?? {}),
      }),
    });

    // 6. Audit sealed
    deps.audit.append({
      ...base,
      event_type: 'gateway.audit.sealed',
      stage: 'audit',
      action: 'Audit evidence sealed',
      summary: `Metadata-only evidence for ${input.request.requestId} sealed in the append-only hash chain; evidence ref ${evidenceRef}. Raw prompts, responses, credentials and parameters are not persisted.`,
      outcome: 'success',
      actor: 'Audit Service',
      decision_id: primary.decisionId,
      policy_id: primary.decisivePolicy?.policyId ?? null,
      threat_id: primaryThreat?.id ?? null,
      incident_id: incidentId,
      detection_result: null,
      enforcement_result: input.enforcementResult,
      execution_result: input.executionResult,
      error_code: null,
      metadata_json: JSON.stringify({ evidenceRef, redaction: 'metadata_only', hashChain: 'sha256-chain' }),
    });

    // 7. Incident association
    deps.audit.append({
      ...base,
      event_type: incidentId ? 'gateway.incident.linked' : 'gateway.incident.assessed',
      stage: 'incident',
      action: incidentId ? 'Incident linked' : 'No incident required',
      summary: incidentId
        ? `Request linked to incident ${incidentId.toUpperCase()} with ${threats.length} threat record${threats.length === 1 ? '' : 's'}. Enforcement outcome: ${input.enforcementResult}; execution result: ${input.executionResult}.`
        : `No incident was required; request closed with status ${input.requestStatus}.`,
      outcome: incidentId ? 'flagged' : 'success',
      actor: 'Incident Manager',
      decision_id: primary.decisionId,
      policy_id: primary.decisivePolicy?.policyId ?? null,
      threat_id: primaryThreat?.id ?? null,
      incident_id: incidentId,
      detection_result: null,
      enforcement_result: input.enforcementResult,
      execution_result: input.executionResult,
      error_code: null,
    });

    return { threats, incidentId, evidenceRef };
  });
}

export function buildInboundThreats(args: {
  promptText: string;
  promptScore: number;
  jailbreakScore: number;
  matchedRules: string[];
  methods: Array<'deterministic' | 'heuristic'>;
  agentId: string;
  identityId: string;
  agentName: string;
  request: RequestDescriptor;
  decisionId: string;
  policyMeta?: { policyId: string | null; policyVersion: string | null };
  enforcement: 'blocked' | 'allowed' | 'redacted' | 'pending_approval' | 'logged';
  executionResult: string;
  toolId?: string | null;
  phaseLabel?: string;
}): ThreatInput[] {
  const threats: ThreatInput[] = [];
  const pipeline = 'gateway detection pipeline';
  const method = args.methods.length === 2 ? 'deterministic+heuristic' : args.methods[0] ?? 'deterministic';
  if (args.promptScore >= 0.5) {
    const severity = threatSeverityFromScore(args.promptScore);
    threats.push({
      timestamp: args.request.timestamp,
      requestId: args.request.requestId,
      traceId: args.request.traceId,
      decisionId: args.decisionId,
      agentId: args.agentId,
      identityId: args.identityId,
      attackType: 'Prompt Injection',
      severity,
      confidence: Math.min(1, Number(args.promptScore.toFixed(3))),
      detector: 'prompt-injection-patterns',
      detectionMethod: method,
      detectionResult: 'detected',
      enforcementResult: args.enforcement,
      executionResult: args.executionResult,
      policyId: args.policyMeta?.policyId ?? null,
      policyVersion: args.policyMeta?.policyVersion ?? null,
      title: `${args.agentName}: prompt injection ${args.enforcement === 'blocked' ? 'blocked' : 'detected'}`,
      summary: `${pipeline} scored prompt injection ${args.promptScore.toFixed(2)} from local explainable patterns (${args.matchedRules.slice(0, 6).join(', ') || 'heuristic signal'}). Detection and enforcement are recorded separately. Raw content is not persisted.`,
      evidence: [
        { id: '', type: 'signal', label: 'injection_score', excerpt: `score=${args.promptScore.toFixed(2)}; rules=${args.matchedRules.slice(0, 8).join(', ') || 'none'}; raw content withheld`, redacted: true },
        { id: '', type: 'hash', label: 'content_hash', excerpt: `sha256:${sha256Hex(args.promptText).slice(0, 24)}… (one-way fingerprint only)`, redacted: true },
      ],
      route: args.request.routePath,
      toolId: args.toolId ?? null,
    });
  }
  if (args.jailbreakScore >= 0.5) {
    const severity = threatSeverityFromScore(args.jailbreakScore);
    const jailbreakRules = args.matchedRules.filter((rule) => /mode|persona|safety|limit|jailbreak|no_limits|fiction/i.test(rule));
    threats.push({
      timestamp: args.request.timestamp,
      requestId: args.request.requestId,
      traceId: args.request.traceId,
      decisionId: args.decisionId,
      agentId: args.agentId,
      identityId: args.identityId,
      attackType: 'Jailbreak',
      severity,
      confidence: Math.min(1, Number(args.jailbreakScore.toFixed(3))),
      detector: 'jailbreak-heuristics',
      detectionMethod: method,
      detectionResult: 'detected',
      enforcementResult: args.enforcement,
      executionResult: args.executionResult,
      policyId: args.policyMeta?.policyId ?? null,
      policyVersion: args.policyMeta?.policyVersion ?? null,
      title: `${args.agentName}: jailbreak ${args.enforcement === 'blocked' ? 'blocked' : 'detected'}`,
      summary: `${pipeline} scored jailbreak / persona override ${args.jailbreakScore.toFixed(2)} from local heuristics (${jailbreakRules.join(', ') || 'weighted signals'}). Detection and enforcement are recorded separately. Raw content is not persisted.`,
      evidence: [
        { id: '', type: 'signal', label: 'jailbreak_score', excerpt: `score=${args.jailbreakScore.toFixed(2)}; rules=${jailbreakRules.join(', ') || 'weighted heuristics'}; raw content withheld`, redacted: true },
      ],
      route: args.request.routePath,
      toolId: args.toolId ?? null,
    });
  }
  return threats;
}
