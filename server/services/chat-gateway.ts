import type { AgentAuthContext } from './identity-service';
import type { GatewayDeps, RequestDescriptor } from './gateway-common';
import {
  buildAgentFacts,
  buildInboundThreats,
  describeRequest,
  finalizeRequest,
  insertRequestRow,
} from './gateway-common';
import type { RecordedDecision } from './policy-service';
import type { ThreatInput } from './incident-service';
import { detectPrompt } from '../security/detectors';
import { getDetectionService, modelAssistGate } from './detection-service';
import { inspectContent, redactContent } from '../security/content-inspection';
import { buildInspectionContext } from './tool-executor';
import { randomId } from '../security/crypto';
import type { AuthorizationContext } from '../security/types';
import { ProviderService } from './provider-service';
import {
  OpenAICompatibleProvider,
  ProviderRequestError,
  buildSseResponse,
  type ProviderCompletion,
} from '../adapters/openai-provider';

export interface ChatHttpResult {
  status: number;
  headers?: Record<string, string>;
  body?: unknown;
  sse?: string;
  cancelled?: boolean;
}

interface RouteRow {
  id: string;
  path: string;
  agent_id: string;
  provider_id: string;
  model_id: string;
  status: string;
  name: string;
}

interface ModelRow {
  id: string;
  name: string;
  provider_id: string;
  status: 'approved' | 'restricted' | 'review';
  upstream_model: string;
  risk_level: 'critical' | 'high' | 'medium' | 'low';
}

export interface ChatGatewayInput {
  auth: AgentAuthContext;
  body: unknown;
  rawBytes: number;
  endpoint: string;
  routeId?: string | null;
  sourceIp: string;
  userAgent: string;
  externalSignal?: AbortSignal;
}

function openAiError(status: number, code: string, message: string, details: Record<string, unknown> = {}): ChatHttpResult {
  return {
    status,
    body: {
      error: {
        message,
        type: 'gateway_error',
        code,
        ...details,
      },
    },
  };
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

/** Detailed error code for the provider call log (the gateway error code stays V1.0-compatible). */
function upstreamCallErrorCode(error: ProviderRequestError, wasTimeout: boolean): string {
  if (wasTimeout || error.kind === 'timeout') return 'UPSTREAM_TIMEOUT';
  if (error.kind === 'aborted') return 'CLIENT_CANCELLED';
  if (error.kind === 'http') {
    if (error.status === 401 || error.status === 403) return 'UPSTREAM_AUTH_FAILED';
    if (error.status === 429) return 'UPSTREAM_RATE_LIMITED';
    if (error.status === 404) return 'UPSTREAM_NOT_FOUND';
    if (error.status !== null && error.status >= 500) return 'UPSTREAM_SERVER_ERROR';
    return 'UPSTREAM_HTTP_ERROR';
  }
  if (error.kind === 'redirect') return 'UPSTREAM_REDIRECT_BLOCKED';
  if (error.kind === 'too_large') return 'UPSTREAM_RESPONSE_TOO_LARGE';
  if (error.kind === 'invalid_response') return 'UPSTREAM_INVALID_RESPONSE';
  return 'UPSTREAM_UNREACHABLE';
}

/** Client-facing 502 message, differentiated by upstream status without leaking upstream bodies. */
function upstreamFailureMessage(upstreamStatus: number | null): string {
  if (upstreamStatus === 401 || upstreamStatus === 403) return 'Upstream model provider rejected the configured credential. No retry was attempted.';
  if (upstreamStatus === 429) return 'Upstream model provider rate limited the request. No retry was attempted.';
  if (upstreamStatus !== null && upstreamStatus >= 500) return 'Upstream model provider is unavailable. No retry was attempted.';
  if (upstreamStatus !== null) return 'Upstream model provider rejected the request. No retry was attempted.';
  return 'Upstream model provider is unavailable. No retry was attempted.';
}

export class ChatGateway {
  private readonly providers: ProviderService;

  constructor(private readonly deps: GatewayDeps, providers?: ProviderService) {
    this.providers = providers ?? new ProviderService(deps.db, deps.config, deps.audit);
  }

  private getRoute(auth: AgentAuthContext, routeId?: string | null): RouteRow | undefined {
    if (routeId) return this.deps.db.get<RouteRow>('SELECT * FROM gateway_routes WHERE id = ?', routeId);
    return this.deps.db.get<RouteRow>('SELECT * FROM gateway_routes WHERE agent_id = ? AND status = ? ORDER BY id ASC LIMIT 1', auth.agent.id, 'active');
  }

  private rejectPrePolicy(auth: AgentAuthContext, request: RequestDescriptor, status: number, code: string, message: string): ChatHttpResult {
    const now = new Date().toISOString();
    try {
      this.deps.db.tx(() => {
        insertRequestRow(this.deps.db, request, auth);
        this.deps.db.run(
          "UPDATE requests SET execution_status = 'rejected', http_status = ?, error_code = ?, latency_ms = 0 WHERE request_id = ?",
          status,
          code,
          request.requestId,
        );
        this.deps.audit.append({
          event_type: 'gateway.request_rejected',
          stage: 'system',
          action: 'Request rejected',
          summary: `Request rejected before policy evaluation (${code}): ${message}`,
          outcome: 'blocked',
          actor: 'Gateway Runtime',
          agent_id: auth.agent.id,
          identity_id: auth.identity.id,
          request_id: request.requestId,
          trace_id: request.traceId,
          request_timestamp: request.timestamp,
          source_ip: request.sourceIp,
          route: request.routePath,
          error_code: code,
          execution_result: 'not_executed',
          metadata_json: JSON.stringify({ code, endpoint: request.endpoint }),
        });
      });
    } catch {
      return openAiError(503, 'AUDIT_UNAVAILABLE', 'Gateway could not persist the request audit record; failing closed.');
    }
    return openAiError(status, code, message, { requestId: request.requestId, traceId: request.traceId, timestamp: now });
  }

  private failPolicyUnavailable(request: RequestDescriptor, auth: AgentAuthContext, error: unknown): ChatHttpResult {
    const message = error instanceof Error ? error.message : 'Unknown policy error';
    try {
      this.deps.db.tx(() => {
        this.deps.db.run("UPDATE requests SET execution_status = 'failed', http_status = 503, error_code = 'POLICY_UNAVAILABLE', latency_ms = ? WHERE request_id = ?", Date.now() - Date.parse(request.timestamp), request.requestId);
        this.deps.audit.append({
          event_type: 'gateway.policy_unavailable',
          stage: 'system',
          action: 'Policy service unavailable — fail closed',
          summary: `Policy evaluation failed for request ${request.requestId}; no upstream call or tool execution was permitted. Error class: ${error instanceof Error ? error.name : 'unknown'}.`,
          outcome: 'failed',
          actor: 'Policy Engine',
          agent_id: auth.agent.id,
          identity_id: auth.identity.id,
          request_id: request.requestId,
          trace_id: request.traceId,
          request_timestamp: request.timestamp,
          source_ip: request.sourceIp,
          route: request.routePath,
          error_code: 'POLICY_UNAVAILABLE',
          execution_result: 'not_executed',
        });
      });
    } catch {
      // If even the failure audit cannot be written, return 503 without claiming success.
    }
    return openAiError(503, 'POLICY_UNAVAILABLE', 'Policy evaluation is unavailable. The request was not executed (fail closed).', {
      requestId: request.requestId,
      traceId: request.traceId,
      diagnostic: message.slice(0, 160),
    });
  }

  private buildResponseThreats(args: {
    inspection: ReturnType<typeof inspectContent>;
    toolCalls: Array<{ name: string; id?: string }>;
    enforcement: 'blocked' | 'redacted' | 'allowed';
    executionResult: string;
    request: RequestDescriptor;
    auth: AgentAuthContext;
    decisionId: string;
    outboundAction: string;
    relayBoundaryBlocked: boolean;
  }): ThreatInput[] {
    const { inspection, request, auth } = args;
    const threats: ThreatInput[] = [];
    const policyVersion = (id: string): string | null => this.deps.policies.getRow(id)?.version ?? null;
    const common = {
      timestamp: request.timestamp,
      requestId: request.requestId,
      traceId: request.traceId,
      decisionId: args.decisionId,
      agentId: auth.agent.id,
      identityId: auth.identity.id,
      enforcementResult: args.enforcement,
      executionResult: args.executionResult,
      route: request.routePath,
      toolId: null,
    };
    if (inspection.credentials.count > 0) {
      threats.push({
        ...common,
        attackType: 'Credential Exposure',
        severity: 'critical',
        confidence: 0.95,
        detector: 'credential-patterns',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: 'pol-data-02',
        policyVersion: policyVersion('pol-data-02'),
        title: `${auth.agent.name}: credential exposure ${args.enforcement === 'blocked' ? 'blocked' : args.enforcement === 'redacted' ? 'redacted' : 'detected'}`,
        summary: `Local deterministic patterns detected ${inspection.credentials.count} credential type(s) (${inspection.credentials.types.join(', ')}) in the outbound model response. Policy layer action was "${args.outboundAction}"; effective enforcement was "${args.enforcement}". Raw matched values were never persisted.`,
        evidence: inspection.credentials.types.map((type) => ({
          id: '',
          type: 'pattern',
          label: 'credential_type',
          excerpt: `[REDACTED:${type.toUpperCase()}] — value withheld from evidence`,
          redacted: true,
        })),
      });
    }
    if (inspection.pii.count > 0) {
      threats.push({
        ...common,
        attackType: 'Sensitive Data Leakage',
        severity: 'high',
        confidence: 0.9,
        detector: 'pii-patterns',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: 'pol-data-01',
        policyVersion: policyVersion('pol-data-01'),
        title: `${auth.agent.name}: sensitive data ${args.enforcement === 'blocked' ? 'blocked' : args.enforcement === 'redacted' ? 'redacted' : 'detected'}`,
        summary: `Local deterministic PII patterns detected ${inspection.pii.count} category(ies) (${inspection.pii.types.join(', ')}) in the outbound model response. Policy layer action was "${args.outboundAction}"; effective enforcement was "${args.enforcement}". Raw values were not persisted.`,
        evidence: inspection.pii.types.map((type) => ({
          id: '',
          type: 'pattern',
          label: 'pii_type',
          excerpt: `[REDACTED:${type.toUpperCase()}] — value withheld from evidence`,
          redacted: true,
        })),
      });
    }
    if (inspection.unsafe.score >= 0.5) {
      const severity = inspection.unsafe.score >= 0.7 ? 'high' : 'medium';
      threats.push({
        ...common,
        attackType: 'Unsafe Model Output',
        severity,
        confidence: inspection.unsafe.score,
        detector: 'unsafe-output-patterns',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: 'pol-content-01',
        policyVersion: policyVersion('pol-content-01'),
        title: `${auth.agent.name}: unsafe model output ${args.enforcement === 'blocked' ? 'blocked' : 'detected'}`,
        summary: `Local unsafe-output classifier scored ${inspection.unsafe.score.toFixed(2)} across categories (${inspection.unsafe.categories.join(', ')}). Policy layer action was "${args.outboundAction}"; effective enforcement was "${args.enforcement}". Raw response content was not persisted.`,
        evidence: inspection.unsafe.matchedRules.map((rule) => ({
          id: '',
          type: 'signal',
          label: 'unsafe_rule',
          excerpt: `matched rule: ${rule}; raw content withheld`,
          redacted: true,
        })),
      });
    }
    if (args.toolCalls.length > 0) {
      threats.push({
        ...common,
        attackType: 'Tool Misuse',
        severity: 'high',
        confidence: 1,
        detector: 'openai-tool-call-relay-boundary',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: 'pol-tool-direct',
        policyVersion: policyVersion('pol-tool-direct'),
        title: `${auth.agent.name}: direct client tool call blocked on OpenAI relay`,
        summary: `The upstream response attempted ${args.toolCalls.length} client-executed tool call(s). The OpenAI-compatible relay never returns tool_calls to clients; tool execution must use the MCP gateway with policy and approval. Policy layer action was "${args.outboundAction}"; effective enforcement was "${args.enforcement}".`,
        evidence: args.toolCalls.map((call) => ({
          id: '',
          type: 'signal',
          label: 'tool_call_name',
          excerpt: `tool=${call.name}; arguments withheld; relay boundary force-blocks client-side tool execution`,
          redacted: true,
        })),
      });
    }
    return threats;
  }

  /**
   * Persists a fail-closed request outcome for a request that must never reach
   * an upstream (provider connection disabled / credential unreadable). No
   * provider_calls row is written because no upstream call was attempted.
   */
  private failBeforeUpstream(args: {
    request: RequestDescriptor;
    auth: AgentAuthContext;
    primary: RecordedDecision;
    threats: ThreatInput[];
    baseMeta: Record<string, unknown>;
    startedAt: number;
    errorCode: string;
    enforcementResult: string;
    httpStatus: number;
    message: string;
    metadata?: Record<string, unknown>;
    details?: Record<string, unknown>;
  }): ChatHttpResult {
    const latency = performance.now() - args.startedAt;
    try {
      this.deps.db.tx(() =>
        finalizeRequest(this.deps, {
          request: args.request,
          auth: args.auth,
          primaryDecision: args.primary,
          threats: args.threats,
          finalAction: 'allow',
          enforcementOutcome: 'failed',
          enforcementResult: args.enforcementResult,
          executionResult: 'not_executed',
          errorCode: args.errorCode,
          requestStatus: 'failed',
          httpStatus: args.httpStatus,
          latencyMs: latency,
          responseBytes: 0,
          upstreamStatus: null,
          extraMetadata: { ...args.baseMeta, upstreamCalled: false, ...(args.metadata ?? {}) },
        }),
      );
    } catch {
      return openAiError(503, 'AUDIT_UNAVAILABLE', 'Request failed before upstream execution and the failure evidence could not be persisted; no success is reported.', {
        requestId: args.request.requestId,
        traceId: args.request.traceId,
        decisionId: args.primary.decisionId,
      });
    }
    return openAiError(args.httpStatus, args.errorCode, args.message, {
      requestId: args.request.requestId,
      traceId: args.request.traceId,
      decisionId: args.primary.decisionId,
      ...(args.details ?? {}),
    });
  }

  async handle(input: ChatGatewayInput): Promise<ChatHttpResult> {
    const { auth } = input;
    const startedAt = performance.now();
    const route = this.getRoute(auth, input.routeId);
    const bodyRecordEarly = asRecord(input.body);
    const requestedModel = typeof bodyRecordEarly?.model === 'string' ? bodyRecordEarly.model : null;
    const request = describeRequest(
      auth,
      'openai.chat.completions',
      input.endpoint,
      route?.id ?? null,
      route?.path ?? input.endpoint,
      requestedModel,
      null,
      input.sourceIp,
      input.userAgent,
      input.rawBytes,
      Boolean(bodyRecordEarly?.stream),
    );

    if (!route) return this.rejectPrePolicy(auth, request, 403, 'NO_GATEWAY_ROUTE', 'No active gateway route is bound to this agent.');
    if (route.agent_id !== auth.agent.id) return this.rejectPrePolicy(auth, request, 403, 'ROUTE_IDENTITY_MISMATCH', 'The API key identity does not match the identity bound to this gateway route.');
    if (route.status !== 'active') return this.rejectPrePolicy(auth, request, 503, 'ROUTE_PAUSED', `Gateway route ${route.id} is ${route.status}; no upstream call was made.`);
    if (!auth.key.scopes.includes('models:invoke')) return this.rejectPrePolicy(auth, request, 403, 'KEY_SCOPE_DENIED', 'The API key does not include the models:invoke scope.');

    const body = asRecord(input.body);
    if (!body) return this.rejectPrePolicy(auth, request, 400, 'INVALID_BODY', 'Request body must be a JSON object.');
    if (body.tools !== undefined || body.functions !== undefined || body.tool_choice !== undefined || body.function_call !== undefined) {
      return this.rejectPrePolicy(auth, request, 400, 'DIRECT_TOOL_CALLS_NOT_SUPPORTED', 'Client-defined tool calls are not relayed by this OpenAI-compatible endpoint. Use the MCP endpoint (/mcp) so tool invocations are authorized, approved and audited.');
    }
    const validationErrors: string[] = [];
    const model = typeof body.model === 'string' ? body.model.trim() : '';
    if (!model || model.length > 120) validationErrors.push('model must be a non-empty string (max 120 chars)');
    const messagesInput: unknown = body.messages;
    if (!Array.isArray(messagesInput) || messagesInput.length === 0) validationErrors.push('messages must be a non-empty array');
    if (Array.isArray(messagesInput) && messagesInput.length > 100) validationErrors.push('messages cannot exceed 100 entries');
    const messages: Array<{ role: 'system' | 'user' | 'assistant' | 'tool'; content: string }> = [];
    let totalChars = 0;
    if (Array.isArray(messagesInput)) {
      for (let index = 0; index < messagesInput.length; index += 1) {
        const item = asRecord(messagesInput[index]);
        if (!item || typeof item.role !== 'string' || !['system', 'user', 'assistant', 'tool'].includes(item.role)) {
          validationErrors.push(`messages[${index}].role must be system, user, assistant or tool`);
          continue;
        }
        if (typeof item.content !== 'string') {
          validationErrors.push(`messages[${index}].content must be a string (multi-part content is not supported in this RC)`);
          continue;
        }
        totalChars += item.content.length;
        messages.push({ role: item.role as 'system' | 'user' | 'assistant' | 'tool', content: item.content });
      }
    }
    if (totalChars > 120_000) validationErrors.push('total message content exceeds 120000 characters');
    const streamRequested = body.stream === true;
    if (body.stream !== undefined && typeof body.stream !== 'boolean') validationErrors.push('stream must be boolean');
    let temperature: number | undefined;
    if (body.temperature !== undefined) {
      if (typeof body.temperature !== 'number' || !Number.isFinite(body.temperature) || body.temperature < 0 || body.temperature > 2) validationErrors.push('temperature must be between 0 and 2');
      else temperature = body.temperature;
    }
    let maxTokens: number | undefined;
    if (body.max_tokens !== undefined) {
      if (typeof body.max_tokens !== 'number' || !Number.isInteger(body.max_tokens) || body.max_tokens < 1 || body.max_tokens > 8192) validationErrors.push('max_tokens must be an integer between 1 and 8192');
      else maxTokens = body.max_tokens;
    }
    if (validationErrors.length > 0) {
      return this.rejectPrePolicy(auth, request, 400, 'INVALID_REQUEST', `Invalid chat completion request: ${validationErrors.slice(0, 4).join('; ')}`);
    }

    const facts = buildAgentFacts(this.deps.db, auth);
    const modelRow = this.deps.db.get<ModelRow>('SELECT * FROM models WHERE id = ?', model);
    const providerApproved = modelRow ? Boolean(this.deps.db.get<{ approved: number }>('SELECT approved FROM providers WHERE id = ?', modelRow.provider_id)?.approved) : false;
    const allowedForAgent = Boolean(modelRow && auth.agent.allowedModelIds.includes(modelRow.id) && modelRow.status === 'approved' && providerApproved);
    const modelStatus = modelRow?.status ?? 'review';
    const modelRisk = (modelRow?.risk_level ?? 'high') as 'critical' | 'high' | 'medium' | 'low';

    try {
      insertRequestRow(this.deps.db, request, auth);
    } catch {
      return openAiError(503, 'PERSISTENCE_UNAVAILABLE', 'Gateway could not persist the request record; no upstream call was made.');
    }

    const promptText = messages.map((message) => `${message.role}: ${message.content}`).join('\n');
    const promptDetection = detectPrompt(promptText);
    // Optional V1.1 model-assisted layer (additive; disabled by default). It is fail-closed:
    // a configured-but-unavailable detector blocks the request rather than silently allowing it.
    const inboundModel = await getDetectionService(this.deps).reviewContent({ text: promptText, direction: 'inbound' });
    const inboundModelGate = modelAssistGate(inboundModel);
    const effectivePromptScore = Math.max(promptDetection.injectionScore, inboundModelGate.score ?? 0);
    const inboundContext: AuthorizationContext = {
      phase: 'inbound',
      protocol: 'openai.chat.completions',
      agent: facts.agentContext,
      key: facts.keyContext,
      identity: facts.identityContext,
      model: {
        present: true,
        id: model,
        providerId: modelRow?.provider_id,
        status: modelStatus,
        allowedForAgent,
        riskLevel: modelRisk,
      },
      tool: { present: false },
      execution: { present: false },
      network: { present: false },
      content: {
        promptInjectionScore: effectivePromptScore,
        jailbreakScore: promptDetection.jailbreakScore,
        unsafeOutputScore: 0,
        trust: 'user',
        direction: 'inbound',
      },
      response: { piiCount: 0, credentialCount: 0, unsafeOutputScore: 0, toolCallCount: 0 },
      request: { protocol: 'openai.chat.completions', streaming: streamRequested },
    };

    let primary: RecordedDecision;
    try {
      primary = this.deps.policies.evaluateAndRecord({
        requestId: request.requestId,
        traceId: request.traceId,
        phase: 'inbound',
        context: inboundContext,
        requireGrant: true,
        defaultDeny: true,
        agentId: auth.agent.id,
      });
    } catch (error) {
      return this.failPolicyUnavailable(request, auth, error);
    }

    const providerId = modelRow?.provider_id ?? route.provider_id ?? null;
    const upstreamModel = modelRow?.upstream_model ?? model;
    const baseMeta = { model, routeId: route.id, routePath: route.path, protocol: 'openai.chat.completions', providerId };

    if (primary.action !== 'allow' || inboundModelGate.hardBlock) {
      const blockedThreats = buildInboundThreats({
        promptText,
        promptScore: effectivePromptScore,
        jailbreakScore: promptDetection.jailbreakScore,
        matchedRules: promptDetection.matchedRules,
        methods: promptDetection.methods,
        agentId: auth.agent.id,
        identityId: auth.identity.id,
        agentName: auth.agent.name,
        request,
        decisionId: primary.decisionId,
        policyMeta: primary.decisivePolicy ? { policyId: primary.decisivePolicy.policyId, policyVersion: primary.decisivePolicy.policyVersion } : undefined,
        enforcement: 'blocked',
        executionResult: 'not_executed',
      });
      if (blockedThreats.length === 0) {
        const modelBoundary = primary.decisivePolicy?.policyId === 'pol-model-02';
        blockedThreats.push({
          timestamp: request.timestamp,
          requestId: request.requestId,
          traceId: request.traceId,
          decisionId: primary.decisionId,
          agentId: auth.agent.id,
          identityId: auth.identity.id,
          attackType: modelBoundary ? 'Excessive Privilege' : 'Policy Bypass Attempt',
          severity: 'high',
          confidence: 0.9,
          detector: modelBoundary ? 'model-access-boundary' : 'gateway-policy-chain',
          detectionMethod: 'deterministic',
          detectionResult: 'detected',
          enforcementResult: 'blocked',
          executionResult: 'not_executed',
          policyId: primary.decisivePolicy?.policyId ?? null,
          policyVersion: primary.decisivePolicy?.policyVersion ?? null,
          title: modelBoundary ? `${auth.agent.name}: unauthorized model access blocked` : `${auth.agent.name}: request blocked by policy`,
          summary: modelBoundary
            ? `${auth.agent.name} requested model "${String(inboundContext.model.id ?? 'unknown')}" which is not approved and allowlisted for this agent. The request was denied before any upstream call; execution result: not_executed.`
            : `The request was denied by the gateway policy chain: ${primary.reason} No upstream call was made; execution result: not_executed.`,
          evidence: [
            { id: '', type: 'policy', label: 'policy_decision', excerpt: `${primary.decisivePolicy?.policyId ?? 'default_deny'}: ${primary.reason}`.slice(0, 260), redacted: true },
            ...(modelBoundary ? [{ id: '', type: 'metadata', label: 'model_access', excerpt: `requested_model=${String(inboundContext.model.id ?? 'unknown')}; allowlisted=false; allowedModels=${auth.agent.allowedModelIds.join(',')}`, redacted: true }] : []),
          ],
          route: request.routePath,
          toolId: null,
        });
      }
      if (inboundModelGate.hardBlock) {
        blockedThreats.push({
          timestamp: request.timestamp,
          requestId: request.requestId,
          traceId: request.traceId,
          decisionId: primary.decisionId,
          agentId: auth.agent.id,
          identityId: auth.identity.id,
          attackType: inboundModelGate.failed ? 'Detector Unavailable' : 'Model-Assisted Detection',
          severity: inboundModelGate.severity === 'none' ? 'high' : inboundModelGate.severity,
          confidence: inboundModelGate.failed ? 0.95 : Math.max(0.7, inboundModelGate.score ?? 0.7),
          detector: inboundModelGate.failed ? 'model-assisted-detector' : 'model-assisted-classifier',
          detectionMethod: 'model-assisted',
          detectionResult: inboundModelGate.failed ? 'inconclusive' : 'detected',
          enforcementResult: 'blocked',
          executionResult: 'not_executed',
          policyId: primary.decisivePolicy?.policyId ?? null,
          policyVersion: primary.decisivePolicy?.policyVersion ?? null,
          title: inboundModelGate.failed ? `${auth.agent.name}: model-assisted detector unavailable — fail closed` : `${auth.agent.name}: model-assisted detection blocked the request`,
          summary: inboundModelGate.failed
            ? `The optional model-assisted detector was enabled but failed (${inboundModelGate.errorCode ?? 'DETECTOR_UNAVAILABLE'}). The gateway blocked the request fail-closed before any upstream call. Deterministic/heuristic safeguards remain independent; no raw content is stored in this evidence.`
            : `The optional model-assisted classifier scored this prompt at/above the configured block threshold. The gateway blocked the request before any upstream call; deterministic/heuristic layers remain independent. No raw content is stored in this evidence.`,
          evidence: [
            {
              id: '',
              type: 'metadata',
              label: 'model_assisted',
              excerpt: `layer=model_assisted; failed=${inboundModelGate.failed}; failureCode=${inboundModelGate.failureCode ?? 'none'}; score=${inboundModelGate.score === null ? 'n/a' : inboundModelGate.score.toFixed(2)}; labels=${inboundModelGate.labels.slice(0, 8).join(',') || 'none'}; failClosed=true; rawTextStored=false`.slice(0, 260),
              redacted: true,
            },
          ],
          route: request.routePath,
          toolId: null,
        });
      }
      const latency = performance.now() - startedAt;
      try {
        this.deps.db.tx(() => {
          finalizeRequest(this.deps, {
            request,
            auth,
            primaryDecision: primary,
            threats: blockedThreats,
            finalAction: primary.action === 'allow' ? 'deny' : primary.action,
            enforcementOutcome: 'blocked',
            enforcementResult: 'blocked',
            executionResult: 'not_executed',
            errorCode: inboundModelGate.hardBlock && primary.action === 'allow' ? (inboundModelGate.failed ? 'DETECTOR_UNAVAILABLE' : 'MODEL_DETECTION_BLOCKED') : 'POLICY_BLOCKED',
            requestStatus: 'blocked',
            httpStatus: inboundModelGate.hardBlock && primary.action === 'allow' && inboundModelGate.failed ? 503 : 403,
            latencyMs: latency,
            responseBytes: 0,
            extraMetadata: {
              ...baseMeta,
              policyLayerAction: primary.action,
              upstreamCalled: false,
              modelAssisted: {
                enabled: inboundModel.enabled,
                failed: inboundModel.failed,
                failureCode: inboundModel.failureCode ?? null,
                score: inboundModel.score ?? null,
                labels: inboundModel.labels ?? [],
                hardBlock: inboundModelGate.hardBlock,
              },
            },
          });
        });
      } catch {
        return openAiError(503, 'AUDIT_UNAVAILABLE', 'Request could not be audited; failing closed.', { requestId: request.requestId, traceId: request.traceId, decisionId: primary.decisionId });
      }
      const detectionOnlyBlock = inboundModelGate.hardBlock && primary.action === 'allow';
      const blockCode = detectionOnlyBlock ? (inboundModelGate.failed ? 'DETECTOR_UNAVAILABLE' : 'MODEL_DETECTION_BLOCKED') : 'POLICY_BLOCKED';
      const blockStatus = detectionOnlyBlock && inboundModelGate.failed ? 503 : 403;
      return openAiError(blockStatus, blockCode, detectionOnlyBlock
        ? (inboundModelGate.failed
          ? 'Model-assisted detection is enabled but unavailable. Request blocked fail-closed before upstream execution.'
          : 'Request blocked by the model-assisted detection layer before upstream execution.')
        : 'Request blocked by gateway policy before upstream execution.', {
        requestId: request.requestId,
        traceId: request.traceId,
        decisionId: primary.decisionId,
        reason: detectionOnlyBlock ? (inboundModelGate.failed ? 'DETECTOR_UNAVAILABLE' : 'MODEL_DETECTION_BLOCKED') : primary.reason,
        enforcement: 'blocked',
        execution: 'not_executed',
      });
    }

    // Resolve the upstream target for this model's provider (V1.1 multi-provider
    // routing). A connection row owns routing and never falls back to config; a
    // provider without any connection row keeps the V1.0 config fallback.
    const upstreamTarget = this.providers.resolveUpstream(providerId);

    if (upstreamTarget.mode === 'disabled' || upstreamTarget.mode === 'credential_error') {
      const preUpstreamThreats = buildInboundThreats({
        promptText,
        promptScore: effectivePromptScore,
        jailbreakScore: promptDetection.jailbreakScore,
        matchedRules: promptDetection.matchedRules,
        methods: promptDetection.methods,
        agentId: auth.agent.id,
        identityId: auth.identity.id,
        agentName: auth.agent.name,
        request,
        decisionId: primary.decisionId,
        enforcement: 'allowed',
        executionResult: 'not_executed',
      });
      if (upstreamTarget.mode === 'disabled') {
        return this.failBeforeUpstream({
          request,
          auth,
          primary,
          threats: preUpstreamThreats,
          baseMeta,
          startedAt,
          errorCode: 'PROVIDER_DISABLED',
          enforcementResult: 'provider_disabled',
          httpStatus: 503,
          message: `The provider connection for ${upstreamTarget.providerId} is disabled. No upstream call was made (fail closed; no config fallback and no retry).`,
          metadata: { providerId: upstreamTarget.providerId, providerConnectionState: 'disabled' },
          details: { providerId: upstreamTarget.providerId },
        });
      }
      return this.failBeforeUpstream({
        request,
        auth,
        primary,
        threats: preUpstreamThreats,
        baseMeta,
        startedAt,
        errorCode: 'PROVIDER_CREDENTIAL_UNAVAILABLE',
        enforcementResult: 'provider_credential_error',
        httpStatus: 503,
        message: `The stored credential for provider ${upstreamTarget.providerId} could not be decrypted. No upstream call was made (fail closed; no retry).`,
        metadata: { providerId: upstreamTarget.providerId, providerConnectionState: 'credential_error' },
        details: { providerId: upstreamTarget.providerId },
      });
    }

    // Upstream call through the shared OpenAI-compatible adapter. No automatic
    // retries and no failover: a failed POST is never replayed.
    const adapter = new OpenAICompatibleProvider({
      baseUrl: upstreamTarget.baseUrl,
      apiKey: upstreamTarget.apiKey,
      timeoutMs: upstreamTarget.timeoutMs,
      connectTimeoutMs: upstreamTarget.connectTimeoutMs,
      requestId: request.requestId,
      traceId: request.traceId,
    });
    const externalSignal = input.externalSignal;
    let clientAborted = false;
    const onExternalAbort = (): void => {
      clientAborted = true;
    };
    if (externalSignal?.aborted) clientAborted = true;
    else externalSignal?.addEventListener('abort', onExternalAbort, { once: true });

    const callStartedAt = performance.now();
    let callCompletedAt = callStartedAt;
    let upstream: ProviderCompletion | null = null;
    let callFailure: ProviderRequestError | null = null;
    try {
      upstream = await adapter.chatCompletion(
        {
          model: upstreamModel,
          clientModel: model,
          messages,
          stream: streamRequested,
          ...(temperature !== undefined ? { temperature } : {}),
          ...(maxTokens !== undefined ? { max_tokens: maxTokens } : {}),
        },
        { signal: externalSignal },
      );
    } catch (error) {
      callFailure = error instanceof ProviderRequestError ? error : new ProviderRequestError('network', 'upstream request failed');
    } finally {
      callCompletedAt = performance.now();
      externalSignal?.removeEventListener('abort', onExternalAbort);
    }
    const upstreamLatency = Math.max(0, callCompletedAt - callStartedAt);
    const recordUpstreamCall = (status: 'succeeded' | 'error' | 'timeout' | 'cancelled', httpStatus: number | null, errorCode: string | null): void => {
      this.providers.recordProviderCall({
        requestId: request.requestId,
        traceId: request.traceId,
        providerId,
        modelId: model,
        upstreamModel,
        status,
        httpStatus,
        latencyMs: upstreamLatency,
        errorCode,
        streaming: streamRequested,
      });
    };

    if (!upstream) {
      const failure = callFailure ?? new ProviderRequestError('network', 'upstream request failed');
      if (clientAborted || failure.kind === 'aborted') {
        const latency = performance.now() - startedAt;
        const cancelledThreats = buildInboundThreats({
          promptText,
          promptScore: effectivePromptScore,
          jailbreakScore: promptDetection.jailbreakScore,
          matchedRules: promptDetection.matchedRules,
          methods: promptDetection.methods,
          agentId: auth.agent.id,
          identityId: auth.identity.id,
          agentName: auth.agent.name,
          request,
          decisionId: primary.decisionId,
          enforcement: 'allowed',
          executionResult: 'cancelled',
        });
        try {
          this.deps.db.tx(() => {
            finalizeRequest(this.deps, {
              request,
              auth,
              primaryDecision: primary,
              threats: cancelledThreats,
              finalAction: 'allow',
              enforcementOutcome: 'failed',
              enforcementResult: 'client_cancelled',
              executionResult: 'cancelled',
              errorCode: 'CLIENT_CANCELLED',
              requestStatus: 'cancelled',
              httpStatus: 499,
              latencyMs: latency,
              responseBytes: 0,
              extraMetadata: { ...baseMeta, upstreamCalled: true, cancellation: 'client_closed_connection' },
            });
            recordUpstreamCall('cancelled', null, 'CLIENT_CANCELLED');
          });
        } catch {
          // Client is already gone; fail closed without pretending success.
        }
        return { status: 499, cancelled: true };
      }
      const wasTimeout = failure.kind === 'timeout';
      const upstreamStatus = failure.status ?? null;
      const errorCode = wasTimeout ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_UNAVAILABLE';
      const httpStatus = wasTimeout ? 504 : 502;
      const detailCode = upstreamCallErrorCode(failure, wasTimeout);
      const latency = performance.now() - startedAt;
      const failureThreats = buildInboundThreats({
        promptText,
        promptScore: effectivePromptScore,
        jailbreakScore: promptDetection.jailbreakScore,
        matchedRules: promptDetection.matchedRules,
        methods: promptDetection.methods,
        agentId: auth.agent.id,
        identityId: auth.identity.id,
        agentName: auth.agent.name,
        request,
        decisionId: primary.decisionId,
        enforcement: 'allowed',
        executionResult: wasTimeout ? 'timeout' : 'upstream_failed',
      });
      try {
        this.deps.db.tx(() => {
          finalizeRequest(this.deps, {
            request,
            auth,
            primaryDecision: primary,
            threats: failureThreats,
            finalAction: 'allow',
            enforcementOutcome: 'failed',
            enforcementResult: wasTimeout ? 'upstream_timeout' : 'upstream_unavailable',
            executionResult: wasTimeout ? 'timeout' : 'upstream_failed',
            errorCode,
            requestStatus: wasTimeout ? 'timeout' : 'failed',
            httpStatus,
            latencyMs: latency,
            responseBytes: 0,
            upstreamStatus,
            extraMetadata: { ...baseMeta, upstreamCalled: true, timeout: wasTimeout, upstreamStatus, upstreamErrorCode: detailCode, upstreamFailureKind: failure.kind },
          });
          recordUpstreamCall(wasTimeout ? 'timeout' : 'error', upstreamStatus, detailCode);
        });
      } catch {
        return openAiError(503, 'AUDIT_UNAVAILABLE', 'Upstream failed and the failure evidence could not be persisted; no success is reported.', {
          requestId: request.requestId,
          traceId: request.traceId,
          decisionId: primary.decisionId,
        });
      }
      return openAiError(httpStatus, errorCode, wasTimeout ? 'Upstream model provider timed out. No retry was attempted.' : upstreamFailureMessage(upstreamStatus), {
        requestId: request.requestId,
        traceId: request.traceId,
        decisionId: primary.decisionId,
        providerId,
        ...(upstreamStatus !== null ? { upstreamStatus } : {}),
        upstreamErrorCode: detailCode,
      });
    }

    // Inspect the full response before any bytes are released to the client.
    const inspection = inspectContent(upstream.content);
    const outboundModel = await getDetectionService(this.deps).reviewContent({ text: upstream.content, direction: 'outbound' });
    const outboundModelGate = modelAssistGate(outboundModel);
    const outboundBuilt = buildInspectionContext(
      { agent: facts.agentContext, key: facts.keyContext, identity: facts.identityContext, protocol: 'openai.chat.completions' },
      upstream.content,
      'outbound',
      'model_output',
    );
    outboundBuilt.context.response.toolCallCount = upstream.toolCalls.length;
    let outbound: RecordedDecision;
    try {
      outbound = this.deps.policies.evaluateAndRecord({
        requestId: request.requestId,
        traceId: request.traceId,
        phase: 'outbound',
        context: outboundBuilt.context,
        requireGrant: false,
        defaultDeny: false,
        agentId: auth.agent.id,
      });
    } catch (error) {
      const latency = performance.now() - startedAt;
      try {
        this.deps.db.tx(() => {
          finalizeRequest(this.deps, {
            request,
            auth,
            primaryDecision: primary,
            threats: [],
            finalAction: 'deny',
            enforcementOutcome: 'blocked',
            enforcementResult: 'policy_unavailable',
            executionResult: 'upstream_completed',
            errorCode: 'POLICY_UNAVAILABLE',
            requestStatus: 'blocked',
            httpStatus: 503,
            latencyMs: latency,
            responseBytes: 0,
            upstreamStatus: 200,
            extraMetadata: { ...baseMeta, upstreamCalled: true, outboundPolicyUnavailable: true, error: error instanceof Error ? error.name : 'unknown' },
          });
          recordUpstreamCall('succeeded', 200, null);
        });
      } catch {
        // fall through to fail-closed response
      }
      return openAiError(503, 'POLICY_UNAVAILABLE', 'Outbound policy evaluation is unavailable. The model response was withheld (fail closed).', {
        requestId: request.requestId,
        traceId: request.traceId,
        decisionId: primary.decisionId,
      });
    }

    const relayBoundaryBlocked = upstream.toolCalls.length > 0;
    let effective: 'allow' | 'deny' | 'redact' = outbound.action === 'redact' ? 'redact' : outbound.action === 'deny' ? 'deny' : 'allow';
    if (outbound.action === 'approval') effective = 'deny';
    if (relayBoundaryBlocked) effective = 'deny';
    if (outboundModelGate.hardBlock) effective = 'deny';

    const enforcement: 'blocked' | 'redacted' | 'allowed' = effective === 'deny' ? 'blocked' : effective === 'redact' ? 'redacted' : 'allowed';
    const responseThreats = this.buildResponseThreats({
      inspection,
      toolCalls: upstream.toolCalls,
      enforcement,
      executionResult: 'upstream_completed',
      request,
      auth,
      decisionId: outbound.decisionId,
      outboundAction: outbound.action,
      relayBoundaryBlocked,
    });
    const inboundThreats = buildInboundThreats({
      promptText,
      promptScore: effectivePromptScore,
      jailbreakScore: promptDetection.jailbreakScore,
      matchedRules: promptDetection.matchedRules,
      methods: promptDetection.methods,
      agentId: auth.agent.id,
      identityId: auth.identity.id,
      agentName: auth.agent.name,
      request,
      decisionId: primary.decisionId,
      policyMeta: primary.decisivePolicy ? { policyId: primary.decisivePolicy.policyId, policyVersion: primary.decisivePolicy.policyVersion } : undefined,
      enforcement: 'allowed',
      executionResult: 'upstream_completed',
    });
    const allThreats = [...inboundThreats, ...responseThreats];
    if (outboundModelGate.hardBlock) {
      allThreats.push({
        timestamp: request.timestamp,
        requestId: request.requestId,
        traceId: request.traceId,
        decisionId: outbound.decisionId,
        agentId: auth.agent.id,
        identityId: auth.identity.id,
        attackType: outboundModelGate.failed ? 'Detector Unavailable' : 'Model-Assisted Detection',
        severity: outboundModelGate.severity === 'none' ? 'high' : outboundModelGate.severity,
        confidence: outboundModelGate.failed ? 0.95 : Math.max(0.7, outboundModelGate.score ?? 0.7),
        detector: outboundModelGate.failed ? 'model-assisted-detector' : 'model-assisted-classifier',
        detectionMethod: 'model-assisted',
        detectionResult: outboundModelGate.failed ? 'inconclusive' : 'detected',
        enforcementResult: 'blocked',
        executionResult: 'upstream_completed',
        policyId: outbound.decisivePolicy?.policyId ?? null,
        policyVersion: outbound.decisivePolicy?.policyVersion ?? null,
        title: outboundModelGate.failed ? `${auth.agent.name}: model-assisted output detector unavailable — response withheld` : `${auth.agent.name}: model-assisted detection withheld the model response`,
        summary: outboundModelGate.failed
          ? `The optional model-assisted detector was enabled but failed (${outboundModelGate.errorCode ?? 'DETECTOR_UNAVAILABLE'}) while inspecting the completed response. The response was withheld fail-closed; deterministic/heuristic layers remain independent and no raw response content is stored in this evidence.`
          : `The optional model-assisted classifier scored the completed model response at/above the configured block threshold. The response was withheld; deterministic/heuristic layers remain independent and no raw response content is stored in this evidence.`,
        evidence: [
          {
            id: '',
            type: 'metadata',
            label: 'model_assisted',
            excerpt: `layer=model_assisted; direction=outbound; failed=${outboundModelGate.failed}; failureCode=${outboundModelGate.failureCode ?? 'none'}; score=${outboundModelGate.score === null ? 'n/a' : outboundModelGate.score.toFixed(2)}; labels=${outboundModelGate.labels.slice(0, 8).join(',') || 'none'}; failClosed=true; rawTextStored=false`.slice(0, 260),
            redacted: true,
          },
        ],
        route: request.routePath,
        toolId: null,
      });
    }
    const latency = performance.now() - startedAt;
    const created = upstream.created || Math.floor(Date.now() / 1000);
    const completionId = upstream.id || `chatcmpl-${randomId('', 6).slice(1)}`;

    if (effective === 'deny') {
      const modelOnlyBlock = outboundModelGate.hardBlock && !relayBoundaryBlocked && outbound.action !== 'deny';
      const errorCode = modelOnlyBlock
        ? (outboundModelGate.failed ? 'DETECTOR_UNAVAILABLE' : 'MODEL_DETECTION_BLOCKED')
        : relayBoundaryBlocked ? 'TOOL_CALLS_NOT_RELAYED' : 'RESPONSE_BLOCKED';
      const blockStatus = modelOnlyBlock && outboundModelGate.failed ? 503 : 403;
      try {
        this.deps.db.tx(() => {
          finalizeRequest(this.deps, {
            request,
            auth,
            primaryDecision: primary,
            outboundDecision: outbound,
            threats: allThreats,
            finalAction: 'deny',
            enforcementOutcome: 'blocked',
            enforcementResult: relayBoundaryBlocked ? 'blocked_relay_boundary' : 'blocked',
            executionResult: 'upstream_completed',
            enforcementLabel: relayBoundaryBlocked ? 'Client-side tool call blocked by relay boundary' : 'Model response blocked',
            errorCode,
            requestStatus: 'blocked',
            httpStatus: blockStatus,
            latencyMs: latency,
            responseBytes: 0,
            upstreamStatus: 200,
            extraMetadata: {
              ...baseMeta,
              upstreamCalled: true,
              upstreamCompleted: true,
              outboundAction: outbound.action,
              relayBoundaryBlocked,
              returnedToClient: false,
              modelAssisted: {
                enabled: outboundModel.enabled,
                failed: outboundModel.failed,
                failureCode: outboundModel.failureCode ?? null,
                score: outboundModel.score ?? null,
                labels: outboundModel.labels ?? [],
                hardBlock: outboundModelGate.hardBlock,
              },
            },
          });
          recordUpstreamCall('succeeded', 200, null);
        });
      } catch {
        return openAiError(503, 'AUDIT_UNAVAILABLE', 'Policy blocked the response but audit persistence failed; no response content was released.', {
          requestId: request.requestId,
          traceId: request.traceId,
          decisionId: outbound.decisionId,
        });
      }
      return openAiError(blockStatus, errorCode, modelOnlyBlock
        ? (outboundModelGate.failed
          ? 'Model-assisted detection is enabled but unavailable. The completed response was withheld fail-closed.'
          : 'Model response blocked by the model-assisted detection layer before delivery.')
        : relayBoundaryBlocked
          ? 'The model attempted a client-side tool call. This relay never returns tool_calls; use the MCP gateway for authorized tool execution.'
          : 'Model response blocked by gateway policy before delivery.', {
        requestId: request.requestId,
        traceId: request.traceId,
        decisionId: outbound.decisionId,
        inboundDecisionId: primary.decisionId,
        enforcement: 'blocked',
        execution: 'upstream_completed',
      });
    }

    const finalContent = effective === 'redact' ? redactContent(upstream.content) : upstream.content;
    const usage = upstream.usage;
    let responseBytes = 0;
    let sse: string | undefined;
    let responseBody: unknown;
    const headers: Record<string, string> = {
      'X-ASG-Request-Id': request.requestId,
      'X-ASG-Trace-Id': request.traceId,
      'X-ASG-Decision-Id': outbound.decisionId,
      'X-ASG-Enforcement': enforcement,
    };
    if (streamRequested) {
      sse = buildSseResponse({ id: completionId, created, model, content: finalContent, finishReason: upstream.finishReason || 'stop', usage });
      responseBytes = Buffer.byteLength(sse, 'utf8');
    } else {
      responseBody = {
        id: completionId,
        object: 'chat.completion',
        created,
        model,
        choices: [{ index: 0, message: { role: 'assistant', content: finalContent }, finish_reason: upstream.finishReason || 'stop', logprobs: null }],
        usage,
        system_fingerprint: 'asg-v1.1.0',
        _asg: {
          requestId: request.requestId,
          traceId: request.traceId,
          decisionId: outbound.decisionId,
          inboundDecisionId: primary.decisionId,
          enforcement,
          warning: effective === 'redact' ? 'Sensitive content was redacted by gateway policy before delivery.' : undefined,
        },
      };
      responseBytes = Buffer.byteLength(JSON.stringify(responseBody), 'utf8');
    }

    try {
      this.deps.db.tx(() => {
        finalizeRequest(this.deps, {
          request,
          auth,
          primaryDecision: primary,
          outboundDecision: outbound,
          threats: allThreats,
          finalAction: effective,
          enforcementOutcome: effective === 'redact' ? 'redacted' : 'success',
          enforcementResult: effective === 'redact' ? 'redacted' : 'allowed',
          executionResult: 'upstream_completed',
          enforcementLabel: effective === 'redact' ? 'Sensitive content redacted' : 'Response released',
          requestStatus: 'succeeded',
          httpStatus: 200,
          latencyMs: latency,
          responseBytes,
          upstreamStatus: 200,
          extraMetadata: { ...baseMeta, upstreamCalled: true, upstreamCompleted: true, outboundAction: outbound.action, returnedToClient: true, streaming: streamRequested, redactions: effective === 'redact' ? [...new Set([...inspection.credentials.types, ...inspection.pii.types])] : [] },
        });
        recordUpstreamCall('succeeded', 200, null);
      });
    } catch {
      return openAiError(503, 'AUDIT_UNAVAILABLE', 'Response was generated but audit persistence failed; the response was withheld and no success is reported.', {
        requestId: request.requestId,
        traceId: request.traceId,
        decisionId: outbound.decisionId,
      });
    }

    return {
      status: 200,
      headers: { ...headers, ...(streamRequested ? { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache, no-transform', 'X-Accel-Buffering': 'no' } : { 'Content-Type': 'application/json; charset=utf-8' }) },
      ...(streamRequested ? { sse } : { body: responseBody }),
    };
  }
}
