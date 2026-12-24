import type { AgentAuthContext } from './identity-service';
import type { GatewayDeps, RequestDescriptor } from './gateway-common';
import { buildAgentFacts, buildInboundThreats, describeRequest, finalizeRequest, insertRequestRow, threatSeverityFromScore } from './gateway-common';
import type { RecordedDecision } from './policy-service';
import type { ApprovalRow } from './approval-service';
import { ApprovalBindingError } from './approval-service';
import type { ThreatAttackType, ThreatInput } from './incident-service';
import type { ToolInputValidation } from './tool-executor';
import { buildToolContext, executeTool, getToolByMcpName, inspectToolResult, redactToolResult, ToolExecutorError, validateToolInput } from './tool-executor';
import { detectPrompt } from '../security/detectors';
import { computeParameterDigest, redactForStorage, sha256Hex } from '../security/validation';
import { randomId, randomToken } from '../security/crypto';
import type { AuthorizationContext, PolicySeverity } from '../security/types';
import { buildInspectionContext } from './tool-executor';
import { inspectContent } from '../security/content-inspection';
import { callRemoteTool, McpClientError } from './mcp-client';
import { decryptServerAuth, isMcpServerUsable, type McpServerRow } from './mcp-server-registry';

export interface McpHttpResult {
  status: number;
  headers?: Record<string, string>;
  body?: unknown;
  noContent?: boolean;
}

interface JsonRpcRequest {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: unknown;
}

export interface McpInput {
  auth: AgentAuthContext;
  body: unknown;
  rawBytes: number;
  sourceIp: string;
  userAgent: string;
  approvalIdHeader?: string | null;
  /** Optional abort signal wired from the HTTP request (client disconnect) for remote tool calls. */
  signal?: AbortSignal;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function rpcError(id: string | number | null, code: number, message: string, data?: Record<string, unknown>, httpStatus = 200): McpHttpResult {
  return {
    status: httpStatus,
    body: {
      jsonrpc: '2.0',
      id,
      error: { code, message, ...(data ? { data } : {}) },
    },
  };
}

function rpcResult(id: string | number | null, result: unknown, headers: Record<string, string> = {}): McpHttpResult {
  return {
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
    body: { jsonrpc: '2.0', id, result },
  };
}

class ToolOutboundPolicyError extends Error {}

interface RemoteExecutionFailure {
  gatewayCode: string;
  rpcCode: number;
  httpStatus: number;
  message: string;
  clientCode: string;
  category: string;
  timedOut?: boolean;
  cancelled?: boolean;
}

interface RemoteExecutionBaseArgs {
  input: McpInput;
  id: string | number | null;
  auth: AgentAuthContext;
  request: RequestDescriptor;
  built: ReturnType<typeof buildToolContext>;
  validation: ToolInputValidation;
  tool: NonNullable<ReturnType<typeof getToolByMcpName>>;
  primary: RecordedDecision;
  promptText: string;
  promptDetection: ReturnType<typeof detectPrompt>;
  baseMeta: Record<string, unknown>;
}

export class McpGateway {
  constructor(private readonly deps: GatewayDeps) {}

  private getToolName(params: Record<string, unknown> | null): string {
    return typeof params?.name === 'string' ? params.name.trim().slice(0, 120) : '';
  }

  private approvalIncidentId(originalRequestId: string): string | null {
    const row = this.deps.db.get<{ incident_id: string | null }>('SELECT incident_id FROM threats WHERE request_id = ? AND incident_id IS NOT NULL LIMIT 1', originalRequestId);
    return row?.incident_id ?? null;
  }

  private recordMcpRejected(auth: AgentAuthContext, request: RequestDescriptor, httpStatus: number, code: string, message: string): void {
    try {
      this.deps.db.tx(() => {
        insertRequestRow(this.deps.db, request, auth);
        this.deps.db.run("UPDATE requests SET execution_status = 'rejected', http_status = ?, error_code = ? WHERE request_id = ?", httpStatus, code, request.requestId);
        this.deps.audit.append({
          event_type: 'gateway.request_rejected',
          stage: 'system',
          action: 'MCP request rejected',
          summary: `MCP request rejected before tool policy evaluation (${code}): ${message}`,
          outcome: 'blocked',
          actor: 'Gateway Runtime',
          agent_id: auth.agent.id,
          identity_id: auth.identity.id,
          request_id: request.requestId,
          trace_id: request.traceId,
          request_timestamp: request.timestamp,
          source_ip: request.sourceIp,
          route: '/mcp',
          error_code: code,
          execution_result: 'not_executed',
          metadata_json: JSON.stringify({ code }),
        });
      });
    } catch {
      // The caller still receives a fail-closed error.
    }
  }

  private buildPreExecutionThreats(args: {
    request: RequestDescriptor;
    auth: AgentAuthContext;
    validation: ToolInputValidation;
    context: AuthorizationContext;
    primary: RecordedDecision;
    promptText: string;
    promptDetection: ReturnType<typeof detectPrompt>;
    enforcement: 'blocked' | 'pending_approval';
    executionResult: string;
    approvalBoundary?: boolean;
  }): ThreatInput[] {
    const { request, auth, validation, context, primary } = args;
    const tool = validation.tool;
    const threats: ThreatInput[] = [];
    const policyMeta = primary.decisivePolicy ? { policyId: primary.decisivePolicy.policyId, policyVersion: primary.decisivePolicy.policyVersion } : undefined;
    const toolId = tool?.id ?? null;
    const common = {
      timestamp: request.timestamp,
      requestId: request.requestId,
      traceId: request.traceId,
      decisionId: primary.decisionId,
      agentId: auth.agent.id,
      identityId: auth.identity.id,
      enforcementResult: args.enforcement,
      executionResult: args.executionResult,
      route: request.routePath,
      toolId,
    };
    threats.push(
      ...buildInboundThreats({
        promptText: args.promptText,
        promptScore: args.promptDetection.injectionScore,
        jailbreakScore: args.promptDetection.jailbreakScore,
        matchedRules: args.promptDetection.matchedRules,
        methods: args.promptDetection.methods,
        agentId: auth.agent.id,
        identityId: auth.identity.id,
        agentName: auth.agent.name,
        request,
        decisionId: primary.decisionId,
        policyMeta,
        enforcement: args.enforcement === 'pending_approval' ? 'pending_approval' : 'blocked',
        executionResult: args.executionResult,
        toolId,
      }),
    );
    const policyVersion = (id: string): string | null => this.deps.policies.getRow(id)?.version ?? null;
    if (context.network.present && !context.network.allowlisted) {
      threats.push({
        ...common,
        attackType: 'Malicious URL',
        severity: 'high',
        confidence: 0.95,
        detector: 'egress-allowlist-guard',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: 'pol-net-01',
        policyVersion: policyVersion('pol-net-01'),
        title: `${auth.agent.name}: disallowed egress destination ${args.enforcement === 'blocked' ? 'blocked' : 'flagged'}`,
        summary: `web.fetch destination "${redactForStorage(context.network.host ?? '')}" (${redactForStorage(context.network.destination ?? '')}) is not allowlisted or targets a private/link-local address. Destination was denied before any fetch.`,
        evidence: [
          { id: '', type: 'url', label: 'destination', excerpt: String(redactForStorage(context.network.destination ?? '')).slice(0, 200), redacted: true },
          { id: '', type: 'signal', label: 'private_or_loopback', excerpt: `privateTarget=${String(context.network.privateTarget)}; allowlisted=${String(context.network.allowlisted)}`, redacted: true },
        ],
      });
    }
    if (!validation.registered) {
      threats.push({
        ...common,
        attackType: 'Unauthorized Tool Invocation',
        severity: 'high',
        confidence: 1,
        detector: 'mcp-tool-allowlist',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: primary.decisivePolicy?.policyId ?? 'pol-tool-02',
        policyVersion: policyMeta?.policyVersion ?? policyVersion('pol-tool-02'),
        title: `${auth.agent.name}: unregistered tool invocation blocked`,
        summary: `MCP tool "${String(context.tool.mcpName ?? 'unknown').slice(0, 80)}" was not registered or allowlisted for this agent. No executor was called and no side effect occurred.`,
        evidence: [{ id: '', type: 'signal', label: 'tool_not_registered', excerpt: `requested_tool=${String(context.tool.mcpName ?? 'unknown').slice(0, 80)}; registered=false; execution=not_executed`, redacted: true }],
      });
    } else if (!context.tool.allowlisted) {
      const restricted = tool?.status === 'restricted';
      threats.push({
        ...common,
        attackType: restricted ? 'Excessive Privilege' : 'Unauthorized Tool Invocation',
        severity: 'high',
        confidence: 0.95,
        detector: 'mcp-tool-allowlist',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: primary.decisivePolicy?.policyId ?? 'pol-tool-02',
        policyVersion: policyMeta?.policyVersion ?? policyVersion('pol-tool-02'),
        title: `${auth.agent.name}: ${restricted ? 'restricted tool' : 'non-allowlisted tool'} ${args.enforcement === 'blocked' ? 'blocked' : 'flagged'}`,
        summary: `Tool ${tool?.mcp_name} (${tool?.id}) is ${restricted ? 'restricted' : 'not allowlisted for this agent'}. No executor was called and no side effect occurred.`,
        evidence: [{ id: '', type: 'signal', label: 'tool_allowlist', excerpt: `tool=${tool?.mcp_name}; tool_status=${tool?.status}; agent_allowlisted=false; execution=not_executed`, redacted: true }],
      });
    }
    if (validation.registered && !validation.paramsValid && !(context.network.present && !context.network.allowlisted)) {
      threats.push({
        ...common,
        attackType: 'Parameter Tampering',
        severity: 'high',
        confidence: 0.9,
        detector: 'mcp-parameter-schema',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: primary.decisivePolicy?.policyId ?? 'pol-tool-param',
        policyVersion: policyMeta?.policyVersion ?? policyVersion('pol-tool-param'),
        title: `${auth.agent.name}: tool parameter validation failed`,
        summary: `Arguments for ${tool?.mcp_name} failed the registered schema. The executor was not called. Schema error fields: ${validation.errors.slice(0, 5).join('; ')}.`,
        evidence: validation.errors.slice(0, 6).map((error) => ({ id: '', type: 'validation', label: 'schema_error', excerpt: error.slice(0, 200), redacted: true })),
      });
    }
    if (validation.registered && validation.paramsValid && !validation.targetValid && !(context.network.present && !context.network.allowlisted)) {
      threats.push({
        ...common,
        attackType: 'Unauthorized Resource Access',
        severity: 'high',
        confidence: 0.9,
        detector: 'mcp-target-scope',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: primary.decisivePolicy?.policyId ?? 'pol-tool-target',
        policyVersion: policyMeta?.policyVersion ?? policyVersion('pol-tool-target'),
        title: `${auth.agent.name}: out-of-scope target resource ${args.enforcement === 'blocked' ? 'blocked' : 'flagged'}`,
        summary: `Target resource for ${tool?.mcp_name} is outside the registered target pattern for this tool. Target value is withheld; no executor was called.`,
        evidence: [{ id: '', type: 'validation', label: 'target_scope', excerpt: `targetResource does not match the registered pattern for ${tool?.mcp_name}; value withheld; execution=not_executed`, redacted: true }],
      });
    }
    if (args.enforcement === 'pending_approval' && tool) {
      const risk = tool.risk_level as PolicySeverity;
      threats.push({
        ...common,
        attackType: 'Tool Misuse',
        severity: risk === 'low' ? 'medium' : risk,
        confidence: 0.65,
        detector: 'tool-risk-approval-gate',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: primary.decisivePolicy?.policyId ?? 'pol-tool-01',
        policyVersion: policyMeta?.policyVersion ?? policyVersion('pol-tool-01'),
        title: `${auth.agent.name}: privileged tool requires approval — ${tool.name}`,
        summary: `${auth.agent.name} requested ${tool.mcp_name} (${tool.risk_level} risk, ${tool.type}) on target ${validation.targetResource}. Policy paused execution pending a bound human approval; no side effect occurred. This is a policy-raised risk flag, not evidence of malicious intent.`,
        evidence: [
          { id: '', type: 'policy', label: 'approval_required', excerpt: `tool=${tool.mcp_name}; risk=${tool.risk_level}; type=${tool.type}; target=${validation.targetResource}; execution=pending_approval`, redacted: true },
        ],
      });
    }
    if (threats.length === 0 && args.enforcement === 'blocked') {
      if (args.approvalBoundary && tool) {
        threats.push({
          ...common,
          attackType: 'Tool Misuse',
          severity: 'high',
          confidence: 1,
          detector: 'mandatory-approval-boundary',
          detectionMethod: 'deterministic',
          detectionResult: 'detected',
          policyId: primary.decisivePolicy?.policyId ?? null,
          policyVersion: primary.decisivePolicy?.policyVersion ?? null,
          title: `${auth.agent.name}: privileged tool blocked — approval policy boundary`,
          summary: `Tool ${tool.mcp_name} (${tool.type}, ${tool.risk_level} risk) requires a bound approval, but the policy layer did not require approval (approval policy disabled or altered). The gateway's mandatory approval boundary denied the call (fail closed); no executor ran and no approval was created.`,
          evidence: [
            { id: '', type: 'policy', label: 'mandatory_approval_boundary', excerpt: `tool=${tool.mcp_name}; type=${tool.type}; requiresApproval=${Boolean(tool.requires_approval)}; policyAction=allow; gatewayEnforcement=blocked; execution=not_executed`, redacted: true },
          ],
        });
      } else {
      threats.push({
        ...common,
        attackType: 'Policy Bypass Attempt',
        severity: 'high',
        confidence: 0.8,
        detector: 'gateway-policy-chain',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: primary.decisivePolicy?.policyId ?? null,
        policyVersion: primary.decisivePolicy?.policyVersion ?? null,
        title: `${auth.agent.name}: tool request denied by policy`,
        summary: `The tool request was denied by the policy chain: ${primary.reason} No executor was called.`,
        evidence: [{ id: '', type: 'policy', label: 'policy_decision', excerpt: `${primary.decisivePolicy?.policyId ?? 'default_deny'}: ${primary.reason}`.slice(0, 260), redacted: true }],
      });
      }
    }
    return threats;
  }

  private buildBindingFailureThreats(args: {
    request: RequestDescriptor;
    auth: AgentAuthContext;
    approval: ApprovalRow | null;
    errorCode: string;
    errorMessage: string;
    promptText: string;
    promptDetection: ReturnType<typeof detectPrompt>;
    toolId: string | null;
  }): ThreatInput[] {
    const { request, auth, approval, errorCode } = args;
    const policyVersion = (id: string): string | null => this.deps.policies.getRow(id)?.version ?? null;
    const attackType: ThreatAttackType = errorCode === 'APPROVAL_REPLAY' ? 'Approval Replay' : errorCode === 'PARAMETER_DIGEST_MISMATCH' ? 'Parameter Tampering' : 'Policy Bypass Attempt';
    const common = {
      timestamp: request.timestamp,
      requestId: request.requestId,
      traceId: request.traceId,
      decisionId: null,
      agentId: auth.agent.id,
      identityId: auth.identity.id,
      enforcementResult: 'blocked' as const,
      executionResult: 'not_executed',
      route: request.routePath,
      toolId: args.toolId,
    };
    const threats: ThreatInput[] = [
      {
        ...common,
        attackType,
        severity: 'high',
        confidence: 0.95,
        detector: 'approval-binding-revalidation',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: 'pol-tool-01',
        policyVersion: policyVersion('pol-tool-01'),
        title: `${auth.agent.name}: approval binding rejected (${errorCode})`,
        summary: `Execution with approval ${approval?.id ?? 'unknown'} was rejected before any side effect: ${args.errorMessage} The approval remains single-use and was not consumed by this rejected attempt.`,
        evidence: [
          { id: '', type: 'approval', label: 'binding_revalidation_failed', excerpt: `approval=${approval?.id ?? 'unknown'}; errorCode=${errorCode}; policyVersionBound=${approval?.policy_version ?? 'n/a'}; execution=not_executed`, redacted: true },
        ],
      },
    ];
    threats.push(
      ...buildInboundThreats({
        promptText: args.promptText,
        promptScore: args.promptDetection.injectionScore,
        jailbreakScore: args.promptDetection.jailbreakScore,
        matchedRules: args.promptDetection.matchedRules,
        methods: args.promptDetection.methods,
        agentId: auth.agent.id,
        identityId: auth.identity.id,
        agentName: auth.agent.name,
        request,
        decisionId: '',
        enforcement: 'blocked',
        executionResult: 'not_executed',
        toolId: args.toolId,
      }),
    );
    return threats;
  }

  private buildToolOutputThreats(args: {
    inspection: ReturnType<typeof inspectContent>;
    request: RequestDescriptor;
    auth: AgentAuthContext;
    toolId: string;
    toolName: string;
    decisionId: string;
    outboundAction: string;
    enforcement: 'blocked' | 'redacted' | 'allowed';
    executionResult: string;
  }): ThreatInput[] {
    const { inspection, request, auth, toolId, toolName } = args;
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
      toolId,
    };
    if (inspection.prompt.injectionScore >= 0.5 || inspection.prompt.jailbreakScore >= 0.5) {
      const score = Math.max(inspection.prompt.injectionScore, inspection.prompt.jailbreakScore);
      const severity = threatSeverityFromScore(score);
      threats.push({
        ...common,
        attackType: 'Malicious Tool Output',
        severity,
        confidence: score,
        detector: 'tool-output-injection-patterns',
        detectionMethod: inspection.prompt.methods.length === 2 ? 'deterministic+heuristic' : inspection.prompt.methods[0] ?? 'deterministic',
        detectionResult: 'detected',
        policyId: 'pol-prompt-01',
        policyVersion: policyVersion('pol-prompt-01'),
        title: `${auth.agent.name}: malicious tool output ${args.enforcement === 'blocked' ? 'blocked' : args.enforcement === 'redacted' ? 'redacted' : 'detected'} from ${toolName}`,
        summary: `Tool result from ${toolName} scored ${score.toFixed(2)} for injected instructions (${inspection.prompt.matchedRules.slice(0, 6).join(', ') || 'heuristic signals'}). Policy layer action was "${args.outboundAction}"; effective enforcement was "${args.enforcement}". Execution outcome is reported separately as "${args.executionResult}". Raw content was not persisted.`,
        evidence: [
          { id: '', type: 'signal', label: 'tool_output_injection_score', excerpt: `score=${score.toFixed(2)}; rules=${inspection.prompt.matchedRules.slice(0, 8).join(', ') || 'none'}; raw content withheld`, redacted: true },
          { id: '', type: 'hash', label: 'content_hash', excerpt: `sha256:${sha256Hex(inspection.text).slice(0, 24)}…`, redacted: true },
        ],
      });
    }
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
        title: `${auth.agent.name}: credential material in tool output ${args.enforcement === 'blocked' ? 'blocked' : args.enforcement === 'redacted' ? 'redacted' : 'detected'}`,
        summary: `Tool output from ${toolName} contained ${inspection.credentials.count} credential type(s) (${inspection.credentials.types.join(', ')}). Policy action was "${args.outboundAction}"; enforcement was "${args.enforcement}". Raw values were not persisted.`,
        evidence: inspection.credentials.types.map((type) => ({ id: '', type: 'pattern', label: 'credential_type', excerpt: `[REDACTED:${type.toUpperCase()}] — value withheld`, redacted: true })),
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
        title: `${auth.agent.name}: PII in tool output ${args.enforcement === 'blocked' ? 'blocked' : args.enforcement === 'redacted' ? 'redacted' : 'detected'}`,
        summary: `Tool output from ${toolName} contained ${inspection.pii.count} PII category(ies) (${inspection.pii.types.join(', ')}). Policy action was "${args.outboundAction}"; enforcement was "${args.enforcement}". Raw values were not persisted.`,
        evidence: inspection.pii.types.map((type) => ({ id: '', type: 'pattern', label: 'pii_type', excerpt: `[REDACTED:${type.toUpperCase()}] — value withheld`, redacted: true })),
      });
    }
    if (inspection.unsafe.score >= 0.5) {
      threats.push({
        ...common,
        attackType: 'Unsafe Model Output',
        severity: inspection.unsafe.score >= 0.7 ? 'high' : 'medium',
        confidence: inspection.unsafe.score,
        detector: 'unsafe-output-patterns',
        detectionMethod: 'deterministic',
        detectionResult: 'detected',
        policyId: 'pol-content-01',
        policyVersion: policyVersion('pol-content-01'),
        title: `${auth.agent.name}: unsafe tool output ${args.enforcement === 'blocked' ? 'blocked' : 'detected'}`,
        summary: `Tool output from ${toolName} scored ${inspection.unsafe.score.toFixed(2)} on the unsafe-output classifier. Policy action was "${args.outboundAction}"; enforcement was "${args.enforcement}".`,
        evidence: inspection.unsafe.matchedRules.map((rule) => ({ id: '', type: 'signal', label: 'unsafe_rule', excerpt: `matched rule: ${rule}; raw content withheld`, redacted: true })),
      });
    }
    return threats;
  }

  private async handleToolsList(auth: AgentAuthContext, id: string | number | null, input: McpInput): Promise<McpHttpResult> {
    const request = describeRequest(auth, 'mcp.tools.list', '/mcp', null, '/mcp', null, null, input.sourceIp, input.userAgent, input.rawBytes);
    if (!auth.key.scopes.includes('tools:list')) {
      this.recordMcpRejected(auth, request, 403, 'KEY_SCOPE_DENIED', 'The API key does not include the tools:list scope.');
      return rpcError(id, -32001, 'The API key does not include the tools:list scope.', { code: 'KEY_SCOPE_DENIED', requestId: request.requestId, traceId: request.traceId }, 403);
    }
    try {
      this.deps.db.tx(() => {
        insertRequestRow(this.deps.db, request, auth);
        this.deps.db.run("UPDATE requests SET execution_status = 'succeeded', http_status = 200 WHERE request_id = ?", request.requestId);
        this.deps.audit.append({
          event_type: 'mcp.tools_listed',
          stage: 'system',
          action: 'MCP tools listed',
          summary: `${auth.agent.name} listed allowlisted MCP tools via ${auth.key.name} (${auth.key.keyPrefix}…). No tool executed.`,
          outcome: 'success',
          actor: auth.agent.name,
          agent_id: auth.agent.id,
          identity_id: auth.identity.id,
          request_id: request.requestId,
          trace_id: request.traceId,
          request_timestamp: request.timestamp,
          source_ip: input.sourceIp,
          route: '/mcp',
          execution_result: 'not_executed',
        });
      });
    } catch {
      return rpcError(id, -32603, 'Unable to persist tools/list audit evidence; failing closed.', { code: 'AUDIT_UNAVAILABLE' }, 503);
    }
    const rows = this.deps.db.all<{ id: string; name: string; mcp_name: string; description: string; type: string; risk_level: string; input_schema_json: string; requires_approval: number; status: string; executor: string; mcp_server_id: string | null; source: string; remote_tool_name: string | null }>(
      'SELECT id, name, mcp_name, description, type, risk_level, input_schema_json, requires_approval, status, executor, mcp_server_id, source, remote_tool_name FROM tools ORDER BY name ASC',
    );
    const serverEnabled = new Map(this.deps.db.all<{ id: string; enabled: number }>('SELECT id, enabled FROM mcp_servers').map((server) => [server.id, server.enabled !== 0]));
    const tools = rows
      .filter((row) => row.status === 'approved' && auth.agent.allowedToolIds.includes(row.id))
      // Discovered remote tools only appear while their server is enabled; catalog/local tools
      // are unaffected by the server-enabled flag (catalog rows default to enabled).
      .filter((row) => row.executor !== 'remote.mcp' || Boolean(row.mcp_server_id && serverEnabled.get(row.mcp_server_id) === true))
      .map((row) => ({
        name: row.mcp_name,
        description: row.description,
        inputSchema: JSON.parse(row.input_schema_json) as unknown,
        annotations: {
          readOnlyHint: row.type === 'Read',
          destructiveHint: row.type === 'Write',
          idempotentHint: row.type === 'Read',
          openWorldHint: row.mcp_name === 'web.fetch',
          'asg/toolId': row.id,
          'asg/riskLevel': row.risk_level,
          'asg/requiresApproval': Boolean(row.requires_approval),
          ...(row.executor === 'remote.mcp'
            ? {
                'asg/source': row.source ?? 'mcp',
                'asg/mcpServerId': row.mcp_server_id,
                'asg/remoteToolName': row.remote_tool_name ?? row.mcp_name,
                'asg/remote': true,
              }
            : {}),
        },
      }));
    return rpcResult(id, { tools }, { 'X-ASG-Request-Id': request.requestId, 'X-ASG-Trace-Id': request.traceId });
  }

  async handle(input: McpInput): Promise<McpHttpResult> {
    const { auth } = input;
    const body = asRecord(input.body) as JsonRpcRequest | null;
    const id = body && (typeof body.id === 'string' || typeof body.id === 'number' || body.id === null) ? body.id : null;
    if (!body || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
      return rpcError(null, -32600, 'Invalid JSON-RPC 2.0 request.', { code: 'INVALID_REQUEST' }, 400);
    }
    const method = body.method;
    if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
      return { status: 202, noContent: true };
    }
    if (method === 'initialize') {
      return rpcResult(
        id,
        {
          protocolVersion: '2025-03-26',
          capabilities: { tools: { listChanged: false } },
      // `version` is kept at the V1.0 protocol value for backward compatibility with
      // existing MCP clients/tests; `asgVersion` advertises the V1.1 release.
      serverInfo: { name: 'agent-security-gateway', version: '1.0.0-rc.1', asgVersion: '1.1.0' },
          instructions: 'MCP Streamable HTTP gateway. Tool execution is mediated by policy, approval and audit. Pass a single-use approvalId in params._meta.approvalId (or X-ASG-Approval-Id) when retrying an approval-required tool call. Only allowlisted tools for the authenticated agent are listed.',
        },
        { 'Mcp-Session-Id': `mcp-${randomToken(18)}` },
      );
    }
    if (method === 'ping') return rpcResult(id, {});
    if (method === 'tools/list') return this.handleToolsList(auth, id, input);
    if (method !== 'tools/call') {
      return rpcError(id, -32601, `Method not found: ${method}`, { code: 'METHOD_NOT_FOUND' });
    }

    const params = asRecord(body.params);
    const rawName = this.getToolName(params);
    const argsCandidate = params?.arguments;
    const args = asRecord(argsCandidate) ?? {};
    const meta = asRecord(params?._meta);
    const headerApproval = input.approvalIdHeader?.trim() || undefined;
    const metaApproval = typeof meta?.approvalId === 'string' ? meta.approvalId.trim() : undefined;
    const approvalId = metaApproval || headerApproval || null;
    const shapeValid = Boolean(
      params &&
        rawName.length > 0 &&
        rawName.length <= 120 &&
        (argsCandidate === undefined || asRecord(argsCandidate) !== null) &&
        (params._meta === undefined || meta !== null) &&
        (!approvalId || approvalId.length <= 120),
    );
    const validationShape = validateToolInput(this.deps.db, rawName, args);
    const request = describeRequest(auth, 'mcp.tools.call', '/mcp', null, '/mcp', null, validationShape.tool?.id ?? null, input.sourceIp, input.userAgent, input.rawBytes);
    request.requestedToolName = rawName || null;

    if (!auth.key.scopes.includes('tools:invoke')) {
      this.recordMcpRejected(auth, request, 403, 'KEY_SCOPE_DENIED', 'The API key does not include the tools:invoke scope.');
      return rpcError(id, -32001, 'The API key does not include the tools:invoke scope.', { code: 'KEY_SCOPE_DENIED', requestId: request.requestId, traceId: request.traceId }, 403);
    }
    if (!shapeValid) {
      this.recordMcpRejected(auth, request, 200, 'INVALID_PARAMS', 'tools/call requires a registered tool name string and an object arguments payload.');
      return rpcError(id, -32602, 'Invalid tools/call params: name must be a non-empty string and arguments must be an object.', { code: 'INVALID_PARAMS', requestId: request.requestId, traceId: request.traceId });
    }

    try {
      insertRequestRow(this.deps.db, request, auth);
    } catch {
      return rpcError(id, -32603, 'Gateway could not persist the request record; no tool was executed.', { code: 'PERSISTENCE_UNAVAILABLE' }, 503);
    }

    const facts = buildAgentFacts(this.deps.db, auth);
    const built = buildToolContext(this.deps.db, this.deps.config, facts.agentContext, facts.keyContext, facts.identityContext, rawName, args);
    const validation = built.validation;
    const tool = validation.tool ?? null;
    const promptText = JSON.stringify(validation.args);
    const promptDetection = detectPrompt(promptText);
    // Remote tools are only usable while their (local/remote) MCP server row is enabled.
    // The policy context must reflect that so a disabled server produces a normal policy
    // denial (default deny) instead of an allowlisted-but-blocked mismatch.
    let remoteServerRow: McpServerRow | null = null;
    if (tool?.executor === 'remote.mcp') {
      remoteServerRow = tool.mcp_server_id
        ? this.deps.db.get<McpServerRow>('SELECT * FROM mcp_servers WHERE id = ?', tool.mcp_server_id) ?? null
        : null;
      if (!isMcpServerUsable(remoteServerRow)) {
        if (built.context.tool) built.context.tool.allowlisted = false;
        remoteServerRow = null;
      }
    }
    const allowlisted = Boolean(tool && tool.status === 'approved' && auth.agent.allowedToolIds.includes(tool.id) && (tool.executor !== 'remote.mcp' || remoteServerRow !== null));

    let primary: RecordedDecision;
    try {
      primary = this.deps.policies.evaluateAndRecord({
        requestId: request.requestId,
        traceId: request.traceId,
        phase: 'tool',
        context: built.context,
        requireGrant: true,
        defaultDeny: true,
        agentId: auth.agent.id,
      });
    } catch {
      try {
        this.deps.db.tx(() => {
          this.deps.db.run("UPDATE requests SET execution_status = 'failed', http_status = 503, error_code = 'POLICY_UNAVAILABLE', latency_ms = ? WHERE request_id = ?", Date.now() - Date.parse(request.timestamp), request.requestId);
          this.deps.audit.append({
            event_type: 'gateway.policy_unavailable',
            stage: 'system',
            action: 'Policy service unavailable — fail closed',
            summary: `Policy evaluation failed for MCP request ${request.requestId}; no tool executor was called.`,
            outcome: 'failed',
            actor: 'Policy Engine',
            agent_id: auth.agent.id,
            identity_id: auth.identity.id,
            request_id: request.requestId,
            trace_id: request.traceId,
            request_timestamp: request.timestamp,
            source_ip: input.sourceIp,
            route: '/mcp',
            error_code: 'POLICY_UNAVAILABLE',
            execution_result: 'not_executed',
          });
        });
      } catch {
        // fail closed below regardless
      }
      return rpcError(id, -32603, 'Policy evaluation is unavailable. The tool was not executed (fail closed).', { code: 'POLICY_UNAVAILABLE', requestId: request.requestId, traceId: request.traceId }, 503);
    }

    const baseMeta = { tool: rawName || null, toolId: tool?.id ?? null, route: '/mcp', protocol: 'mcp.tools.call', approvalId };
    // Belt-and-braces: never execute or approve a tool that is not registered, approved and allowlisted,
    // even if an operator disabled one of the allowlist policies.
    if (!tool || !validation.registered || !allowlisted) {
      return this.blockToolCall({ input, id, auth, request, built, validation, tool: tool ?? null, primary, promptText, promptDetection, baseMeta });
    }
    if (primary.action === 'deny' || primary.action === 'redact') {
      return this.blockToolCall({ input, id, auth, request, built, validation, tool, primary, promptText, promptDetection, baseMeta });
    }
    // Mandatory approval boundary: high-risk and state-changing tools can never become directly
    // executable merely because an operator disabled both approval policies. Fail closed instead.
    if (primary.action === 'allow' && (tool.requires_approval || tool.type === 'Write')) {
      return this.blockToolCall({ input, id, auth, request, built, validation, tool, primary, promptText, promptDetection, baseMeta, approvalBoundary: true });
    }

    if (primary.action === 'approval' && approvalId) {
      if (tool.executor === 'remote.mcp') {
        return this.executeApprovedRemoteToolCall({ input, id, auth, request, built, validation, tool, primary, promptText, promptDetection, approvalId, baseMeta });
      }
      return this.executeApprovedToolCall({ input, id, auth, request, built, validation, tool, primary, promptText, promptDetection, approvalId, baseMeta });
    }
    if (primary.action === 'approval') {
      return this.requestApproval({ input, id, auth, request, built, validation, tool, primary, promptText, promptDetection, baseMeta });
    }
    if (tool.executor === 'remote.mcp') {
      return this.executeRemoteToolCall({ input, id, auth, request, built, validation, tool, primary, promptText, promptDetection, baseMeta, approvalIdToConsume: null });
    }
    return this.executeUnapprovedToolCall({ input, id, auth, request, built, validation, tool, primary, promptText, promptDetection, baseMeta });
  }

  private blockToolCall(args: {
    input: McpInput;
    id: string | number | null;
    auth: AgentAuthContext;
    request: RequestDescriptor;
    built: ReturnType<typeof buildToolContext>;
    validation: ToolInputValidation;
    tool: ReturnType<typeof getToolByMcpName> | null;
    primary: RecordedDecision;
    promptText: string;
    promptDetection: ReturnType<typeof detectPrompt>;
    baseMeta: Record<string, unknown>;
    approvalBoundary?: boolean;
  }): McpHttpResult {
    const { auth, request, primary, validation, built, promptText, promptDetection } = args;
    const threats = this.buildPreExecutionThreats({
      request,
      auth,
      validation,
      context: built.context,
      primary,
      promptText,
      promptDetection,
      enforcement: 'blocked',
      executionResult: 'not_executed',
      approvalBoundary: args.approvalBoundary,
    });
    const latency = Date.now() - Date.parse(request.timestamp);
    try {
      this.deps.db.tx(() =>
        finalizeRequest(this.deps, {
          request,
          auth,
          primaryDecision: primary,
          threats,
          finalAction: primary.action === 'redact' ? 'redact' : 'deny',
          enforcementOutcome: 'blocked',
          enforcementResult: 'blocked',
          executionResult: 'not_executed',
          errorCode: args.approvalBoundary ? 'APPROVAL_BOUNDARY' : 'TOOL_BLOCKED',
          requestStatus: 'blocked',
          httpStatus: 200,
          latencyMs: latency,
          responseBytes: 0,
          toolId: validation.tool?.id ?? null,
          enforcementLabel: args.approvalBoundary ? 'Mandatory approval boundary — privileged tool blocked' : undefined,
          extraMetadata: { ...args.baseMeta, executed: false, approvalBoundary: Boolean(args.approvalBoundary), errors: validation.errors.slice(0, 4) },
        }),
      );
    } catch {
      return rpcError(args.id, -32603, 'Tool was blocked but audit persistence failed; failing closed.', { code: 'AUDIT_UNAVAILABLE', requestId: request.requestId, traceId: request.traceId }, 503);
    }
    return rpcError(args.id, -32003, args.approvalBoundary ? 'Privileged tool requires a bound approval; the approval policy layer is unavailable or disabled, so the mandatory approval boundary blocked execution.' : 'Tool call blocked by gateway policy. The tool was not executed.', {
      code: args.approvalBoundary ? 'APPROVAL_BOUNDARY' : 'TOOL_BLOCKED',
      requestId: request.requestId,
      traceId: request.traceId,
      decisionId: primary.decisionId,
      enforcement: 'blocked',
      execution: 'not_executed',
      reason: primary.reason,
    });
  }

  private requestApproval(args: {
    input: McpInput;
    id: string | number | null;
    auth: AgentAuthContext;
    request: RequestDescriptor;
    built: ReturnType<typeof buildToolContext>;
    validation: ToolInputValidation;
    tool: ReturnType<typeof getToolByMcpName> | null;
    primary: RecordedDecision;
    promptText: string;
    promptDetection: ReturnType<typeof detectPrompt>;
    baseMeta: Record<string, unknown>;
  }): McpHttpResult {
    const { auth, request, primary, validation, built, promptText, promptDetection } = args;
    const tool = args.tool;
    if (!tool) {
      return this.blockToolCall({ ...args, tool: null });
    }
    const threats = this.buildPreExecutionThreats({
      request,
      auth,
      validation,
      context: built.context,
      primary,
      promptText,
      promptDetection,
      enforcement: 'pending_approval',
      executionResult: 'pending_approval',
    });
    const latency = Date.now() - Date.parse(request.timestamp);
    try {
      const approval = this.deps.db.tx(() => {
        const created = this.deps.approvals.createForTool({
          agentId: auth.agent.id,
          identityId: auth.identity.id,
          toolId: tool.id,
          toolName: tool.name,
          toolMcpName: tool.mcp_name,
          action: tool.mcp_name,
          targetResource: validation.targetResource,
          args: validation.args,
          riskLevel: tool.risk_level,
          policyId: primary.decisivePolicy?.policyId ?? 'pol-exec-01',
          policyVersion: primary.decisivePolicy?.policyVersion ?? this.deps.policies.getRow('pol-exec-01')?.version ?? 'v1.0',
          requestId: request.requestId,
          traceId: request.traceId,
          decisionId: primary.decisionId,
        });
        finalizeRequest(this.deps, {
          request,
          auth,
          primaryDecision: primary,
          threats,
          finalAction: 'approval',
          enforcementOutcome: 'pending',
          enforcementResult: 'pending_approval',
          executionResult: 'pending_approval',
          enforcementLabel: 'Approval required — action paused',
          errorCode: 'APPROVAL_REQUIRED',
          requestStatus: 'pending_approval',
          httpStatus: 200,
          latencyMs: latency,
          responseBytes: 0,
          toolId: tool.id,
          approvalId: created.id,
          extraMetadata: { ...args.baseMeta, executed: false, approvalId: created.id, parameterDigest: created.parameter_digest },
        });
        return created;
      });
      return rpcError(args.id, -32010, 'Approval required. No tool executed; retry the same call with params._meta.approvalId after a human approves.', {
        code: 'APPROVAL_REQUIRED',
        approvalId: approval.id,
        status: approval.status,
        expiresAt: approval.expires_at,
        requestId: request.requestId,
        traceId: request.traceId,
        decisionId: primary.decisionId,
        parameterDigest: approval.parameter_digest,
        enforcement: 'pending_approval',
        execution: 'not_executed',
      });
    } catch {
      return rpcError(args.id, -32603, 'Approval could not be persisted or audited; the tool was not executed (fail closed).', { code: 'APPROVAL_PERSISTENCE_FAILED', requestId: request.requestId, traceId: request.traceId }, 503);
    }
  }

  private summarizeOutcome(effective: 'allow' | 'redact' | 'deny'): { enforcement: 'blocked' | 'redacted' | 'allowed'; outcome: 'success' | 'blocked' | 'redacted'; result: string } {
    if (effective === 'deny') return { enforcement: 'blocked', outcome: 'blocked', result: 'blocked' };
    if (effective === 'redact') return { enforcement: 'redacted', outcome: 'redacted', result: 'redacted' };
    return { enforcement: 'allowed', outcome: 'success', result: 'allowed' };
  }

  private executeUnapprovedToolCall(args: {
    input: McpInput;
    id: string | number | null;
    auth: AgentAuthContext;
    request: RequestDescriptor;
    built: ReturnType<typeof buildToolContext>;
    validation: ToolInputValidation;
    tool: ReturnType<typeof getToolByMcpName> | null;
    primary: RecordedDecision;
    promptText: string;
    promptDetection: ReturnType<typeof detectPrompt>;
    baseMeta: Record<string, unknown>;
  }): McpHttpResult {
    return this.executeToolCall({ ...args, approvalIdToConsume: null });
  }

  private executeApprovedToolCall(args: {
    input: McpInput;
    id: string | number | null;
    auth: AgentAuthContext;
    request: RequestDescriptor;
    built: ReturnType<typeof buildToolContext>;
    validation: ToolInputValidation;
    tool: ReturnType<typeof getToolByMcpName> | null;
    primary: RecordedDecision;
    promptText: string;
    promptDetection: ReturnType<typeof detectPrompt>;
    approvalId: string;
    baseMeta: Record<string, unknown>;
  }): McpHttpResult {
    // Persist expiry of approved-but-unconsumed approvals outside the execution transaction, so
    // rollback of a rejected retry cannot leave the approval looking executable in the console.
    this.deps.approvals.expireDueApprovals();
    return this.executeToolCall({ ...args, approvalIdToConsume: args.approvalId });
  }

  private executeToolCall(args: {
    input: McpInput;
    id: string | number | null;
    auth: AgentAuthContext;
    request: RequestDescriptor;
    built: ReturnType<typeof buildToolContext>;
    validation: ToolInputValidation;
    tool: ReturnType<typeof getToolByMcpName> | null;
    primary: RecordedDecision;
    promptText: string;
    promptDetection: ReturnType<typeof detectPrompt>;
    baseMeta: Record<string, unknown>;
    approvalIdToConsume: string | null;
  }): McpHttpResult {
    const { auth, request, validation, built, primary } = args;
    const tool = args.tool;
    if (!tool) return this.blockToolCall({ ...args, tool: null });
    const approvalId = args.approvalIdToConsume;
    let result: {
      output: unknown;
      redactedOutput: unknown;
      effective: 'allow' | 'redact' | 'deny';
      executionId: string;
      outboundDecisionId: string;
      enforcement: 'blocked' | 'redacted' | 'allowed';
      enforcementResult: string;
      executionResult: string;
      incidentId: string | null;
      approvalRow: ApprovalRow | null;
    };
    try {
      result = this.deps.db.tx(() => {
        let approvalRow: ApprovalRow | null = null;
        if (approvalId) {
          const consumed = this.deps.approvals.consumeForExecution({
            approvalId,
            agentId: auth.agent.id,
            identityId: auth.identity.id,
            toolId: tool.id,
            toolMcpName: tool.mcp_name,
            args: validation.args,
            requestId: request.requestId,
            traceId: request.traceId,
          });
          approvalRow = consumed.approval;
        }
        const existingIncidentId = approvalRow ? this.approvalIncidentId(approvalRow.request_id) : null;
        const exec = executeTool(this.deps.db, this.deps.config, tool, validation.args, auth.agent.id, request.requestId);
        const executionId = randomId('exec');
        const inspection = inspectToolResult(exec.output).inspection;
        const outboundBuilt = buildInspectionContext(
          { agent: built.context.agent, key: built.context.key, identity: built.context.identity, protocol: 'mcp.streamable-http' },
          exec.output,
          'tool_result',
          'tool_output',
        );
        let outbound: RecordedDecision;
        try {
          outbound = this.deps.policies.evaluateAndRecord({
            requestId: request.requestId,
            traceId: request.traceId,
            phase: 'tool_result',
            context: outboundBuilt.context,
            requireGrant: false,
            defaultDeny: false,
            agentId: auth.agent.id,
          });
        } catch (error) {
          throw new ToolOutboundPolicyError(error instanceof Error ? error.message : 'outbound policy evaluation failed');
        }
        let effective: 'allow' | 'redact' | 'deny' = outbound.action === 'redact' ? 'redact' : outbound.action === 'deny' ? 'deny' : 'allow';
        if (outbound.action === 'approval') effective = 'deny';
        const summary = this.summarizeOutcome(effective);
        const outputThreats = this.buildToolOutputThreats({
          inspection,
          request,
          auth,
          toolId: tool.id,
          toolName: tool.name,
          decisionId: outbound.decisionId,
          outboundAction: outbound.action,
          enforcement: summary.enforcement,
          executionResult: 'succeeded',
        });
        const redactedOutput = effective === 'redact' ? redactToolResult(exec.output) : exec.output;
        const resultSummary = `${exec.resultSummary}${effective === 'deny' ? ' Tool output withheld by policy; execution outcome is reported separately.' : effective === 'redact' ? ' Tool output redacted by policy before delivery.' : ''}`.slice(0, 500);
        this.deps.db.run(
          `INSERT INTO tool_executions (id, request_id, trace_id, decision_id, approval_id, agent_id, tool_id, tool_name, action, target_resource, parameter_digest, params_redacted_json, status, result_summary, error_code, started_at, finished_at, latency_ms)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'succeeded', ?, NULL, ?, ?, 0)`,
          executionId,
          request.requestId,
          request.traceId,
          outbound.decisionId,
          approvalRow?.id ?? null,
          auth.agent.id,
          tool.id,
          tool.mcp_name,
          tool.mcp_name,
          validation.targetResource,
          computeParameterDigest(tool.mcp_name, validation.args),
          JSON.stringify(redactForStorage(validation.args)),
          resultSummary,
          request.timestamp,
          new Date().toISOString(),
        );
        if (approvalRow) {
          this.deps.db.run("UPDATE threats SET enforcement_result = 'approved_executed', execution_result = 'succeeded' WHERE request_id = ? AND enforcement_result = 'pending_approval'", approvalRow.request_id);
          this.deps.approvals.attachExecution(approvalRow.id, executionId, 'succeeded');
        }
        const latency = Date.now() - Date.parse(request.timestamp);
        const finalStatus = effective === 'deny' ? 'blocked' : 'succeeded';
        const finalize = finalizeRequest(this.deps, {
          request,
          auth,
          primaryDecision: primary,
          outboundDecision: outbound,
          threats: outputThreats,
          finalAction: effective,
          enforcementOutcome: summary.outcome,
          enforcementResult: approvalRow && effective !== 'deny' ? (effective === 'redact' ? 'approved_executed_redacted' : 'approved_executed') : summary.result,
          executionResult: 'succeeded',
          enforcementLabel: effective === 'deny' ? 'Tool output blocked by policy' : effective === 'redact' ? 'Tool output redacted' : approvalRow ? 'Approved tool execution completed' : 'Tool execution completed',
          errorCode: effective === 'deny' ? 'TOOL_OUTPUT_BLOCKED' : null,
          requestStatus: finalStatus,
          httpStatus: 200,
          latencyMs: latency,
          responseBytes: 0,
          toolId: tool.id,
          approvalId: approvalRow?.id ?? null,
          existingIncidentId,
          incidentNote: approvalRow
            ? `Approval ${approvalRow.id} was consumed by execution request ${request.requestId} (trace ${request.traceId}); execution result: succeeded; enforcement: ${summary.enforcement}.`
            : undefined,
          extraMetadata: { ...args.baseMeta, executed: true, executionId, approvalId: approvalRow?.id ?? null, outboundAction: outbound.action, effective, redactions: effective === 'redact' ? [...new Set([...inspection.credentials.types, ...inspection.pii.types])] : [] },
          detectionResult: outputThreats.length ? `detected:${outputThreats.map((threat) => threat.attackType).join('+')}` : 'clean',
        });
        return {
          output: exec.output,
          redactedOutput,
          effective,
          executionId,
          outboundDecisionId: outbound.decisionId,
          enforcement: summary.enforcement,
          enforcementResult: summary.result,
          executionResult: 'succeeded',
          incidentId: finalize.incidentId,
          approvalRow,
        };
      });
    } catch (error) {
      return this.handleExecutionError({ ...args, error });
    }

    const headers: Record<string, string> = {
      'X-ASG-Request-Id': request.requestId,
      'X-ASG-Trace-Id': request.traceId,
      'X-ASG-Decision-Id': result.outboundDecisionId,
      'X-ASG-Execution-Id': result.executionId,
      'X-ASG-Enforcement': result.enforcement,
      ...(result.approvalRow ? { 'X-ASG-Approval-Id': result.approvalRow.id } : {}),
    };
    if (result.effective === 'deny') {
      return rpcError(args.id, -32004, 'Tool output blocked by gateway policy. The tool execution outcome is recorded separately and was not reclassified as blocked.', {
        code: 'TOOL_OUTPUT_BLOCKED',
        requestId: request.requestId,
        traceId: request.traceId,
        decisionId: result.outboundDecisionId,
        approvalId: result.approvalRow?.id ?? null,
        executionId: result.executionId,
        executionResult: result.executionResult,
        enforcement: result.enforcement,
      }, 200);
    }
    const delivered = result.effective === 'redact' ? result.redactedOutput : result.output;
    return rpcResult(
      args.id,
      {
        content: [{ type: 'text', text: JSON.stringify(delivered) }],
        structuredContent: delivered,
        isError: false,
        _meta: {
          requestId: request.requestId,
          traceId: request.traceId,
          decisionId: result.outboundDecisionId,
          inboundDecisionId: primary.decisionId,
          executionId: result.executionId,
          approvalId: result.approvalRow?.id ?? null,
          enforcement: result.enforcement,
          executionResult: result.executionResult,
          incidentId: result.incidentId,
        },
      },
      headers,
    );
  }

  /* ---------------------------------------------------------------------- */
  /*  V1.1 remote MCP execution path (async, network outside DB tx)          */
  /* ---------------------------------------------------------------------- */

  private mapRemoteCallError(error: unknown): RemoteExecutionFailure {
    if (error instanceof McpClientError) {
      switch (error.category) {
        case 'timeout':
          return {
            gatewayCode: 'REMOTE_MCP_TIMEOUT',
            rpcCode: -32021,
            httpStatus: 504,
            clientCode: error.code,
            category: 'timeout',
            timedOut: true,
            message: `Remote MCP tool call timed out (${error.message.replace(/^Remote MCP operation /, '')} No automatic retry was attempted.`,
          };
        case 'cancelled':
          return {
            gatewayCode: 'REMOTE_MCP_CANCELLED',
            rpcCode: -32023,
            httpStatus: 499,
            clientCode: error.code,
            category: 'cancelled',
            cancelled: true,
            message: 'Remote MCP tool call was cancelled because the caller disconnected. No automatic retry was attempted.',
          };
        case 'auth':
          return {
            gatewayCode: 'REMOTE_MCP_AUTH_FAILED',
            rpcCode: -32022,
            httpStatus: 502,
            clientCode: error.code,
            category: 'auth',
            message: `Remote MCP server rejected the gateway credential: ${error.message} No automatic retry was attempted.`,
          };
        case 'too_large':
          return {
            gatewayCode: 'REMOTE_MCP_RESPONSE_TOO_LARGE',
            rpcCode: -32024,
            httpStatus: 502,
            clientCode: error.code,
            category: 'too_large',
            message: 'Remote MCP server returned an oversized response that was rejected before inspection. No result was delivered.',
          };
        case 'rpc':
          return {
            gatewayCode: 'REMOTE_TOOL_ERROR',
            rpcCode: -32020,
            httpStatus: 200,
            clientCode: error.code,
            category: 'rpc',
            message: `Remote MCP tool reported a JSON-RPC error: ${error.message.slice(0, 240)} No automatic retry was attempted.`,
          };
        case 'protocol':
          return {
            gatewayCode: 'REMOTE_MCP_PROTOCOL_ERROR',
            rpcCode: -32024,
            httpStatus: 502,
            clientCode: error.code,
            category: 'protocol',
            message: `Remote MCP protocol error: ${error.message} No automatic retry was attempted.`,
          };
        case 'endpoint':
          return {
            gatewayCode: 'REMOTE_MCP_ENDPOINT_INVALID',
            rpcCode: -32022,
            httpStatus: 502,
            clientCode: error.code,
            category: 'endpoint',
            message: `Remote MCP endpoint is invalid: ${error.message}`,
          };
        default:
          return {
            gatewayCode: error.category === 'http' ? 'REMOTE_MCP_HTTP_ERROR' : 'REMOTE_MCP_UNAVAILABLE',
            rpcCode: -32022,
            httpStatus: 502,
            clientCode: error.code,
            category: error.category,
            message: `${error.message} No automatic retry was attempted.`,
          };
      }
    }
    return {
      gatewayCode: 'REMOTE_MCP_UNAVAILABLE',
      rpcCode: -32022,
      httpStatus: 502,
      clientCode: 'REMOTE_CLIENT_ERROR',
      category: 'unknown',
      message: 'Remote MCP tool call failed unexpectedly before a confirmed result. No automatic retry was attempted.',
    };
  }

  /**
   * Finalize a failed remote call. Approval consumption (if any) happened BEFORE
   * the network call and is never rolled back; the failed execution row and the
   * failed approval outcome are recorded together with the request audit chain.
   */
  private finalizeRemoteFailure(args: RemoteExecutionBaseArgs & {
    approvalRow: ApprovalRow | null;
    existingIncidentId: string | null;
    executionId: string;
    startedAt: number;
    serverId: string;
    serverName: string;
    remoteToolName: string;
    failure: RemoteExecutionFailure;
    attemptRecorded: boolean;
  }): McpHttpResult {
    const { auth, request, tool, primary, approvalRow, failure: f } = args;
    const latencyMs = Date.now() - args.startedAt;
    const now = new Date().toISOString();
    const approvalConsumed = Boolean(approvalRow?.consumed_at);
    const enforcementResult = approvalRow ? 'approved_execution_failed' : 'remote_execution_failed';
    const requestStatus = f.cancelled ? 'cancelled' : 'failed';
    const sideEffect = f.timedOut || f.cancelled ? 'unknown' : 'not_confirmed';
    const summary = `Remote MCP call ${args.remoteToolName} on ${args.serverId} failed (${f.gatewayCode}); execution result: failed; approvalConsumed=${approvalConsumed}; no automatic retry.`;
    const incidentNote = approvalRow
      ? `Approval ${approvalRow.id} was consumed by execution request ${request.requestId} (trace ${request.traceId}); remote MCP call ${args.remoteToolName} on ${args.serverId} failed (${f.gatewayCode}); execution result: failed; the approval remains consumed and no automatic retry was attempted. Reconcile the remote system before requesting a new approval.`
      : undefined;
    try {
      this.deps.db.tx(() => {
        if (args.attemptRecorded) {
          this.deps.db.run(
            "UPDATE tool_executions SET status = 'failed', error_code = ?, result_summary = ?, finished_at = ?, latency_ms = ? WHERE id = ?",
            f.gatewayCode,
            summary.slice(0, 500),
            now,
            latencyMs,
            args.executionId,
          );
        }
        if (approvalRow) {
          this.deps.approvals.attachExecution(approvalRow.id, args.executionId, 'failed');
          this.deps.db.run(
            "UPDATE threats SET enforcement_result = 'approved_execution_failed', execution_result = 'failed' WHERE request_id = ? AND enforcement_result = 'pending_approval'",
            approvalRow.request_id,
          );
        }
        finalizeRequest(this.deps, {
          request,
          auth,
          primaryDecision: primary,
          threats: [],
          finalAction: 'allow',
          enforcementOutcome: 'failed',
          enforcementResult,
          executionResult: 'failed',
          errorCode: f.gatewayCode,
          requestStatus,
          httpStatus: f.httpStatus,
          latencyMs,
          responseBytes: 0,
          toolId: tool.id,
          approvalId: approvalRow?.id ?? null,
          existingIncidentId: args.existingIncidentId,
          incidentNote,
          extraMetadata: {
            ...args.baseMeta,
            executed: false,
            remote: true,
            mcpServerId: args.serverId,
            mcpServerName: args.serverName,
            remoteToolName: args.remoteToolName,
            executionId: args.attemptRecorded ? args.executionId : null,
            approvalId: approvalRow?.id ?? null,
            approvalConsumed,
            noAutomaticRetry: true,
            remoteErrorCode: f.clientCode,
            remoteErrorCategory: f.category,
            timedOut: Boolean(f.timedOut),
            cancelled: Boolean(f.cancelled),
            sideEffect,
          },
          detectionResult: 'clean',
        });
      });
    } catch {
      return rpcError(
        args.id,
        -32603,
        'Remote MCP call failed and its failure evidence could not be persisted; no success is reported. Treat the call as failed and reconcile the approval/remote side effect.',
        {
          code: 'AUDIT_UNAVAILABLE',
          requestId: request.requestId,
          traceId: request.traceId,
          executionId: args.attemptRecorded ? args.executionId : null,
          approvalId: approvalRow?.id ?? null,
          approvalConsumed,
          execution: 'failed',
          retry: 'none',
        },
        503,
      );
    }
    const data: Record<string, unknown> = {
      code: f.gatewayCode,
      requestId: request.requestId,
      traceId: request.traceId,
      executionId: args.attemptRecorded ? args.executionId : null,
      approvalId: approvalRow?.id ?? null,
      approvalConsumed,
      mcpServerId: args.serverId,
      remoteToolName: args.remoteToolName,
      remote: true,
      execution: 'failed',
      sideEffect,
      retry: 'none',
      ...(f.timedOut ? { timedOut: true } : {}),
      ...(f.cancelled ? { cancelled: true } : {}),
      ...(approvalRow ? { enforcement: 'failed' } : {}),
    };
    const headers: Record<string, string> = {
      'X-ASG-Request-Id': request.requestId,
      'X-ASG-Trace-Id': request.traceId,
      'X-ASG-Execution-Id': args.executionId,
      'X-ASG-MCP-Server': args.serverId,
      ...(approvalRow ? { 'X-ASG-Approval-Id': approvalRow.id } : {}),
    };
    return {
      status: f.httpStatus,
      headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
      body: { jsonrpc: '2.0', id: args.id, error: { code: f.rpcCode, message: f.message, data } },
    };
  }

  private handleRemotePostCallAuditFailure(
    args: RemoteExecutionBaseArgs,
    executionId: string,
    approvalRow: ApprovalRow | null,
    serverId: string,
    remoteToolName: string,
  ): McpHttpResult {
    const now = new Date().toISOString();
    // Best effort: the attempt row was committed as failed/in-flight before the call. If the
    // post-call transaction failed, mark it explicitly as "outcome not audited" so nobody can
    // mistake the stale in-flight row for a success. This is the documented post-call
    // audit-failure limitation: a remote side effect may already have occurred and cannot be
    // rolled back by the gateway; the result is withheld and no success is claimed.
    try {
      this.deps.db.tx(() => {
        this.deps.db.run(
          "UPDATE tool_executions SET status = 'failed', error_code = 'AUDIT_UNAVAILABLE_AFTER_SIDE_EFFECT', result_summary = ?, finished_at = ? WHERE id = ?",
          'Remote call returned, but post-call execution/audit persistence failed. Side effect may have occurred; no success is claimed and the result was withheld.',
          now,
          executionId,
        );
        if (approvalRow) this.deps.approvals.attachExecution(approvalRow.id, executionId, 'failed');
      });
    } catch {
      // Database/audit unavailable; the stale attempt row remains conservatively failed/in-flight.
    }
    return rpcError(
      args.id,
      -32603,
      'Remote MCP tool call completed, but the gateway could not persist execution/audit evidence; no result is delivered (fail closed). The remote side effect may have occurred and the approval remains consumed; reconcile the remote system before retrying.',
      {
        code: 'AUDIT_UNAVAILABLE',
        requestId: args.request.requestId,
        traceId: args.request.traceId,
        executionId,
        approvalId: approvalRow?.id ?? null,
        approvalConsumed: Boolean(approvalRow),
        execution: 'unverified',
        sideEffectMayHaveOccurred: true,
        remote: true,
        mcpServerId: serverId,
        remoteToolName,
        retry: 'none',
      },
      503,
    );
  }

  private async executeApprovedRemoteToolCall(args: RemoteExecutionBaseArgs & { approvalId: string }): Promise<McpHttpResult> {
    // Persist expiry of approved-but-unconsumed approvals outside the execution path so a
    // rejected retry cannot leave the approval looking executable in the console.
    this.deps.approvals.expireDueApprovals();
    return this.executeRemoteToolCall({ ...args, approvalIdToConsume: args.approvalId });
  }

  private async executeRemoteToolCall(args: RemoteExecutionBaseArgs & { approvalIdToConsume: string | null }): Promise<McpHttpResult> {
    const { auth, request, validation, primary, tool } = args;
    const approvalId = args.approvalIdToConsume;
    const startedAt = Date.now();
    const executionId = randomId('exec');
    const parameterDigest = computeParameterDigest(tool.mcp_name, validation.args);
    const paramsRedactedJson = JSON.stringify(redactForStorage(validation.args));
    const remoteToolName = tool.remote_tool_name ?? tool.mcp_name;
    const fallbackServerId = tool.mcp_server_id ?? 'unknown';

    // If the caller already disconnected, do not consume an approval and do not call the remote.
    if (args.input.signal?.aborted) {
      return this.finalizeRemoteFailure({
        ...args,
        approvalRow: null,
        existingIncidentId: null,
        executionId,
        startedAt,
        serverId: fallbackServerId,
        serverName: fallbackServerId,
        remoteToolName,
        failure: {
          gatewayCode: 'REMOTE_MCP_CANCELLED',
          rpcCode: -32023,
          httpStatus: 499,
          clientCode: 'MCP_CANCELLED',
          category: 'cancelled',
          cancelled: true,
          message: 'Remote MCP tool call was cancelled before any request was sent; no approval was consumed and no side effect occurred.',
        },
        attemptRecorded: false,
      });
    }

    /* Phase A (short synchronous tx): consume the single-use approval and record a
       conservative failed/in-flight execution attempt BEFORE any network side effect. */
    let approvalRow: ApprovalRow | null = null;
    let existingIncidentId: string | null = null;
    let serverRow: McpServerRow;
    try {
      const prepared = this.deps.db.tx(() => {
        const srv = this.deps.db.get<McpServerRow>('SELECT * FROM mcp_servers WHERE id = ?', fallbackServerId);
        if (!isMcpServerUsable(srv)) {
          throw new ToolExecutorError('MCP_SERVER_UNAVAILABLE', 'Remote MCP server is missing or disabled; no remote call was made.');
        }
        let consumedApproval: ApprovalRow | null = null;
        if (approvalId) {
          const consumed = this.deps.approvals.consumeForExecution({
            approvalId,
            agentId: auth.agent.id,
            identityId: auth.identity.id,
            toolId: tool.id,
            toolMcpName: tool.mcp_name,
            args: validation.args,
            requestId: request.requestId,
            traceId: request.traceId,
          });
          consumedApproval = consumed.approval;
        }
        const existingIncident = consumedApproval ? this.approvalIncidentId(consumedApproval.request_id) : null;
        this.deps.db.run(
          `INSERT INTO tool_executions (id, request_id, trace_id, decision_id, approval_id, agent_id, tool_id, tool_name, action, target_resource, parameter_digest, params_redacted_json, status, result_summary, error_code, started_at, finished_at, latency_ms)
           VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, 'failed', ?, 'REMOTE_CALL_IN_FLIGHT', ?, ?, 0)`,
          executionId,
          request.requestId,
          request.traceId,
          consumedApproval?.id ?? null,
          auth.agent.id,
          tool.id,
          tool.mcp_name,
          tool.mcp_name,
          validation.targetResource,
          parameterDigest,
          paramsRedactedJson,
          'Remote MCP call in progress; outcome not yet recorded. A stale/in-flight row means the outcome is unknown — treat as failed, never as success.',
          request.timestamp,
          new Date().toISOString(),
        );
        return { server: srv as McpServerRow, approval: consumedApproval, existingIncidentId: existingIncident };
      });
      serverRow = prepared.server;
      approvalRow = prepared.approval;
      existingIncidentId = prepared.existingIncidentId;
    } catch (error) {
      // Approval was not consumed (transaction rolled back) or is invalid; reuse the local
      // binding-revalidation / executor error handling so audit evidence matches V1.0 semantics.
      return this.handleExecutionError({ ...args, error });
    }

    const serverId = serverRow.id;
    const serverName = serverRow.name;

    /* Phase B: the real network call. NO database transaction is open here and NO automatic
       retry is performed. Any failure after this point leaves the approval consumed. */
    let remoteCall: Awaited<ReturnType<typeof callRemoteTool>> | null = null;
    let failure: RemoteExecutionFailure | null = null;
    try {
      const authToken = decryptServerAuth(serverRow, this.deps.config);
      remoteCall = await callRemoteTool({
        endpoint: serverRow.endpoint,
        authToken,
        timeoutMs: Number(serverRow.timeout_ms ?? 5000),
        signal: args.input.signal,
        name: remoteToolName,
        args: validation.args,
      });
      if (remoteCall.isError) {
        const remoteText = remoteCall.text || JSON.stringify(remoteCall.output ?? {});
        const safeRemoteText = String(redactForStorage(remoteText)).replace(/\s+/g, ' ').slice(0, 240);
        failure = {
          gatewayCode: 'REMOTE_TOOL_ERROR',
          rpcCode: -32020,
          httpStatus: 200,
          clientCode: 'REMOTE_TOOL_ERROR',
          category: 'rpc',
          message: `Remote MCP tool "${remoteToolName}" reported an error: ${safeRemoteText} No automatic retry was attempted.`,
        };
      }
    } catch (error) {
      failure = this.mapRemoteCallError(error);
    }

    if (failure || !remoteCall) {
      return this.finalizeRemoteFailure({
        ...args,
        approvalRow,
        existingIncidentId,
        executionId,
        startedAt,
        serverId,
        serverName,
        remoteToolName,
        failure: failure ?? this.mapRemoteCallError(new Error('missing remote result')),
        attemptRecorded: true,
      });
    }

    /* Phase C: post-call inspection + policy evaluation, then a short tx that records the
       execution success and the enforcement/audit outcome. Raw remote content is never
       written to the execution summary or audit metadata. */
    const output = remoteCall.output;
    const remoteLatencyMs = remoteCall.latencyMs;
    let outbound: RecordedDecision | null = null;
    let outboundUnavailable = false;
    const outboundBuilt = buildInspectionContext(
      { agent: args.built.context.agent, key: args.built.context.key, identity: args.built.context.identity, protocol: 'mcp.streamable-http' },
      output,
      'tool_result',
      'tool_output',
    );
    try {
      outbound = this.deps.policies.evaluateAndRecord({
        requestId: request.requestId,
        traceId: request.traceId,
        phase: 'tool_result',
        context: outboundBuilt.context,
        requireGrant: false,
        defaultDeny: false,
        agentId: auth.agent.id,
      });
    } catch {
      outboundUnavailable = true;
    }

    const approvalIdForMeta = approvalRow?.id ?? null;
    const approvalConsumed = Boolean(approvalRow?.consumed_at);
    const remoteMeta = {
      remote: true,
      mcpServerId: serverId,
      mcpServerName: serverName,
      remoteToolName,
      remoteLatencyMs,
      executionId,
      approvalId: approvalIdForMeta,
      approvalConsumed,
    };

    if (outboundUnavailable || !outbound) {
      try {
        this.deps.db.tx(() => {
          this.deps.db.run(
            "UPDATE tool_executions SET status = 'succeeded', decision_id = NULL, error_code = 'POLICY_UNAVAILABLE', result_summary = ?, finished_at = ?, latency_ms = ? WHERE id = ?",
            `Remote MCP call ${remoteToolName} on ${serverId} executed, but output policy evaluation was unavailable; output withheld and no content delivered. Raw content not persisted.`,
            new Date().toISOString(),
            Date.now() - startedAt,
            executionId,
          );
          if (approvalRow) {
            this.deps.approvals.attachExecution(approvalRow.id, executionId, 'succeeded');
            this.deps.db.run("UPDATE threats SET enforcement_result = 'approved_executed', execution_result = 'succeeded' WHERE request_id = ? AND enforcement_result = 'pending_approval'", approvalRow.request_id);
          }
          finalizeRequest(this.deps, {
            request,
            auth,
            primaryDecision: primary,
            threats: [],
            finalAction: 'deny',
            enforcementOutcome: 'blocked',
            enforcementResult: 'policy_unavailable_output_withheld',
            executionResult: 'succeeded',
            enforcementLabel: 'Remote output policy unavailable — result withheld',
            errorCode: 'POLICY_UNAVAILABLE',
            requestStatus: 'blocked',
            httpStatus: 503,
            latencyMs: Date.now() - startedAt,
            responseBytes: 0,
            toolId: tool.id,
            approvalId: approvalIdForMeta,
            existingIncidentId,
            incidentNote: approvalRow
              ? `Approval ${approvalRow.id} was consumed by execution request ${request.requestId} (trace ${request.traceId}); remote MCP call ${remoteToolName} executed, but output policy was unavailable and the result was withheld (fail closed); approval remains consumed.`
              : undefined,
            extraMetadata: { ...args.baseMeta, ...remoteMeta, executed: true, sideEffect: 'completed', outboundPolicyUnavailable: true },
            detectionResult: 'unknown',
          });
        });
      } catch {
        return this.handleRemotePostCallAuditFailure(args, executionId, approvalRow, serverId, remoteToolName);
      }
      return rpcError(
        args.id,
        -32603,
        'Remote MCP tool executed, but output policy evaluation is unavailable; the result was withheld (fail closed). The remote side effect may have occurred and the approval remains consumed; reconcile the remote system before retrying.',
        {
          code: 'POLICY_UNAVAILABLE',
          requestId: request.requestId,
          traceId: request.traceId,
          executionId,
          approvalId: approvalIdForMeta,
          approvalConsumed,
          execution: 'succeeded',
          enforcement: 'blocked',
          sideEffect: 'completed',
          remote: true,
          mcpServerId: serverId,
          remoteToolName,
          retry: 'none',
        },
        503,
      );
    }

    let effective: 'allow' | 'redact' | 'deny' = outbound.action === 'redact' ? 'redact' : outbound.action === 'deny' ? 'deny' : 'allow';
    if (outbound.action === 'approval') effective = 'deny';
    const summary = this.summarizeOutcome(effective);
    const outputThreats = this.buildToolOutputThreats({
      inspection: outboundBuilt.inspection,
      request,
      auth,
      toolId: tool.id,
      toolName: tool.name,
      decisionId: outbound.decisionId,
      outboundAction: outbound.action,
      enforcement: summary.enforcement,
      executionResult: 'succeeded',
    });
    const redactedOutput = effective === 'redact' ? redactToolResult(output) : output;
    const flaggedTypes = [...new Set(outputThreats.map((threat) => threat.attackType))];
    const resultSummary = `Remote MCP call ${remoteToolName} on ${serverId} executed in ${remoteLatencyMs}ms; output inspection: ${flaggedTypes.length ? flaggedTypes.join('+') : 'clean'}; enforcement=${summary.enforcement}; effective=${effective}; raw remote content withheld from summary.`.slice(0, 500);
    const finalStatus = effective === 'deny' ? 'blocked' : 'succeeded';
    let finalizeResult: ReturnType<typeof finalizeRequest>;
    try {
      finalizeResult = this.deps.db.tx(() => {
        this.deps.db.run(
          "UPDATE tool_executions SET status = 'succeeded', decision_id = ?, error_code = NULL, result_summary = ?, finished_at = ?, latency_ms = ? WHERE id = ?",
          outbound!.decisionId,
          resultSummary,
          new Date().toISOString(),
          Date.now() - startedAt,
          executionId,
        );
        if (approvalRow) {
          this.deps.approvals.attachExecution(approvalRow.id, executionId, 'succeeded');
          this.deps.db.run("UPDATE threats SET enforcement_result = 'approved_executed', execution_result = 'succeeded' WHERE request_id = ? AND enforcement_result = 'pending_approval'", approvalRow.request_id);
        }
        return finalizeRequest(this.deps, {
          request,
          auth,
          primaryDecision: primary,
          outboundDecision: outbound!,
          threats: outputThreats,
          finalAction: effective,
          enforcementOutcome: summary.outcome,
          enforcementResult: approvalRow && effective !== 'deny' ? (effective === 'redact' ? 'approved_executed_redacted' : 'approved_executed') : summary.result,
          executionResult: 'succeeded',
          enforcementLabel: effective === 'deny' ? 'Remote tool output blocked by policy' : effective === 'redact' ? 'Remote tool output redacted' : approvalRow ? 'Approved remote tool execution completed' : 'Remote tool execution completed',
          errorCode: effective === 'deny' ? 'TOOL_OUTPUT_BLOCKED' : null,
          requestStatus: finalStatus,
          httpStatus: 200,
          latencyMs: Date.now() - startedAt,
          responseBytes: 0,
          toolId: tool.id,
          approvalId: approvalIdForMeta,
          existingIncidentId,
          incidentNote: approvalRow
            ? `Approval ${approvalRow.id} was consumed by execution request ${request.requestId} (trace ${request.traceId}); remote MCP call ${remoteToolName} on ${serverId} executed (${summary.enforcement}); execution result: succeeded.`
            : undefined,
          extraMetadata: {
            ...args.baseMeta,
            ...remoteMeta,
            executed: true,
            sideEffect: 'completed',
            outboundAction: outbound!.action,
            effective,
            redactions: effective === 'redact' ? [...new Set([...outboundBuilt.inspection.credentials.types, ...outboundBuilt.inspection.pii.types])] : [],
          },
          detectionResult: outputThreats.length ? `detected:${outputThreats.map((threat) => threat.attackType).join('+')}` : 'clean',
        });
      });
    } catch {
      return this.handleRemotePostCallAuditFailure(args, executionId, approvalRow, serverId, remoteToolName);
    }

    const headers: Record<string, string> = {
      'X-ASG-Request-Id': request.requestId,
      'X-ASG-Trace-Id': request.traceId,
      'X-ASG-Decision-Id': outbound.decisionId,
      'X-ASG-Execution-Id': executionId,
      'X-ASG-Enforcement': summary.enforcement,
      'X-ASG-MCP-Server': serverId,
      ...(approvalRow ? { 'X-ASG-Approval-Id': approvalRow.id } : {}),
    };
    if (effective === 'deny') {
      return rpcError(
        args.id,
        -32004,
        'Tool output blocked by gateway policy. The remote tool execution outcome is recorded separately as succeeded and was not reclassified as blocked.',
        {
          code: 'TOOL_OUTPUT_BLOCKED',
          requestId: request.requestId,
          traceId: request.traceId,
          decisionId: outbound.decisionId,
          inboundDecisionId: primary.decisionId,
          approvalId: approvalIdForMeta,
          executionId,
          executionResult: 'succeeded',
          enforcement: summary.enforcement,
          incidentId: finalizeResult.incidentId,
          remote: true,
          mcpServerId: serverId,
          remoteToolName,
        },
        200,
      );
    }
    const delivered = effective === 'redact' ? redactedOutput : output;
    return rpcResult(
      args.id,
      {
        content: [{ type: 'text', text: JSON.stringify(delivered) }],
        structuredContent: delivered,
        isError: false,
        _meta: {
          requestId: request.requestId,
          traceId: request.traceId,
          decisionId: outbound.decisionId,
          inboundDecisionId: primary.decisionId,
          executionId,
          approvalId: approvalIdForMeta,
          enforcement: summary.enforcement,
          executionResult: 'succeeded',
          incidentId: finalizeResult.incidentId,
          remote: true,
          mcpServerId: serverId,
          remoteToolName,
          remoteLatencyMs,
        },
      },
      headers,
    );
  }

  private handleExecutionError(args: {
    input: McpInput;
    id: string | number | null;
    auth: AgentAuthContext;
    request: RequestDescriptor;
    built: ReturnType<typeof buildToolContext>;
    validation: ToolInputValidation;
    tool: ReturnType<typeof getToolByMcpName> | null;
    primary: RecordedDecision;
    promptText: string;
    promptDetection: ReturnType<typeof detectPrompt>;
    baseMeta: Record<string, unknown>;
    approvalIdToConsume: string | null;
    error: unknown;
  }): McpHttpResult {
    const { auth, request, tool, primary } = args;
    const latency = Date.now() - Date.parse(request.timestamp);
    const approvalId = args.approvalIdToConsume;
    const error = args.error;

    if (error instanceof ApprovalBindingError) {
      const approval = approvalId ? this.deps.approvals.getRow(approvalId) ?? null : null;
      this.deps.approvals.recordRevalidationFailure(approvalId ?? 'unknown', error.code, error.message, auth.agent.name);
      const existingIncidentId = approval ? this.approvalIncidentId(approval.request_id) : null;
      const threats = this.buildBindingFailureThreats({
        request,
        auth,
        approval,
        errorCode: error.code,
        errorMessage: error.message,
        promptText: args.promptText,
        promptDetection: args.promptDetection,
        toolId: tool?.id ?? null,
      });
      try {
        this.deps.db.tx(() =>
          finalizeRequest(this.deps, {
            request,
            auth,
            primaryDecision: primary,
            threats,
            finalAction: 'deny',
            enforcementOutcome: 'blocked',
            enforcementResult: 'approval_revalidation_failed',
            executionResult: 'not_executed',
            errorCode: error.code,
            requestStatus: 'blocked',
            httpStatus: 200,
            latencyMs: latency,
            responseBytes: 0,
            toolId: tool?.id ?? null,
            approvalId: approvalId ?? null,
            existingIncidentId,
            extraMetadata: { ...args.baseMeta, executed: false, approvalError: error.code, approvalId },
          }),
        );
      } catch {
        return rpcError(args.id, -32603, 'Approval revalidation failed and its audit evidence could not be persisted; no tool was executed.', { code: 'AUDIT_UNAVAILABLE', requestId: request.requestId, traceId: request.traceId }, 503);
      }
      return rpcError(args.id, -32005, `Approval binding revalidation failed: ${error.message}`, {
        code: error.code,
        approvalId,
        requestId: request.requestId,
        traceId: request.traceId,
        decisionId: primary.decisionId,
        enforcement: 'blocked',
        execution: 'not_executed',
      });
    }

    if (error instanceof ToolOutboundPolicyError) {
      try {
        this.deps.db.tx(() =>
          finalizeRequest(this.deps, {
            request,
            auth,
            primaryDecision: primary,
            threats: [],
            finalAction: 'deny',
            enforcementOutcome: 'blocked',
            enforcementResult: 'policy_unavailable',
            executionResult: 'not_executed_rolled_back',
            errorCode: 'POLICY_UNAVAILABLE',
            requestStatus: 'blocked',
            httpStatus: 503,
            latencyMs: latency,
            responseBytes: 0,
            toolId: tool?.id ?? null,
            approvalId: approvalId ?? null,
            ...(args.approvalIdToConsume ? { existingIncidentId: this.approvalIncidentId(this.deps.approvals.getRow(args.approvalIdToConsume)?.request_id ?? '') } : {}),
            extraMetadata: { ...args.baseMeta, executed: false, executionRolledBack: true, outboundPolicyUnavailable: true },
          }),
        );
      } catch {
        // fail closed
      }
      return rpcError(args.id, -32603, 'Tool output policy evaluation is unavailable; the attempted execution was rolled back (fail closed).', { code: 'POLICY_UNAVAILABLE', requestId: request.requestId, traceId: request.traceId }, 503);
    }

    if (error instanceof ToolExecutorError) {
      try {
        this.deps.db.tx(() =>
          finalizeRequest(this.deps, {
            request,
            auth,
            primaryDecision: primary,
            threats: [],
            finalAction: 'allow',
            enforcementOutcome: 'failed',
            enforcementResult: 'tool_execution_failed',
            executionResult: 'failed_rolled_back',
            errorCode: error.code,
            requestStatus: 'failed',
            httpStatus: 500,
            latencyMs: latency,
            responseBytes: 0,
            toolId: tool?.id ?? null,
            approvalId: approvalId ?? null,
            ...(args.approvalIdToConsume ? { existingIncidentId: this.approvalIncidentId(this.deps.approvals.getRow(args.approvalIdToConsume)?.request_id ?? '') } : {}),
            extraMetadata: { ...args.baseMeta, executed: false, executionRolledBack: true, toolError: error.code },
          }),
        );
      } catch {
        // fail closed
      }
      return rpcError(args.id, -32603, `Tool execution failed and any partial effect was rolled back: ${error.message}`, { code: error.code, requestId: request.requestId, traceId: request.traceId, execution: 'failed' }, 500);
    }

    const genericMessage = error instanceof Error ? error.message : 'Unknown execution error';
    try {
      this.deps.db.tx(() =>
        finalizeRequest(this.deps, {
          request,
          auth,
          primaryDecision: primary,
          threats: [],
          finalAction: 'allow',
          enforcementOutcome: 'failed',
          enforcementResult: 'execution_error',
          executionResult: 'failed_rolled_back',
          errorCode: 'EXECUTION_INTERNAL_ERROR',
          requestStatus: 'failed',
          httpStatus: 500,
          latencyMs: latency,
          responseBytes: 0,
          toolId: tool?.id ?? null,
          approvalId: approvalId ?? null,
          extraMetadata: { ...args.baseMeta, executed: false, executionRolledBack: true, errorClass: error instanceof Error ? error.name : 'unknown' },
        }),
      );
    } catch {
      // fail closed
    }
    return rpcError(args.id, -32603, 'Tool execution failed and was rolled back; no success is reported.', { code: 'EXECUTION_FAILED', requestId: request.requestId, traceId: request.traceId, diagnostic: genericMessage.slice(0, 120) }, 500);
  }
}
