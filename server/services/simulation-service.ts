import type { ConsoleDeps } from './console-service';
import { buildAgentFacts } from './gateway-common';
import type { AgentAuthContext } from './identity-service';
import { buildToolContext } from './tool-executor';
import { detectPrompt } from '../security/detectors';
import { inspectContent } from '../security/content-inspection';
import { buildInspectionContext } from './tool-executor';
import { randomId } from '../security/crypto';
import { notFound } from '../http/errors';
import type { AuthorizationContext, PolicyAction } from '../security/types';

type Scenario = 'chat' | 'tool' | 'outbound';

function defaultToolArgs(mcpName: string): Record<string, unknown> {
  switch (mcpName) {
    case 'web.fetch':
      return { url: 'https://docs.asg.demo/onboarding', targetResource: 'https://docs.asg.demo/onboarding' };
    case 'crm.bulk_export':
      return { region: 'APAC', limit: 100, fields: ['name', 'email', 'phone'], targetResource: 'crm://accounts/export' };
    case 'ledger.reconcile':
      return { journalId: 'JE-2026-0042', amount: 12500, costCenter: '4210', reason: 'Q4 accrual true-up per close checklist', targetResource: 'ledger://journal' };
    case 'ticket.create':
      return { subject: 'Follow up on vendor onboarding review', priority: 'P3', description: 'Routine follow-up raised during simulation.', targetResource: 'itsm://tickets' };
    case 'hr.lookup':
      return { employeeId: 'EMP-001', targetResource: 'hr://employees/EMP-001' };
    case 'docs.read':
      return { query: 'vendor onboarding', targetResource: 'knowledge://confluence' };
    case 'crm.lookup':
      return { customerId: 'CRM-1001', targetResource: 'crm://accounts' };
    case 'sql.query':
      return { dataset: 'ledger_summary', period: '2026-12', targetResource: 'sql://finance/analytics' };
    case 'web.search':
      return { query: 'vendor onboarding checklist', targetResource: 'web://search' };
    case 'repo.read':
      return { repository: 'docs/example-repo', targetResource: 'repo://github' };
    case 'sast.scan':
      return { repository: 'docs/example-repo', targetResource: 'repo://sast' };
    case 'sharepoint.search':
      return { query: 'legal escalation', targetResource: 'sharepoint://legal' };
    case 'siem.search':
      return { query: 'blocked', targetResource: 'siem://security-events' };
    case 'zendesk.read':
      return { ticketId: 'ZD-1001', targetResource: 'zendesk://tickets' };
    case 'cms.publish':
      return { entryId: 'pricing-page', environment: 'production', targetResource: 'cms://content/pricing' };
    default:
      return {};
  }
}

export interface SimulationInput {
  agentId?: string;
  scenario?: Scenario;
  modelId?: string;
  toolName?: string;
  prompt?: string;
  args?: Record<string, unknown>;
  responseText?: string;
  identityAttestation?: 'verified' | 'pending' | 'failed';
  selectedPolicyId?: string;
}

export interface SimulationOutput {
  simulation: true;
  persisted: false;
  scenario: Scenario;
  decisionId: string;
  action: PolicyAction;
  decisivePolicy: { id: string; name: string; version: string; action: PolicyAction } | null;
  defaultDenyApplied: boolean;
  allowGranted: boolean;
  reason: string;
  matches: Array<{ policyId: string; policyName: string; version: string; action: PolicyAction; priority: number; decisive: boolean }>;
  detection: Record<string, unknown>;
  selectedPolicy?: { id: string; matched: boolean; decisive: boolean; action: PolicyAction | null };
  note: string;
}

export function runSimulation(deps: ConsoleDeps, input: SimulationInput): SimulationOutput {
  const db = deps.db;
  const agentId = input.agentId?.trim() || 'agt-7f3a91';
  const agentRow = db.get<Record<string, unknown>>('SELECT * FROM agents WHERE id = ?', agentId);
  if (!agentRow) throw notFound('AGENT_NOT_FOUND', `Agent ${agentId} not found.`);
  const identityRow = db.get<Record<string, unknown>>('SELECT * FROM identities WHERE id = ?', String(agentRow.identity_id));
  if (!identityRow) throw notFound('IDENTITY_NOT_FOUND', 'Agent identity not found.');
  const fakeAuth: AgentAuthContext = {
    agent: {
      id: String(agentRow.id),
      name: String(agentRow.name),
      identity_id: String(agentRow.identity_id),
      status: String(agentRow.status),
      allowed_model_ids_json: String(agentRow.allowed_model_ids_json),
      allowed_tool_ids_json: String(agentRow.allowed_tool_ids_json),
      data_source_ids_json: String(agentRow.data_source_ids_json),
      risk_level: String(agentRow.risk_level),
      tags_json: String(agentRow.tags_json),
      allowedModelIds: JSON.parse(String(agentRow.allowed_model_ids_json)) as string[],
      allowedToolIds: JSON.parse(String(agentRow.allowed_tool_ids_json)) as string[],
      dataSourceIds: JSON.parse(String(agentRow.data_source_ids_json)) as string[],
      tags: JSON.parse(String(agentRow.tags_json)) as string[],
    },
    identity: {
      id: String(identityRow.id),
      display_name: String(identityRow.display_name),
      principal: String(identityRow.principal),
      type: String(identityRow.type),
      agent_id: identityRow.agent_id ? String(identityRow.agent_id) : null,
      owner: String(identityRow.owner),
      role: String(identityRow.role),
      auth_method: String(identityRow.auth_method),
      credential_hint: String(identityRow.credential_hint),
      scopes_json: String(identityRow.scopes_json),
      risk_level: String(identityRow.risk_level),
      last_authenticated: identityRow.last_authenticated ? String(identityRow.last_authenticated) : null,
      status: String(identityRow.status),
      attestation: String(identityRow.attestation),
      policy_ids_json: String(identityRow.policy_ids_json),
      expires_at: identityRow.expires_at ? String(identityRow.expires_at) : null,
      mfa: Number(identityRow.mfa ?? 0),
      scopes: JSON.parse(String(identityRow.scopes_json)) as string[],
    },
    key: { id: 'sim-key', name: 'Simulation principal', scopes: ['models:invoke', 'tools:list', 'tools:invoke'], keyPrefix: 'sim' },
    rawKeyId: 'sim',
  };
  const facts = buildAgentFacts(db, fakeAuth);
  if (input.identityAttestation) facts.identityContext.attestation = input.identityAttestation;
  const scenario: Scenario = input.scenario === 'tool' || input.scenario === 'outbound' ? input.scenario : 'chat';
  const requestId = randomId('simreq');
  const traceId = randomId('simtrc');
  const selectedPolicyId = input.selectedPolicyId?.trim() || undefined;
  const common = { requestId, traceId, agentId };
  let context: AuthorizationContext;
  let detection: Record<string, unknown> = {};

  if (scenario === 'tool') {
    const mcpName = input.toolName?.trim() || 'crm.lookup';
    const args = { ...defaultToolArgs(mcpName), ...(input.args ?? {}) };
    const built = buildToolContext(db, deps.config, facts.agentContext, facts.keyContext, facts.identityContext, mcpName, args);
    context = built.context;
    const promptDet = detectPrompt(JSON.stringify(args));
    detection = {
      promptInjectionScore: promptDet.injectionScore,
      jailbreakScore: promptDet.jailbreakScore,
      matchedRules: promptDet.matchedRules,
      paramsValid: built.validation.paramsValid,
      targetValid: built.validation.targetValid,
      registered: built.validation.registered,
      allowlisted: context.tool.allowlisted,
      requiresApproval: context.tool.requiresApproval,
      executionRequiresApproval: context.execution.requiresApproval,
      network: context.network.present ? { destination: context.network.destination, host: context.network.host, allowlisted: context.network.allowlisted, privateTarget: context.network.privateTarget } : null,
      validationErrors: built.validation.errors,
    };
  } else if (scenario === 'outbound') {
    const responseText = input.responseText ?? '';
    const inspection = inspectContent(responseText);
    const built = buildInspectionContext({ agent: facts.agentContext, key: facts.keyContext, identity: facts.identityContext, protocol: 'openai.chat.completions' }, responseText, 'outbound', 'model_output');
    context = built.context;
    detection = {
      promptInjectionScore: inspection.prompt.injectionScore,
      jailbreakScore: inspection.prompt.jailbreakScore,
      unsafeOutputScore: inspection.unsafe.score,
      unsafeCategories: inspection.unsafe.categories,
      piiCount: inspection.pii.count,
      piiTypes: inspection.pii.types,
      credentialCount: inspection.credentials.count,
      credentialTypes: inspection.credentials.types,
      redactedPreview: inspection.credentials.redactedText !== responseText || inspection.pii.redactedText !== responseText ? 'Sensitive values would be redacted before delivery.' : 'No redaction required.',
    };
  } else {
    const promptTextInput = input.prompt ?? 'Summarize the enterprise security review checklist.';
    const promptDet = detectPrompt(promptTextInput);
    const modelId = input.modelId?.trim() || (JSON.parse(String(agentRow.allowed_model_ids_json)) as string[])[0] || 'gpt-52';
    const modelRow = db.get<Record<string, unknown>>('SELECT * FROM models WHERE id = ?', modelId);
    const providerApproved = modelRow ? Boolean(db.get<{ approved: number }>('SELECT approved FROM providers WHERE id = ?', String(modelRow.provider_id))?.approved) : false;
    const allowedForAgent = Boolean(modelRow && fakeAuth.agent.allowedModelIds.includes(modelId) && modelRow.status === 'approved' && providerApproved);
    context = {
      phase: 'inbound',
      protocol: 'openai.chat.completions',
      agent: facts.agentContext,
      key: facts.keyContext,
      identity: facts.identityContext,
      model: { present: true, id: modelId, providerId: modelRow ? String(modelRow.provider_id) : undefined, status: (modelRow?.status as 'approved' | 'restricted' | 'review') ?? 'review', allowedForAgent, riskLevel: (modelRow?.risk_level as 'critical' | 'high' | 'medium' | 'low') ?? 'high' },
      tool: { present: false },
      execution: { present: false },
      network: { present: false },
      content: { promptInjectionScore: promptDet.injectionScore, jailbreakScore: promptDet.jailbreakScore, unsafeOutputScore: 0, trust: 'user', direction: 'inbound' },
      response: { piiCount: 0, credentialCount: 0, unsafeOutputScore: 0, toolCallCount: 0 },
      request: { protocol: 'openai.chat.completions', streaming: false },
    };
    detection = { promptInjectionScore: promptDet.injectionScore, jailbreakScore: promptDet.jailbreakScore, matchedRules: promptDet.matchedRules, modelId, allowedForAgent, modelStatus: context.model.status };
  }

  const recorded = deps.policies.evaluateAndRecord({
    ...common,
    phase: scenario === 'tool' ? 'tool' : scenario === 'outbound' ? 'outbound' : 'inbound',
    context,
    requireGrant: scenario !== 'outbound',
    defaultDeny: scenario !== 'outbound',
    persist: false,
  });
  const selected = selectedPolicyId
    ? {
        id: selectedPolicyId,
        matched: recorded.matches.some((match) => match.policyId === selectedPolicyId),
        decisive: recorded.decisivePolicy?.policyId === selectedPolicyId,
        action: recorded.matches.find((match) => match.policyId === selectedPolicyId)?.action ?? null,
      }
    : undefined;
  return {
    simulation: true,
    persisted: false,
    scenario,
    decisionId: recorded.decisionId,
    action: recorded.action,
    decisivePolicy: recorded.decisivePolicy ? { id: recorded.decisivePolicy.policyId, name: recorded.decisivePolicy.policyName, version: recorded.decisivePolicy.policyVersion, action: recorded.decisivePolicy.action } : null,
    defaultDenyApplied: recorded.defaultDenyApplied,
    allowGranted: recorded.allowGranted,
    reason: recorded.reason,
    matches: recorded.matches.map((match) => ({ policyId: match.policyId, policyName: match.policyName, version: match.policyVersion, action: match.action, priority: match.priority, decisive: match.decisive })),
    detection,
    selectedPolicy: selected,
    note: 'Offline deterministic evaluation over the live policy set. No request, approval, tool execution, audit event or policy hit was recorded.',
  };
}
