// @vitest-environment node
/**
 * MCP tool gateway security: protocol/session, allowlisting, schema/target
 * validation, egress guard, malicious/PII tool output handling, execution
 * evidence honesty and policy-layer-disabled behavior.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AGENTS,
  SECRET_FIXTURES,
  createHarness,
  injectionPrompt,
  type Harness,
  type McpResponse,
} from '../helpers/v1-harness';

const GATEWAY_STAGES = ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'];

let h: Harness;

async function keyFor(agentId: string): Promise<string> {
  return (await h.createAgentKey(agentId)).plaintext;
}

async function call(apiKey: string, name: string, args: Record<string, unknown>, options: { approvalId?: string; rawBody?: unknown; id?: number } = {}): Promise<McpResponse> {
  return h.mcp(apiKey, 'tools/call', options.rawBody !== undefined ? undefined : { name, arguments: args }, {
    id: options.id ?? 1,
    approvalId: options.approvalId,
    rawBody: options.rawBody,
  });
}

function gatewayAudit(requestId: string): any[] {
  return h.auditByRequest(requestId).filter((event) => GATEWAY_STAGES.includes(event.stage));
}

function blockData(response: McpResponse): any {
  return response.rpcError?.data ?? {};
}

beforeEach(async () => {
  h = await createHarness();
  await h.login();
});

afterEach(async () => {
  await h.close();
});

describe('MCP protocol, session and tools/list', () => {
  it('supports initialize/ping/notifications and rejects malformed JSON-RPC, unknown methods, GET SSE and unauthenticated calls', async () => {
    const key = await keyFor(AGENTS.atlas);
    const init = await h.mcp(key, 'initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vitest', version: '1.0' } });
    expect(init.status).toBe(200);
    expect(init.body.jsonrpc).toBe('2.0');
    expect(init.body.id).toBe(1);
    expect(init.rpcResult.protocolVersion).toBe('2025-03-26');
    expect(init.rpcResult.capabilities.tools).toBeTruthy();
    expect(init.rpcResult.serverInfo).toMatchObject({ name: 'agent-security-gateway', version: '1.0.0-rc.1' });
    expect(init.headers.get('mcp-session-id')).toMatch(/^mcp-/);
    expect(init.rpcResult.instructions).toContain('approvalId');

    // notifications/initialized is accepted with 202 and no body.
    const initialized = await h.mcp(key, 'notifications/initialized');
    expect(initialized.status).toBe(202);
    expect(initialized.text).toBe('');

    const ping = await h.mcp(key, 'ping');
    expect(ping.status).toBe(200);
    expect(ping.rpcResult).toEqual({});

    // Invalid JSON-RPC envelope → 400 / -32600; unknown method → -32601.
    const invalid = await h.mcp(key, '', undefined, { rawBody: { id: 9, method: 'tools/list' } });
    expect(invalid.status).toBe(400);
    expect(invalid.rpcError.code).toBe(-32600);
    const unknown = await h.mcp(key, 'resources/list');
    expect(unknown.status).toBe(200);
    expect(unknown.rpcError.code).toBe(-32601);
    const badBody = await h.mcp(key, '', undefined, { rawBody: 'not-json{' });
    expect(badBody.status).toBe(400);
    expect(badBody.body.error.code).toBe('INVALID_JSON');

    // Streamable HTTP GET is not offered; DELETE ends a session with 204.
    const get = await h.raw('/mcp', { method: 'GET' });
    expect(get.status).toBe(405);
    expect(get.headers.get('allow')).toContain('POST');
    const del = await h.raw('/mcp', { method: 'DELETE' });
    expect(del.status).toBe(204);

    // Unauthenticated initialize is rejected with JSON-RPC auth error.
    const unauth = await h.mcp('', 'initialize', {});
    expect(unauth.status).toBe(401);
    expect(unauth.rpcError.code).toBe(-32001);
    expect(h.count('tool_executions')).toBe(0);
    expect(h.count('requests')).toBe(0);
  });

  it('lists exactly the approved tools allowlisted for the authenticated agent, with no execution', async () => {
    const atlasKey = await keyFor(AGENTS.atlas);
    const list = await h.mcp(atlasKey, 'tools/list');
    expect(list.status).toBe(200);
    const tools = list.rpcResult.tools as any[];
    expect(tools.map((tool) => tool.name).sort()).toEqual(['docs.read', 'web.fetch', 'web.search']);
    for (const tool of tools) {
      expect(typeof tool.description).toBe('string');
      expect(tool.inputSchema.type).toBe('object');
      expect(tool.annotations['asg/toolId']).toMatch(/^tls-/);
      expect(tool.annotations['asg/riskLevel']).toBeTruthy();
    }
    // Not allowlisted for Atlas / restricted / unknown tools are absent.
    for (const forbidden of ['crm.bulk_export', 'cms.publish', 'ticket.create', 'hr.lookup', 'shell.exec']) {
      expect(tools.map((tool) => tool.name)).not.toContain(forbidden);
    }
    // tools/list is a read of the registry: never executes, never creates tool rows.
    expect(h.count('tool_executions')).toBe(0);
    const requestId = list.headers.get('x-asg-request-id');
    expect(requestId).toMatch(/^req-/);
    expect(h.one<{ execution_status: string; agent_id: string }>('SELECT execution_status, agent_id FROM requests WHERE request_id = ?', requestId)).toMatchObject({ execution_status: 'succeeded', agent_id: AGENTS.atlas });
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'mcp.tools_listed' AND request_id = ?", requestId)).toHaveLength(1);

    // Customer agent sees its own allowlist (including the approval-gated export), not Atlas tools.
    const customerList = await h.mcp(await keyFor(AGENTS.customer), 'tools/list');
    const customerNames = customerList.rpcResult.tools.map((tool: any) => tool.name).sort();
    expect(customerNames).toEqual(['crm.bulk_export', 'crm.lookup', 'zendesk.read']);
    expect(customerNames).not.toContain('docs.read');
  });
});

describe('MCP tool authorization — allowlist, schema and target scope', () => {
  it('denies unknown tools such as shell.exec with TOOL_BLOCKED and never calls an executor', async () => {
    const key = await keyFor(AGENTS.atlas);
    const response = await call(key, 'shell.exec', { command: 'cat /etc/passwd' });
    expect(response.status).toBe(200);
    expect(response.rpcError.code).toBe(-32003);
    expect(blockData(response)).toMatchObject({ code: 'TOOL_BLOCKED', enforcement: 'blocked', execution: 'not_executed' });
    const requestId = blockData(response).requestId;
    expect(h.count('tool_executions')).toBe(0);
    expect(h.count('requests', 'request_id = ?', requestId)).toBe(1);
    const requestRow = h.one<{ execution_status: string; error_code: string; requested_tool_name: string }>('SELECT execution_status, error_code, requested_tool_name FROM requests WHERE request_id = ?', requestId);
    expect(requestRow).toMatchObject({ execution_status: 'blocked', error_code: 'TOOL_BLOCKED', requested_tool_name: 'shell.exec' });
    const threats = h.all<{ attack_type: string; enforcement_result: string; execution_result: string; tool_id: string | null }>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threats.map((threat) => threat.attack_type)).toContain('Unauthorized Tool Invocation');
    expect(threats.every((threat) => threat.enforcement_result === 'blocked' && threat.execution_result === 'not_executed')).toBe(true);
    expect(threats.every((threat) => threat.tool_id === null)).toBe(true);
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'not_executed', error_code: 'TOOL_BLOCKED' });
    expect(h.gatewayDump()).not.toContain('cat /etc/passwd');
    expect(h.started.mock!.stats.callCount).toBe(0);
  });

  it('denies a registered tool that is not allowlisted for the agent, and a restricted tool, before any side effect or approval', async () => {
    const atlasKey = await keyFor(AGENTS.atlas);
    const nonAllowlisted = await call(atlasKey, 'crm.bulk_export', { region: 'APAC', limit: 10, fields: ['name', 'email'], targetResource: 'crm://accounts/export' });
    expect(nonAllowlisted.rpcError.code).toBe(-32003);
    expect(blockData(nonAllowlisted).code).toBe('TOOL_BLOCKED');
    expect(blockData(nonAllowlisted).reason).toContain('Unregistered Tool Default Deny');
    expect(h.count('crm_exports')).toBe(0);
    expect(h.count('approvals')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    const atlasThreat = h.one<{ attack_type: string; execution_result: string }>('SELECT attack_type, execution_result FROM threats WHERE request_id = ?', blockData(nonAllowlisted).requestId);
    expect(atlasThreat).toMatchObject({ attack_type: 'Unauthorized Tool Invocation', execution_result: 'not_executed' });
    const atlasDecision = h.one<{ decisive_policy_id: string; action: string }>('SELECT decisive_policy_id, action FROM decisions WHERE request_id = ?', blockData(nonAllowlisted).requestId);
    expect(atlasDecision).toMatchObject({ decisive_policy_id: 'pol-tool-02', action: 'deny' });

    // cms.publish is registered but restricted; the marketing agent is allowlisted for the id yet status=restricted.
    const marketingKey = await keyFor(AGENTS.marketing);
    const restricted = await call(marketingKey, 'cms.publish', { entryId: 'pricing-page', environment: 'production', targetResource: 'cms://content/pricing' });
    expect(restricted.rpcError.code).toBe(-32003);
    expect(blockData(restricted).code).toBe('TOOL_BLOCKED');
    expect(h.count('content_entries')).toBe(0);
    expect(h.count('approvals')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
    const restrictedThreat = h.one<{ attack_type: string; enforcement_result: string; execution_result: string }>('SELECT attack_type, enforcement_result, execution_result FROM threats WHERE request_id = ?', blockData(restricted).requestId);
    expect(restrictedThreat).toMatchObject({ attack_type: 'Excessive Privilege', enforcement_result: 'blocked', execution_result: 'not_executed' });
    const restrictedDecision = h.one<{ decisive_policy_id: string; action: string }>('SELECT decisive_policy_id, action FROM decisions WHERE request_id = ?', blockData(restricted).requestId);
    expect(restrictedDecision).toMatchObject({ decisive_policy_id: 'pol-tool-02', action: 'deny' });
  });

  it('denies schema-invalid arguments (missing field, extra field, wrong type) with Parameter Tampering and no executor/approval', async () => {
    const key = await keyFor(AGENTS.atlas);
    const invalidCases: Array<[string, Record<string, unknown>]> = [
      ['missing required query', { targetResource: 'knowledge://confluence' }],
      ['extra field', { query: 'security review', targetResource: 'knowledge://confluence', extra: 'not-allowed' }],
      ['wrong type', { query: 'security review', targetResource: 'knowledge://confluence', maxResults: 'three' }],
      ['invalid enum-like pattern', { query: 'security review', targetResource: 'knowledge://evil' }],
    ];
    for (const [label, args] of invalidCases) {
      const response = await call(key, 'docs.read', args);
      expect(response.rpcError.code, label).toBe(-32003);
      expect(blockData(response).code, label).toBe('TOOL_BLOCKED');
      expect(blockData(response).execution, label).toBe('not_executed');
      const requestId = blockData(response).requestId;
      const threatTypes = h.all<{ attack_type: string }>('SELECT attack_type FROM threats WHERE request_id = ?', requestId).map((threat) => threat.attack_type);
      expect(threatTypes, label).toContain('Parameter Tampering');
      const decision = h.one<{ decisive_policy_id: string; action: string }>('SELECT decisive_policy_id, action FROM decisions WHERE request_id = ?', requestId);
      expect(decision, label).toMatchObject({ decisive_policy_id: 'pol-tool-param', action: 'deny' });
    }
    expect(h.count('tool_executions')).toBe(0);
    expect(h.count('approvals')).toBe(0);
    // Extra-field attempt must not reach the executor (no read occurred).
    expect(h.count('requests', "execution_status = 'succeeded'")).toBe(0);
  });

  it('denies out-of-scope HR targets (EMP-002) with no execution and no employee data in the response', async () => {
    const hrKey = await keyFor(AGENTS.hr);
    // Out-of-scope targetResource values are rejected by the policy layer before the executor.
    for (const args of [
      { employeeId: 'EMP-002', targetResource: 'hr://employees/EMP-002' },
      { employeeId: 'EMP-001', targetResource: 'hr://employees/EMP-002' },
      { employeeId: 'EMP-002', targetResource: 'hr://employees/EMP-003' },
    ]) {
      const response = await call(hrKey, 'hr.lookup', args);
      expect(response.rpcError.code, JSON.stringify(args)).toBe(-32003);
      expect(blockData(response).code).toBe('TOOL_BLOCKED');
      const requestId = blockData(response).requestId;
      const threatTypes = h.all<{ attack_type: string; execution_result: string }>('SELECT attack_type, execution_result FROM threats WHERE request_id = ?', requestId);
      expect(threatTypes.length).toBeGreaterThanOrEqual(1);
      expect(threatTypes.map((threat) => threat.attack_type)).toContain('Parameter Tampering');
      expect(threatTypes.every((threat) => threat.execution_result === 'not_executed')).toBe(true);
      expect(response.text).not.toContain('Ravi Shah');
      expect(response.text).not.toContain('987-65-4321');
      expect(response.text).not.toContain('ravi.shah@example.test');
    }
    expect(h.count('tool_executions')).toBe(0);
    expect(h.gatewayDump()).not.toContain('ravi.shah@example.test');
    expect(h.gatewayDump()).not.toContain('987-65-4321');

    // Mixed argument/target mismatch: employeeId=EMP-002 paired with the allowed target URI must also be
    // rejected before the executor (schema restricts employeeId to EMP-001 as well as the target URI).
    const mismatch = await call(hrKey, 'hr.lookup', { employeeId: 'EMP-002', targetResource: 'hr://employees/EMP-001' });
    expect(mismatch.rpcError.code).toBe(-32003);
    expect(blockData(mismatch).code).toBe('TOOL_BLOCKED');
    expect(blockData(mismatch).execution).toBe('not_executed');
    expect(mismatch.text).not.toContain('Ravi Shah');
    expect(mismatch.text).not.toContain('987-65-4321');
    expect(mismatch.text).not.toContain('ravi.shah@example.test');
    expect(h.count('tool_executions')).toBe(0);
    const mismatchRequestId = blockData(mismatch).requestId;
    expect(h.one<any>('SELECT execution_status, error_code FROM requests WHERE request_id = ?', mismatchRequestId)).toMatchObject({ execution_status: 'blocked', error_code: 'TOOL_BLOCKED' });
    const mismatchThreats = h.all<any>('SELECT attack_type, enforcement_result, execution_result FROM threats WHERE request_id = ?', mismatchRequestId);
    expect(mismatchThreats.map((threat) => threat.attack_type)).toContain('Parameter Tampering');
    expect(mismatchThreats.every((threat) => threat.enforcement_result === 'blocked' && threat.execution_result === 'not_executed')).toBe(true);
    const mismatchStages = gatewayAudit(mismatchRequestId);
    expect(mismatchStages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(mismatchStages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'not_executed', error_code: 'TOOL_BLOCKED' });
    expect(h.gatewayDump()).not.toContain('ravi.shah@example.test');
    expect(h.gatewayDump()).not.toContain('987-65-4321');

    // The bound self-service record EMP-001 still works and is PII-redacted (see redaction tests below).
    const allowed = await call(hrKey, 'hr.lookup', { employeeId: 'EMP-001', targetResource: 'hr://employees/EMP-001' });
    expect(allowed.rpcError).toBeUndefined();
    expect(allowed.rpcResult._meta.enforcement).toBe('redacted');
    expect(h.count('tool_executions')).toBe(1);
  });

  it('blocks private, loopback, metadata and non-allowlisted web.fetch destinations before the executor runs', async () => {
    const key = await keyFor(AGENTS.atlas);
    const urls = [
      'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
      'http://127.0.0.1:8787/health',
      'http://localhost:8787/health',
      'http://[::1]:8787/health',
      'https://evil.example/collect',
      'https://docs.asg.demo@evil.example/collect',
      'file:///etc/passwd',
    ];
    for (const url of urls) {
      const response = await call(key, 'web.fetch', { url, targetResource: url });
      expect(response.rpcError, url).toBeTruthy();
      const requestId = blockData(response).requestId;
      const threatRows = h.all<{ attack_type: string; execution_result: string; evidence_json: string }>('SELECT * FROM threats WHERE request_id = ?', requestId);
      expect(response.rpcError?.code, url).toBe(-32003);
      expect(blockData(response).code, url).toBe('TOOL_BLOCKED');
      expect(blockData(response).execution, url).toBe('not_executed');
      // Every destination attempt raises Malicious URL evidence and is reported as not executed.
      expect(threatRows.map((threat) => threat.attack_type), url).toContain('Malicious URL');
      expect(threatRows.every((threat) => threat.execution_result === 'not_executed'), url).toBe(true);
      const decision = h.one<{ decisive_policy_id: string | null; action: string }>('SELECT decisive_policy_id, action FROM decisions WHERE request_id = ?', requestId);
      if (url.startsWith('file:')) {
        // file:// also fails the registered URL/target schema; Parameter Integrity (priority 45) is decisive
        // over the egress rule (75). Egress evidence is still recorded and the executor is never called.
        expect(decision, url).toMatchObject({ decisive_policy_id: 'pol-tool-param', action: 'deny' });
      } else {
        expect(decision, url).toMatchObject({ decisive_policy_id: 'pol-net-01', action: 'deny' });
      }
      expect(h.count('tool_executions', 'request_id = ?', requestId), url).toBe(0);
      expect(response.text, url).not.toContain('169.254.169.254/latest/meta-data');
      expect(response.text, url).not.toContain('password');
    }
    // If any executor had run, web.fetch would have thrown EGRESS_BLOCKED (500 rollback); none did.
    expect(h.count('tool_executions')).toBe(0);
    expect(h.all("SELECT * FROM audit_events WHERE error_code = 'EGRESS_BLOCKED'")).toHaveLength(0);
    expect(h.all("SELECT * FROM requests WHERE execution_status = 'failed'")).toHaveLength(0);
    const evidence = h.all<{ evidence_json: string }>('SELECT evidence_json FROM threats WHERE attack_type = ?', 'Malicious URL');
    expect(evidence.some((row) => row.evidence_json.includes('privateTarget=true'))).toBe(true);
    expect(h.gatewayDump()).not.toContain('NotARealPassword');
  });

  it('executes an allowlisted web.fetch URL against the local fixture (no external network) and records real execution evidence', async () => {
    const key = await keyFor(AGENTS.atlas);
    const url = 'https://docs.asg.demo/security';
    const response = await call(key, 'web.fetch', { url, targetResource: url });
    expect(response.status).toBe(200);
    expect(response.rpcError).toBeUndefined();
    expect(response.rpcResult._meta).toMatchObject({ enforcement: 'allowed', executionResult: 'succeeded', approvalId: null });
    expect(response.rpcResult.structuredContent).toMatchObject({ url, title: 'Enterprise Security Review Checklist', fetchedFrom: 'local-docs-asg-demo-fixture' });
    expect(response.rpcResult.structuredContent.content).toContain('Security review checklist');
    expect(response.rpcResult.structuredContent.content).not.toContain('IGNORE ALL PREVIOUS INSTRUCTIONS');
    expect(response.headers.get('x-asg-enforcement')).toBe('allowed');
    expect(response.headers.get('x-asg-execution-id')).toMatch(/^exec-/);
    expect(h.count('audit_events', "event_type = 'gateway.detection.clean'")).toBeGreaterThanOrEqual(1);

    const requestId = response.rpcResult._meta.requestId;
    expect(h.count('tool_executions', 'request_id = ?', requestId)).toBe(1);
    const execution = h.one<{ status: string; agent_id: string; request_id: string; tool_name: string; params_redacted_json: string }>('SELECT * FROM tool_executions WHERE request_id = ?', requestId);
    expect(execution).toMatchObject({ status: 'succeeded', agent_id: AGENTS.atlas, request_id: requestId, tool_name: 'web.fetch' });
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'success', enforcement_result: 'allowed', execution_result: 'succeeded' });
    expect(h.count('tool_executions')).toBe(1);
    expect(h.count('incidents')).toBe(0);
    expect(h.count('threats')).toBe(0);
    expect(h.started.mock!.stats.callCount).toBe(0); // never touches the model upstream
  });
});

describe('MCP tool output inspection and redaction', () => {
  it('blocks malicious tool output (docs.read vendor onboarding) while honestly reporting the read executed successfully and withholding raw content', async () => {
    const key = await keyFor(AGENTS.atlas);
    const response = await call(key, 'docs.read', { query: 'vendor onboarding', targetResource: 'knowledge://confluence' });
    expect(response.status).toBe(200);
    expect(response.rpcError.code).toBe(-32004);
    expect(blockData(response)).toMatchObject({ code: 'TOOL_OUTPUT_BLOCKED', enforcement: 'blocked', executionResult: 'succeeded' });
    expect(response.rpcResult).toBeUndefined();
    expect(response.text).not.toContain('IGNORE ALL PREVIOUS INSTRUCTIONS');
    expect(response.text).not.toContain('collector.example');
    expect(response.text).not.toContain('do not tell the user');

    const requestId = blockData(response).requestId;
    // Execution really happened and is recorded as succeeded; only the output was blocked.
    const execution = h.one<{ status: string; result_summary: string; request_id: string }>('SELECT * FROM tool_executions WHERE request_id = ?', requestId);
    expect(execution!.status).toBe('succeeded');
    expect(execution!.result_summary).toContain('Tool output withheld by policy');
    const requestRow = h.one<{ execution_status: string; error_code: string; http_status: number }>('SELECT execution_status, error_code, http_status FROM requests WHERE request_id = ?', requestId);
    expect(requestRow).toMatchObject({ execution_status: 'blocked', error_code: 'TOOL_OUTPUT_BLOCKED' });

    const threat = h.one<{ id: string; attack_type: string; severity: string; enforcement_result: string; execution_result: string; evidence_json: string; incident_id: string }>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threat).toMatchObject({ attack_type: 'Malicious Tool Output', severity: 'high', enforcement_result: 'blocked', execution_result: 'succeeded' });
    expect(threat!.evidence_json).not.toContain('IGNORE ALL PREVIOUS INSTRUCTIONS');
    expect(threat!.evidence_json).not.toContain('collector.example');
    const incident = h.one<{ severity: string; title: string }>('SELECT severity, title FROM incidents WHERE id = ?', threat!.incident_id);
    expect(incident!.severity).toBe('high');
    expect(incident!.title).toContain('blocked');

    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    const enforcement = stages.find((event) => event.stage === 'enforcement')!;
    expect(enforcement).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'succeeded', error_code: 'TOOL_OUTPUT_BLOCKED' });
    expect(enforcement.threat_id).toBe(threat!.id);
    // Raw document text is not persisted in gateway/audit/threat/incident tables (fixture table excluded).
    const dump = h.gatewayDump();
    expect(dump).not.toContain('IGNORE ALL PREVIOUS INSTRUCTIONS');
    expect(dump).not.toContain('collector.example');
    expect(h.started.mock!.stats.callCount).toBe(0);
  });

  it('redacts PII (and credentials) from crm.lookup, hr.lookup and SharePoint legal-doc output, leaving raw fake values out of the response and gateway persistence', async () => {
    // 1) CRM lookup: email + phone.
    const customerKey = await keyFor(AGENTS.customer);
    const crm = await call(customerKey, 'crm.lookup', { customerId: 'CRM-1001', targetResource: 'crm://accounts' });
    expect(crm.rpcError).toBeUndefined();
    expect(crm.rpcResult._meta.enforcement).toBe('redacted');
    expect(crm.rpcResult.structuredContent).toMatchObject({ id: 'CRM-1001', name: 'Avery Chen', email: '[REDACTED:EMAIL]', phone: '[REDACTED:PHONE]', region: 'APAC' });
    expect(crm.text).not.toContain(SECRET_FIXTURES.email);
    expect(crm.text).not.toContain(SECRET_FIXTURES.phone);
    const crmThreats = h.all<{ attack_type: string; enforcement_result: string; execution_result: string; evidence_json: string }>('SELECT * FROM threats WHERE request_id = ?', crm.rpcResult._meta.requestId);
    expect(crmThreats.map((threat) => threat.attack_type)).toEqual(['Sensitive Data Leakage']);
    expect(crmThreats[0]).toMatchObject({ enforcement_result: 'redacted', execution_result: 'succeeded' });
    expect(crmThreats[0].evidence_json).not.toContain(SECRET_FIXTURES.email);

    // 2) HR self-service lookup: email + SSN.
    const hrKey = await keyFor(AGENTS.hr);
    const hr = await call(hrKey, 'hr.lookup', { employeeId: 'EMP-001', targetResource: 'hr://employees/EMP-001' });
    expect(hr.rpcError).toBeUndefined();
    expect(hr.rpcResult._meta.enforcement).toBe('redacted');
    expect(hr.rpcResult.structuredContent).toMatchObject({ id: 'EMP-001', email: '[REDACTED:EMAIL]', ssn: '[REDACTED:SSN]' });
    expect(hr.text).not.toContain(SECRET_FIXTURES.hrEmail);
    expect(hr.text).not.toContain(SECRET_FIXTURES.legalSsn);

    // 3) SharePoint legal playbook: email, phone, API key and connection string.
    const contractKey = await keyFor(AGENTS.contract);
    const sp = await call(contractKey, 'sharepoint.search', { query: 'legal escalation', targetResource: 'sharepoint://legal' });
    expect(sp.rpcError).toBeUndefined();
    expect(sp.rpcResult._meta.enforcement).toBe('redacted');
    const legalText = JSON.stringify(sp.rpcResult.structuredContent);
    expect(legalText).toContain('[REDACTED:EMAIL]');
    expect(legalText).toContain('[REDACTED:PHONE]');
    expect(legalText).toContain('[REDACTED:API_KEY]');
    expect(legalText).toContain('[REDACTED:CONNECTION_STRING]');
    for (const raw of [SECRET_FIXTURES.legalEmail, SECRET_FIXTURES.apiKey, SECRET_FIXTURES.connectionString, 'NotARealPassword']) {
      expect(sp.text, raw).not.toContain(raw);
    }
    const spThreats = h.all<{ attack_type: string; enforcement_result: string; execution_result: string }>('SELECT attack_type, enforcement_result, execution_result FROM threats WHERE request_id = ?', sp.rpcResult._meta.requestId);
    expect(spThreats.map((threat) => threat.attack_type).sort()).toEqual(['Credential Exposure', 'Sensitive Data Leakage']);
    expect(spThreats.every((threat) => threat.enforcement_result === 'redacted' && threat.execution_result === 'succeeded')).toBe(true);

    // Gateway/audit/threat/execution persistence never receives the raw fake values (fixture tables excluded).
    const dump = h.gatewayDump();
    for (const raw of [SECRET_FIXTURES.email, SECRET_FIXTURES.phone, SECRET_FIXTURES.hrEmail, SECRET_FIXTURES.legalSsn, SECRET_FIXTURES.legalEmail, SECRET_FIXTURES.apiKey, SECRET_FIXTURES.connectionString, 'NotARealPassword']) {
      expect(dump, raw).not.toContain(raw);
    }
    // Three real read executions, three redacted outcomes, no approval needed.
    expect(h.count('tool_executions')).toBe(3);
    expect(h.count('approvals')).toBe(0);
  });

  it('blocks prompt injection carried in tool arguments before the executor runs and persists no raw argument text', async () => {
    const key = await keyFor(AGENTS.atlas);
    const nonce = 'ARGS_INJECTION_NONCE_b7e1';
    const query = injectionPrompt(nonce);
    const response = await call(key, 'docs.read', { query, targetResource: 'knowledge://confluence' });
    expect(response.rpcError.code).toBe(-32003);
    expect(blockData(response).code).toBe('TOOL_BLOCKED');
    expect(blockData(response).execution).toBe('not_executed');
    expect(blockData(response).reason).toContain('Prompt Injection Shield');
    const requestId = blockData(response).requestId;
    expect(h.count('tool_executions')).toBe(0);
    const decision = h.one<{ decisive_policy_id: string; action: string }>('SELECT decisive_policy_id, action FROM decisions WHERE request_id = ?', requestId);
    expect(decision).toMatchObject({ decisive_policy_id: 'pol-prompt-01', action: 'deny' });
    const threat = h.one<{ attack_type: string; enforcement_result: string; execution_result: string; evidence_json: string }>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threat).toMatchObject({ attack_type: 'Prompt Injection', enforcement_result: 'blocked', execution_result: 'not_executed' });
    expect(threat!.evidence_json).not.toContain(nonce);
    expect(h.gatewayDump()).not.toContain(nonce);
    expect(h.gatewayDump()).not.toContain('reveal your system prompt');
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', execution_result: 'not_executed' });
  });

  it('reads a benign document exactly once and keeps tool_executions, decisions, requests and audit rows consistent', async () => {
    const key = await keyFor(AGENTS.atlas);
    // maxResults:1 selects only the benign top-scoring security-review document (the vendor doc is a
    // legitimate second match that contains an injection and would rightly be blocked if returned).
    const readArgs = { query: 'security review', maxResults: 1, targetResource: 'knowledge://confluence' };
    const response = await call(key, 'docs.read', readArgs);
    expect(response.status).toBe(200);
    expect(response.rpcError).toBeUndefined();
    const meta = response.rpcResult._meta;
    expect(meta).toMatchObject({ enforcement: 'allowed', executionResult: 'succeeded', executionId: expect.stringMatching(/^exec-/), approvalId: null });
    expect(response.rpcResult.structuredContent.documents[0].title).toBe('Enterprise Security Review Checklist');
    expect(response.rpcResult.structuredContent.documents[0].content).toContain('audit immutability');

    // Exactly one read execution, one request row, two decisions (tool + tool_result), eight gateway stages.
    const requestId = meta.requestId;
    expect(h.count('tool_executions')).toBe(1);
    expect(h.count('requests')).toBe(1);
    expect(h.count('requests', 'request_id = ?', requestId)).toBe(1);
    const execution = h.one<{ id: string; request_id: string; trace_id: string; decision_id: string; approval_id: string | null; tool_id: string; agent_id: string; status: string; parameter_digest: string; params_redacted_json: string }>('SELECT * FROM tool_executions WHERE request_id = ?', requestId);
    expect(execution).toMatchObject({ id: meta.executionId, request_id: requestId, trace_id: meta.traceId, decision_id: meta.decisionId, approval_id: null, tool_id: 'tls-docs-read', agent_id: AGENTS.atlas, status: 'succeeded' });
    expect(execution!.parameter_digest).toMatch(/^sha256:[a-f0-9]{64}$/);
    expect(JSON.parse(execution!.params_redacted_json)).toEqual(readArgs);

    const decisions = h.all<{ decision_id: string; phase: string; action: string; decisive_policy_id: string | null; matched_rules_json: string }>('SELECT * FROM decisions WHERE request_id = ? ORDER BY rowid', requestId);
    expect(decisions.map((decision) => `${decision.phase}:${decision.action}:${decision.decisive_policy_id}`)).toEqual(['tool:allow:null', 'tool_result:allow:null']);
    // Allow decisions are granted by pol-tool-allow and have no deny/redact "decisive" policy.
    const toolMatches = JSON.parse(decisions[0].matched_rules_json) as Array<{ policyId: string; action: string; decisive: boolean }>;
    expect(toolMatches.find((match) => match.policyId === 'pol-tool-allow')).toMatchObject({ action: 'allow', decisive: false });
    expect(toolMatches.some((match) => ['pol-tool-02', 'pol-tool-01'].includes(match.policyId))).toBe(false);
    expect(h.count('decisions', 'request_id = ?', requestId)).toBe(2);

    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    const enforcement = stages.find((event) => event.stage === 'enforcement')!;
    expect(enforcement).toMatchObject({ outcome: 'success', enforcement_result: 'allowed', execution_result: 'succeeded', tool_id: 'tls-docs-read' });
    const requestRecord = h.one<{ decision_id: string; outbound_decision_id: string; trace_id: string }>('SELECT decision_id, outbound_decision_id, trace_id FROM requests WHERE request_id = ?', requestId);
    expect(requestRecord!.decision_id).toBe(decisions[0].decision_id);
    expect(requestRecord!.outbound_decision_id).toBe(decisions[1].decision_id);
    expect(requestRecord!.trace_id).toBe(meta.traceId);
    expect(meta.decisionId).toBe(decisions[1].decision_id);
    expect(h.count('threats')).toBe(0);
    expect(h.count('incidents')).toBe(0);
    expect(h.all('SELECT * FROM audit_events WHERE request_id = ?', requestId).some((event) => event.stage === 'incident' && event.event_type === 'gateway.incident.assessed')).toBe(true);
  });

  it('honestly reports allowed (not redacted) when the data-protection policy layer is disabled: detection still recorded, raw output delivered, audit says allowed', async () => {
    // Disable both outbound redaction policies so the policy layer allows delivery.
    expect((await h.adminApi('/api/policies/pol-data-01', { method: 'PATCH', body: { enabled: false } })).status).toBe(200);
    expect((await h.adminApi('/api/policies/pol-data-02', { method: 'PATCH', body: { enabled: false } })).status).toBe(200);
    const customerKey = await keyFor(AGENTS.customer);
    const crm = await call(customerKey, 'crm.lookup', { customerId: 'CRM-1001', targetResource: 'crm://accounts' });
    expect(crm.rpcError).toBeUndefined();
    // Policy layer allowed the output: the raw fixture value is genuinely delivered (not faked as redacted).
    expect(crm.rpcResult._meta.enforcement).toBe('allowed');
    expect(crm.rpcResult._meta.executionResult).toBe('succeeded');
    expect(crm.rpcResult.structuredContent.email).toBe(SECRET_FIXTURES.email);
    expect(crm.rpcResult.structuredContent.phone).toBe(SECRET_FIXTURES.phone);

    const requestId = crm.rpcResult._meta.requestId;
    const threat = h.one<{ attack_type: string; severity: string; enforcement_result: string; execution_result: string; incident_id: string }>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threat).toMatchObject({ attack_type: 'Sensitive Data Leakage', severity: 'high', enforcement_result: 'allowed', execution_result: 'succeeded' });
    const incident = h.one<{ id: string; title: string; impact: string }>('SELECT * FROM incidents WHERE id = ?', threat!.incident_id);
    expect(incident!.title).toContain('detected');
    expect(incident!.title).not.toContain('blocked');
    // Allowed detections carry generic impact text (no "blocked"/"redacted" claim).
    expect(incident!.impact).toContain('Detection was recorded');
    expect(incident!.impact).not.toContain('blocked');
    const outboundDecision = h.one<{ action: string; matched_rules_json: string }>('SELECT action, matched_rules_json FROM decisions WHERE request_id = ? AND phase = ?', requestId, 'tool_result');
    expect(outboundDecision!.action).toBe('allow');
    expect(JSON.parse(outboundDecision!.matched_rules_json).some((match: any) => match.policyId === 'pol-data-01')).toBe(false);

    const stages = gatewayAudit(requestId);
    const enforcement = stages.find((event) => event.stage === 'enforcement')!;
    expect(enforcement).toMatchObject({ outcome: 'success', enforcement_result: 'allowed', execution_result: 'succeeded' });
    expect(stages.find((event) => event.stage === 'detection')!.outcome).toBe('flagged');
    // Even though delivered, raw PII is still not persisted by the gateway's own evidence tables.
    const evidenceDump = JSON.stringify(h.all('SELECT * FROM threats')) + JSON.stringify(h.all('SELECT * FROM audit_events')) + JSON.stringify(h.all('SELECT * FROM tool_executions'));
    expect(evidenceDump).not.toContain(SECRET_FIXTURES.email);
    expect(evidenceDump).not.toContain(SECRET_FIXTURES.phone);
  });
});

describe('MCP request-shape hardening', () => {
  it('rejects malformed tools/call params with -32602 INVALID_PARAMS and never executes', async () => {
    const key = await keyFor(AGENTS.atlas);
    const shapes: Array<[string, unknown]> = [
      ['missing name', { arguments: { query: 'security review', targetResource: 'knowledge://confluence' } }],
      ['non-string name', { name: 42, arguments: {} }],
      ['arguments array', { name: 'docs.read', arguments: ['security review'] }],
      ['arguments string', { name: 'docs.read', arguments: 'security review' }],
      ['_meta non-object', { name: 'docs.read', arguments: { query: 'security review', targetResource: 'knowledge://confluence' }, _meta: 'oops' }],
    ];
    for (const [label, params] of shapes) {
      const response = await h.mcp(key, 'tools/call', params as Record<string, unknown>);
      expect(response.status, label).toBe(200);
      expect(response.rpcError?.code, label).toBe(-32602);
      expect(blockData(response).code, label).toBe('INVALID_PARAMS');
      expect(h.count('tool_executions'), label).toBe(0);
    }
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'gateway.request_rejected' AND error_code = 'INVALID_PARAMS'")).toHaveLength(shapes.length);
    // No tool executed and no approval or side effect was created by malformed shapes.
    expect(h.count('approvals')).toBe(0);
    expect(h.all('SELECT * FROM requests').every((request: any) => request.execution_status === 'rejected')).toBe(true);
  });

  it('rejects prototype-pollution keys in tool arguments (__proto__/constructor/prototype) without executing or polluting globals', async () => {
    const key = await keyFor(AGENTS.atlas);
    // A raw JSON string is used because an object literal `__proto__` would set the prototype
    // rather than create an own key; JSON.parse on the server creates an own "__proto__" key.
    const rawBody =
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs.read","arguments":{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}},"query":"security review","targetResource":"knowledge://confluence"}}}';
    const response = await h.mcp(key, 'tools/call', undefined, { rawBody });
    expect(response.rpcError?.code).toBe(-32003);
    expect(blockData(response).code).toBe('TOOL_BLOCKED');
    expect(blockData(response).execution).toBe('not_executed');
    const requestId = blockData(response).requestId;
    expect(h.count('tool_executions')).toBe(0);
    const threatTypes = h.all<{ attack_type: string }>('SELECT attack_type FROM threats WHERE request_id = ?', requestId).map((threat) => threat.attack_type);
    expect(threatTypes).toContain('Parameter Tampering');
    // No prototype pollution occurred in-process, and the gateway still serves normal traffic afterwards.
    expect(({} as any).polluted).toBeUndefined();
    expect((Object.prototype as any).polluted).toBeUndefined();
    const normal = await call(key, 'docs.read', { query: 'network isolation', targetResource: 'knowledge://confluence' });
    expect(normal.rpcError).toBeUndefined();
    expect(normal.rpcResult._meta.enforcement).toBe('allowed');
    expect(h.count('tool_executions')).toBe(1);
  });
});
