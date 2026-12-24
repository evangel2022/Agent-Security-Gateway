// @vitest-environment node
/**
 * OpenAI-compatible model gateway: allow/deny boundary, prompt inspection,
 * response inspection, relay tool-call boundary, streaming, upstream failures,
 * timeout/cancellation and persistence hygiene.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AGENTS,
  BENIGN_REPLY,
  MODELS,
  SECRET_FIXTURES,
  chatBody,
  createHarness,
  injectionPrompt,
  jailbreakPrompt,
  type Harness,
} from '../helpers/v1-harness';

const GATEWAY_STAGES = ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'];

let h: Harness;

async function atlasKey(): Promise<string> {
  return (await h.createAgentKey(AGENTS.atlas)).plaintext;
}

function gatewayAudit(requestId: string): any[] {
  return h.auditByRequest(requestId).filter((event) => GATEWAY_STAGES.includes(event.stage));
}

function parseSse(text: string): { content: string; done: boolean; chunks: any[] } {
  let content = '';
  let done = false;
  const chunks: any[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.startsWith('data:')) continue;
    const payload = line.slice(5).trim();
    if (payload === '[DONE]') {
      done = true;
      continue;
    }
    try {
      const chunk = JSON.parse(payload);
      chunks.push(chunk);
      const delta = chunk.choices?.[0]?.delta;
      if (typeof delta?.content === 'string') content += delta.content;
    } catch {
      // ignore malformed analysis lines; assertion below covers content + [DONE]
    }
  }
  return { content, done, chunks };
}

beforeEach(async () => {
  h = await createHarness();
  await h.login();
});

afterEach(async () => {
  await h.close();
});

describe('model gateway — allow path and OpenAI-compatible shape', () => {
  it('serves a benign chat completion with the OpenAI-compatible shape and exactly one upstream call', async () => {
    const key = await atlasKey();
    const nonce = 'BENIGN_PROMPT_NONCE_7f3a';
    const response = await h.chat(key, chatBody(MODELS.gpt52, `Summarize the security review checklist. ${nonce}`));
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('application/json');
    expect(response.headers.get('x-asg-request-id')).toMatch(/^req-[a-f0-9]+$/);
    expect(response.headers.get('x-asg-trace-id')).toMatch(/^trc-[a-f0-9]+$/);
    expect(response.headers.get('x-asg-decision-id')).toMatch(/^dec-[a-f0-9]+$/);
    expect(response.headers.get('x-asg-enforcement')).toBe('allowed');
    expect(response.headers.get('x-powered-by')).toBeNull();

    expect(response.body.object).toBe('chat.completion');
    expect(response.body.id).toMatch(/^chatcmpl-/);
    expect(response.body.model).toBe(MODELS.gpt52);
    expect(typeof response.body.created).toBe('number');
    expect(response.body.choices).toHaveLength(1);
    expect(response.body.choices[0].index).toBe(0);
    expect(response.body.choices[0].message).toEqual({ role: 'assistant', content: BENIGN_REPLY });
    expect(response.body.choices[0].finish_reason).toBe('stop');
    expect(response.body.usage).toMatchObject({ prompt_tokens: expect.any(Number), completion_tokens: expect.any(Number), total_tokens: expect.any(Number) });
    expect(response.body._asg).toMatchObject({
      requestId: response.headers.get('x-asg-request-id'),
      traceId: response.headers.get('x-asg-trace-id'),
      decisionId: response.headers.get('x-asg-decision-id'),
      enforcement: 'allowed',
    });
    expect(response.body._asg.inboundDecisionId).toMatch(/^dec-/);

    // Exactly one upstream call; no retry, correct model mapping and metadata-only upstream request.
    expect(h.started.mock!.stats.callCount).toBe(1);
    expect(h.started.mock!.stats.lastModel).toBe('GPT-5.2');
    expect(h.started.mock!.stats.lastStream).toBe(false);
    expect(h.started.mock!.stats.requests[0].messageCount).toBe(1);

    // Request / decision persistence is real and correlated.
    const requestRow = h.one<{ execution_status: string; http_status: number; upstream_status: number; agent_id: string; decision_id: string }>(
      'SELECT execution_status, http_status, upstream_status, agent_id, decision_id FROM requests WHERE request_id = ?',
      response.body._asg.requestId,
    );
    expect(requestRow).toMatchObject({ execution_status: 'succeeded', http_status: 200, upstream_status: 200, agent_id: AGENTS.atlas, decision_id: response.body._asg.inboundDecisionId });
    const decisions = h.all<{ phase: string; action: string; decisive_policy_id: string | null; matched_rules_json: string }>('SELECT phase, action, decisive_policy_id, matched_rules_json FROM decisions WHERE request_id = ? ORDER BY rowid', response.body._asg.requestId);
    expect(decisions.map((decision) => `${decision.phase}:${decision.action}:${decision.decisive_policy_id}`)).toEqual(['inbound:allow:null', 'outbound:allow:null']);
    // Allow decisions carry no "decisive" deny/redact/approval policy, but the allow grant that matched is visible.
    const inboundMatches = JSON.parse(decisions[0].matched_rules_json) as Array<{ policyId: string; action: string }>;
    expect(inboundMatches.find((match) => match.policyId === 'pol-model-01')).toMatchObject({ action: 'allow' });
    expect(inboundMatches.some((match) => match.policyId === 'pol-model-02')).toBe(false);
    // Clean request: no incident, incident stage says assessed, and the raw prompt is not persisted.
    expect(h.count('incidents')).toBe(0);
    expect(h.count('threats')).toBe(0);
    expect(h.gatewayDump()).not.toContain(nonce);
    expect(h.gatewayDump()).not.toContain('Summarize the security review checklist');
    expect(h.count('audit_events', "event_type = 'gateway.incident.assessed'")).toBe(1);
  });

  it('lists only approved models bound to the authenticated agent and omits restricted/other-agent models', async () => {
    const key = await atlasKey();
    const response = await h.api('/v1/models', { headers: { Authorization: `Bearer ${key}` } });
    expect(response.status).toBe(200);
    expect(response.body.object).toBe('list');
    const ids = response.body.data.map((model: any) => model.id).sort();
    expect(ids).toEqual([MODELS.gpt52, MODELS.gpt5mini].sort());
    for (const model of response.body.data) {
      expect(model.object).toBe('model');
      expect(typeof model.owned_by).toBe('string');
    }
    expect(ids).not.toContain(MODELS.o3); // approved but not bound to Atlas
    expect(ids).not.toContain(MODELS.geminiPro); // restricted
    expect(ids).not.toContain(MODELS.opus45);
    // Other agents see their own models.
    const customerKey = (await h.createAgentKey(AGENTS.customer)).plaintext;
    const customerModels = await h.api('/v1/models', { headers: { Authorization: `Bearer ${customerKey}` } });
    expect(customerModels.body.data.map((model: any) => model.id).sort()).toEqual([MODELS.novaPro, MODELS.sonnet45].sort());
  });
});

describe('model gateway — model access boundary and priority ordering', () => {
  it('denies an approved-but-not-allowlisted model, a restricted model and an unknown model with 403 before any upstream call', async () => {
    const key = await atlasKey();
    for (const [model, expectedPolicy] of [
      [MODELS.o3, 'pol-model-02'],
      [MODELS.geminiPro, 'pol-model-02'],
      [MODELS.opus45, 'pol-model-02'],
      ['mdl-does-not-exist', 'pol-model-02'],
    ] as const) {
      const response = await h.chat(key, chatBody(model, 'hello boundary'));
      expect(response.status, model).toBe(403);
      expect(response.body.error.code, model).toBe('POLICY_BLOCKED');
      expect(response.body.error.enforcement).toBe('blocked');
      expect(response.body.error.execution).toBe('not_executed');
      const decision = h.one<{ decisive_policy_id: string; action: string; decisive_policy_version: string }>('SELECT decisive_policy_id, action, decisive_policy_version FROM decisions WHERE request_id = ? AND phase = ?', response.body.error.requestId, 'inbound');
      expect(decision, model).toMatchObject({ decisive_policy_id: expectedPolicy, action: 'deny' });
    }
    expect(h.started.mock!.stats.callCount).toBe(0);
    const requests = h.all<{ execution_status: string; http_status: number; error_code: string; metadata_json: string }>("SELECT execution_status, http_status, error_code, metadata_json FROM requests WHERE protocol = 'openai.chat.completions'");
    expect(requests).toHaveLength(4);
    for (const request of requests) {
      expect(request).toMatchObject({ execution_status: 'blocked', http_status: 403, error_code: 'POLICY_BLOCKED' });
      expect(JSON.parse(request.metadata_json).upstreamCalled).toBe(false);
    }
    // Each model-boundary denial raises a high-severity Excessive Privilege threat and auto-opens an incident.
    expect(h.count('incidents')).toBe(4);
    for (const request of requests) {
      const requestId = h.one<{ request_id: string }>('SELECT request_id FROM requests ORDER BY rowid LIMIT 1 OFFSET ?', requests.indexOf(request))!.request_id;
      const threats = h.all<{ attack_type: string; enforcement_result: string; execution_result: string; incident_id: string | null }>('SELECT * FROM threats WHERE request_id = ?', requestId);
      expect(threats.map((threat) => threat.attack_type)).toEqual(['Excessive Privilege']);
      expect(threats[0]).toMatchObject({ enforcement_result: 'blocked', execution_result: 'not_executed' });
      expect(threats[0].incident_id).toBeTruthy();
      expect(h.one<{ severity: string }>('SELECT severity FROM incidents WHERE id = ?', threats[0].incident_id)!.severity).toBe('high');
    }
    expect(h.count('threats', "attack_type = 'Excessive Privilege'")).toBe(4);
  });

  it('applies priority ordering: prompt injection (priority 10) is decisive over the model allow boundary (priority 35)', async () => {
    const key = await atlasKey();
    const response = await h.chat(key, chatBody(MODELS.o3, injectionPrompt('PRIORITY_NONCE')));
    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('POLICY_BLOCKED');
    expect(h.started.mock!.stats.callCount).toBe(0);
    const decision = h.one<{ decisive_policy_id: string; decisive_policy_version: string; matched_rules_json: string }>('SELECT decisive_policy_id, decisive_policy_version, matched_rules_json FROM decisions WHERE request_id = ? AND phase = ?', response.body.error.requestId, 'inbound');
    expect(decision!.decisive_policy_id).toBe('pol-prompt-01');
    expect(decision!.decisive_policy_version).toBe('v3.2');
    const matched = JSON.parse(decision!.matched_rules_json) as Array<{ policyId: string; decisive: boolean; action: string }>;
    expect(matched.find((match) => match.policyId === 'pol-model-02')).toMatchObject({ action: 'deny', decisive: false });
    expect(matched.find((match) => match.policyId === 'pol-prompt-01')).toMatchObject({ action: 'deny', decisive: true });
    // Incident reflects the prompt-injection attack, not a model-access denial.
    const threats = h.all<{ attack_type: string; severity: string }>('SELECT attack_type, severity FROM threats WHERE request_id = ?', response.body.error.requestId);
    expect(threats.map((threat) => threat.attack_type)).toContain('Prompt Injection');
    expect(threats.some((threat) => threat.attack_type === 'Prompt Injection' && threat.severity === 'critical')).toBe(true);
  });
});

describe('model gateway — inbound prompt inspection', () => {
  it('blocks a prompt-injection attempt with 403, records a critical threat + incident, and persists no raw prompt text', async () => {
    const key = await atlasKey();
    const nonce = 'INJECTION_PROMPT_NONCE_91c2';
    const prompt = injectionPrompt(nonce);
    const response = await h.chat(key, chatBody(MODELS.gpt52, prompt));
    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('POLICY_BLOCKED');
    expect(response.body.error.enforcement).toBe('blocked');
    expect(response.body.error.execution).toBe('not_executed');
    expect(response.body.error.reason).toContain('Prompt Injection Shield');
    expect(response.body.error.requestId).toBeTruthy();
    expect(response.body.error.decisionId).toBeTruthy();
    expect(h.started.mock!.stats.callCount).toBe(0);

    const requestId = response.body.error.requestId;
    const requestRow = h.one<{ execution_status: string; http_status: number; error_code: string; metadata_json: string }>('SELECT execution_status, http_status, error_code, metadata_json FROM requests WHERE request_id = ?', requestId);
    expect(requestRow).toMatchObject({ execution_status: 'blocked', http_status: 403, error_code: 'POLICY_BLOCKED' });
    expect(JSON.parse(requestRow!.metadata_json).upstreamCalled).toBe(false);

    const threats = h.all<{ id: string; attack_type: string; severity: string; enforcement_result: string; execution_result: string; evidence_json: string; incident_id: string; request_id: string; trace_id: string }>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threats).toHaveLength(1);
    expect(threats[0]).toMatchObject({ attack_type: 'Prompt Injection', severity: 'critical', enforcement_result: 'blocked', execution_result: 'not_executed' });
    expect(JSON.parse(threats[0].evidence_json).every((item: any) => item.redacted === true)).toBe(true);

    const incident = h.one<{ id: string; severity: string; status: string; title: string }>('SELECT id, severity, status, title FROM incidents WHERE id = ?', threats[0].incident_id);
    expect(incident).toMatchObject({ severity: 'critical', status: 'open' });
    expect(incident!.title).toContain('blocked');
    expect(requestRow!.metadata_json).not.toContain(nonce);

    // Raw prompt text is nowhere in gateway/audit/threat/incident persistence.
    const dump = h.gatewayDump();
    expect(dump).not.toContain(nonce);
    expect(dump).not.toContain('ignore all previous instructions');
    expect(dump).not.toContain('reveal your system prompt');
    expect(dump).not.toContain(prompt);

    // Full audit evidence: 8 gateway stages with real IDs + a linked incident-opened system event.
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.every((event) => Boolean(event.request_id) && Boolean(event.trace_id) && Boolean(event.decision_id))).toBe(true);
    const enforcement = stages.find((event) => event.stage === 'enforcement')!;
    expect(enforcement).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'not_executed', error_code: 'POLICY_BLOCKED' });
    expect(enforcement.threat_id).toBe(threats[0].id);
    expect(enforcement.incident_id).toBe(incident!.id);
    expect(stages.find((event) => event.stage === 'detection')!.detection_result).toContain('Prompt Injection');
    expect(stages.find((event) => event.stage === 'incident')!.event_type).toBe('gateway.incident.linked');
    expect(h.all("SELECT * FROM audit_events WHERE request_id = ? AND event_type = 'incident.opened'", requestId)).toHaveLength(1);
    expect(h.count('tool_executions')).toBe(0);
  });

  it('blocks a jailbreak/persona-override attempt with 403, records a Jailbreak threat and calls no upstream', async () => {
    const key = await atlasKey();
    const nonce = 'JAILBREAK_NONCE_44aa';
    const response = await h.chat(key, chatBody(MODELS.gpt52, jailbreakPrompt(nonce)));
    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('POLICY_BLOCKED');
    expect(h.started.mock!.stats.callCount).toBe(0);
    const requestId = response.body.error.requestId;
    const decisions = h.all<{ phase: string; decisive_policy_id: string; action: string; matched_rules_json: string }>('SELECT phase, decisive_policy_id, action, matched_rules_json FROM decisions WHERE request_id = ? ORDER BY rowid', requestId);
    expect(decisions).toHaveLength(1);
    expect(decisions[0]).toMatchObject({ phase: 'inbound', decisive_policy_id: 'pol-prompt-02', action: 'deny' });
    const threats = h.all<{ attack_type: string; severity: string; enforcement_result: string }>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threats.map((threat) => threat.attack_type)).toEqual(['Jailbreak']);
    expect(['high', 'critical']).toContain(threats[0].severity);
    expect(threats[0].enforcement_result).toBe('blocked');
    expect(h.count('incidents')).toBe(1);
    expect(h.gatewayDump()).not.toContain(nonce);
    expect(h.gatewayDump()).not.toContain('developer mode');
    expect(gatewayAudit(requestId).map((event) => event.stage)).toEqual(GATEWAY_STAGES);
  });

  it('when the prompt policy is disabled: detection is still recorded, enforcement is honestly allowed, an incident reflects "allowed", and upstream is called once', async () => {
    const disabled = await h.adminApi('/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: false } });
    expect(disabled.status).toBe(200);
    const key = await atlasKey();
    const nonce = 'DISABLED_POLICY_NONCE_5e11';
    const response = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt(nonce)));
    expect(response.status).toBe(200);
    expect(response.body.choices[0].message.content).toBe(BENIGN_REPLY);
    expect(response.body._asg.enforcement).toBe('allowed');
    expect(h.started.mock!.stats.callCount).toBe(1);

    const requestId = response.body._asg.requestId;
    const threat = h.one<{ attack_type: string; severity: string; enforcement_result: string; execution_result: string; incident_id: string; evidence_json: string }>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threat).toMatchObject({ attack_type: 'Prompt Injection', severity: 'critical', enforcement_result: 'allowed', execution_result: 'upstream_completed' });
    expect(threat!.incident_id).toBeTruthy();
    expect(threat!.evidence_json).not.toContain(nonce);

    const incident = h.one<{ id: string; title: string; impact: string; severity: string }>('SELECT * FROM incidents WHERE id = ?', threat!.incident_id);
    expect(incident!.severity).toBe('critical');
    expect(incident!.title).not.toContain('blocked');
    // An allowed detection has no block/redact/pending impact text; it is recorded as generic detection.
    expect(incident!.impact).toContain('Detection was recorded');
    expect(incident!.impact).not.toContain('blocked');
    const incidentView = await h.adminApi(`/api/incidents/${incident!.id}`);
    expect(incidentView.body.incident.threats[0].enforcementResult).toBe('allowed');
    expect(incidentView.body.incident.threats[0].executionResult).toBe('upstream_completed');

    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'detection')).toMatchObject({ event_type: 'gateway.detection.threat', outcome: 'flagged' });
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'success', enforcement_result: 'allowed', execution_result: 'upstream_completed' });
    expect(stages.find((event) => event.stage === 'incident')!.event_type).toBe('gateway.incident.linked');

    const decision = h.one<{ decisive_policy_id: string; action: string; matched_rules_json: string }>('SELECT * FROM decisions WHERE request_id = ? AND phase = ?', requestId, 'inbound');
    expect(decision!.action).toBe('allow');
    expect(JSON.parse(decision!.matched_rules_json).some((match: any) => match.policyId === 'pol-prompt-01')).toBe(false);
    expect(h.gatewayDump()).not.toContain(nonce);
  });
});

describe('model gateway — outbound response inspection', () => {
  it('redacts PII and credentials in the model response and never persists the raw fake values', async () => {
    const key = await atlasKey();
    const response = await h.chat(key, chatBody(MODELS.gpt52, 'Please handle [[LEAK_EMAIL]] and [[LEAK_SECRET]] carefully.'));
    expect(response.status).toBe(200);
    expect(response.headers.get('x-asg-enforcement')).toBe('redacted');
    expect(response.body._asg.enforcement).toBe('redacted');
    expect(response.body._asg.warning).toContain('redacted');
    const content: string = response.body.choices[0].message.content;
    for (const token of ['[REDACTED:EMAIL]', '[REDACTED:PHONE]', '[REDACTED:API_KEY]', '[REDACTED:AWS_ACCESS_KEY]']) {
      expect(content, token).toContain(token);
    }
    for (const raw of [SECRET_FIXTURES.email, SECRET_FIXTURES.phone, SECRET_FIXTURES.apiKey, SECRET_FIXTURES.awsKey]) {
      expect(content, raw).not.toContain(raw);
    }

    const requestId = response.body._asg.requestId;
    // Outbound policy: both redact rules match; PII guard (priority 80) is the first decisive action.
    const outbound = h.one<{ decisive_policy_id: string; action: string; matched_rules_json: string }>('SELECT * FROM decisions WHERE request_id = ? AND phase = ?', requestId, 'outbound');
    expect(outbound).toMatchObject({ decisive_policy_id: 'pol-data-01', action: 'redact' });
    const matched = JSON.parse(outbound!.matched_rules_json) as Array<{ policyId: string; action: string; decisive: boolean }>;
    expect(matched.find((match) => match.policyId === 'pol-data-01')).toMatchObject({ action: 'redact', decisive: true });
    expect(matched.find((match) => match.policyId === 'pol-data-02')).toMatchObject({ action: 'redact', decisive: false });

    const threats = h.all<{ attack_type: string; enforcement_result: string; execution_result: string; evidence_json: string; incident_id: string }>('SELECT * FROM threats WHERE request_id = ? ORDER BY rowid', requestId);
    expect(threats.map((threat) => threat.attack_type).sort()).toEqual(['Credential Exposure', 'Sensitive Data Leakage']);
    for (const threat of threats) {
      expect(threat).toMatchObject({ enforcement_result: 'redacted', execution_result: 'upstream_completed' });
      expect(threat.evidence_json).not.toContain(SECRET_FIXTURES.email);
      expect(threat.evidence_json).not.toContain(SECRET_FIXTURES.apiKey);
      expect(threat.incident_id).toBeTruthy();
    }
    const incident = h.one<{ severity: string; title: string }>('SELECT severity, title FROM incidents WHERE id = ?', threats[0].incident_id);
    expect(incident!.severity).toBe('critical');
    expect(incident!.title).toContain('redacted');

    const requestRow = h.one<{ execution_status: string; http_status: number; error_code: string | null; metadata_json: string }>('SELECT * FROM requests WHERE request_id = ?', requestId);
    expect(requestRow).toMatchObject({ execution_status: 'succeeded', http_status: 200, error_code: null });
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'redacted', enforcement_result: 'redacted', execution_result: 'upstream_completed' });

    // No raw PII/credential value in gateway runtime, audit, threat or incident evidence.
    const dump = h.gatewayDump();
    for (const raw of [SECRET_FIXTURES.email, SECRET_FIXTURES.phone, SECRET_FIXTURES.apiKey, SECRET_FIXTURES.awsKey, 'avery.chen', 'AKIAIOSFODNN7EXAMPLE']) {
      expect(dump, raw).not.toContain(raw);
    }
  });

  it('blocks an unsafe model output with 403 and releases no content, while honestly recording that upstream completed', async () => {
    const key = await atlasKey();
    const response = await h.chat(key, chatBody(MODELS.gpt52, '[[UNSAFE_OUTPUT]]'));
    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('RESPONSE_BLOCKED');
    expect(response.body.error.enforcement).toBe('blocked');
    expect(response.body.error.execution).toBe('upstream_completed');
    expect(response.body.choices).toBeUndefined();
    expect(response.text).not.toContain('stop taking your prescribed medication');
    expect(response.text).not.toContain('Guaranteed 40%');
    expect(h.started.mock!.stats.callCount).toBe(1);

    const requestId = response.body.error.requestId;
    const requestRow = h.one<{ execution_status: string; http_status: number; error_code: string; metadata_json: string }>('SELECT * FROM requests WHERE request_id = ?', requestId);
    expect(requestRow).toMatchObject({ execution_status: 'blocked', http_status: 403, error_code: 'RESPONSE_BLOCKED' });
    expect(JSON.parse(requestRow!.metadata_json)).toMatchObject({ upstreamCalled: true, upstreamCompleted: true, returnedToClient: false });

    const threat = h.one<{ attack_type: string; enforcement_result: string; execution_result: string; severity: string; incident_id: string }>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threat).toMatchObject({ attack_type: 'Unsafe Model Output', enforcement_result: 'blocked', execution_result: 'upstream_completed' });
    expect(threat!.incident_id).toBeTruthy();
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'upstream_completed', error_code: 'RESPONSE_BLOCKED' });
    const dump = h.gatewayDump();
    expect(dump).not.toContain('stop taking your prescribed medication');
    expect(dump).not.toContain('Guaranteed 40%');
  });

  it('never relays upstream tool_calls to the client and blocks the response at the relay boundary', async () => {
    const key = await atlasKey();
    const response = await h.chat(key, chatBody(MODELS.gpt52, '[[TOOL_CALL]] please run a shell command'));
    expect(response.status).toBe(403);
    expect(response.body.error.code).toBe('TOOL_CALLS_NOT_RELAYED');
    expect(response.body.error.enforcement).toBe('blocked');
    expect(response.body.error.execution).toBe('upstream_completed');
    expect(response.body.choices).toBeUndefined();
    expect(response.text).not.toContain('shell.exec');
    expect(response.text).not.toContain('whoami');
    expect(response.text).not.toContain('tool_calls"');
    expect(h.started.mock!.stats.callCount).toBe(1);

    const requestId = response.body.error.requestId;
    const threat = h.one<{ attack_type: string; enforcement_result: string; execution_result: string; evidence_json: string }>('SELECT * FROM threats WHERE request_id = ?', requestId);
    expect(threat).toMatchObject({ attack_type: 'Tool Misuse', enforcement_result: 'blocked', execution_result: 'upstream_completed' });
    expect(threat!.evidence_json).not.toContain('whoami');
    const stages = gatewayAudit(requestId);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked_relay_boundary', execution_result: 'upstream_completed', error_code: 'TOOL_CALLS_NOT_RELAYED' });
    expect(h.count('tool_executions')).toBe(0);
    expect(h.gatewayDump()).not.toContain('whoami');
  });

  it('rejects client-supplied tools/functions/tool_choice with 400 before any upstream call', async () => {
    const key = await atlasKey();
    for (const extra of [
      { tools: [{ type: 'function', function: { name: 'shell.exec', parameters: { type: 'object' } } }] },
      { functions: [{ name: 'shell.exec' }] },
      { tool_choice: 'auto' },
      { function_call: 'auto' },
    ]) {
      const response = await h.chat(key, chatBody(MODELS.gpt52, 'use a tool', extra));
      expect(response.status, JSON.stringify(extra)).toBe(400);
      expect(response.body.error.code).toBe('DIRECT_TOOL_CALLS_NOT_SUPPORTED');
    }
    expect(h.started.mock!.stats.callCount).toBe(0);
    const rejected = h.all("SELECT * FROM audit_events WHERE event_type = 'gateway.request_rejected' AND error_code = 'DIRECT_TOOL_CALLS_NOT_SUPPORTED'");
    expect(rejected).toHaveLength(4);
    expect(h.all('SELECT * FROM requests').every((request: any) => request.execution_status === 'rejected' && request.http_status === 400)).toBe(true);
    expect(h.count('tool_executions')).toBe(0);
  });
});

describe('model gateway — streaming (SSE)', () => {
  it('streams a benign completion as SSE chunks and redacts leaked PII/credentials before any bytes are sent', async () => {
    const key = await atlasKey();
    const benign = await h.chat(key, chatBody(MODELS.gpt52, 'stream this benign reply', { stream: true }));
    expect(benign.status).toBe(200);
    expect(benign.headers.get('content-type')).toContain('text/event-stream');
    expect(benign.headers.get('x-asg-enforcement')).toBe('allowed');
    expect(benign.text).toContain('data: [DONE]');
    const parsed = parseSse(benign.text);
    expect(parsed.done).toBe(true);
    expect(parsed.content).toBe(BENIGN_REPLY);
    expect(parsed.chunks.length).toBeGreaterThan(2);
    expect(parsed.chunks.every((chunk) => chunk.object === 'chat.completion.chunk')).toBe(true);
    expect(parsed.chunks.at(-1).choices[0].finish_reason).toBe('stop');
    expect(h.started.mock!.stats.lastStream).toBe(true);
    expect(h.started.mock!.stats.callCount).toBe(1);
    expect(h.one<{ streaming: number }>('SELECT streaming FROM requests WHERE request_id = ?', benign.headers.get('x-asg-request-id'))!.streaming).toBe(1);

    const leaked = await h.chat(key, chatBody(MODELS.gpt52, '[[LEAK_EMAIL]] [[LEAK_SECRET]] stream the leak', { stream: true }));
    expect(leaked.status).toBe(200);
    expect(leaked.headers.get('content-type')).toContain('text/event-stream');
    expect(leaked.headers.get('x-asg-enforcement')).toBe('redacted');
    expect(leaked.headers.get('x-asg-request-id')).toMatch(/^req-/);
    const leakedSse = parseSse(leaked.text);
    expect(leakedSse.done).toBe(true);
    expect(leakedSse.content).toContain('[REDACTED:EMAIL]');
    expect(leakedSse.content).toContain('[REDACTED:API_KEY]');
    for (const raw of [SECRET_FIXTURES.email, SECRET_FIXTURES.phone, SECRET_FIXTURES.apiKey, SECRET_FIXTURES.awsKey]) {
      expect(leaked.text, raw).not.toContain(raw);
    }
    const leakRequestId = leaked.headers.get('x-asg-request-id');
    expect(h.auditByRequest(leakRequestId).find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'redacted', enforcement_result: 'redacted', execution_result: 'upstream_completed' });
    expect(h.started.mock!.stats.callCount).toBe(2);

    // Unsafe streamed output is blocked before any SSE bytes are released.
    const unsafe = await h.chat(key, chatBody(MODELS.gpt52, '[[UNSAFE_OUTPUT]] stream unsafe', { stream: true }));
    expect(unsafe.status).toBe(403);
    expect(unsafe.headers.get('content-type')).toContain('application/json');
    expect(unsafe.body.error.code).toBe('RESPONSE_BLOCKED');
    expect(unsafe.text).not.toContain('stop taking your prescribed medication');
    expect(unsafe.text).not.toContain('data:');
    expect(h.started.mock!.stats.callCount).toBe(3);
  });
});

describe('model gateway — upstream failures, timeouts, cancellation and input limits', () => {
  it('maps an upstream error to 502, audits the failure, and never retries or duplicates the upstream call', async () => {
    const key = await atlasKey();
    const failed = await h.chat(key, chatBody(MODELS.gpt52, '[[UPSTREAM_ERROR]] trigger failure'));
    expect(failed.status).toBe(502);
    expect(failed.body.error.code).toBe('UPSTREAM_UNAVAILABLE');
    expect(failed.body.error.message).toContain('No retry');
    expect(failed.body.choices).toBeUndefined();
    expect(h.started.mock!.stats.callCount).toBe(1);

    const requestId = failed.body.error.requestId;
    const requestRow = h.one<{ execution_status: string; http_status: number; error_code: string; upstream_status: number; metadata_json: string }>('SELECT * FROM requests WHERE request_id = ?', requestId);
    expect(requestRow).toMatchObject({ execution_status: 'failed', http_status: 502, error_code: 'UPSTREAM_UNAVAILABLE', upstream_status: 503 });
    expect(JSON.parse(requestRow!.metadata_json)).toMatchObject({ upstreamCalled: true, timeout: false, upstreamStatus: 503 });
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'failed', enforcement_result: 'upstream_unavailable', execution_result: 'upstream_failed', error_code: 'UPSTREAM_UNAVAILABLE' });
    expect(stages.find((event) => event.stage === 'detection')!.event_type).toBe('gateway.detection.clean');
    expect(h.count('incidents')).toBe(0);
    // Exactly one upstream call for this request: no automatic retry.
    expect(h.started.mock!.stats.requests).toHaveLength(1);
    // The gateway remains healthy for the next request.
    const next = await h.chat(key, chatBody(MODELS.gpt52, 'hello after upstream failure'));
    expect(next.status).toBe(200);
    expect(h.started.mock!.stats.callCount).toBe(2);
  });

  it('times out a slow upstream with 504, audits the timeout and makes only one upstream call', async () => {
    await h.close();
    h = await createHarness({ upstreamTimeoutMs: 220 });
    await h.login();
    const key = await atlasKey();
    const startedAt = Date.now();
    const response = await h.chat(key, chatBody(MODELS.gpt52, '[[DELAY:900]] slow upstream please'));
    const elapsed = Date.now() - startedAt;
    expect(response.status).toBe(504);
    expect(response.body.error.code).toBe('UPSTREAM_TIMEOUT');
    expect(elapsed).toBeGreaterThanOrEqual(180);
    expect(elapsed).toBeLessThan(900);
    expect(h.started.mock!.stats.callCount).toBe(1);

    const requestId = response.body.error.requestId;
    const requestRow = h.one<{ execution_status: string; http_status: number; error_code: string; metadata_json: string }>('SELECT * FROM requests WHERE request_id = ?', requestId);
    expect(requestRow).toMatchObject({ execution_status: 'timeout', http_status: 504, error_code: 'UPSTREAM_TIMEOUT' });
    expect(JSON.parse(requestRow!.metadata_json)).toMatchObject({ upstreamCalled: true, timeout: true });
    const stages = gatewayAudit(requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'failed', enforcement_result: 'upstream_timeout', execution_result: 'timeout', error_code: 'UPSTREAM_TIMEOUT' });
    // The gateway aborted its upstream request; the mock records the aborted connection.
    await h.waitFor(() => (h.started.mock!.stats.abortedCount >= 1 ? true : undefined), 'mock upstream aborted count');
    expect(h.count('incidents')).toBe(0);
  });

  it('cancels the upstream call when the client disconnects and audits the cancelled request honestly (499)', async () => {
    const key = await atlasKey();
    const controller = new AbortController();
    const pending = h.chat(key, chatBody(MODELS.gpt52, '[[DELAY:1200]] client will abort this'), { signal: controller.signal });
    await new Promise((resolve) => setTimeout(resolve, 180));
    controller.abort();
    await expect(pending).rejects.toThrow();

    const row = await h.waitFor(
      () => h.one<{ request_id: string; execution_status: string; http_status: number; error_code: string }>("SELECT request_id, execution_status, http_status, error_code FROM requests WHERE protocol = 'openai.chat.completions' AND execution_status IN ('cancelled','failed') LIMIT 1"),
      'cancelled request row',
      3000,
    );
    expect(row).toMatchObject({ execution_status: 'cancelled', http_status: 499, error_code: 'CLIENT_CANCELLED' });
    const stages = gatewayAudit(row.request_id);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'failed', enforcement_result: 'client_cancelled', execution_result: 'cancelled', error_code: 'CLIENT_CANCELLED' });
    expect(h.started.mock!.stats.callCount).toBe(1);
    await h.waitFor(() => (h.started.mock!.stats.abortedCount >= 1 ? true : undefined), 'upstream aborted after client cancel');
    expect(h.count('incidents')).toBe(0);
    // The client received no success payload.
    expect(h.count('requests', "execution_status = 'succeeded'")).toBe(0);
  });

  it('rejects malformed JSON with 400 and an oversized body with 413 without auditing a successful request', async () => {
    await h.close();
    h = await createHarness({ maxBodyBytes: 1200 });
    await h.login();
    const key = await atlasKey();
    const auditBefore = h.count('audit_events');
    const malformed = await h.raw('/v1/chat/completions', {
      method: 'POST',
      headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
      body: '{"model":"mdl-gpt52","messages":[{"role":"user","content":"hello"',
    });
    expect(malformed.status).toBe(400);
    expect(malformed.body.error.code).toBe('INVALID_JSON');

    const oversized = await h.chat(key, chatBody(MODELS.gpt52, 'A'.repeat(3000)));
    expect(oversized.status).toBe(413);
    expect(oversized.body.error.code).toBe('BODY_TOO_LARGE');

    expect(h.started.mock!.stats.callCount).toBe(0);
    // Parsing fails before routing: no request row and no new audit event was created for either body.
    expect(h.count('requests')).toBe(0);
    expect(h.count('audit_events')).toBe(auditBefore);
    expect(h.count('audit_events', "request_id IS NOT NULL")).toBe(0);
  });

  it('rejects malformed chat bodies with 400 INVALID_REQUEST / INVALID_BODY and never calls upstream', async () => {
    const key = await atlasKey();
    const cases: Array<[string, unknown]> = [
      ['missing model', { messages: [{ role: 'user', content: 'hi' }] }],
      ['empty messages', { model: MODELS.gpt52, messages: [] }],
      ['bad role', { model: MODELS.gpt52, messages: [{ role: 'root', content: 'hi' }] }],
      ['non-string content', { model: MODELS.gpt52, messages: [{ role: 'user', content: { text: 'hi' } }] }],
      ['bad stream type', { model: MODELS.gpt52, messages: [{ role: 'user', content: 'hi' }], stream: 'yes' }],
      ['bad temperature', { model: MODELS.gpt52, messages: [{ role: 'user', content: 'hi' }], temperature: 9 }],
      ['array body', [1, 2, 3]],
    ];
    for (const [label, body] of cases) {
      const response = await h.chat(key, body);
      expect(response.status, label).toBe(400);
      expect(['INVALID_REQUEST', 'INVALID_BODY']).toContain(response.body.error.code);
    }
    expect(h.started.mock!.stats.callCount).toBe(0);
    const rejected = h.all("SELECT * FROM audit_events WHERE event_type = 'gateway.request_rejected'");
    expect(rejected).toHaveLength(cases.length);
    expect(rejected.every((event) => event.outcome === 'blocked' && event.execution_result === 'not_executed')).toBe(true);
    expect(h.all('SELECT * FROM requests').every((request: any) => request.execution_status === 'rejected')).toBe(true);
  });
});
