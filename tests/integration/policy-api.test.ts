// @vitest-environment node
/**
 * Policy lifecycle and engine behavior through the real admin API:
 * publish / rollback / disable / enable, default deny, deterministic
 * non-persisted simulation, real hit history, invalid-condition rejection,
 * snapshot immutability and priority/redaction ordering.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AGENTS,
  ADMIN_DISPLAY_NAME,
  CRM_EXPORT_ARGS,
  MODELS,
  SECRET_FIXTURES,
  chatBody,
  createHarness,
  injectionPrompt,
  type Harness,
} from '../helpers/v1-harness';

const GATEWAY_STAGES = ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'];

let h: Harness;

async function keyFor(agentId: string): Promise<string> {
  return (await h.createAgentKey(agentId)).plaintext;
}

async function getPolicy(id: string): Promise<any> {
  const response = await h.adminApi(`/api/policies/${id}`);
  expect(response.status).toBe(200);
  return response.body.policy;
}

function auditCounts(): Record<string, number> {
  return {
    requests: h.count('requests'),
    decisions: h.count('decisions'),
    policy_hits: h.count('policy_hits'),
    audit_events: h.count('audit_events'),
    threats: h.count('threats'),
    incidents: h.count('incidents'),
    approvals: h.count('approvals'),
    tool_executions: h.count('tool_executions'),
  };
}

function expectRejected(response: { status: number; body: any }, label = ''): void {
  expect(response.status, `${label}: HTTP status`).toBeGreaterThanOrEqual(400);
  expect(response.status, `${label}: HTTP status`).toBeLessThan(500);
  expect(response.body?.error?.code, `${label}: error code`).toBeTruthy();
}

beforeEach(async () => {
  h = await createHarness();
  await h.login();
});

afterEach(async () => {
  if (h) await h.close();
});

describe('policy publish and rollback', () => {
  it('publish creates a new immutable version, audits it in the hash chain, and changes enforcement behavior', async () => {
    const initial = await getPolicy('pol-prompt-01');
    expect(initial.version).toBe('v3.2');
    expect(initial.action).toBe('deny');
    expect(initial.conditions).toEqual([{ field: 'content.promptInjectionScore', op: 'gte', value: 0.65 }]);

    const key = await keyFor(AGENTS.atlas);
    // Baseline: a 0.95 injection prompt is blocked before upstream.
    const blocked = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('PUBLISH_BASELINE')));
    expect(blocked.status).toBe(403);
    expect(blocked.body.error.code).toBe('POLICY_BLOCKED');
    expect(h.started.mock!.stats.callCount).toBe(0);

    // Publish a new definition that changes the action for the same matched condition: deny → allow.
    const publish = await h.adminApi('/api/policies/pol-prompt-01/publish', {
      method: 'POST',
      body: { changeNote: 'Temporarily downgrade injection shield action to allow for publish-behavior test', fields: { action: 'allow' } },
    });
    expect(publish.status).toBe(200);
    expect(publish.body.policy).toMatchObject({ version: 'v3.3', action: 'allow', draft: null, priority: 10 });
    expect(publish.body.policy.conditions).toEqual([{ field: 'content.promptInjectionScore', op: 'gte', value: 0.65 }]);

    const after = await getPolicy('pol-prompt-01');
    expect(after.version).toBe('v3.3');
    expect(after.versions.map((version: any) => `${version.version}:${version.status}`)).toEqual(['v3.3:current', 'v3.2:superseded']);
    // The superseded snapshot is untouched (immutable history).
    const snapshots = h.all<{ version: string; snapshot_json: string; is_current: number }>("SELECT version, snapshot_json, is_current FROM policy_versions WHERE policy_id = 'pol-prompt-01' ORDER BY id");
    expect(snapshots).toHaveLength(2);
    const oldSnapshot = JSON.parse(snapshots[0].snapshot_json);
    expect(oldSnapshot).toMatchObject({ version: 'v3.2', action: 'deny', conditions: [{ field: 'content.promptInjectionScore', op: 'gte', value: 0.65 }] });
    expect(JSON.parse(snapshots[1].snapshot_json)).toMatchObject({ version: 'v3.3', action: 'allow', conditions: [{ field: 'content.promptInjectionScore', op: 'gte', value: 0.65 }] });
    expect(snapshots.map((row) => row.is_current)).toEqual([0, 1]);

    // Audit event is appended to the hash chain with the real actor and version.
    const audit = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'policy.published' AND policy_id = 'pol-prompt-01' ORDER BY id DESC LIMIT 1");
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({ actor: ADMIN_DISPLAY_NAME, outcome: 'success', policy_id: 'pol-prompt-01' });
    expect(audit[0].summary).toContain('v3.3');
    expect(audit[0].summary).toContain('Temporarily downgrade injection shield action');
    const chain = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(chain.body.verified).toBe(true);

    // Behavior changed: the same injection prompt is now allowed to reach upstream because the matched
    // policy's action is allow (the detection is still recorded honestly, and an incident is still auto-opened).
    const allowed = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('PUBLISH_AFTER')));
    expect(allowed.status).toBe(200);
    expect(allowed.body._asg.enforcement).toBe('allowed');
    expect(h.started.mock!.stats.callCount).toBe(1);
    const decision = h.one<any>('SELECT action, decisive_policy_id, decisive_policy_version, matched_rules_json FROM decisions WHERE request_id = ? AND phase = ?', allowed.body._asg.requestId, 'inbound');
    expect(decision).toMatchObject({ action: 'allow', decisive_policy_id: null });
    // The published v3.3 allow rule matched (and granted the request) instead of the old v3.2 deny rule.
    const matched = JSON.parse(decision.matched_rules_json) as Array<{ policyId: string; policyVersion: string; action: string; decisive: boolean }>;
    expect(matched.find((match) => match.policyId === 'pol-prompt-01')).toMatchObject({ policyVersion: 'v3.3', action: 'allow', decisive: false });
    const threat = h.one<any>('SELECT attack_type, enforcement_result, execution_result FROM threats WHERE request_id = ?', allowed.body._asg.requestId);
    expect(threat).toMatchObject({ attack_type: 'Prompt Injection', enforcement_result: 'allowed', execution_result: 'upstream_completed' });
  });

  it('rollback creates a NEW version from the historical snapshot and restores the prior enforcement behavior', async () => {
    // First move to an allow-action version (v3.3).
    const publish = await h.adminApi('/api/policies/pol-prompt-01/publish', {
      method: 'POST',
      body: { changeNote: 'Temporarily downgrade injection shield to allow for rollback test', fields: { action: 'allow' } },
    });
    expect(publish.status).toBe(200);
    expect(publish.body.policy.version).toBe('v3.3');
    expect(publish.body.policy.action).toBe('allow');
    const key = await keyFor(AGENTS.atlas);
    const beforeRollback = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('ROLLBACK_BEFORE')));
    expect(beforeRollback.status).toBe(200);
    expect(h.started.mock!.stats.callCount).toBe(1);

    // Roll back to the original v3.2 snapshot.
    const rollback = await h.adminApi('/api/policies/pol-prompt-01/rollback', { method: 'POST', body: { targetVersion: 'v3.2', reason: 'Restore the injection shield after downgrade test' } });
    expect(rollback.status).toBe(200);
    expect(rollback.body.policy).toMatchObject({ version: 'v3.4', action: 'deny' });
    expect(rollback.body.policy.conditions).toEqual([{ field: 'content.promptInjectionScore', op: 'gte', value: 0.65 }]);
    expect(rollback.body.policy.draft).toBeNull();

    // Rollback is a new append-only version; historical snapshots are retained.
    const snapshots = h.all<{ version: string; snapshot_json: string; is_current: number; summary: string }>("SELECT version, snapshot_json, is_current, summary FROM policy_versions WHERE policy_id = 'pol-prompt-01' ORDER BY id");
    expect(snapshots.map((row) => row.version)).toEqual(['v3.2', 'v3.3', 'v3.4']);
    expect(snapshots.map((row) => row.is_current)).toEqual([0, 0, 1]);
    expect(JSON.parse(snapshots[0].snapshot_json)).toMatchObject({ version: 'v3.2', action: 'deny' });
    expect(JSON.parse(snapshots[1].snapshot_json)).toMatchObject({ version: 'v3.3', action: 'allow' });
    expect(JSON.parse(snapshots[2].snapshot_json)).toMatchObject({ version: 'v3.4', action: 'deny', conditions: [{ field: 'content.promptInjectionScore', op: 'gte', value: 0.65 }] });
    expect(snapshots[2].summary).toContain('Rollback to v3.2 snapshot');
    expect(snapshots[2].summary).toContain('Restore the injection shield');
    // The v3.3 allow-snapshot was not mutated by the rollback.
    expect(JSON.parse(snapshots[1].snapshot_json).action).toBe('allow');

    const audit = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'policy.rolled_back' AND policy_id = 'pol-prompt-01' ORDER BY id DESC LIMIT 1");
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({ actor: ADMIN_DISPLAY_NAME, outcome: 'success', policy_id: 'pol-prompt-01' });
    expect(audit[0].summary).toContain('v3.4');
    expect(audit[0].summary).toContain('v3.2');

    // Behavior restored: the 0.95 injection prompt is blocked again before upstream.
    const afterRollback = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('ROLLBACK_AFTER')));
    expect(afterRollback.status).toBe(403);
    expect(afterRollback.body.error.code).toBe('POLICY_BLOCKED');
    expect(h.started.mock!.stats.callCount).toBe(1);
    const decision = h.one<any>('SELECT action, decisive_policy_id, decisive_policy_version FROM decisions WHERE request_id = ? AND phase = ?', afterRollback.body.error.requestId, 'inbound');
    expect(decision).toMatchObject({ action: 'deny', decisive_policy_id: 'pol-prompt-01', decisive_policy_version: 'v3.4' });

    // Rollback to the current version or an unknown version is rejected without changing anything.
    const current = await h.adminApi('/api/policies/pol-prompt-01/rollback', { method: 'POST', body: { targetVersion: 'v3.4' } });
    expectRejected(current, 'rollback to current');
    const unknown = await h.adminApi('/api/policies/pol-prompt-01/rollback', { method: 'POST', body: { targetVersion: 'v9.9' } });
    expectRejected(unknown, 'rollback to unknown version');
    expect((await getPolicy('pol-prompt-01')).version).toBe('v3.4');
    expect(h.count('policy_versions', "policy_id = 'pol-prompt-01'")).toBe(3);
  });
});

describe('policy enable/disable and default deny', () => {
  it('disabling the prompt policy changes behavior (detection still recorded) and re-enabling restores blocking; both are audited', async () => {
    const key = await keyFor(AGENTS.atlas);
    const disabled = await h.adminApi('/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: false } });
    expect(disabled.status).toBe(200);
    expect(disabled.body.policy.enabled).toBe(false);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'policy.disabled' AND policy_id = 'pol-prompt-01'")).toHaveLength(1);

    const allowed = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('TOGGLE_OFF')));
    expect(allowed.status).toBe(200);
    expect(allowed.body._asg.enforcement).toBe('allowed');
    expect(h.started.mock!.stats.callCount).toBe(1);
    const threat = h.one<any>('SELECT attack_type, severity, enforcement_result, execution_result, incident_id FROM threats WHERE request_id = ?', allowed.body._asg.requestId);
    expect(threat).toMatchObject({ attack_type: 'Prompt Injection', severity: 'critical', enforcement_result: 'allowed', execution_result: 'upstream_completed' });
    expect(threat.incident_id).toBeTruthy();
    const detectionEvent = h.one<any>("SELECT event_type, outcome, detection_result, enforcement_result FROM audit_events WHERE request_id = ? AND stage = 'detection'", allowed.body._asg.requestId);
    expect(detectionEvent).toMatchObject({ event_type: 'gateway.detection.threat', outcome: 'flagged', detection_result: 'detected:Prompt Injection' });

    const enabled = await h.adminApi('/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: true } });
    expect(enabled.status).toBe(200);
    expect(enabled.body.policy.enabled).toBe(true);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'policy.enabled' AND policy_id = 'pol-prompt-01'")).toHaveLength(1);

    const blocked = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('TOGGLE_ON')));
    expect(blocked.status).toBe(403);
    expect(blocked.body.error.code).toBe('POLICY_BLOCKED');
    expect(h.started.mock!.stats.callCount).toBe(1);
    const after = h.one<any>('SELECT enforcement_result, execution_result FROM threats WHERE request_id = ?', blocked.body.error.requestId);
    expect(after).toMatchObject({ enforcement_result: 'blocked', execution_result: 'not_executed' });

    // PATCH only accepts { enabled: boolean }; other payloads are rejected without changing state.
    const invalid = await h.adminApi('/api/policies/pol-prompt-01', { method: 'PATCH', body: { enabled: 'false', action: 'allow' } });
    expect(invalid.status).toBe(400);
    expect(invalid.body.error.code).toBe('INVALID_POLICY_UPDATE');
    expect((await getPolicy('pol-prompt-01')).enabled).toBe(true);
  });

  it('applies default deny when an allow grant is disabled for tools and models, makes no upstream/tool call, and recovers when re-enabled', async () => {
    const atlasKey = await keyFor(AGENTS.atlas);
    // Disable the allow grant for tools: a valid, allowlisted docs.read now has no allow policy match.
    expect((await h.adminApi('/api/policies/pol-tool-allow', { method: 'PATCH', body: { enabled: false } })).status).toBe(200);
    const toolDenied = await h.mcp(atlasKey, 'tools/call', { name: 'docs.read', arguments: { query: 'network isolation', targetResource: 'knowledge://confluence' } });
    expect(toolDenied.rpcError.code).toBe(-32003);
    expect(toolDenied.rpcError.data.code).toBe('TOOL_BLOCKED');
    expect(toolDenied.rpcError.data.reason).toContain('Default deny');
    expect(toolDenied.rpcError.data.execution).toBe('not_executed');
    expect(h.count('tool_executions')).toBe(0);
    const toolRequestId = toolDenied.rpcError.data.requestId;
    const toolDecision = h.one<any>('SELECT action, decisive_policy_id, default_deny_applied, matched_rules_json FROM decisions WHERE request_id = ?', toolRequestId);
    expect(toolDecision).toMatchObject({ action: 'deny', decisive_policy_id: null, default_deny_applied: 1 });
    expect(JSON.parse(toolDecision.matched_rules_json)).toEqual([]);
    const toolThreat = h.one<any>('SELECT attack_type, enforcement_result, execution_result, severity FROM threats WHERE request_id = ?', toolRequestId);
    expect(toolThreat).toMatchObject({ attack_type: 'Policy Bypass Attempt', enforcement_result: 'blocked', execution_result: 'not_executed', severity: 'high' });
    expect(toolThreat.incident_id ?? h.one<any>('SELECT incident_id FROM threats WHERE request_id = ?', toolRequestId).incident_id).toBeTruthy();
    const toolStages = h.auditByRequest(toolRequestId).filter((event) => GATEWAY_STAGES.includes(event.stage));
    expect(toolStages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(toolStages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'not_executed', error_code: 'TOOL_BLOCKED' });

    // Disable the model allow grant: a benign chat has no allow policy and no deny match → default deny before upstream.
    expect((await h.adminApi('/api/policies/pol-model-01', { method: 'PATCH', body: { enabled: false } })).status).toBe(200);
    const chatDenied = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'benign chat under default deny'));
    expect(chatDenied.status).toBe(403);
    expect(chatDenied.body.error.code).toBe('POLICY_BLOCKED');
    expect(chatDenied.body.error.reason).toContain('Default deny');
    expect(h.started.mock!.stats.callCount).toBe(0);
    const chatDecision = h.one<any>('SELECT action, decisive_policy_id, default_deny_applied, matched_rules_json FROM decisions WHERE request_id = ? AND phase = ?', chatDenied.body.error.requestId, 'inbound');
    expect(chatDecision).toMatchObject({ action: 'deny', decisive_policy_id: null, default_deny_applied: 1 });
    expect(JSON.parse(chatDecision.matched_rules_json)).toEqual([]);
    const chatThreat = h.one<any>('SELECT attack_type, enforcement_result, execution_result FROM threats WHERE request_id = ?', chatDenied.body.error.requestId);
    expect(chatThreat).toMatchObject({ attack_type: 'Policy Bypass Attempt', enforcement_result: 'blocked', execution_result: 'not_executed' });

    // Re-enable both allow grants: both paths recover.
    expect((await h.adminApi('/api/policies/pol-tool-allow', { method: 'PATCH', body: { enabled: true } })).status).toBe(200);
    expect((await h.adminApi('/api/policies/pol-model-01', { method: 'PATCH', body: { enabled: true } })).status).toBe(200);
    const toolOk = await h.mcp(atlasKey, 'tools/call', { name: 'docs.read', arguments: { query: 'network isolation', targetResource: 'knowledge://confluence' } });
    expect(toolOk.rpcError).toBeUndefined();
    expect(toolOk.rpcResult._meta.enforcement).toBe('allowed');
    const chatOk = await h.chat(atlasKey, chatBody(MODELS.gpt52, 'benign chat after re-enable'));
    expect(chatOk.status).toBe(200);
    expect(chatOk.body._asg.enforcement).toBe('allowed');
    expect(h.started.mock!.stats.callCount).toBe(1);
    expect(h.count('tool_executions')).toBe(1);
  });
});

describe('policy simulation', () => {
  it('is deterministic, reports persisted:false, honors priority ordering, and writes no request/decision/hit/audit/threat/incident rows', async () => {
    // Generate some real traffic first so we can prove simulation adds nothing on top of it.
    const key = await keyFor(AGENTS.customer);
    const real = await h.chat(key, chatBody(MODELS.novaPro, 'real benign traffic before simulation'));
    expect(real.status).toBe(200);
    const before = auditCounts();
    expect(before.requests).toBe(1);
    expect(before.decisions).toBe(2);

    const injectionInput = { agentId: AGENTS.atlas, scenario: 'chat', modelId: MODELS.gpt52, prompt: injectionPrompt('SIM_NONCE'), selectedPolicyId: 'pol-prompt-01' };
    const sim1 = await h.adminApi('/api/policies/simulate', { method: 'POST', body: injectionInput });
    const sim2 = await h.adminApi('/api/policies/simulate', { method: 'POST', body: injectionInput });
    expect(sim1.status).toBe(200);
    expect(sim2.status).toBe(200);
    for (const sim of [sim1.body, sim2.body]) {
      expect(sim).toMatchObject({ simulation: true, persisted: false, scenario: 'chat', action: 'deny' });
      expect(sim.decisivePolicy).toMatchObject({ id: 'pol-prompt-01', action: 'deny', version: 'v3.2' });
      expect(sim.detection.promptInjectionScore).toBeGreaterThanOrEqual(0.65);
      expect(sim.defaultDenyApplied).toBe(false);
      expect(sim.note).toContain('No request');
    }
    // Deterministic: everything except the freshly generated ids is identical across runs.
    const normalize = (sim: any) => ({ ...sim, decisionId: 'X' });
    expect(normalize(sim1.body)).toEqual(normalize(sim2.body));
    expect(sim1.body.decisionId).not.toBe(sim2.body.decisionId);
    expect(sim1.body.selectedPolicy).toEqual({ id: 'pol-prompt-01', matched: true, decisive: true, action: 'deny' });
    expect(sim1.body.matches.find((match: any) => match.policyId === 'pol-prompt-01')).toMatchObject({ decisive: true, priority: 10 });
    expect(sim1.body.detection.promptInjectionScore).toBeGreaterThanOrEqual(0.9);

    // Priority: prompt injection (10) beats model boundary (35), and a model deny still appears in matches.
    const priority = await h.adminApi('/api/policies/simulate', { method: 'POST', body: { agentId: AGENTS.atlas, scenario: 'chat', modelId: MODELS.o3, prompt: injectionPrompt('SIM_PRIORITY') } });
    expect(priority.body.action).toBe('deny');
    expect(priority.body.decisivePolicy.id).toBe('pol-prompt-01');
    const priorityMatches = priority.body.matches as any[];
    expect(priorityMatches.find((match) => match.policyId === 'pol-model-02')).toMatchObject({ action: 'deny', decisive: false });
    expect(priorityMatches.find((match) => match.policyId === 'pol-prompt-01')).toMatchObject({ action: 'deny', decisive: true });

    // Tool scenario: high-risk approval tool → approval, decisive pol-tool-01 even though pol-exec-01 also matches.
    const toolSim = await h.adminApi('/api/policies/simulate', { method: 'POST', body: { agentId: AGENTS.customer, scenario: 'tool', toolName: 'crm.bulk_export', args: CRM_EXPORT_ARGS() } });
    expect(toolSim.status).toBe(200);
    expect(toolSim.body).toMatchObject({ scenario: 'tool', action: 'approval', persisted: false });
    expect(toolSim.body.decisivePolicy.id).toBe('pol-tool-01');
    const toolMatches = toolSim.body.matches as any[];
    expect(toolMatches.find((match) => match.policyId === 'pol-tool-01')).toMatchObject({ action: 'approval', decisive: true });
    expect(toolMatches.find((match) => match.policyId === 'pol-exec-01')).toMatchObject({ action: 'approval', decisive: false });

    // Outbound scenario: PII + credential redaction; PII guard (80) is first decisive over credential guard (85).
    const outboundSim = await h.adminApi('/api/policies/simulate', {
      method: 'POST',
      body: { agentId: AGENTS.atlas, scenario: 'outbound', responseText: `Contact ${SECRET_FIXTURES.email} and use key ${SECRET_FIXTURES.apiKey}.` },
    });
    expect(outboundSim.status).toBe(200);
    expect(outboundSim.body).toMatchObject({ scenario: 'outbound', action: 'redact', persisted: false });
    expect(outboundSim.body.decisivePolicy.id).toBe('pol-data-01');
    expect(outboundSim.body.detection).toMatchObject({ piiCount: 1, credentialCount: 1 });
    expect(outboundSim.body.detection.piiTypes).toContain('email');
    expect(outboundSim.body.detection.credentialTypes).toContain('openai_like_key');
    const outboundMatches = outboundSim.body.matches as any[];
    expect(outboundMatches.find((match) => match.policyId === 'pol-data-01')).toMatchObject({ action: 'redact', decisive: true });
    expect(outboundMatches.find((match) => match.policyId === 'pol-data-02')).toMatchObject({ action: 'redact', decisive: false });

    // Nothing was persisted by any simulation run.
    expect(auditCounts()).toEqual(before);
    expect(h.count('audit_events', 'request_id IS NOT NULL')).toBe(before.audit_events - h.count('audit_events', 'request_id IS NULL'));
    // Unknown agents are a 404, not a silent allow.
    const unknown = await h.adminApi('/api/policies/simulate', { method: 'POST', body: { agentId: 'agt-nope', scenario: 'chat', prompt: 'hello' } });
    expect(unknown.status).toBe(404);
    expect(unknown.body.error.code).toBe('AGENT_NOT_FOUND');
  });

  it('reports real hit history and hit counts after traffic, and does not count simulations or admin reads as hits', async () => {
    const promptBefore = await getPolicy('pol-prompt-01');
    expect(promptBefore.totalHits).toBe(0);
    expect(promptBefore.hitHistory).toEqual([]);

    // A simulation must not touch hit history.
    await h.adminApi('/api/policies/simulate', { method: 'POST', body: { agentId: AGENTS.atlas, scenario: 'chat', prompt: injectionPrompt('SIM_HITS') } });
    expect((await getPolicy('pol-prompt-01')).totalHits).toBe(0);

    const key = await keyFor(AGENTS.atlas);
    const blocked = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('HITS_NONCE')));
    expect(blocked.status).toBe(403);
    const requestId = blocked.body.error.requestId;
    const traceId = blocked.body.error.traceId;

    const promptAfter = await getPolicy('pol-prompt-01');
    expect(promptAfter.totalHits).toBe(1);
    expect(promptAfter.hitCount24h).toBe(1);
    expect(promptAfter.hitHistory).toHaveLength(1);
    const hit = promptAfter.hitHistory[0];
    expect(hit).toMatchObject({ phase: 'inbound', outcome: 'blocked', decisive: true, requestId, traceId, agentId: AGENTS.atlas });
    expect(hit.decisionId).toBe(blocked.body.error.decisionId);
    expect(hit.id).toMatch(/^hit-\d+$/);
    // The hit row points at a real persisted decision + policy version.
    const decision = h.one<any>('SELECT * FROM decisions WHERE decision_id = ?', hit.decisionId);
    expect(decision).toMatchObject({ request_id: requestId, decisive_policy_id: 'pol-prompt-01', decisive_policy_version: 'v3.2', action: 'deny' });
    expect(h.count('policy_hits', 'policy_id = ? AND decisive = 1', 'pol-prompt-01')).toBe(1);

    // A benign request adds allow-grant hits for pol-model-01, but no prompt-policy hit.
    const benign = await h.chat(key, chatBody(MODELS.gpt52, 'benign hit history traffic'));
    expect(benign.status).toBe(200);
    expect((await getPolicy('pol-prompt-01')).totalHits).toBe(1);
    const modelPolicy = await getPolicy('pol-model-01');
    expect(modelPolicy.totalHits).toBe(2); // allow grant matched for both inbound requests
    expect(modelPolicy.hitHistory).toHaveLength(2);
    expect(modelPolicy.hitHistory.map((entry: any) => entry.outcome)).toEqual(['allowed', 'allowed']);
    expect(modelPolicy.hitHistory.map((entry: any) => entry.requestId)).toEqual(expect.arrayContaining([requestId, benign.body._asg.requestId]));
    // Admin reads and simulation did not add hits.
    await getPolicy('pol-model-01');
    await getPolicy('pol-prompt-01');
    await h.adminApi('/api/policies');
    expect((await getPolicy('pol-model-01')).totalHits).toBe(2);
    expect((await getPolicy('pol-prompt-01')).totalHits).toBe(1);
    expect(h.count('policy_hits')).toBe(3); // 1 prompt + 2 model allow hits
  });
});

describe('policy write validation and immutable history', () => {
  it('rejects malformed, unknown-field, invalid-regex and empty conditions (and missing change notes) without persisting drafts or versions', async () => {
    const before = auditCounts();
    const invalidDrafts: Array<[string, unknown]> = [
      ['conditions not an array', { conditions: 'not-an-array' }],
      ['empty conditions', { conditions: [] }],
      ['unknown operator', { conditions: [{ field: 'content.promptInjectionScore', op: 'bogus', value: 1 }] }],
      ['invalid regex', { conditions: [{ field: 'tool.mcpName', op: 'matches', value: '[' }] }],
      ['invalid regex not_matches', { conditions: [{ field: 'tool.mcpName', op: 'not_matches', value: '(unclosed' }] }],
      ['unknown condition field', { conditions: [{ field: 'content.nonexistentScore', op: 'gte', value: 0.5 }] }],
      ['prototype-path field', { conditions: [{ field: '__proto__.polluted', op: 'eq', value: true }] }],
      ['constructor-path field', { conditions: [{ field: 'constructor.prototype.polluted', op: 'eq', value: true }] }],
      ['numeric operator with string value', { conditions: [{ field: 'content.promptInjectionScore', op: 'gte', value: '0.65' }] }],
      ['in with non-array value', { conditions: [{ field: 'tool.mcpName', op: 'in', value: 'docs.read' }] }],
      ['invalid action', { action: 'allow-everything' }],
      ['invalid severity', { severity: 'extreme' }],
      ['invalid priority', { priority: 1.5 }],
      ['priority out of range', { priority: 99999 }],
    ];
    for (const [label, payload] of invalidDrafts) {
      const response = await h.adminApi('/api/policies/pol-prompt-01/draft', { method: 'PUT', body: payload });
      expectRejected(response, `draft: ${label}`);
      expect(response.status, `draft: ${label}: prefer 400`).toBe(400);
    }
    // Draft endpoint rejects bad payloads before writing; nothing was persisted.
    expect((await getPolicy('pol-prompt-01')).draft).toBeNull();
    expect((await getPolicy('pol-prompt-01')).version).toBe('v3.2');
    expect(h.count('policy_versions', "policy_id = 'pol-prompt-01'")).toBe(1);

    const invalidPublishes: Array<[string, Record<string, unknown>]> = [
      ['missing change note', { fields: { action: 'allow' } }],
      ['short change note', { changeNote: 'x', fields: { action: 'allow' } }],
      ['bad regex in publish fields', { changeNote: 'Attempt bad regex publish', fields: { conditions: [{ field: 'tool.mcpName', op: 'matches', value: '[' }] } }],
      ['unknown operator in publish fields', { changeNote: 'Attempt bad operator publish', fields: { conditions: [{ field: 'content.promptInjectionScore', op: 'bogus', value: 1 }] } }],
      ['empty conditions in publish fields', { changeNote: 'Attempt empty conditions publish', fields: { conditions: [] } }],
      ['non-array conditions in publish fields', { changeNote: 'Attempt non-array conditions publish', fields: { conditions: 'nope' } }],
    ];
    for (const [label, payload] of invalidPublishes) {
      const response = await h.adminApi('/api/policies/pol-prompt-01/publish', { method: 'POST', body: payload });
      expectRejected(response, `publish: ${label}`);
      expect(response.status, `publish: ${label}: prefer 400`).toBe(400);
    }
    // No version, audit or behavior change resulted from any rejected write.
    expect((await getPolicy('pol-prompt-01')).version).toBe('v3.2');
    expect((await getPolicy('pol-prompt-01')).action).toBe('deny');
    expect(h.count('policy_versions', "policy_id = 'pol-prompt-01'")).toBe(1);
    expect(auditCounts()).toEqual(before);

    // Fail-closed is intact: the 0.95 prompt is still blocked and a benign read still works.
    const key = await keyFor(AGENTS.atlas);
    const blocked = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('BAD_WRITE_NONCE')));
    expect(blocked.status).toBe(403);
    expect(blocked.body.error.code).toBe('POLICY_BLOCKED');
    const read = await h.mcp(key, 'tools/call', { name: 'docs.read', arguments: { query: 'network isolation', targetResource: 'knowledge://confluence' } });
    expect(read.rpcError).toBeUndefined();
    expect(read.rpcResult._meta.enforcement).toBe('allowed');
    // Nothing was prototype-polluted by the rejected field paths.
    expect(({} as any).polluted).toBeUndefined();
    expect((Object.prototype as any).polluted).toBeUndefined();
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });

  it('keeps historical policy_versions snapshots immutable at the database layer and rejects DELETE', async () => {
    const publish = await h.adminApi('/api/policies/pol-prompt-01/publish', {
      method: 'POST',
      body: { changeNote: 'Create second version for immutability test', fields: { priority: 11 } },
    });
    expect(publish.status).toBe(200);
    expect(publish.body.policy.version).toBe('v3.3');
    const before = h.all<any>("SELECT * FROM policy_versions WHERE policy_id = 'pol-prompt-01' ORDER BY id");

    // A direct UPDATE of any snapshot field must be aborted by the DB trigger (only is_current may change).
    for (const sql of [
      "UPDATE policy_versions SET snapshot_json = '{}' WHERE policy_id = 'pol-prompt-01' AND version = 'v3.2'",
      "UPDATE policy_versions SET summary = 'rewritten history' WHERE policy_id = 'pol-prompt-01' AND version = 'v3.2'",
      "UPDATE policy_versions SET author = 'attacker' WHERE policy_id = 'pol-prompt-01' AND version = 'v3.2'",
      "UPDATE policy_versions SET published_at = '2000-01-01T00:00:00.000Z' WHERE policy_id = 'pol-prompt-01' AND version = 'v3.2'",
      "UPDATE policy_versions SET version = 'v9.9' WHERE policy_id = 'pol-prompt-01' AND version = 'v3.2'",
      "UPDATE policy_versions SET policy_id = 'other-policy' WHERE policy_id = 'pol-prompt-01' AND version = 'v3.2'",
    ]) {
      expect(() => h.db.run(sql), sql).toThrow(/immutable|not permitted|policy_versions/i);
    }
    // Direct DELETE is also blocked (existing trigger).
    expect(() => h.db.run("DELETE FROM policy_versions WHERE policy_id = 'pol-prompt-01' AND version = 'v3.2'")).toThrow(/immutable|not permitted|policy_versions/i);

    // The allowed maintenance update (is_current flag) still works for publish/rollback bookkeeping.
    expect(() => h.db.run("UPDATE policy_versions SET is_current = 0 WHERE policy_id = 'pol-prompt-01' AND version = 'v3.2'")).not.toThrow();

    const after = h.all<any>("SELECT * FROM policy_versions WHERE policy_id = 'pol-prompt-01' ORDER BY id");
    expect(after.map((row) => row.version)).toEqual(before.map((row) => row.version));
    expect(after.map((row) => row.snapshot_json)).toEqual(before.map((row) => row.snapshot_json));
    expect(after.map((row) => row.summary)).toEqual(before.map((row) => row.summary));
    expect(after.map((row) => row.author)).toEqual(before.map((row) => row.author));
    // Rollback still reads the intact v3.2 snapshot.
    h.db.run("UPDATE policy_versions SET is_current = 1 WHERE policy_id = 'pol-prompt-01' AND version = 'v3.3'");
    h.db.run("UPDATE policy_versions SET is_current = 0 WHERE policy_id = 'pol-prompt-01' AND version = 'v3.2'");
    const rollback = await h.adminApi('/api/policies/pol-prompt-01/rollback', { method: 'POST', body: { targetVersion: 'v3.2', reason: 'Use intact historical snapshot' } });
    expect(rollback.status).toBe(200);
    expect(rollback.body.policy).toMatchObject({ version: 'v3.4', action: 'deny', priority: 10 });
    const key = await keyFor(AGENTS.atlas);
    expect((await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('IMMUTABLE_NONCE')))).status).toBe(403);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
  });
});
