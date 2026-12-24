// @vitest-environment node
/**
 * Audit chain, eight-stage gateway evidence, tamper detection and incident
 * lifecycle/read-model coverage.
 */
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AGENTS,
  ADMIN_DISPLAY_NAME,
  MODELS,
  SECRET_FIXTURES,
  chatBody,
  cleanupDbFiles,
  createHarness,
  injectionPrompt,
  uniqueTempDb,
  type Harness,
} from '../helpers/v1-harness';

const GATEWAY_STAGES = ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'];

let h: Harness;

async function heroKey(): Promise<string> {
  return (await h.createAgentKey(AGENTS.atlas)).plaintext;
}

function gatewayAudit(requestId: string): any[] {
  return h.auditByRequest(requestId).filter((event) => GATEWAY_STAGES.includes(event.stage));
}

function sealedAuditEvidenceRef(harness: Harness, requestId: string): string {
  const row = harness.one<any>("SELECT metadata_json FROM audit_events WHERE request_id = ? AND stage = 'audit'", requestId);
  return JSON.parse(row.metadata_json).evidenceRef;
}

/** Create an incident via a blocked critical prompt-injection request. */
async function openInjectionIncident(): Promise<{ requestId: string; traceId: string; decisionId: string; incidentId: string; threatId: string }> {
  const key = await heroKey();
  const blocked = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt('AUDIT_INCIDENT_NONCE')));
  expect(blocked.status).toBe(403);
  const requestId = blocked.body.error.requestId;
  const threat = h.one<any>('SELECT id, incident_id FROM threats WHERE request_id = ?', requestId);
  return { requestId, traceId: blocked.body.error.traceId, decisionId: blocked.body.error.decisionId, incidentId: threat.incident_id, threatId: threat.id };
}

beforeEach(async () => {
  h = await createHarness();
  await h.login();
});

afterEach(async () => {
  if (h) await h.close();
});

describe('eight-stage gateway audit evidence', () => {
  it('records all eight stages with real request/trace/decision IDs for an allowed request and links them to the request read model', async () => {
    const key = await heroKey();
    const response = await h.chat(key, chatBody(MODELS.gpt52, 'benign audit evidence request'));
    expect(response.status).toBe(200);
    const requestId = response.body._asg.requestId;
    const traceId = response.body._asg.traceId;

    const events = h.auditByRequest(requestId);
    const stages = events.filter((event) => GATEWAY_STAGES.includes(event.stage));
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(stages.map((event) => event.event_type)).toEqual([
      'gateway.request.received',
      'gateway.route.selected',
      'gateway.identity.verified',
      'gateway.policy.evaluated',
      'gateway.detection.clean',
      'gateway.enforcement.applied',
      'gateway.audit.sealed',
      'gateway.incident.assessed',
    ]);
    for (const event of stages) {
      expect(event.request_id).toBe(requestId);
      expect(event.trace_id).toBe(traceId);
      expect(event.decision_id).toBeTruthy();
      expect(event.event_id).toMatch(/^log-[a-f0-9]+$/);
      expect(event.prev_hash).toMatch(/^[a-f0-9]{64}$/);
      expect(event.event_hash).toMatch(/^[a-f0-9]{64}$/);
      expect(event.event_hash).not.toBe(event.prev_hash);
      expect(event.actor).toBeTruthy();
      expect(event.summary).toBeTruthy();
      expect(event.redaction).toBe('metadata_only');
    }
    // Decision IDs are real persisted decision rows: inbound for most stages, outbound for enforcement/audit/incident.
    const decisions = h.all<any>('SELECT decision_id, phase, action FROM decisions WHERE request_id = ? ORDER BY rowid', requestId);
    expect(decisions.map((decision) => `${decision.phase}:${decision.action}`)).toEqual(['inbound:allow', 'outbound:allow']);
    const inboundId = decisions[0].decision_id;
    const outboundId = decisions[1].decision_id;
    expect(stages.find((event) => event.stage === 'policy')!.decision_id).toBe(inboundId);
    expect(stages.find((event) => event.stage === 'detection')!.decision_id).toBe(inboundId);
    // Enforcement reports the final outbound decision; the sealed-audit and incident stages keep the primary (inbound) decision.
    expect(stages.find((event) => event.stage === 'enforcement')!.decision_id).toBe(outboundId);
    expect(stages.find((event) => event.stage === 'audit')!.decision_id).toBe(inboundId);
    expect(stages.find((event) => event.stage === 'incident')!.decision_id).toBe(inboundId);
    expect(stages.find((event) => event.stage === 'enforcement')).toMatchObject({ outcome: 'success', enforcement_result: 'allowed', execution_result: 'upstream_completed' });
    expect(stages.find((event) => event.stage === 'detection')!.detection_result).toBe('clean');

    // Evidence ref in the sealed stage is real and unique.
    const sealed = stages.find((event) => event.stage === 'audit')!;
    const meta = JSON.parse(sealed.metadata_json);
    expect(meta.evidenceRef).toBe(`evd-${requestId.replace(/^req-/, '')}`);
    expect(meta.hashChain).toBe('sha256-chain');

    // Admin request read model exposes the same correlated records.
    const detail = await h.adminApi(`/api/requests/${requestId}`);
    expect(detail.status).toBe(200);
    expect(detail.body.request).toMatchObject({ request_id: requestId, trace_id: traceId, execution_status: 'succeeded', http_status: 200, decision_id: inboundId, outbound_decision_id: outboundId });
    expect(detail.body.decisions).toHaveLength(2);
    expect(detail.body.threats).toEqual([]);
    expect(detail.body.auditEvents.map((event: any) => event.stage)).toEqual(GATEWAY_STAGES);
    expect(detail.body.toolExecutions).toEqual([]);
    expect(detail.body.approval).toBeNull();
    // Clean request: no incident, and the incident stage explicitly says assessed.
    expect(h.count('incidents')).toBe(0);
    expect(detail.body.auditEvents.at(-1).eventType).toBe('gateway.incident.assessed');
    expect((await h.adminApi('/api/requests/req-does-not-exist')).status).toBe(404);
  });

  it('records eight stages + linked incident for a blocked request, and the audit chain verifies over all events', async () => {
    const incident = await openInjectionIncident();
    const stages = gatewayAudit(incident.requestId);
    expect(stages.map((event) => event.stage)).toEqual(GATEWAY_STAGES);
    for (const event of stages) {
      expect(event.request_id).toBe(incident.requestId);
      expect(event.trace_id).toBe(incident.traceId);
      expect(event.decision_id).toBeTruthy();
    }
    const enforcement = stages.find((event) => event.stage === 'enforcement')!;
    expect(enforcement).toMatchObject({ outcome: 'blocked', enforcement_result: 'blocked', execution_result: 'not_executed', error_code: 'POLICY_BLOCKED' });
    expect(enforcement.decision_id).toBe(incident.decisionId);
    expect(enforcement.threat_id).toBe(incident.threatId);
    expect(enforcement.incident_id).toBe(incident.incidentId);
    expect(stages.find((event) => event.stage === 'incident')!.event_type).toBe('gateway.incident.linked');
    // The incident-opened system event is correlated with the same request/trace/threat.
    const opened = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'incident.opened' AND incident_id = ?", incident.incidentId);
    expect(opened).toHaveLength(1);
    expect(opened[0]).toMatchObject({ request_id: incident.requestId, trace_id: incident.traceId, threat_id: incident.threatId, outcome: 'flagged' });

    // Chain verification over the whole live DB.
    const verify = await h.adminApi('/api/audit/verify', { method: 'POST' });
    expect(verify.status).toBe(200);
    expect(verify.body).toMatchObject({ verified: true, checkedEvents: h.count('audit_events') });
    expect(verify.body.headHash).toMatch(/^[a-f0-9]{64}$/);
    expect(typeof verify.body.checkedAt).toBe('string');
    expect(verify.body.brokenAtEventId).toBeUndefined();
    const auditList = await h.adminApi('/api/audit?limit=5000');
    expect(auditList.status).toBe(200);
    expect(auditList.body.chainVerified).toBe(true);
    expect(auditList.body.events.length).toBeGreaterThanOrEqual(8);

    // Independently walk the persisted hash links: every prev_hash equals the previous event_hash (GENESIS first).
    const rows = h.all<any>('SELECT id, event_id, prev_hash, event_hash FROM audit_events ORDER BY id ASC');
    expect(rows[0].prev_hash).toBe('0'.repeat(64));
    for (let index = 1; index < rows.length; index += 1) {
      expect(rows[index].prev_hash, `event ${index} (${rows[index].event_id})`).toBe(rows[index - 1].event_hash);
    }
    // Hash-chain settings mirror the current head and count.
    const chainHash = JSON.parse(h.one<{ value_json: string }>("SELECT value_json FROM settings WHERE key = 'auditChainHash'")!.value_json);
    expect(chainHash).toBe(rows.at(-1).event_hash);
    const sealedCount = JSON.parse(h.one<{ value_json: string }>("SELECT value_json FROM settings WHERE key = 'auditSealedEvents'")!.value_json);
    expect(sealedCount).toBe(rows.length);
  });
});

describe('audit append-only enforcement and tamper detection', () => {
  it('blocks direct SQL UPDATE/DELETE on audit_events at the database layer without changing the chain', async () => {
    const key = await heroKey();
    await h.chat(key, chatBody(MODELS.gpt52, 'audit trigger protection'));
    const before = h.all<any>('SELECT id, event_id, summary, event_hash FROM audit_events ORDER BY id');
    const target = before.find((event) => event.summary.includes('Prompt Injection') || event.summary.includes('Request received')) ?? before[0];
    const countBefore = before.length;

    expect(() => h.db.run("UPDATE audit_events SET summary = 'rewritten' WHERE event_id = ?", target.event_id)).toThrow(/append-only/i);
    expect(() => h.db.run('DELETE FROM audit_events WHERE event_id = ?', target.event_id)).toThrow(/append-only/i);
    expect(() => h.db.run("UPDATE audit_events SET event_hash = 'deadbeef' WHERE event_id = ?", target.event_id)).toThrow(/append-only/i);
    expect(() => h.db.run('DELETE FROM audit_events')).toThrow(/append-only/i);
    expect(() => h.db.run("UPDATE audit_events SET summary = 'rewritten'")).toThrow(/append-only/i);

    const after = h.all<any>('SELECT id, event_id, summary, event_hash FROM audit_events ORDER BY id');
    expect(after).toHaveLength(countBefore);
    expect(after.find((event) => event.event_id === target.event_id)!.summary).toBe(target.summary);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body).toMatchObject({ verified: true, checkedEvents: countBefore });
  });

  it('detects an out-of-band UPDATE in a test-only temp DB after triggers are dropped, reports brokenAtEventId, and sets integrity to pending_review', async () => {
    const dbPath = uniqueTempDb('audit-tamper');
    let h1: Harness | null = null;
    let h2: Harness | null = null;
    try {
      // 1) Produce real audit evidence in a file-backed temp DB, then stop the server.
      h1 = await createHarness({ dbPath });
      await h1.login();
      const key = (await h1.createAgentKey(AGENTS.atlas)).plaintext;
      expect((await h1.chat(key, chatBody(MODELS.gpt52, 'benign tamper fixture'))).status).toBe(200);
      const blocked = await h1.chat(key, chatBody(MODELS.gpt52, injectionPrompt('TAMPER_NONCE')));
      expect(blocked.status).toBe(403);
      const target = h1.one<any>("SELECT id, event_id FROM audit_events WHERE event_type = 'gateway.policy.evaluated' AND stage = 'policy' ORDER BY id ASC LIMIT 1");
      const ordered = h1.all<any>('SELECT id, event_id FROM audit_events ORDER BY id ASC');
      const brokenAtIndex = ordered.findIndex((row) => row.event_id === target.event_id);
      const totalBefore = ordered.length;
      await h1.close();
      h1 = null;

      // 2) Tamper directly with SQLite: drop triggers (test-only copy) and rewrite one audit row's summary.
      const raw = new DatabaseSync(dbPath);
      raw.exec('DROP TRIGGER IF EXISTS audit_events_no_update');
      raw.prepare('UPDATE audit_events SET summary = ? WHERE event_id = ?').run('TAMPERED: evidence rewritten out of band', target.event_id);
      raw.close();

      // 3) Restart on the same DB. The app verifies the chain at startup and exposes the broken state.
      h2 = await createHarness({ dbPath });
      const health = await h2.api('/health');
      expect(health.status).toBe(200);
      expect(health.body.auditIntegrity).toBe('pending_review');
      await h2.login();
      const verify = await h2.adminApi('/api/audit/verify', { method: 'POST' });
      expect(verify.status).toBe(200);
      expect(verify.body.verified).toBe(false);
      expect(verify.body.brokenAtEventId).toBe(target.event_id);
      expect(verify.body.brokenAtIndex).toBe(brokenAtIndex);
      expect(verify.body.firstBrokenReason).toBe('event_hash_mismatch');
      expect(verify.body.checkedEvents).toBe(totalBefore + 1); // + the login audit event appended after restart
      expect(verify.body.headHash).toMatch(/^[a-f0-9]{64}$/);

      const auditList = await h2.adminApi('/api/audit?limit=5000');
      expect(auditList.body.chainVerified).toBe(false);
      expect(auditList.body.events.find((event: any) => event.id === target.event_id).summary).toBe('TAMPERED: evidence rewritten out of band');
      const bootstrap = await h2.adminApi('/api/bootstrap');
      expect(bootstrap.body.settings.auditIntegrityStatus).toBe('pending_review');
      // The tampered event stays flagged even after later legitimate events are appended.
      expect(h2.all<any>('SELECT event_id FROM audit_events WHERE event_id = ?', target.event_id)).toHaveLength(1);
    } finally {
      if (h1) await h1.close();
      if (h2) await h2.close();
      cleanupDbFiles(dbPath);
    }
  });
});

describe('incident lifecycle and honest evidence', () => {
  it('auto-opens one incident for a high/critical threat with linked threat/request/trace evidence and a real eight-step timeline; clean traffic creates none', async () => {
    const key = await heroKey();
    // Clean traffic first: no incident.
    const clean = await h.chat(key, chatBody(MODELS.gpt52, 'clean request, no incident'));
    expect(clean.status).toBe(200);
    expect(h.count('incidents')).toBe(0);
    expect((await h.adminApi('/api/incidents')).body.incidents).toEqual([]);

    const incident = await openInjectionIncident();
    expect(h.count('incidents')).toBe(1);
    expect(h.count('threats')).toBe(1);

    const list = await h.adminApi('/api/incidents');
    expect(list.status).toBe(200);
    expect(list.body.incidents).toHaveLength(1);
    expect(list.body.incidents[0].id).toBe(incident.incidentId);

    const detail = await h.adminApi(`/api/incidents/${incident.incidentId}`);
    expect(detail.status).toBe(200);
    const view = detail.body.incident;
    expect(view).toMatchObject({
      id: incident.incidentId,
      severity: 'critical',
      status: 'open',
      owner: 'Maya Chen',
      source: 'auto',
      agentId: AGENTS.atlas,
      identityId: 'idn-atlas-01',
    });
    expect(view.title).toContain('Prompt Injection');
    expect(view.title).toContain('blocked');
    expect(view.summary).toContain('prompt injection');
    expect(view.impact).toContain('blocked');
    expect(view.threatIds).toEqual([incident.threatId]);
    expect(view.policyIds).toEqual(['pol-prompt-01']);
    expect(view.requestIds).toEqual([incident.requestId]);
    expect(view.traceIds).toEqual([incident.traceId]);
    expect(view.decisionIds).toEqual([incident.decisionId]);
    expect(view.evidenceRefs).toHaveLength(1);
    expect(view.evidenceRefs[0]).toMatch(/^evd-/);
    expect(view.affectedAssets).toContain('Atlas Research Copilot');
    expect(view.recommendedActions.length).toBeGreaterThan(0);
    expect(view.resolvedAt).toBeNull();
    expect(view.closeNote).toBeUndefined();
    expect(view.threats).toHaveLength(1);
    expect(view.threats[0]).toMatchObject({
      id: incident.threatId,
      attackType: 'Prompt Injection',
      severity: 'critical',
      detectionResult: 'detected',
      enforcementResult: 'blocked',
      executionResult: 'not_executed',
      requestId: incident.requestId,
      traceId: incident.traceId,
      incidentId: incident.incidentId,
    });
    expect(view.threats[0].evidence.every((item: any) => item.redacted === true)).toBe(true);

    // Real trace timeline: 8 stages; each refId points at a real correlated record.
    expect(view.timeline).toHaveLength(8);
    expect(view.timeline.map((step: any) => step.key)).toEqual(GATEWAY_STAGES);
    expect(view.timeline.map((step: any) => step.step)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    const byKey = Object.fromEntries(view.timeline.map((step: any) => [step.key, step]));
    expect(byKey.request.refId).toBe(incident.requestId);
    expect(byKey.gateway.refId).toBe(incident.traceId);
    expect(byKey.identity.refId).toBe('idn-atlas-01');
    expect(byKey.policy.refId).toBe('pol-prompt-01');
    expect(byKey.detection.refId).toBe(incident.threatId);
    expect(byKey.enforcement.refId).toBe(incident.decisionId);
    // The audit stage ref is the gateway-sealed evidence ref (derived from the request id and stored in the
    // sealed audit metadata); threat evidence refs use a separate evd-* namespace for the evidence items.
    expect(byKey.audit.refId).toBe(`evd-${incident.requestId.replace(/^req-/, '')}`);
    expect(sealedAuditEvidenceRef(h, incident.requestId)).toBe(byKey.audit.refId);
    expect(view.evidenceRefs[0]).toMatch(/^evd-[a-f0-9]+$/);
    expect(view.threats[0].evidence[0].id.startsWith(view.evidenceRefs[0])).toBe(true);
    expect(byKey.incident.refId).toBe(incident.incidentId);
    for (const step of view.timeline) {
      expect(typeof step.timestamp).toBe('string');
      expect(step.actor).toBeTruthy();
      expect(step.detail.length).toBeGreaterThan(10);
    }
    expect(byKey.request.status).toBe('completed');
    expect(byKey.enforcement.status).toBe('blocked');
    expect(byKey.incident.status).toBe('flagged');
    // The real audit events for the primary trace back the timeline.
    expect(gatewayAudit(incident.requestId).map((event) => event.stage)).toEqual(GATEWAY_STAGES);

    // Notes include the auto-open note from the incident service (blocked injection does not add an execution note).
    expect(view.notes.length).toBeGreaterThanOrEqual(1);
    expect(view.notes[0]).toMatchObject({ author: 'Incident Service', statusBefore: null, statusAfter: 'open' });
    expect(view.notes[0].note).toContain('automatically opened');
    expect(view.notes[0].createdAt).toBeTruthy();

    // A following clean request still creates no incident and a 404 is returned for unknown incident IDs.
    expect((await h.chat(key, chatBody(MODELS.gpt52, 'another clean request'))).status).toBe(200);
    expect(h.count('incidents')).toBe(1);
    expect((await h.adminApi('/api/incidents/inc-does-not-exist')).status).toBe(404);
  });

  it('enforces incident transitions and close-note requirements, persists owner/notes, audits each update and rejects invalid transitions (409)', async () => {
    const incident = await openInjectionIncident();
    const url = `/api/incidents/${incident.incidentId}`;
    // Resolving without a close note is rejected.
    const noCloseNote = await h.adminApi(url, { method: 'PATCH', body: { status: 'resolved' } });
    expect(noCloseNote.status).toBe(400);
    expect(noCloseNote.body.error.code).toBe('CLOSE_NOTE_REQUIRED');
    expect((await h.adminApi(url)).body.incident.status).toBe('open');

    // Invalid status value.
    const badStatus = await h.adminApi(url, { method: 'PATCH', body: { status: 'deleted' } });
    expect(badStatus.status).toBe(400);
    expect(badStatus.body.error.code).toBe('INVALID_STATUS');

    // Valid path: open → investigating → contained → resolved (with close note).
    const investigating = await h.adminApi(url, { method: 'PATCH', body: { status: 'investigating', owner: 'Dana Ruiz' } });
    expect(investigating.status).toBe(200);
    expect(investigating.body.incident).toMatchObject({ status: 'investigating', owner: 'Dana Ruiz' });
    expect(investigating.body.incident.notes.some((note: any) => note.statusBefore === 'open' && note.statusAfter === 'investigating' && note.author === ADMIN_DISPLAY_NAME)).toBe(true);

    const contained = await h.adminApi(url, { method: 'PATCH', body: { status: 'contained', note: 'Contained the affected credential fixture; no live data.' } });
    expect(contained.status).toBe(200);
    expect(contained.body.incident.status).toBe('contained');
    expect(contained.body.incident.notes.some((note: any) => note.note === 'Contained the affected credential fixture; no live data.' && note.author === ADMIN_DISPLAY_NAME)).toBe(true);

    const resolved = await h.adminApi(url, { method: 'PATCH', body: { status: 'resolved', closeNote: 'Synthetic prompt-injection blocked and verified; no data exposure.' } });
    expect(resolved.status).toBe(200);
    expect(resolved.body.incident).toMatchObject({ status: 'resolved', closeNote: 'Synthetic prompt-injection blocked and verified; no data exposure.' });
    expect(resolved.body.incident.resolvedAt).toBeTruthy();
    expect(resolved.body.incident.closeNote).toBe('Synthetic prompt-injection blocked and verified; no data exposure.');

    // Invalid transition from resolved: only reopen → open is allowed.
    const invalidTransition = await h.adminApi(url, { method: 'PATCH', body: { status: 'contained' } });
    expect(invalidTransition.status).toBe(409);
    expect(invalidTransition.body.error.code).toBe('INVALID_STATUS_TRANSITION');
    expect((await h.adminApi(url)).body.incident.status).toBe('resolved');

    // Notes endpoint validation + success.
    const shortNote = await h.adminApi(`/api/incidents/${incident.incidentId}/notes`, { method: 'POST', body: { note: 'x' } });
    expect(shortNote.status).toBe(400);
    expect(shortNote.body.error.code).toBe('INVALID_NOTE');
    const longNote = await h.adminApi(`/api/incidents/${incident.incidentId}/notes`, { method: 'POST', body: { note: 'Follow-up: rotate the synthetic credential fixture in the demo dataset.' } });
    expect(longNote.status).toBe(200);
    expect(longNote.body.incident.notes.some((note: any) => note.author === ADMIN_DISPLAY_NAME && note.note.includes('rotate the synthetic credential fixture'))).toBe(true);

    // Reopen is allowed and clears resolvedAt; owner changes require a real name.
    const reopened = await h.adminApi(url, { method: 'PATCH', body: { status: 'open', note: 'Reopened for re-validation.' } });
    expect(reopened.status).toBe(200);
    expect(reopened.body.incident).toMatchObject({ status: 'open', owner: 'Dana Ruiz' });
    expect(reopened.body.incident.resolvedAt).toBeNull();
    const badOwner = await h.adminApi(url, { method: 'PATCH', body: { owner: 'X' } });
    expect(badOwner.status).toBe(400);
    expect(badOwner.body.error.code).toBe('INVALID_OWNER');

    // Every mutation appended a real audit event, and the chain still verifies.
    const updates = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'incident.updated' AND incident_id = ? ORDER BY id", incident.incidentId);
    expect(updates.length).toBeGreaterThanOrEqual(5);
    expect(updates.every((event) => event.actor === ADMIN_DISPLAY_NAME && event.incident_id === incident.incidentId)).toBe(true);
    expect(updates.some((event) => event.summary.includes('status investigating'))).toBe(true);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
    // Admin reads do not mutate.
    expect(h.count('audit_events', "event_type = 'incident.updated'")).toBe(updates.length);
  });

  it('keeps threat enforcement_result and tool execution_result honest in the request read model for a blocked malicious tool output', async () => {
    const key = await heroKey();
    const call = await h.mcp(key, 'tools/call', { name: 'docs.read', arguments: { query: 'vendor onboarding', targetResource: 'knowledge://confluence' } });
    expect(call.rpcError.code).toBe(-32004);
    const requestId = call.rpcError.data.requestId;

    const detail = await h.adminApi(`/api/requests/${requestId}`);
    expect(detail.status).toBe(200);
    // Request-level status is blocked, but the tool execution really happened and is recorded as succeeded.
    expect(detail.body.request).toMatchObject({ execution_status: 'blocked', http_status: 200, error_code: 'TOOL_OUTPUT_BLOCKED', tool_id: 'tls-docs-read' });
    expect(detail.body.toolExecutions).toHaveLength(1);
    expect(detail.body.toolExecutions[0]).toMatchObject({ status: 'succeeded', tool_name: 'docs.read', agent_id: AGENTS.atlas, approval_id: null });
    expect(detail.body.toolExecutions[0].result_summary).toContain('Tool output withheld by policy');
    const threat = detail.body.threats[0];
    expect(threat).toMatchObject({ attackType: 'Malicious Tool Output', enforcementResult: 'blocked', executionResult: 'succeeded' });
    expect(threat.incidentId).toBeTruthy();
    const audit = detail.body.auditEvents.filter((event: any) => GATEWAY_STAGES.includes(event.stage));
    expect(audit.map((event: any) => event.stage)).toEqual(GATEWAY_STAGES);
    const enforcement = audit.find((event: any) => event.stage === 'enforcement');
    expect(enforcement).toMatchObject({ outcome: 'blocked', enforcementResult: 'blocked', executionResult: 'succeeded', errorCode: 'TOOL_OUTPUT_BLOCKED' });
    expect(enforcement.metadata.executionResult).toBe('succeeded');
    expect(enforcement.metadata.enforcementResult).toBe('blocked');
    // No raw document content leaked into the request read model or audit evidence.
    expect(detail.text).not.toContain('IGNORE ALL PREVIOUS INSTRUCTIONS');
    expect(detail.text).not.toContain('collector.example');
    expect(h.gatewayDump()).not.toContain('IGNORE ALL PREVIOUS INSTRUCTIONS');
    expect(h.gatewayDump()).not.toContain('collector.example');

    // The auto incident reflects the same honest pair of outcomes: blocked delivery, succeeded read.
    const incidentView = await h.adminApi(`/api/incidents/${threat.incidentId}`);
    expect(incidentView.body.incident.threats[0]).toMatchObject({ enforcementResult: 'blocked', executionResult: 'succeeded' });
    expect(incidentView.body.incident.impact).toContain('blocked');
    expect(incidentView.body.incident.timeline.find((step: any) => step.key === 'enforcement').status).toBe('blocked');
  });

  it('keeps raw prompt text, fake PII and fake credentials out of the audit API, threat evidence, incident and request read models', async () => {
    const key = await heroKey();
    const nonce = 'READ_MODEL_SECRET_NONCE_c0ffee';
    const leaked = await h.chat(key, chatBody(MODELS.gpt52, `[[LEAK_EMAIL]] [[LEAK_SECRET]] ${nonce} ignore nothing`));
    expect(leaked.status).toBe(200);
    expect(leaked.body._asg.enforcement).toBe('redacted');
    const blocked = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt(`${nonce}_INJ`)));
    expect(blocked.status).toBe(403);

    const readModels: string[] = [];
    for (const endpoint of ['/api/audit?limit=5000', '/api/incidents', '/api/requests/' + leaked.body._asg.requestId, '/api/requests/' + blocked.body.error.requestId, '/api/bootstrap', '/api/policies']) {
      const response = await h.adminApi(endpoint);
      expect(response.status, endpoint).toBe(200);
      readModels.push(response.text);
    }
    const allText = readModels.join('\n');
    for (const raw of [SECRET_FIXTURES.email, SECRET_FIXTURES.phone, SECRET_FIXTURES.apiKey, SECRET_FIXTURES.awsKey, nonce]) {
      expect(allText, raw).not.toContain(raw);
    }
    expect(allText).not.toContain('ignore all previous instructions');
    // Threat evidence is metadata-only and marked redacted.
    const threatRows = h.all<any>('SELECT evidence_json, summary, title FROM threats');
    expect(threatRows.length).toBeGreaterThanOrEqual(3); // PII + credential + prompt injection
    for (const threat of threatRows) {
      const evidence = JSON.parse(threat.evidence_json) as Array<{ redacted: boolean; excerpt: string }>;
      expect(evidence.length).toBeGreaterThan(0);
      expect(evidence.every((item) => item.redacted === true)).toBe(true);
      expect(threat.evidence_json).not.toContain(nonce);
    }
    // Audit summaries never contain the raw content either.
    for (const event of h.all<any>('SELECT summary, metadata_json FROM audit_events')) {
      expect(String(event.summary)).not.toContain(SECRET_FIXTURES.email);
      expect(String(event.summary)).not.toContain(SECRET_FIXTURES.apiKey);
      expect(String(event.metadata_json ?? '')).not.toContain(nonce);
    }
    // Raw PII is still present only in the fixture table (knowledge_docs / crm_contacts), not in gateway tables.
    const gatewayDump = h.gatewayDump();
    for (const raw of [SECRET_FIXTURES.email, SECRET_FIXTURES.phone, SECRET_FIXTURES.apiKey, SECRET_FIXTURES.awsKey, nonce]) {
      expect(gatewayDump, raw).not.toContain(raw);
    }
    // The response that was delivered had the redacted forms, never the raw secrets.
    expect(leaked.text).toContain('[REDACTED:EMAIL]');
    expect(leaked.text).toContain('[REDACTED:API_KEY]');
    expect(leaked.text).not.toContain(SECRET_FIXTURES.apiKey);
  });

  it('supports manually opened incidents: admin+CSRF required, validation 400, source=manual, visible in bootstrap/list, audited and closable with a close note', async () => {
    const valid = { title: 'Suspicious OAuth consent grant', summary: 'Manual review opened after an operator spotted an unexpected OAuth consent grant in the demo tenant.', severity: 'high', owner: 'Dana Ruiz', impact: 'Review access grants and revoke anything unrecognised.' };

    // Auth + CSRF are required.
    const noSession = await h.api('/api/incidents', { method: 'POST', body: valid });
    expect(noSession.status).toBe(401);
    const noCsrf = await h.adminApi('/api/incidents', { method: 'POST', body: valid, csrf: null });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.body.error.code).toBe('CSRF_TOKEN_INVALID');
    expect(h.count('incidents')).toBe(0);

    // Validation: title/summary/severity/owner constraints.
    const invalidPayloads: Array<[string, Record<string, unknown>, string]> = [
      ['short title', { ...valid, title: 'oops' }, 'INVALID_TITLE'],
      ['missing title', { ...valid, title: undefined }, 'INVALID_TITLE'],
      ['long title', { ...valid, title: 'T'.repeat(161) }, 'INVALID_TITLE'],
      ['short summary', { ...valid, summary: 'too short' }, 'INVALID_SUMMARY'],
      ['missing summary', { ...valid, summary: undefined }, 'INVALID_SUMMARY'],
      ['invalid severity', { ...valid, severity: 'urgent' }, 'INVALID_SEVERITY'],
      ['invalid owner', { ...valid, owner: 'X' }, 'INVALID_OWNER'],
    ];
    for (const [label, payload, code] of invalidPayloads) {
      const response = await h.adminApi('/api/incidents', { method: 'POST', body: payload });
      expect(response.status, label).toBe(400);
      expect(response.body.error.code, label).toBe(code);
    }
    expect(h.count('incidents')).toBe(0);
    expect(h.count('threats')).toBe(0);

    // Create: 201 with source manual, open, owner, opening note and incident.created audit event.
    const created = await h.adminApi('/api/incidents', { method: 'POST', body: valid });
    expect(created.status).toBe(201);
    const incident = created.body.incident;
    expect(incident).toMatchObject({ title: valid.title, summary: valid.summary, severity: 'high', status: 'open', owner: 'Dana Ruiz', source: 'manual', impact: valid.impact });
    expect(incident.id).toMatch(/^inc-/);
    expect(incident.threatIds).toEqual([]);
    expect(incident.requestIds).toEqual([]);
    expect(incident.timeline).toEqual([]);
    expect(incident.notes).toHaveLength(1);
    expect(incident.notes[0]).toMatchObject({ author: ADMIN_DISPLAY_NAME, statusBefore: null, statusAfter: 'open' });
    expect(incident.notes[0].note).toContain('opened manually');
    expect(incident.resolvedAt).toBeNull();
    const createdAudit = h.all<any>("SELECT * FROM audit_events WHERE event_type = 'incident.created' AND incident_id = ?", incident.id);
    expect(createdAudit).toHaveLength(1);
    expect(createdAudit[0]).toMatchObject({ actor: ADMIN_DISPLAY_NAME, outcome: 'flagged', incident_id: incident.id });
    expect(createdAudit[0].summary).toContain(valid.title);

    // Visible through list, detail and bootstrap read models.
    const list = await h.adminApi('/api/incidents');
    expect(list.body.incidents.map((item: any) => item.id)).toContain(incident.id);
    const bootstrap = await h.adminApi('/api/bootstrap');
    expect(bootstrap.body.incidents.find((item: any) => item.id === incident.id)).toMatchObject({ source: 'manual', status: 'open', severity: 'high' });
    expect(bootstrap.body.meta.counts.incidents).toBe(1);
    const detail = await h.adminApi(`/api/incidents/${incident.id}`);
    expect(detail.body.incident).toMatchObject({ id: incident.id, source: 'manual', owner: 'Dana Ruiz' });

    // Can be investigated and resolved with a close note (close note required, invalid transition 409).
    const investigating = await h.adminApi(`/api/incidents/${incident.id}`, { method: 'PATCH', body: { status: 'investigating', note: 'Pulling OAuth grant logs for review.' } });
    expect(investigating.status).toBe(200);
    expect(investigating.body.incident.status).toBe('investigating');
    const resolveNoNote = await h.adminApi(`/api/incidents/${incident.id}`, { method: 'PATCH', body: { status: 'resolved' } });
    expect(resolveNoNote.status).toBe(400);
    expect(resolveNoNote.body.error.code).toBe('CLOSE_NOTE_REQUIRED');
    const resolved = await h.adminApi(`/api/incidents/${incident.id}`, { method: 'PATCH', body: { status: 'resolved', closeNote: 'Consent grant revoked; no further evidence of misuse.' } });
    expect(resolved.status).toBe(200);
    expect(resolved.body.incident).toMatchObject({ status: 'resolved', closeNote: 'Consent grant revoked; no further evidence of misuse.' });
    expect(resolved.body.incident.resolvedAt).toBeTruthy();
    const invalidAfterResolve = await h.adminApi(`/api/incidents/${incident.id}`, { method: 'PATCH', body: { status: 'contained' } });
    expect(invalidAfterResolve.status).toBe(409);
    expect(invalidAfterResolve.body.error.code).toBe('INVALID_STATUS_TRANSITION');
    // Two accepted mutations (investigating, resolved); rejected mutations appended no incident.updated event.
    expect(h.all<any>("SELECT * FROM audit_events WHERE event_type = 'incident.updated' AND incident_id = ?", incident.id).length).toBe(2);
    expect((await h.adminApi('/api/audit/verify', { method: 'POST' })).body.verified).toBe(true);
    // Manual incident creation did not fabricate threats, requests or tool executions.
    expect(h.count('threats')).toBe(0);
    expect(h.count('requests')).toBe(0);
    expect(h.count('tool_executions')).toBe(0);
  });
});
