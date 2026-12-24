import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createHarness, type Harness } from '../helpers/v1-harness';
import { heroKey, loginAsRole, openInjectionIncident } from './audit-helpers';

let h: Harness;

beforeEach(async () => {
  h = await createHarness({ tempLabel: 'incident-triage' });
  await h.login();
});

afterEach(async () => {
  if (h) await h.close();
});

describe('V1.1 incident triage enhancements', () => {
  it('marks and clears false positives with a required reason, preserves the flag in serialization, records notes/audit, and enforces incidents.write', async () => {
    const key = await heroKey(h);
    const opened = await openInjectionIncident(h, key, 'FALSE_POSITIVE_TRIAGE');
    const noReason = await h.adminApi(`/api/incidents/${opened.incidentId}/false-positive`, { method: 'PATCH', body: { falsePositive: true } });
    expect(noReason.status).toBe(400);
    expect(noReason.body.error.code).toBe('FALSE_POSITIVE_REASON_REQUIRED');
    expect(h.one<any>('SELECT false_positive FROM incidents WHERE id = ?', opened.incidentId).false_positive).toBe(0);

    const marked = await h.adminApi(`/api/incidents/${opened.incidentId}/false-positive`, { method: 'PATCH', body: { falsePositive: true, reason: 'Benign security documentation quotation; no egress or tool action.' } });
    expect(marked.status).toBe(200);
    expect(marked.body.incident).toMatchObject({ falsePositive: true, falsePositiveReason: 'Benign security documentation quotation; no egress or tool action.', falsePositiveMarkedBy: 'Avery Morgan' });
    expect(marked.body.incident.falsePositiveMarkedAt).toBeTruthy();
    expect(marked.body.incident.notes.some((note: any) => String(note.note).includes('Marked as false positive'))).toBe(true);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'incident.false_positive_marked' AND incident_id = ?", opened.incidentId).length).toBe(1);

    const cleared = await h.adminApi(`/api/incidents/${opened.incidentId}/false-positive`, { method: 'PATCH', body: { falsePositive: false, reason: 'Re-review confirmed adversarial intent.' } });
    expect(cleared.status).toBe(200);
    expect(cleared.body.incident.falsePositive).toBe(false);
    expect(cleared.body.incident.falsePositiveReason).toBeNull();
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'incident.false_positive_cleared' AND incident_id = ?", opened.incidentId).length).toBe(1);

    // read_only lacks incidents.write; security_analyst has it.
    await loginAsRole(h, 'read_only', 'triage-viewer');
    const denied = await h.adminApi(`/api/incidents/${opened.incidentId}/false-positive`, { method: 'PATCH', body: { falsePositive: true, reason: 'viewer cannot do this' } });
    expect(denied.status).toBe(403);
    await loginAsRole(h, 'security_analyst', 'triage-analyst');
    const allowed = await h.adminApi(`/api/incidents/${opened.incidentId}/false-positive`, { method: 'PATCH', body: { falsePositive: true, reason: 'Analyst classified this as a benign documentation quote.' } });
    expect(allowed.status).toBe(200);
    expect(h.one<any>('SELECT false_positive_marked_by FROM incidents WHERE id = ?', opened.incidentId).false_positive_marked_by).toBe('Test security_analyst');
  });

  it('merges a duplicate incident into a surviving target: moves threats, copies notes, marks source resolved/merged, links audit and rejects self/unknown/merged targets', async () => {
    const key = await heroKey(h);
    const first = await openInjectionIncident(h, key, 'MERGE_TARGET_ONE');
    const second = await openInjectionIncident(h, key, 'MERGE_SOURCE_TWO');
    expect(second.incidentId).not.toBe(first.incidentId);
    expect(h.count('threats', 'incident_id = ?', second.incidentId)).toBeGreaterThan(0);

    const selfMerge = await h.adminApi(`/api/incidents/${second.incidentId}/merge`, { method: 'POST', body: { intoIncidentId: second.incidentId } });
    expect(selfMerge.status).toBe(400);
    expect(selfMerge.body.error.code).toBe('MERGE_SELF_FORBIDDEN');
    const unknown = await h.adminApi(`/api/incidents/${second.incidentId}/merge`, { method: 'POST', body: { intoIncidentId: 'inc-does-not-exist' } });
    expect(unknown.status).toBe(404);

    const merged = await h.adminApi(`/api/incidents/${second.incidentId}/merge`, { method: 'POST', body: { intoIncidentId: first.incidentId } });
    expect(merged.status).toBe(200);
    expect(merged.body.movedThreats).toBeGreaterThanOrEqual(1);
    expect(merged.body.source).toMatchObject({ id: second.incidentId, status: 'resolved', mergedInto: first.incidentId });
    expect(merged.body.source.mergedAt).toBeTruthy();
    expect(merged.body.source.closeNote).toContain(first.incidentId);
    expect(h.count('threats', 'incident_id = ?', second.incidentId)).toBe(0);
    expect(merged.body.incident.threats.some((threat: any) => threat.id === second.threatId)).toBe(true);
    expect(merged.body.incident.notes.some((note: any) => String(note.note).includes(`Merged duplicate incident ${second.incidentId}`))).toBe(true);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'incident.merged' AND incident_id = ?", second.incidentId).length).toBe(1);
    expect(h.all("SELECT * FROM audit_events WHERE event_type = 'incident.merge_target' AND incident_id = ?", first.incidentId).length).toBe(1);
    // The merged source cannot be merged again or flagged as a false positive.
    const again = await h.adminApi(`/api/incidents/${second.incidentId}/merge`, { method: 'POST', body: { intoIncidentId: first.incidentId } });
    expect(again.status).toBe(409);
    expect(again.body.error.code).toBe('INCIDENT_ALREADY_MERGED');
    const flagMerged = await h.adminApi(`/api/incidents/${second.incidentId}/false-positive`, { method: 'PATCH', body: { falsePositive: true, reason: 'Should be rejected for merged source' } });
    expect(flagMerged.status).toBe(409);
    expect(flagMerged.body.error.code).toBe('INCIDENT_MERGED');
    // Cycle: merge target into source (already merged) must be rejected.
    const cycle = await h.adminApi(`/api/incidents/${first.incidentId}/merge`, { method: 'POST', body: { intoIncidentId: second.incidentId } });
    expect(cycle.status).toBe(409);
    expect(['MERGE_CYCLE', 'MERGE_TARGET_ALREADY_MERGED']).toContain(cycle.body.error.code);

    // Read-only cannot merge.
    await loginAsRole(h, 'read_only', 'merge-viewer');
    const denied = await h.adminApi(`/api/incidents/${first.incidentId}/merge`, { method: 'POST', body: { intoIncidentId: second.incidentId } });
    expect(denied.status).toBe(403);
  });

  it('exports redacted incident evidence with a SHA-256 manifest, audit event, and incident.export permission (auditor allowed, read_only denied)', async () => {
    const key = await heroKey(h);
    const opened = await openInjectionIncident(h, key, 'EVIDENCE_EXPORT_CASE');
    const exported = await h.adminApi(`/api/incidents/${opened.incidentId}/evidence-export`);
    expect(exported.status).toBe(200);
    expect(exported.body.manifest).toMatchObject({ incidentId: opened.incidentId, exportedBy: 'Avery Morgan' });
    expect(exported.body.manifest.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(exported.body.manifest.exportedAt).toBeTruthy();
    expect(exported.body.incident.id).toBe(opened.incidentId);
    expect(exported.body.threats.length).toBeGreaterThanOrEqual(1);
    expect(Array.isArray(exported.body.audits)).toBe(true);
    expect(Array.isArray(exported.body.toolExecutions)).toBe(true);
    expect(Array.isArray(exported.body.approvals)).toBe(true);
    const dump = JSON.stringify(exported.body);
    expect(dump).not.toMatch(/sk-test-|AKIA[0-9A-Z]{16}/); // no raw credential values
    const audits = h.all("SELECT * FROM audit_events WHERE event_type = 'incident.evidence_exported' AND incident_id = ?", opened.incidentId);
    expect(audits.length).toBe(1);
    expect(audits[0].outcome).toBe('success');

    await loginAsRole(h, 'auditor', 'export-auditor');
    const asAuditor = await h.adminApi(`/api/incidents/${opened.incidentId}/evidence-export`);
    expect(asAuditor.status).toBe(200);
    await loginAsRole(h, 'read_only', 'export-viewer');
    const asViewer = await h.adminApi(`/api/incidents/${opened.incidentId}/evidence-export`);
    expect(asViewer.status).toBe(403);
    await h.login();
    const unknown = await h.adminApi('/api/incidents/inc-nope/evidence-export');
    expect(unknown.status).toBe(404);
  });
});
