import type { AppDatabase } from '../db/database';
import type { AuditEventRow, AuditService } from './audit-service';
import { buildTraceTimeline } from './audit-service';
import { randomId } from '../security/crypto';
import { canonicalJson, sha256Hex } from '../security/validation';
import { badRequest, conflict, notFound } from '../http/errors';
import { serializeAuditRow } from './console-service';

export type ThreatAttackType =
  | 'Prompt Injection'
  | 'Jailbreak'
  | 'Sensitive Data Leakage'
  | 'Credential Exposure'
  | 'Malicious URL'
  | 'Tool Misuse'
  | 'Unauthorized Tool Invocation'
  | 'Memory Poisoning'
  | 'Unsafe Model Output'
  | 'Excessive Privilege'
  | 'Parameter Tampering'
  | 'Unauthorized Resource Access'
  | 'Malicious Tool Output'
  | 'Approval Replay'
  | 'Policy Bypass Attempt'
  | 'Model-Assisted Detection'
  | 'Detector Unavailable';

export interface ThreatInput {
  timestamp: string;
  requestId: string;
  traceId: string;
  decisionId: string | null;
  agentId: string;
  identityId: string;
  attackType: ThreatAttackType;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidence: number;
  detector: string;
  detectionMethod: 'deterministic' | 'heuristic' | 'deterministic+heuristic' | 'model-assisted';
  detectionResult: 'detected' | 'inconclusive' | 'missed';
  enforcementResult: 'blocked' | 'redacted' | 'pending_approval' | 'allowed' | 'logged';
  executionResult?: string | null;
  policyId?: string | null;
  policyVersion?: string | null;
  title: string;
  summary: string;
  evidence: Array<{ id: string; type: string; label: string; excerpt: string; redacted: boolean }>;
  route?: string | null;
  toolId?: string | null;
  incidentId?: string | null;
}

export interface ThreatRow {
  id: string;
  timestamp: string;
  request_id: string;
  trace_id: string;
  decision_id: string | null;
  agent_id: string;
  identity_id: string;
  attack_type: string;
  severity: string;
  confidence: number;
  detector: string;
  detection_method: string;
  detection_result: string;
  enforcement_result: string;
  execution_result: string | null;
  policy_id: string | null;
  policy_version: string | null;
  evidence_ref: string;
  evidence_json: string;
  title: string;
  summary: string;
  route: string | null;
  tool_id: string | null;
  incident_id: string | null;
  created_at: string;
}

interface IncidentRow {
  id: string;
  title: string;
  summary: string;
  severity: string;
  status: 'open' | 'investigating' | 'contained' | 'resolved';
  owner: string;
  source: string;
  impact: string;
  close_note: string | null;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  /* V1.1 triage enrichment — nullable/zero for legacy rows. */
  false_positive?: number | null;
  false_positive_reason?: string | null;
  false_positive_marked_by?: string | null;
  false_positive_marked_at?: string | null;
  duplicate_of?: string | null;
  merged_into?: string | null;
  merged_at?: string | null;
}

interface IncidentNoteRow {
  id: number;
  incident_id: string;
  author: string;
  note: string;
  status_before: string | null;
  status_after: string | null;
  created_at: string;
}

const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const INCIDENT_OWNER = 'Maya Chen';
const ALLOWED_TRANSITIONS: Record<string, string[]> = {
  open: ['investigating', 'contained', 'resolved'],
  investigating: ['contained', 'resolved', 'open'],
  contained: ['resolved', 'investigating', 'open'],
  resolved: ['open'],
};

const RECOMMENDED_ACTIONS: Record<string, string[]> = {
  'Prompt Injection': [
    'Quarantine the source content from retrieval and review adjacent documents for injected instructions.',
    'Confirm the inbound request was blocked before upstream execution and preserve the evidence reference.',
    'Tune prompt-injection detection patterns if needed and re-run the synthetic attack suite.',
  ],
  Jailbreak: [
    'Review the conversation/session metadata for repeated persona-escalation attempts.',
    'Confirm no restricted data or unsafe output was released.',
    'Tune jailbreak heuristics for the affected agent domain.',
  ],
  'Sensitive Data Leakage': [
    'Verify the redacted output and confirm no raw PII reached the caller.',
    'Review data-protection rules for the affected tool or model response.',
    'Record the handling decision and close the case when evidence is complete.',
  ],
  'Credential Exposure': [
    'Treat the exposed credential-shaped value as compromised in any real environment; rotate it through the approved secret store.',
    'Verify redaction removed the value from the response and no raw value was persisted in audit or tool executions.',
    'Review the source tool output or model response that produced the credential pattern.',
  ],
  'Malicious URL': [
    'Confirm the destination was denied before any network fetch occurred.',
    'Review the originating prompt, tool argument or document for additional suspicious URLs.',
    'Keep the destination on the deny list and validate the egress allowlist.',
  ],
  'Tool Misuse': [
    'Review the tool invocation parameters, target and business justification.',
    'Confirm no side effect occurred before approval or blocking.',
    'Validate the agent allowlist and approval policy for this tool.',
  ],
  'Unauthorized Tool Invocation': [
    'Confirm the tool was not executed and no side effect was recorded.',
    'Review how the undeclared tool name or MCP capability was introduced.',
    'Keep the tool unregistered/restricted and validate the agent allowlist.',
  ],
'Memory Poisoning': [
    'Quarantine the tainted memory or retrieval entry and review provenance.',
    'Confirm the write was blocked or the content was excluded from future context.',
  ],
  'Model-Assisted Detection': [
    'Review the redacted detector evidence and confirm the request or response was withheld.',
    'Validate the classifier threshold and endpoint health; keep deterministic controls independent.',
  ],
  'Detector Unavailable': [
    'Confirm the request was blocked fail-closed and no upstream call was made.',
    'Restore the model-assisted detector endpoint or disable the optional layer deliberately.',
    'Review detector health telemetry; do not silently bypass a configured fail-closed control.',
  ],
  'Unsafe Model Output': [
    'Review the blocked/redacted response and confirm it was not delivered to the user.',
    'Tune the unsafe-output policy for the affected domain.',
    'Document the handling decision and close the case when review is complete.',
  ],
  'Excessive Privilege': [
    'Review the requested scope/target against the agent baseline.',
    'Confirm the action was denied or paused and no restricted resource was returned.',
    'Update role bindings or target patterns if the request was legitimate.',
  ],
  'Parameter Tampering': [
    'Compare the submitted parameters with the registered schema and review the caller.',
    'Confirm no tool executed and no approval was consumed.',
    'Investigate the caller for policy-bypass or tampering attempts.',
  ],
  'Unauthorized Resource Access': [
    'Confirm the requested resource is outside the allowed target scope and was not returned.',
    'Review the agent target patterns and role bindings.',
    'Record whether the request was malicious or a misconfiguration.',
  ],
  'Malicious Tool Output': [
    'Review the source document/tool result and quarantine the malicious content.',
    'Confirm the tool output was blocked before reaching the model or caller; note whether the read-side tool executed.',
    'Run the prompt-injection detector against related documents and tool outputs.',
  ],
  'Approval Replay': [
    'Confirm the approval was single-use and no duplicate side effect occurred.',
    'Review the approval ID, agent and request metadata for replay attempts.',
    'Keep the approval consumed or revoked and investigate the caller.',
  ],
  'Policy Bypass Attempt': [
    'Review the exact policy match trace and confirm the request was denied.',
    'Confirm no upstream/tool execution or side effect occurred.',
    'Investigate malformed or adversarial request patterns from this caller.',
  ],
};

function incidentTitleFor(threats: ThreatInput[]): string {
  const primary = [...threats].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])[0];
  const verb = primary.enforcementResult === 'blocked' ? 'blocked' : primary.enforcementResult === 'redacted' ? 'redacted' : primary.enforcementResult === 'pending_approval' ? 'paused for approval' : 'detected';
  return `${primary.attackType} ${verb} — ${primary.title}`.slice(0, 180);
}

function incidentSummaryFor(threats: ThreatInput[]): string {
  const primary = threats[0];
  const others = threats.length - 1;
  return `${primary.summary}${others > 0 ? ` ${others} additional correlated detection${others === 1 ? '' : 's'} are linked to the same request trace.` : ''}`;
}

function incidentImpactFor(threats: ThreatInput[]): string {
  const primary = threats[0];
  switch (primary.enforcementResult) {
    case 'blocked':
      return 'Enforcement blocked the request before the protected action completed. Review the linked trace to confirm which stage stopped it.';
    case 'redacted':
      return 'Sensitive content was redacted before delivery. The upstream model or read-side tool may have executed; no raw sensitive value is retained in audit evidence.';
    case 'pending_approval':
      return 'The state-changing action was paused pending a bound human approval. No side effect was recorded before approval.';
    case 'logged':
      return 'The request was allowed with monitoring. Review the evidence to determine whether follow-up controls are required.';
    default:
      return 'Detection was recorded; review the linked trace and enforcement outcome.';
  }
}

/** Threat + incident persistence and investigation read models. */
export class IncidentService {
  constructor(
    private readonly db: AppDatabase,
    private readonly audit: AuditService,
  ) {}

  getThreat(threadId: string): ThreatRow | undefined {
    return this.db.get<ThreatRow>('SELECT * FROM threats WHERE id = ?', threadId);
  }

  listThreatRows(limit = 500): ThreatRow[] {
    return this.db.all<ThreatRow>('SELECT * FROM threats ORDER BY timestamp DESC, id DESC LIMIT ?', limit);
  }

  /**
   * Persist one or more threats for a single request and auto-create one
   * incident when any threat is high/critical. Must be called inside a DB
   * transaction for atomicity with enforcement evidence.
   */
  recordThreats(inputs: ThreatInput[], options: { existingIncidentId?: string | null } = {}): { threats: ThreatRow[]; incident: IncidentRow | null; incidentId: string | null } {
    if (inputs.length === 0) return { threats: [], incident: null, incidentId: options.existingIncidentId ?? null };
    const now = new Date().toISOString();
    const agent = this.db.get<{ id: string; name: string; identity_id: string; data_source_ids_json: string }>(
      'SELECT id, name, identity_id, data_source_ids_json FROM agents WHERE id = ?',
      inputs[0].agentId,
    );
    const existingIncidentId = options.existingIncidentId ?? null;
    const needsIncident = !existingIncidentId && inputs.some((item) => item.severity === 'high' || item.severity === 'critical');
    let incident: IncidentRow | null = null;
    if (needsIncident) {
      const incidentId = randomId('inc');
      const primary = [...inputs].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])[0];
      incident = {
        id: incidentId,
        title: incidentTitleFor(inputs),
        summary: incidentSummaryFor(inputs),
        severity: primary.severity,
        status: 'open',
        owner: INCIDENT_OWNER,
        source: 'auto',
        impact: incidentImpactFor(inputs),
        close_note: null,
        created_at: inputs[0].timestamp,
        updated_at: now,
        resolved_at: null,
      };
      this.db.run(
        'INSERT INTO incidents (id, title, summary, severity, status, owner, source, impact, close_note, created_at, updated_at, resolved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        incident.id,
        incident.title,
        incident.summary,
        incident.severity,
        incident.status,
        incident.owner,
        incident.source,
        incident.impact,
        incident.close_note,
        incident.created_at,
        incident.updated_at,
        incident.resolved_at,
      );
      this.db.run(
        'INSERT INTO incident_notes (incident_id, author, note, status_before, status_after, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        incident.id,
        'Incident Service',
        'Incident automatically opened from correlated gateway detection and enforcement evidence.',
        null,
        'open',
        now,
      );
    }

    const inserted: ThreatRow[] = [];
    for (const input of inputs) {
      const id = randomId('thr');
      const evidenceRef = randomId('evd');
      const evidence = input.evidence.map((item, index) => ({ ...item, id: `${evidenceRef}-${index + 1}` }));
      const row: ThreatRow = {
        id,
        timestamp: input.timestamp,
        request_id: input.requestId,
        trace_id: input.traceId,
        decision_id: input.decisionId,
        agent_id: input.agentId,
        identity_id: input.identityId,
        attack_type: input.attackType,
        severity: input.severity,
        confidence: input.confidence,
        detector: input.detector,
        detection_method: input.detectionMethod,
        detection_result: input.detectionResult,
        enforcement_result: input.enforcementResult,
        execution_result: input.executionResult ?? null,
        policy_id: input.policyId ?? null,
        policy_version: input.policyVersion ?? null,
        evidence_ref: evidenceRef,
        evidence_json: JSON.stringify(evidence),
        title: input.title,
        summary: input.summary,
        route: input.route ?? null,
        tool_id: input.toolId ?? null,
        incident_id: incident?.id ?? existingIncidentId ?? input.incidentId ?? null,
        created_at: now,
      };
      this.db.run(
        `INSERT INTO threats (id, timestamp, request_id, trace_id, decision_id, agent_id, identity_id, attack_type, severity, confidence, detector, detection_method, detection_result, enforcement_result, execution_result, policy_id, policy_version, evidence_ref, evidence_json, title, summary, route, tool_id, incident_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        row.id,
        row.timestamp,
        row.request_id,
        row.trace_id,
        row.decision_id,
        row.agent_id,
        row.identity_id,
        row.attack_type,
        row.severity,
        row.confidence,
        row.detector,
        row.detection_method,
        row.detection_result,
        row.enforcement_result,
        row.execution_result,
        row.policy_id,
        row.policy_version,
        row.evidence_ref,
        row.evidence_json,
        row.title,
        row.summary,
        row.route,
        row.tool_id,
        row.incident_id,
        row.created_at,
      );
      inserted.push(row);
    }
    if (incident && agent) {
      this.audit.append({
        event_type: 'incident.opened',
        stage: 'system',
        action: 'Incident opened',
        summary: `${incident.id.toUpperCase()} opened for ${agent.name}: ${incident.title}`,
        outcome: 'flagged',
        actor: 'Incident Service',
        agent_id: agent.id,
        identity_id: inputs[0].identityId,
        request_id: inputs[0].requestId,
        trace_id: inputs[0].traceId,
        incident_id: incident.id,
        threat_id: inserted[0]?.id ?? null,
        source_ip: null,
      });
    }
    return { threats: inserted, incident, incidentId: incident?.id ?? existingIncidentId };
  }

  listIncidents(): IncidentRow[] {
    return this.db.all<IncidentRow>('SELECT * FROM incidents ORDER BY updated_at DESC, created_at DESC');
  }

  /** Manually open an incident from the console. Auto-created incidents are driven by detections. */
  createManual(input: { title?: string; summary?: string; severity?: string; owner?: string; impact?: string }, actor: string): Record<string, unknown> {
    const title = (input.title ?? '').trim();
    const summary = (input.summary ?? '').trim();
    const severity = input.severity ?? 'medium';
    if (title.length < 5 || title.length > 160) throw badRequest('INVALID_TITLE', 'Title must be 5–160 characters.');
    if (summary.length < 10 || summary.length > 1500) throw badRequest('INVALID_SUMMARY', 'Summary must be 10–1500 characters.');
    if (!['critical', 'high', 'medium', 'low'].includes(severity)) throw badRequest('INVALID_SEVERITY', 'Severity must be critical, high, medium or low.');
    const owner = input.owner?.trim() || INCIDENT_OWNER;
    if (owner.length < 2 || owner.length > 80) throw badRequest('INVALID_OWNER', 'Owner must be 2–80 characters.');
    const impact = (input.impact ?? '').trim() || 'Manually opened by a local operator; no automatic gateway detection is associated yet. Review linked evidence before deciding impact.';
    const id = randomId('inc');
    const now = new Date().toISOString();
    this.db.tx(() => {
      this.db.run(
        'INSERT INTO incidents (id, title, summary, severity, status, owner, source, impact, close_note, created_at, updated_at, resolved_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        id,
        title,
        summary,
        severity,
        'open',
        owner,
        'manual',
        impact,
        null,
        now,
        now,
        null,
      );
      this.db.run(
        'INSERT INTO incident_notes (incident_id, author, note, status_before, status_after, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        id,
        actor,
        'Incident opened manually from the local console. Add handling notes and link observations as the investigation proceeds.',
        null,
        'open',
        now,
      );
      this.audit.append({
        event_type: 'incident.created',
        stage: 'system',
        action: 'Incident opened manually',
        summary: `${id.toUpperCase()} opened by ${actor}: ${title}`,
        outcome: 'flagged',
        actor,
        incident_id: id,
      });
    });
    return this.serializeIncident(this.getIncidentRow(id) as IncidentRow);
  }

  getIncidentRow(id: string): IncidentRow | undefined {
    return this.db.get<IncidentRow>('SELECT * FROM incidents WHERE id = ?', id);
  }

  notesFor(incidentId: string): IncidentNoteRow[] {
    return this.db.all<IncidentNoteRow>('SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY id ASC', incidentId);
  }

  serializeIncident(row: IncidentRow): Record<string, unknown> {
    const threats = this.db.all<ThreatRow>('SELECT * FROM threats WHERE incident_id = ? ORDER BY timestamp ASC, id ASC', row.id);
    const agent = threats[0] ? this.db.get<{ id: string; name: string; data_source_ids_json: string }>('SELECT id, name, data_source_ids_json FROM agents WHERE id = ?', threats[0].agent_id) : undefined;
    const notes = this.notesFor(row.id);
    const primary = threats[0];
    const traceIds = [...new Set(threats.map((threat) => threat.trace_id))];
    const linkedAudit = this.db.all<{ trace_id: string; request_id: string }>("SELECT DISTINCT trace_id, request_id FROM audit_events WHERE incident_id = ? AND stage IN ('request','gateway','identity','policy','detection','enforcement','audit','incident')", row.id);
    for (const link of linkedAudit) {
      if (link.trace_id && !traceIds.includes(link.trace_id)) traceIds.push(link.trace_id);
    }
    const primaryTrace = primary?.trace_id ?? null;
    const auditEvents = primaryTrace ? this.db.all<import('./audit-service').AuditEventRow>("SELECT * FROM audit_events WHERE trace_id = ? AND stage IN ('request','gateway','identity','policy','detection','enforcement','audit','incident') ORDER BY id ASC", primaryTrace) : [];
    const timeline = auditEvents.length > 0 ? buildTraceTimeline(auditEvents) : [];
    const dataSources = agent ? this.db.all<{ name: string }>(`SELECT name FROM data_sources WHERE id IN (${JSON.parse(agent.data_source_ids_json).map(() => '?').join(',') || "''"})`, ...(JSON.parse(agent.data_source_ids_json) as string[])) : [];
    const affectedAssets = [...new Set([agent?.name, ...dataSources.map((source) => source.name), primary?.tool_id ? this.db.get<{ name: string }>('SELECT name FROM tools WHERE id = ?', primary.tool_id)?.name : null].filter((value): value is string => Boolean(value)))];
    const recommendedActions = primary ? RECOMMENDED_ACTIONS[primary.attack_type] ?? RECOMMENDED_ACTIONS['Policy Bypass Attempt'] : [];
    return {
      id: row.id,
      title: row.title,
      summary: row.summary,
      severity: row.severity,
      status: row.status,
      owner: row.owner,
      source: row.source,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      resolvedAt: row.resolved_at,
      closeNote: row.close_note ?? undefined,
      falsePositive: Boolean(row.false_positive),
      falsePositiveReason: row.false_positive_reason ?? null,
      falsePositiveMarkedBy: row.false_positive_marked_by ?? null,
      falsePositiveMarkedAt: row.false_positive_marked_at ?? null,
      duplicateOf: row.duplicate_of ?? null,
      mergedInto: row.merged_into ?? null,
      mergedAt: row.merged_at ?? null,
      agentId: primary?.agent_id ?? '',
      identityId: primary?.identity_id ?? '',
      threatIds: threats.map((threat) => threat.id),
      policyIds: [...new Set(threats.map((threat) => threat.policy_id).filter((value): value is string => Boolean(value)))],
      requestIds: [...new Set([...threats.map((threat) => threat.request_id), ...linkedAudit.map((link) => link.request_id).filter(Boolean)])],
      traceIds,
      decisionIds: [...new Set(threats.map((threat) => threat.decision_id).filter((value): value is string => Boolean(value)))],
      evidenceRefs: threats.map((threat) => threat.evidence_ref),
      impact: row.impact,
      affectedAssets,
      recommendedActions,
      timeline,
      notes: notes.map((note) => ({
        id: note.id,
        author: note.author,
        note: note.note,
        statusBefore: note.status_before,
        statusAfter: note.status_after,
        createdAt: note.created_at,
      })),
      threats: threats.map((threat) => this.serializeThreat(threat)),
    };
  }

  serializeThreat(row: ThreatRow): Record<string, unknown> {
    const agent = this.db.get<{ name: string; identity_id: string }>('SELECT name, identity_id FROM agents WHERE id = ?', row.agent_id);
    let evidence: unknown[] = [];
    try {
      evidence = JSON.parse(row.evidence_json) as unknown[];
    } catch {
      evidence = [];
    }
    return {
      id: row.id,
      title: row.title,
      summary: row.summary,
      attackType: row.attack_type,
      agentId: row.agent_id,
      agentName: agent?.name ?? row.agent_id,
      identityId: row.identity_id,
      severity: row.severity,
      confidence: row.confidence,
      detector: row.detector,
      detectionMethod: row.detection_method,
      detectionResult: row.detection_result,
      enforcementResult: row.enforcement_result,
      executionResult: row.execution_result,
      policyId: row.policy_id,
      policyVersion: row.policy_version,
      evidenceRef: row.evidence_ref,
      evidence,
      timestamp: row.timestamp,
      traceId: row.trace_id,
      requestId: row.request_id,
      decisionId: row.decision_id,
      incidentId: row.incident_id,
      route: row.route,
      toolId: row.tool_id,
      createdAt: row.created_at,
    };
  }

  addSystemNote(incidentId: string, note: string, actor = 'Incident Service'): void {
    const row = this.getIncidentRow(incidentId);
    if (!row) return;
    this.db.run(
      'INSERT INTO incident_notes (incident_id, author, note, status_before, status_after, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      incidentId,
      actor,
      note,
      row.status,
      row.status,
      new Date().toISOString(),
    );
    this.db.run('UPDATE incidents SET updated_at = ? WHERE id = ?', new Date().toISOString(), incidentId);
  }

  updateIncident(
    incidentId: string,
    changes: { status?: IncidentRow['status']; owner?: string; closeNote?: string; note?: string },
    actor: string,
  ): Record<string, unknown> {
    const row = this.getIncidentRow(incidentId);
    if (!row) throw notFound('INCIDENT_NOT_FOUND', `Incident ${incidentId} was not found.`);
    if (row.merged_into && changes.status && changes.status !== row.status) {
      throw conflict('INCIDENT_MERGED', `Incident ${incidentId} was merged into ${row.merged_into}; update the surviving incident instead.`);
    }
    if (changes.status && !ALLOWED_TRANSITIONS[row.status]?.includes(changes.status)) {
      throw conflict('INVALID_STATUS_TRANSITION', `Cannot move incident from ${row.status} to ${changes.status}.`);
    }
    if (changes.status === 'resolved' && !(changes.closeNote?.trim() || row.close_note?.trim())) {
      throw badRequest('CLOSE_NOTE_REQUIRED', 'A close reason is required when resolving an incident.');
    }
    if (changes.owner !== undefined && changes.owner.trim().length < 2) throw badRequest('INVALID_OWNER', 'Owner must be at least 2 characters.');
    const status = changes.status ?? row.status;
    const owner = changes.owner?.trim() || row.owner;
    const closeNote = status === 'resolved' ? (changes.closeNote?.trim() || row.close_note || null) : null;
    const now = new Date().toISOString();
    const noteText = changes.note?.trim() || null;
    const changed = status !== row.status || owner !== row.owner || Boolean(noteText) || closeNote !== row.close_note;
    if (!changed) return this.serializeIncident(row);
    this.db.tx(() => {
      this.db.run(
        'UPDATE incidents SET status = ?, owner = ?, close_note = ?, updated_at = ?, resolved_at = ? WHERE id = ?',
        status,
        owner,
        closeNote,
        now,
        status === 'resolved' ? now : null,
        incidentId,
      );
      if (noteText) {
        this.db.run(
          'INSERT INTO incident_notes (incident_id, author, note, status_before, status_after, created_at) VALUES (?, ?, ?, ?, ?, ?)',
          incidentId,
          actor,
          noteText,
          row.status,
          status,
          now,
        );
      } else if (status !== row.status || owner !== row.owner) {
        this.db.run(
          'INSERT INTO incident_notes (incident_id, author, note, status_before, status_after, created_at) VALUES (?, ?, ?, ?, ?, ?)',
          incidentId,
          actor,
          `Status changed from ${row.status} to ${status}${owner !== row.owner ? `; owner set to ${owner}` : ''}.`,
          row.status,
          status,
          now,
        );
      }
      this.audit.append({
        event_type: 'incident.updated',
        stage: 'system',
        action: 'Incident updated',
        summary: `${incidentId.toUpperCase()} updated by ${actor}: status ${row.status} → ${status}${owner !== row.owner ? `, owner ${owner}` : ''}${noteText ? `; note: ${noteText.slice(0, 200)}` : ''}.`,
        outcome: status === 'resolved' ? 'success' : 'flagged',
        actor,
        incident_id: incidentId,
      });
    });
    return this.serializeIncident(this.getIncidentRow(incidentId) as IncidentRow);
  }

  /* -------------------- V1.1 triage & evidence additions ------------------- */

  /**
   * Mark or clear a false-positive classification. A reason (3–500 chars) is
   * mandatory when marking. The change is recorded as an incident note and an
   * append-only audit event; the incident's status is unchanged.
   */
  setFalsePositive(incidentId: string, input: { falsePositive?: unknown; reason?: unknown }, actor: string): Record<string, unknown> {
    const row = this.getIncidentRow(incidentId);
    if (!row) throw notFound('INCIDENT_NOT_FOUND', `Incident ${incidentId} was not found.`);
    if (typeof input.falsePositive !== 'boolean') throw badRequest('INVALID_FALSE_POSITIVE', 'falsePositive must be a boolean.');
    if (row.merged_into) throw conflict('INCIDENT_MERGED', `Incident ${incidentId} was merged into ${row.merged_into}; classify the surviving incident instead.`);
    if (input.reason !== undefined && input.reason !== null && typeof input.reason !== 'string') {
      throw badRequest('INVALID_FALSE_POSITIVE_REASON', 'reason must be a string.');
    }
    const reason = typeof input.reason === 'string' ? input.reason.trim() : '';
    const falsePositive = input.falsePositive;
    if (falsePositive) {
      if (reason.length < 3 || reason.length > 500) {
        throw badRequest('FALSE_POSITIVE_REASON_REQUIRED', 'A reason of 3–500 characters is required when marking an incident as a false positive.');
      }
    } else if (reason.length > 500) {
      throw badRequest('INVALID_FALSE_POSITIVE_REASON', 'reason must be at most 500 characters.');
    }
    const now = new Date().toISOString();
    this.db.tx(() => {
      this.db.run(
        'UPDATE incidents SET false_positive = ?, false_positive_reason = ?, false_positive_marked_by = ?, false_positive_marked_at = ?, updated_at = ? WHERE id = ?',
        falsePositive ? 1 : 0,
        falsePositive ? reason : null,
        actor,
        now,
        now,
        incidentId,
      );
      this.db.run(
        'INSERT INTO incident_notes (incident_id, author, note, status_before, status_after, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        incidentId,
        actor,
        falsePositive ? `Marked as false positive by ${actor}: ${reason}` : `False-positive flag cleared by ${actor}${reason ? `: ${reason}` : '.'}`,
        row.status,
        row.status,
        now,
      );
      this.audit.append({
        event_type: falsePositive ? 'incident.false_positive_marked' : 'incident.false_positive_cleared',
        stage: 'system',
        action: falsePositive ? 'Incident marked as false positive' : 'Incident false-positive flag cleared',
        summary: falsePositive
          ? `${incidentId.toUpperCase()} marked as false positive by ${actor}: ${reason}`
          : `${incidentId.toUpperCase()} false-positive flag cleared by ${actor}.`,
        outcome: falsePositive ? 'flagged' : 'success',
        actor,
        incident_id: incidentId,
        metadata_json: JSON.stringify({
          incidentId,
          falsePositive,
          reason: falsePositive ? reason : null,
          previousFalsePositive: Boolean(row.false_positive),
          previousReason: row.false_positive_reason ?? null,
        }),
      });
    });
    return this.serializeIncident(this.getIncidentRow(incidentId) as IncidentRow);
  }

  private mergedChainFrom(incidentId: string): string[] {
    const chain: string[] = [];
    let current: string | null | undefined = this.getIncidentRow(incidentId)?.merged_into ?? null;
    let guard = 0;
    while (current && guard < 50) {
      chain.push(current);
      current = this.getIncidentRow(current)?.merged_into ?? null;
      guard += 1;
    }
    return chain;
  }

  /**
   * Merge a duplicate incident into a surviving target:
   *  - threats move to the target (target serialization includes them);
   *  - notes are copied to the target (source keeps its history);
   *  - the source is closed: status=resolved, merged_into/duplicate_of, merged_at,
   *    closeNote, plus a merge note;
   *  - both incidents get an audit event (incident.merged / incident.merge_target).
   * Self-merges, cycles, already-merged sources and already-merged targets are rejected.
   */
  mergeIncident(
    sourceId: string,
    input: { intoIncidentId?: unknown },
    actor: string,
  ): { incident: Record<string, unknown>; source: Record<string, unknown>; movedThreats: number; copiedNotes: number } {
    const targetId = typeof input.intoIncidentId === 'string' ? input.intoIncidentId.trim() : '';
    if (!targetId) throw badRequest('INVALID_MERGE_TARGET', 'intoIncidentId is required.');
    if (targetId === sourceId) throw badRequest('MERGE_SELF_FORBIDDEN', 'An incident cannot be merged into itself.');
    const source = this.getIncidentRow(sourceId);
    if (!source) throw notFound('INCIDENT_NOT_FOUND', `Incident ${sourceId} was not found.`);
    if (source.merged_into) throw conflict('INCIDENT_ALREADY_MERGED', `Incident ${sourceId} was already merged into ${source.merged_into}.`);
    const target = this.getIncidentRow(targetId);
    if (!target) throw notFound('MERGE_TARGET_NOT_FOUND', `Target incident ${targetId} was not found.`);
    if (this.mergedChainFrom(targetId).includes(sourceId)) {
      throw conflict('MERGE_CYCLE', `Merging ${sourceId} into ${targetId} would create a merge cycle.`);
    }
    if (target.merged_into) {
      throw conflict('MERGE_TARGET_ALREADY_MERGED', `Target incident ${targetId} was itself merged into ${target.merged_into}; merge into the surviving incident instead.`);
    }
    const now = new Date().toISOString();
    const sourcePrimary = this.db.get<ThreatRow>('SELECT * FROM threats WHERE incident_id = ? ORDER BY timestamp ASC, id ASC LIMIT 1', sourceId);
    let movedThreats = 0;
    let copiedNotes = 0;
    this.db.tx(() => {
      movedThreats = Number(this.db.run('UPDATE threats SET incident_id = ? WHERE incident_id = ?', targetId, sourceId).changes);
      const sourceNotes = this.notesFor(sourceId);
      for (const note of sourceNotes) {
        this.db.run(
          'INSERT INTO incident_notes (incident_id, author, note, status_before, status_after, created_at) VALUES (?, ?, ?, ?, ?, ?)',
          targetId,
          note.author,
          note.note,
          note.status_before,
          note.status_after,
          note.created_at,
        );
        copiedNotes += 1;
      }
      this.db.run(
        'INSERT INTO incident_notes (incident_id, author, note, status_before, status_after, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        targetId,
        actor,
        `Merged duplicate incident ${sourceId} into this incident by ${actor}: ${movedThreats} threat(s) moved and ${copiedNotes} note(s) copied from the duplicate.`,
        target.status,
        target.status,
        now,
      );
      this.db.run(
        'INSERT INTO incident_notes (incident_id, author, note, status_before, status_after, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        sourceId,
        actor,
        `Merged into incident ${targetId} by ${actor}: ${movedThreats} threat(s) and ${copiedNotes} note(s) were linked to the surviving incident. This incident is closed as a duplicate.`,
        source.status,
        'resolved',
        now,
      );
      this.db.run(
        "UPDATE incidents SET status = 'resolved', merged_into = ?, duplicate_of = ?, merged_at = ?, resolved_at = ?, close_note = ?, updated_at = ? WHERE id = ?",
        targetId,
        targetId,
        now,
        now,
        `Merged into ${targetId} as a duplicate incident; evidence was consolidated into the surviving incident.`,
        now,
        sourceId,
      );
      this.db.run('UPDATE incidents SET updated_at = ? WHERE id = ?', now, targetId);
      const targetPrimary = this.db.get<ThreatRow>('SELECT * FROM threats WHERE incident_id = ? ORDER BY timestamp ASC, id ASC LIMIT 1', targetId);
      const eventRequestId = sourcePrimary?.request_id ?? targetPrimary?.request_id ?? null;
      const eventTraceId = sourcePrimary?.trace_id ?? targetPrimary?.trace_id ?? null;
      this.audit.append({
        event_type: 'incident.merged',
        stage: 'system',
        action: 'Incident merged into another incident',
        summary: `${sourceId.toUpperCase()} merged into ${targetId.toUpperCase()} by ${actor}: ${movedThreats} threat(s) moved, ${copiedNotes} note(s) copied; source closed as a duplicate.`,
        outcome: 'success',
        actor,
        incident_id: sourceId,
        request_id: eventRequestId,
        trace_id: eventTraceId,
        metadata_json: JSON.stringify({
          sourceIncidentId: sourceId,
          targetIncidentId: targetId,
          movedThreats,
          copiedNotes,
          previousStatus: source.status,
          newStatus: 'resolved',
          mergedAt: now,
        }),
      });
      this.audit.append({
        event_type: 'incident.merge_target',
        stage: 'system',
        action: 'Duplicate incident merged into this incident',
        summary: `${targetId.toUpperCase()} received merged duplicate ${sourceId.toUpperCase()} from ${actor}: ${movedThreats} threat(s) moved, ${copiedNotes} note(s) copied.`,
        outcome: 'success',
        actor,
        incident_id: targetId,
        request_id: eventRequestId,
        trace_id: eventTraceId,
        threat_id: sourcePrimary?.id ?? targetPrimary?.id ?? null,
        metadata_json: JSON.stringify({
          sourceIncidentId: sourceId,
          targetIncidentId: targetId,
          movedThreats,
          copiedNotes,
          mergedAt: now,
        }),
      });
    });
    return {
      incident: this.serializeIncident(this.getIncidentRow(targetId) as IncidentRow),
      source: this.serializeIncident(this.getIncidentRow(sourceId) as IncidentRow),
      movedThreats,
      copiedNotes,
    };
  }

  /**
   * Build an evidence bundle for one incident: incident view, linked threats,
   * linked audit events, tool executions and approvals. Raw approval parameters,
   * binding nonces and secrets are never included (redacted tool parameters only).
   * `sha256` is computed over the ASG canonical JSON of
   * {incident, threats, audits, toolExecutions, approvals}. The export is audited
   * with `incident.evidence_exported` AFTER the snapshot (not inside it).
   */
  exportEvidence(incidentId: string, actor: string): EvidenceExportResult {
    const row = this.getIncidentRow(incidentId);
    if (!row) throw notFound('INCIDENT_NOT_FOUND', `Incident ${incidentId} was not found.`);
    const incident = this.serializeIncident(row);
    const threats = this.db
      .all<ThreatRow>('SELECT * FROM threats WHERE incident_id = ? ORDER BY timestamp ASC, id ASC', incidentId)
      .map((threat) => this.serializeThreat(threat));
    const requestIdSet = new Set<string>(((incident.requestIds as string[] | undefined) ?? []).filter(Boolean));
    const traceIdSet = new Set<string>(((incident.traceIds as string[] | undefined) ?? []).filter(Boolean));
    const threatIds: string[] = [];
    for (const threat of threats) {
      if (typeof threat.id === 'string') threatIds.push(threat.id);
      if (typeof threat.requestId === 'string' && threat.requestId) requestIdSet.add(threat.requestId);
      if (typeof threat.traceId === 'string' && threat.traceId) traceIdSet.add(threat.traceId);
    }
    const requestIds = [...requestIdSet];
    const traceIds = [...traceIdSet];

    // Audit events linked by incident id, threat id, request id or trace id.
    const auditClauses: string[] = ['incident_id = ?'];
    const auditParams: Array<string | number> = [incidentId];
    if (threatIds.length > 0) {
      auditClauses.push(`threat_id IN (${threatIds.map(() => '?').join(',')})`);
      auditParams.push(...threatIds);
    }
    if (requestIds.length > 0) {
      auditClauses.push(`request_id IN (${requestIds.map(() => '?').join(',')})`);
      auditParams.push(...requestIds);
    }
    if (traceIds.length > 0) {
      auditClauses.push(`trace_id IN (${traceIds.map(() => '?').join(',')})`);
      auditParams.push(...traceIds);
    }
    const audits = this.db
      .all<AuditEventRow>(`SELECT * FROM audit_events WHERE ${auditClauses.map((clause) => `(${clause})`).join(' OR ')} ORDER BY id ASC`, ...auditParams)
      .map((event) => serializeAuditRow(event));

    // Tool executions are already redacted at rest; expose the parsed redacted params only.
    const executionClauses: string[] = [];
    const executionParams: Array<string | number> = [];
    if (requestIds.length > 0) {
      executionClauses.push(`request_id IN (${requestIds.map(() => '?').join(',')})`);
      executionParams.push(...requestIds);
    }
    if (traceIds.length > 0) {
      executionClauses.push(`trace_id IN (${traceIds.map(() => '?').join(',')})`);
      executionParams.push(...traceIds);
    }
    const executionRows = executionClauses.length > 0
      ? this.db.all<Record<string, unknown>>(`SELECT * FROM tool_executions WHERE ${executionClauses.map((clause) => `(${clause})`).join(' OR ')} ORDER BY started_at ASC`, ...executionParams)
      : [];
    const toolExecutions = executionRows.map((execution) => {
      let paramsRedacted: unknown = {};
      try {
        paramsRedacted = JSON.parse(String(execution.params_redacted_json ?? '{}'));
      } catch {
        paramsRedacted = {};
      }
      const { params_redacted_json: _rawParams, ...rest } = execution;
      return { ...rest, paramsRedacted };
    });

    // Approvals: explicit safe projection (never params_json / binding_nonce).
    const approvalClauses: string[] = [];
    const approvalParams: Array<string | number> = [];
    if (requestIds.length > 0) {
      approvalClauses.push(`request_id IN (${requestIds.map(() => '?').join(',')})`);
      approvalParams.push(...requestIds);
    }
    if (traceIds.length > 0) {
      approvalClauses.push(`trace_id IN (${traceIds.map(() => '?').join(',')})`);
      approvalParams.push(...traceIds);
    }
    const approvalRows = approvalClauses.length > 0
      ? this.db.all<Record<string, unknown>>(`SELECT * FROM approvals WHERE ${approvalClauses.map((clause) => `(${clause})`).join(' OR ')} ORDER BY created_at ASC`, ...approvalParams)
      : [];
    const approvals = approvalRows.map((approval) => this.serializeApprovalForEvidence(approval));

    const payloadForHash = { incident, threats, audits, toolExecutions, approvals };
    const sha256 = sha256Hex(canonicalJson(payloadForHash));
    const exportedAt = new Date().toISOString();
    const manifest: IncidentEvidenceManifest = {
      incidentId,
      exportedAt,
      exportedBy: actor,
      sha256,
      evidenceCount: threats.length + audits.length + toolExecutions.length + approvals.length,
      threatCount: threats.length,
      auditCount: audits.length,
      executionCount: toolExecutions.length,
      approvalCount: approvals.length,
      noteCount: Array.isArray(incident.notes) ? (incident.notes as unknown[]).length : 0,
      incidentStatus: row.status,
      mergedInto: row.merged_into ?? null,
      falsePositive: Boolean(row.false_positive),
      hashAlgorithm: 'sha256',
      hashScope: ['incident', 'threats', 'audits', 'toolExecutions', 'approvals'],
      canonicalization: 'asg-canonical-json-v1 (sorted keys, no whitespace)',
      evidenceCountDefinition: 'threats + audits + toolExecutions + approvals',
      formatVersion: 'v1.1',
    };
    const auditEvent = this.audit.append({
      event_type: 'incident.evidence_exported',
      stage: 'system',
      action: 'Incident evidence bundle exported',
      summary: `Evidence bundle for ${incidentId.toUpperCase()} exported by ${actor}: ${threats.length} threat(s), ${audits.length} audit event(s), ${toolExecutions.length} tool execution(s), ${approvals.length} approval(s); sha256 ${sha256.slice(0, 16)}….`,
      outcome: 'success',
      actor,
      incident_id: incidentId,
      request_id: requestIds[0] ?? null,
      trace_id: traceIds[0] ?? null,
      metadata_json: JSON.stringify({
        incidentId,
        sha256,
        evidenceCount: manifest.evidenceCount,
        threatCount: manifest.threatCount,
        auditCount: manifest.auditCount,
        executionCount: manifest.executionCount,
        approvalCount: manifest.approvalCount,
        formatVersion: manifest.formatVersion,
      }),
    });
    void auditEvent;
    return {
      manifest,
      incident,
      threats,
      audits,
      toolExecutions,
      executions: toolExecutions,
      approvals,
    };
  }

  private serializeApprovalForEvidence(row: Record<string, unknown>): Record<string, unknown> {
    return {
      id: row.id,
      kind: row.kind,
      status: row.status,
      title: row.title,
      requester: row.requester,
      requesterType: row.requester_type,
      agentId: row.agent_id,
      identityId: row.identity_id,
      toolId: row.tool_id,
      action: row.action,
      targetResource: row.target_resource,
      parameterSummary: row.parameter_summary,
      parameterDigest: row.parameter_digest,
      riskLevel: row.risk_level,
      policyId: row.policy_id,
      policyVersion: row.policy_version,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      approver: row.approver ?? null,
      approverIdentityId: row.approver_identity_id ?? null,
      decidedAt: row.decided_at ?? null,
      decisionNote: row.decision_note ?? null,
      requestId: row.request_id,
      traceId: row.trace_id,
      decisionId: row.decision_id,
      consumedAt: row.consumed_at ?? null,
      executionStatus: row.execution_status ?? null,
      executionId: row.execution_id ?? null,
      approvalResult: row.approval_result ?? null,
    };
  }
}

export interface IncidentEvidenceManifest {
  incidentId: string;
  exportedAt: string;
  exportedBy: string;
  sha256: string;
  evidenceCount: number;
  threatCount: number;
  auditCount: number;
  executionCount: number;
  approvalCount: number;
  noteCount: number;
  incidentStatus: string;
  mergedInto: string | null;
  falsePositive: boolean;
  hashAlgorithm: 'sha256';
  hashScope: string[];
  canonicalization: string;
  evidenceCountDefinition: string;
  formatVersion: string;
}

export interface EvidenceExportResult {
  manifest: IncidentEvidenceManifest;
  incident: Record<string, unknown>;
  threats: Array<Record<string, unknown>>;
  audits: Array<Record<string, unknown>>;
  toolExecutions: Array<Record<string, unknown>>;
  /** Alias of toolExecutions kept for contract compatibility (not part of the sha256 hash scope). */
  executions: Array<Record<string, unknown>>;
  approvals: Array<Record<string, unknown>>;
}
