import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import { randomId } from '../security/crypto';
import { canonicalJson, sha256Hex } from '../security/validation';

export const GENESIS_HASH = '0'.repeat(64);
export const GATEWAY_STAGES = ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'] as const;

export interface AuditEventRow {
  id: number;
  event_id: string;
  timestamp: string;
  request_timestamp: string | null;
  event_type: string;
  stage: string;
  action: string;
  summary: string;
  outcome: string;
  actor: string;
  agent_id: string | null;
  identity_id: string | null;
  request_id: string | null;
  trace_id: string | null;
  decision_id: string | null;
  policy_id: string | null;
  threat_id: string | null;
  incident_id: string | null;
  tool_id: string | null;
  approval_id: string | null;
  detection_result: string | null;
  enforcement_result: string | null;
  execution_result: string | null;
  error_code: string | null;
  latency_ms: number | null;
  route: string | null;
  source_ip: string | null;
  redaction: string;
  prev_hash: string;
  event_hash: string;
  metadata_json: string | null;
}

export type AuditInput = Partial<Omit<AuditEventRow, 'id' | 'event_id' | 'prev_hash' | 'event_hash'>> & {
  event_type: string;
  stage: string;
  action: string;
  summary: string;
  outcome: string;
  actor: string;
};

export interface ChainVerification {
  verified: boolean;
  checkedEvents: number;
  headHash: string;
  checkedAt: string;
  brokenAtEventId?: string;
  brokenAtIndex?: number;
  firstBrokenReason?: string;
  /** V1.1: additive chain diagnostics. Existing fields/semantics are unchanged. */
  sourceCounts: ChainSourceCounts;
  subjects: ChainSubjectCounts;
  distinctSubjects: ChainDistinctSubjectCounts;
  anomalies: ChainAnomalies;
}

export type ChainBreakReason =
  | 'sequence_gap'
  | 'duplicate_event_id'
  | 'duplicate_event_hash'
  | 'broken_prev_hash_link'
  | 'event_hash_mismatch';

export interface ChainSourceCounts {
  gateway: number;
  admin: number;
  system: number;
}

/** Per-link event counts: how many audit events reference each subject type. */
export interface ChainSubjectCounts {
  agents: number;
  identities: number;
  requests: number;
  traces: number;
  decisions: number;
  policies: number;
  threats: number;
  incidents: number;
  tools: number;
  approvals: number;
  eventsWithLinks: number;
  eventsWithoutLinks: number;
}

/** Distinct linked subject IDs across the checked chain. */
export interface ChainDistinctSubjectCounts {
  agents: number;
  identities: number;
  requests: number;
  traces: number;
  decisions: number;
  policies: number;
  threats: number;
  incidents: number;
  tools: number;
  approvals: number;
}

export interface ChainAnomalies {
  duplicateEventIds: string[];
  duplicateEventHashes: string[];
  sequenceGaps: Array<{ index: number; expectedId: number; actualId: number; eventId: string }>;
}

export interface ChainFirstBroken {
  index: number;
  eventId: string;
  eventDbId: number;
  reason: ChainBreakReason;
  expected?: number | string;
  actual?: number | string;
}

export interface AuditChainAnalysis {
  verified: boolean;
  checkedEvents: number;
  headHash: string;
  firstBroken?: ChainFirstBroken;
  sourceCounts: ChainSourceCounts;
  subjects: ChainSubjectCounts;
  distinctSubjects: ChainDistinctSubjectCounts;
  anomalies: ChainAnomalies;
}

/**
 * Exact V1.0 event-hash payload: sha256(`${prev_hash}|${canonicalJson(row without id/event_hash)}`).
 * Never include non-hashed columns here — the V1.0 chain must keep verifying byte-for-byte.
 */
export function computeAuditEventHash(row: Omit<AuditEventRow, 'id' | 'event_hash'> & { id?: number; event_hash?: string }): string {
  const { prev_hash, id: _id, event_hash: _eventHash, ...rest } = row;
  return sha256Hex(`${prev_hash}|${canonicalJson(rest)}`);
}

const GATEWAY_AUDIT_STAGES = new Set<string>(GATEWAY_STAGES);
const GATEWAY_EVENT_PREFIXES = ['gateway.', 'agent.'];
/**
 * Events that originate on the agent request path but are persisted with stage
 * `system` (auto-opened incidents, approval lifecycle and MCP tool listing).
 */
const GATEWAY_ORIGIN_EVENT_TYPES = new Set<string>([
  'incident.opened',
  'approval.requested',
  'approval.expired',
  'approval.revalidation_failed',
  'mcp.tools_listed',
  'mcp.tool_called',
]);
const ADMIN_EVENT_PREFIXES = [
  'admin.',
  'api_key.',
  'keys.',
  'policy.',
  'policies.',
  'policy_change.',
  'settings.',
  'incident.',
  'incidents.',
  'audit.',
  'retention.',
  'export.',
  'rbac.',
  'roles.',
  'users.',
  'user.',
  'sso.',
  'mfa.',
  'provider.',
  'providers.',
  'mcp.',
  'detection.',
  'ops.',
] as const;

/**
 * Source attribution for audit events (gateway / admin / system):
 *  - gateway: agent request path — gateway.* events, agent auth, gateway-origin MCP
 *    tool listing / approval lifecycle / auto-opened incident events, and any event
 *    recorded at one of the eight gateway stages;
 *  - admin: authenticated console/admin operations (admin., api_key., policy.,
 *    settings., incident., audit., retention., rbac., users., sso., mfa., provider.,
 *    mcp. management, detection., ops.);
 *  - system: everything else (startup/background/runtime).
 * The rule is derived from event_type + stage and is deterministic for every row.
 */
export function auditEventSource(event: Pick<AuditEventRow, 'event_type' | 'stage'>): keyof ChainSourceCounts {
  const type = event.event_type ?? '';
  if (GATEWAY_EVENT_PREFIXES.some((prefix) => type.startsWith(prefix))) return 'gateway';
  if (GATEWAY_ORIGIN_EVENT_TYPES.has(type)) return 'gateway';
  if (GATEWAY_AUDIT_STAGES.has(event.stage)) return 'gateway';
  if (ADMIN_EVENT_PREFIXES.some((prefix) => type.startsWith(prefix))) return 'admin';
  return 'system';
}

const SUBJECT_LINKS = [
  ['agents', 'agent_id'],
  ['identities', 'identity_id'],
  ['requests', 'request_id'],
  ['traces', 'trace_id'],
  ['decisions', 'decision_id'],
  ['policies', 'policy_id'],
  ['threats', 'threat_id'],
  ['incidents', 'incident_id'],
  ['tools', 'tool_id'],
  ['approvals', 'approval_id'],
] as const;

/**
 * Walk an ordered audit range and report:
 *  - duplicate event_id / duplicate event_hash,
 *  - sequence gaps (ids must increase by exactly 1),
 *  - broken prev_hash links and event_hash mismatches,
 *  - source attribution and subject-linkage counts.
 *
 * Precedence of `firstBroken` within a row is: sequence_gap → duplicate_event_id →
 * duplicate_event_hash → broken_prev_hash_link → event_hash_mismatch. This keeps
 * V1.0 tamper reporting intact (an out-of-band summary rewrite still reports
 * `event_hash_mismatch` at the rewritten row).
 */
export function analyzeAuditChain(
  events: AuditEventRow[],
  options: { expectedFirstPrevHash?: string; requireStartAtOne?: boolean; expectedFirstId?: number } = {},
): AuditChainAnalysis {
  const sourceCounts: ChainSourceCounts = { gateway: 0, admin: 0, system: 0 };
  const subjects: ChainSubjectCounts = {
    agents: 0,
    identities: 0,
    requests: 0,
    traces: 0,
    decisions: 0,
    policies: 0,
    threats: 0,
    incidents: 0,
    tools: 0,
    approvals: 0,
    eventsWithLinks: 0,
    eventsWithoutLinks: 0,
  };
  const distinct: Record<string, Set<string>> = {};
  for (const [key] of SUBJECT_LINKS) distinct[key] = new Set<string>();

  const seenIds = new Set<string>();
  const seenHashes = new Set<string>();
  const duplicateEventIds: string[] = [];
  const duplicateEventHashes: string[] = [];
  const sequenceGaps: ChainAnomalies['sequenceGaps'] = [];
  let firstBroken: ChainFirstBroken | undefined;

  let prevHash = options.expectedFirstPrevHash ?? GENESIS_HASH;
  let headHash = GENESIS_HASH;
  let prevId: number | null = null;

  for (let index = 0; index < events.length; index += 1) {
    const event = events[index];
    const expectedPrev = prevHash;
    const recomputed = computeAuditEventHash({ ...event, prev_hash: expectedPrev });

    sourceCounts[auditEventSource(event)] += 1;

    let hasLink = false;
    for (const [key, column] of SUBJECT_LINKS) {
      const raw = event[column];
      const value = raw === null || raw === undefined ? '' : String(raw);
      if (value) {
        subjects[key] += 1;
        distinct[key].add(value);
        hasLink = true;
      }
    }
    if (hasLink) subjects.eventsWithLinks += 1;
    else subjects.eventsWithoutLinks += 1;

    let duplicateId = false;
    if (seenIds.has(event.event_id)) {
      duplicateId = true;
      if (!duplicateEventIds.includes(event.event_id)) duplicateEventIds.push(event.event_id);
    } else {
      seenIds.add(event.event_id);
    }

    let duplicateHash = false;
    if (event.event_hash) {
      if (seenHashes.has(event.event_hash)) {
        duplicateHash = true;
        if (!duplicateEventHashes.includes(event.event_hash)) duplicateEventHashes.push(event.event_hash);
      } else {
        seenHashes.add(event.event_hash);
      }
    }

    const expectedFirstId = options.expectedFirstId ?? (options.requireStartAtOne ? 1 : null);
    let gapExpected: number | null = null;
    if (prevId !== null) {
      if (event.id !== prevId + 1) gapExpected = prevId + 1;
    } else if (expectedFirstId !== null && event.id !== expectedFirstId) {
      gapExpected = expectedFirstId;
    }
    if (gapExpected !== null) {
      sequenceGaps.push({ index, expectedId: gapExpected, actualId: event.id, eventId: event.event_id });
    }

    if (!firstBroken) {
      if (gapExpected !== null) {
        firstBroken = { index, eventId: event.event_id, eventDbId: event.id, reason: 'sequence_gap', expected: gapExpected, actual: event.id };
      } else if (duplicateId) {
        firstBroken = { index, eventId: event.event_id, eventDbId: event.id, reason: 'duplicate_event_id' };
      } else if (duplicateHash) {
        firstBroken = { index, eventId: event.event_id, eventDbId: event.id, reason: 'duplicate_event_hash', expected: event.event_hash, actual: event.event_hash };
      } else if (event.prev_hash !== expectedPrev) {
        firstBroken = { index, eventId: event.event_id, eventDbId: event.id, reason: 'broken_prev_hash_link', expected: expectedPrev, actual: event.prev_hash };
      } else if (event.event_hash !== recomputed) {
        firstBroken = { index, eventId: event.event_id, eventDbId: event.id, reason: 'event_hash_mismatch', expected: recomputed, actual: event.event_hash };
      }
    }

    prevHash = event.event_hash;
    headHash = event.event_hash;
    prevId = event.id;
  }

  const distinctSubjects: ChainDistinctSubjectCounts = {
    agents: distinct.agents.size,
    identities: distinct.identities.size,
    requests: distinct.requests.size,
    traces: distinct.traces.size,
    decisions: distinct.decisions.size,
    policies: distinct.policies.size,
    threats: distinct.threats.size,
    incidents: distinct.incidents.size,
    tools: distinct.tools.size,
    approvals: distinct.approvals.size,
  };

  return {
    verified: firstBroken === undefined,
    checkedEvents: events.length,
    headHash,
    ...(firstBroken ? { firstBroken } : {}),
    sourceCounts,
    subjects,
    distinctSubjects,
    anomalies: { duplicateEventIds, duplicateEventHashes, sequenceGaps },
  };
}

/**
 * Append-only, hash-chained audit evidence. Audit payloads are metadata-only:
 * prompts, responses, credentials and raw parameters must never be passed into
 * summary/metadata by callers (the gateway only supplies redacted summaries).
 */
export class AuditService {
  constructor(
    private readonly db: AppDatabase,
    private readonly config: AppConfig,
  ) {}

  private hashPayload(row: Omit<AuditEventRow, 'id' | 'event_hash'> & { id?: number; event_hash?: string }): string {
    return computeAuditEventHash(row);
  }

  append(input: AuditInput): AuditEventRow {
    const eventId = randomId('log');
    const now = new Date().toISOString();
    return this.db.tx(() => {
      const previous = this.db.get<{ event_hash: string }>('SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1');
      const prevHash = previous?.event_hash ?? GENESIS_HASH;
      const row: Omit<AuditEventRow, 'id' | 'event_hash'> = {
        event_id: eventId,
        timestamp: input.timestamp ?? now,
        request_timestamp: input.request_timestamp ?? null,
        event_type: input.event_type,
        stage: input.stage,
        action: input.action,
        summary: input.summary,
        outcome: input.outcome,
        actor: input.actor,
        agent_id: input.agent_id ?? null,
        identity_id: input.identity_id ?? null,
        request_id: input.request_id ?? null,
        trace_id: input.trace_id ?? null,
        decision_id: input.decision_id ?? null,
        policy_id: input.policy_id ?? null,
        threat_id: input.threat_id ?? null,
        incident_id: input.incident_id ?? null,
        tool_id: input.tool_id ?? null,
        approval_id: input.approval_id ?? null,
        detection_result: input.detection_result ?? null,
        enforcement_result: input.enforcement_result ?? null,
        execution_result: input.execution_result ?? null,
        error_code: input.error_code ?? null,
        latency_ms: input.latency_ms ?? null,
        route: input.route ?? null,
        source_ip: input.source_ip ?? null,
        redaction: input.redaction ?? 'metadata_only',
        metadata_json: input.metadata_json ?? null,
        prev_hash: prevHash,
      };
      const eventHash = this.hashPayload(row);
      const result = this.db.run(
        `INSERT INTO audit_events (event_id, timestamp, request_timestamp, event_type, stage, action, summary, outcome, actor, agent_id, identity_id, request_id, trace_id, decision_id, policy_id, threat_id, incident_id, tool_id, approval_id, detection_result, enforcement_result, execution_result, error_code, latency_ms, route, source_ip, redaction, prev_hash, event_hash, metadata_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        row.event_id,
        row.timestamp,
        row.request_timestamp,
        row.event_type,
        row.stage,
        row.action,
        row.summary,
        row.outcome,
        row.actor,
        row.agent_id,
        row.identity_id,
        row.request_id,
        row.trace_id,
        row.decision_id,
        row.policy_id,
        row.threat_id,
        row.incident_id,
        row.tool_id,
        row.approval_id,
        row.detection_result,
        row.enforcement_result,
        row.execution_result,
        row.error_code,
        row.latency_ms,
        row.route,
        row.source_ip,
        row.redaction,
        row.prev_hash,
        eventHash,
        row.metadata_json,
      );
      const count = this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM audit_events')?.count ?? 0;
      this.syncChainSettings(eventHash, count, now);
      // Portable identity lookup (lastInsertRowid semantics differ on PostgreSQL).
      const inserted = this.db.get<{ id: number | bigint }>('SELECT id FROM audit_events WHERE event_id = ?', eventId);
      return {
        id: Number(inserted?.id ?? result.lastInsertRowid ?? 0),
        ...row,
        event_hash: eventHash,
      };
    });
  }

  private syncChainSettings(headHash: string, count: number, now: string): void {
    this.db.run(
      `INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES ('auditChainHash', ?, ?, 'audit-service')
       ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
      JSON.stringify(headHash),
      now,
    );
    this.db.run(
      `INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES ('auditSealedEvents', ?, ?, 'audit-service')
       ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
      JSON.stringify(count),
      now,
    );
  }

  verifyChain(): ChainVerification {
    const events = this.db.all<AuditEventRow>('SELECT * FROM audit_events ORDER BY id ASC');
    const analysis = analyzeAuditChain(events, { requireStartAtOne: true });
    const broken = analysis.firstBroken;
    const checkedAt = new Date().toISOString();
    const verified = analysis.verified;
    this.db.tx(() => {
      this.db.run(
        `INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES ('auditIntegrityStatus', ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
        JSON.stringify(verified ? 'verified' : 'pending_review'),
        checkedAt,
        'audit-service',
      );
      this.db.run(
        `INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES ('auditLastVerifiedAt', ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
        JSON.stringify(checkedAt),
        checkedAt,
        'audit-service',
      );
    });
    return {
      verified,
      checkedEvents: analysis.checkedEvents,
      headHash: analysis.headHash === GENESIS_HASH ? 'GENESIS' : analysis.headHash,
      checkedAt,
      ...(broken ? { brokenAtEventId: broken.eventId, brokenAtIndex: broken.index, firstBrokenReason: broken.reason } : {}),
      sourceCounts: analysis.sourceCounts,
      subjects: analysis.subjects,
      distinctSubjects: analysis.distinctSubjects,
      anomalies: analysis.anomalies,
    };
  }

  list(limit = 2000): AuditEventRow[] {
    return this.db.all<AuditEventRow>('SELECT * FROM audit_events ORDER BY id DESC LIMIT ?', limit);
  }

  byTrace(traceId: string): AuditEventRow[] {
    return this.db.all<AuditEventRow>('SELECT * FROM audit_events WHERE trace_id = ? ORDER BY id ASC', traceId);
  }

  byRequest(requestId: string): AuditEventRow[] {
    return this.db.all<AuditEventRow>('SELECT * FROM audit_events WHERE request_id = ? ORDER BY id ASC', requestId);
  }

  byIncident(incidentId: string): AuditEventRow[] {
    return this.db.all<AuditEventRow>('SELECT * FROM audit_events WHERE incident_id = ? ORDER BY id ASC', incidentId);
  }
}

export interface TraceTimelineStep {
  step: number;
  key: string;
  label: string;
  timestamp: string;
  status: 'completed' | 'flagged' | 'blocked' | 'redacted' | 'pending' | 'failed';
  actor: string;
  detail: string;
  refLabel: string;
  refId: string;
}

const STAGE_ORDER = ['request', 'gateway', 'identity', 'policy', 'detection', 'enforcement', 'audit', 'incident'] as const;
const STAGE_LABELS: Record<(typeof STAGE_ORDER)[number], string> = {
  request: 'Agent request initiated',
  gateway: 'Gateway received request',
  identity: 'Identity verified',
  policy: 'Policy evaluated',
  detection: 'Threat detection',
  enforcement: 'Enforcement action',
  audit: 'Audit event sealed',
  incident: 'Incident linked',
};
const STAGE_REF_LABELS: Record<(typeof STAGE_ORDER)[number], string> = {
  request: 'Request ID',
  gateway: 'Trace ID',
  identity: 'Identity ID',
  policy: 'Policy ID',
  detection: 'Threat ID',
  enforcement: 'Decision ID',
  audit: 'Evidence Ref',
  incident: 'Incident ID',
};

function timelineStatus(stage: string, outcome: string): TraceTimelineStep['status'] {
  if (outcome === 'blocked') return 'blocked';
  if (outcome === 'redacted') return 'redacted';
  if (outcome === 'pending') return 'pending';
  if (outcome === 'flagged') return 'flagged';
  if (outcome === 'failed') return 'failed';
  return 'completed';
}

/**
 * Convert the real gateway audit events for a trace into the 8-stage timeline
 * consumed by the investigation UI. Works for blocked, approval-pending,
 * upstream-failed, clean and incident-linked requests.
 */
export function buildTraceTimeline(events: AuditEventRow[]): TraceTimelineStep[] {
  const gatewayEvents = events.filter((event) => (STAGE_ORDER as readonly string[]).includes(event.stage));
  const byStage = new Map<string, AuditEventRow>();
  for (const event of gatewayEvents) {
    if (!byStage.has(event.stage)) byStage.set(event.stage, event);
  }
  return STAGE_ORDER.map((stage, index) => {
    const event = byStage.get(stage);
    const label =
      stage === 'identity' && event?.outcome === 'failed'
        ? 'Identity verification failed'
        : stage === 'detection' && event?.action === 'No threat detected'
          ? 'No threat detected'
          : stage === 'incident' && (!event || event.action === 'No incident required' || event.action === 'Incident association')
            ? 'Incident association'
            : STAGE_LABELS[stage];
    const refId =
      stage === 'request'
        ? event?.request_id ?? '—'
        : stage === 'gateway'
          ? event?.trace_id ?? '—'
          : stage === 'identity'
            ? event?.identity_id ?? '—'
            : stage === 'policy'
              ? event?.policy_id ?? '—'
              : stage === 'detection'
                ? event?.threat_id ?? '—'
                : stage === 'enforcement'
                  ? event?.decision_id ?? '—'
                  : stage === 'audit'
                    ? event?.metadata_json
                      ? (() => {
                          try {
                            return String((JSON.parse(event.metadata_json) as { evidenceRef?: string }).evidenceRef ?? event.event_id);
                          } catch {
                            return event.event_id;
                          }
                        })()
                      : event?.event_id ?? '—'
                    : event?.incident_id ?? '—';
    return {
      step: index + 1,
      key: stage,
      label,
      timestamp: event?.timestamp ?? new Date().toISOString(),
      status: event ? timelineStatus(stage, event.outcome) : 'pending',
      actor: event?.actor ?? (stage === 'request' ? 'Agent' : 'Gateway Runtime'),
      detail: event?.summary ?? 'Stage not recorded for this request.',
      refLabel: STAGE_REF_LABELS[stage],
      refId,
    };
  });
}
