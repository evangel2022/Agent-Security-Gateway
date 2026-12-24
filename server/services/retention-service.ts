import type { AppConfig } from '../config';
import type { AppDatabase } from '../db/database';
import { badRequest, conflict } from '../http/errors';
import { hmacHex, randomId } from '../security/crypto';
import { canonicalJson } from '../security/validation';
import type { AuditService } from './audit-service';

/** Only these non-audit tables may ever be purged. audit_events is append-only by design. */
export const PURGEABLE_RETENTION_TABLES = ['threats', 'incidents', 'incident_notes'] as const;
export type PurgeableRetentionTable = (typeof PURGEABLE_RETENTION_TABLES)[number];

export const RETENTION_PREVIEW_TABLES = [
  'audit_events',
  'threats',
  'incidents',
  'incident_notes',
  'requests',
  'tool_executions',
  'provider_calls',
  'approvals',
] as const;
export type RetentionPreviewTable = (typeof RETENTION_PREVIEW_TABLES)[number];

export interface RetentionCounts {
  audit_events: number;
  threats: number;
  incidents: number;
  incident_notes: number;
  requests: number;
  tool_executions: number;
  provider_calls: number;
  approvals: number;
}

export interface RetentionPreview {
  policy: {
    retentionDays: number;
    cutoff: string;
    generatedAt: string;
    cutoffGranularity: 'minute';
    enabled: boolean;
    source: 'ASG_AUDIT_RETENTION_DAYS';
    automaticPurge: false;
  };
  previewToken: string;
  counts: RetentionCounts;
  purgeable: PurgeableRetentionTable[];
  protectedTables: string[];
  auditPurge: { enabled: false; reason: string; note: string };
  notes: string[];
}

export interface RetentionRun {
  id: string;
  cutoff: string;
  retentionDays: number;
  targets: PurgeableRetentionTable[];
  planned: Record<PurgeableRetentionTable, number>;
  deleted: Record<PurgeableRetentionTable, number>;
  auditEventId: string | null;
  actor: string;
  createdAt: string;
}

export interface RetentionPurgeResult {
  run: RetentionRun;
  preview: RetentionPreview;
  deleted: Record<PurgeableRetentionTable, number>;
  auditEventId: string;
}

interface RetentionRunRow {
  id: string;
  cutoff: string;
  retention_days: number;
  targets_json: string;
  preview_token: string | null;
  counts_json: string;
  deleted_json: string;
  audit_event_id: string | null;
  actor: string;
  created_at: string;
}

const MINUTE_MS = 60_000;
const DAY_MS = 86_400_000;

const AUDIT_PURGE_DISABLED = {
  enabled: false as const,
  reason: 'append-only-tamper-evident-audit-chain',
  note: 'audit_events is append-only hash-chained evidence and is never deleted by retention. It is counted for reporting only; any purge attempt targeting audit_events is rejected.',
};

function safeCount(value: number | undefined): number {
  return Number.isFinite(Number(value)) ? Number(value) : 0;
}

/**
 * Retention preview + explicitly confirmed purge for non-audit operational data.
 *
 * Design rules:
 *  - audit_events is NEVER deleted (append-only hash chain); it is counted only.
 *  - Only threats, incidents and incident_notes are purgeable.
 *  - Nothing is purged automatically; purge requires confirm:true and ops.maintenance.
 *  - The preview token binds the minute-rounded cutoff and per-table counts; when
 *    supplied, a stale/changed preview is rejected with 409 PREVIEW_TOKEN_MISMATCH.
 *  - The purge transaction records a retention_runs row and appends `retention.purged`
 *    to the audit chain (the new audit event timestamp is "now" and therefore always
 *    survives a cutoff in the past).
 */
export class RetentionService {
  constructor(
    private readonly db: AppDatabase,
    private readonly config: AppConfig,
    private readonly audit: AuditService,
  ) {}

  private retentionDays(): number {
    const raw = Number(this.config.auditRetentionDays);
    if (!Number.isFinite(raw) || raw <= 0) return 0;
    return Math.min(Math.trunc(raw), 3650);
  }

  private tableColumns(table: string): string[] {
    try {
      if (this.db.backend === 'postgres') {
        return this.db.all<{ name: string }>(
          "SELECT column_name AS name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = ?",
          table,
        ).map((row) => row.name);
      }
      return this.db.all<{ name: string }>(`PRAGMA table_info(${table})`).map((row) => row.name);
    } catch {
      return [];
    }
  }

  private providerCallsAgeColumn(): string | null {
    const columns = this.tableColumns('provider_calls');
    if (columns.length === 0) return null;
    for (const candidate of ['timestamp', 'created_at', 'started_at', 'called_at']) {
      if (columns.includes(candidate)) return candidate;
    }
    return null;
  }

  private incidentEligibilitySql(): string {
    // Timestamps are stored as ISO-8601 UTC strings, which compare chronologically in both SQLite and PostgreSQL.
    return `COALESCE(i.updated_at, i.created_at) < ? AND NOT EXISTS (SELECT 1 FROM incident_notes n WHERE n.incident_id = i.id AND n.created_at >= ?)`;
  }

  private computeCutoff(retentionDays: number): string {
    // Minute granularity keeps the preview token stable between preview and purge.
    const cutoffMs = Math.floor((Date.now() - retentionDays * DAY_MS) / MINUTE_MS) * MINUTE_MS;
    return new Date(cutoffMs).toISOString();
  }

  private countTable(table: RetentionPreviewTable, cutoff: string): number {
    switch (table) {
      case 'audit_events':
        return safeCount(this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM audit_events WHERE timestamp < ?', cutoff)?.count);
      case 'threats':
        return safeCount(this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM threats WHERE timestamp < ?', cutoff)?.count);
      case 'incidents':
        return safeCount(this.db.get<{ count: number }>(`SELECT COUNT(*) AS count FROM incidents i WHERE ${this.incidentEligibilitySql()}`, cutoff, cutoff)?.count);
      case 'incident_notes':
        return safeCount(this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM incident_notes WHERE created_at < ?', cutoff)?.count);
      case 'requests':
        return safeCount(this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM requests WHERE timestamp < ?', cutoff)?.count);
      case 'tool_executions':
        return safeCount(this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM tool_executions WHERE started_at < ?', cutoff)?.count);
      case 'provider_calls': {
        const column = this.providerCallsAgeColumn();
        if (!column) return 0;
        return safeCount(this.db.get<{ count: number }>(`SELECT COUNT(*) AS count FROM provider_calls WHERE ${column} < ?`, cutoff)?.count);
      }
      case 'approvals':
        return safeCount(this.db.get<{ count: number }>('SELECT COUNT(*) AS count FROM approvals WHERE created_at < ?', cutoff)?.count);
      default:
        return 0;
    }
  }

  private computeCounts(cutoff: string): RetentionCounts {
    const counts = {} as RetentionCounts;
    for (const table of RETENTION_PREVIEW_TABLES) counts[table] = this.countTable(table, cutoff);
    return counts;
  }

  private previewTokenFor(retentionDays: number, cutoff: string, counts: RetentionCounts): string {
    return hmacHex(
      this.config.credentialKey,
      canonicalJson({ v: 'asg-retention-preview-v1', retentionDays, cutoff, counts }),
    );
  }

  preview(): RetentionPreview {
    const retentionDays = this.retentionDays();
    const enabled = retentionDays > 0;
    const cutoff = enabled ? this.computeCutoff(retentionDays) : new Date().toISOString();
    const counts = enabled ? this.computeCounts(cutoff) : this.zeroCounts();
    const notes: string[] = [
      'audit_events is append-only and is never deleted by retention; its count is informational only.',
      'Incidents are eligible only when their last activity (updated_at/created_at) and every linked incident note are older than the cutoff.',
      'Purging incidents deletes their dependent incident notes first (foreign-key cascade); incident_notes can also be purged on its own.',
      'The preview token binds the minute-rounded cutoff and per-table counts; if a token is supplied to purge, a stale preview is rejected.',
      'No automatic purge runs. Purge requires confirm:true, an explicit target list and the ops.maintenance permission + CSRF.',
    ];
    if (this.providerCallsAgeColumn() === null) {
      notes.push('provider_calls table/age column is not present in this database; its count is reported as 0.');
    }
    return {
      policy: {
        retentionDays,
        cutoff,
        generatedAt: new Date().toISOString(),
        cutoffGranularity: 'minute',
        enabled,
        source: 'ASG_AUDIT_RETENTION_DAYS',
        automaticPurge: false,
      },
      previewToken: this.previewTokenFor(retentionDays, cutoff, counts),
      counts,
      purgeable: [...PURGEABLE_RETENTION_TABLES],
      protectedTables: ['audit_events'],
      auditPurge: AUDIT_PURGE_DISABLED,
      notes,
    };
  }

  private zeroCounts(): RetentionCounts {
    const counts = {} as RetentionCounts;
    for (const table of RETENTION_PREVIEW_TABLES) counts[table] = 0;
    return counts;
  }

  private validateTargets(raw: unknown): PurgeableRetentionTable[] {
    if (!Array.isArray(raw) || raw.length === 0) {
      throw badRequest('INVALID_RETENTION_TARGETS', `targets must be a non-empty array drawn from: ${PURGEABLE_RETENTION_TABLES.join(', ')}.`);
    }
    const requested = raw.map((item) => String(item));
    if (requested.includes('audit_events') || requested.includes('audit')) {
      throw badRequest('AUDIT_PURGE_DISABLED', 'audit_events is append-only hash-chained evidence and cannot be purged. Retention only purges threats, incidents and incident_notes.');
    }
    const unknown = requested.filter((item) => !(PURGEABLE_RETENTION_TABLES as readonly string[]).includes(item));
    if (unknown.length > 0) {
      throw badRequest('INVALID_RETENTION_TARGETS', `Unsupported retention target(s): ${unknown.join(', ')}. Allowed targets: ${PURGEABLE_RETENTION_TABLES.join(', ')}. audit_events is never purgeable.`);
    }
    // De-duplicate while preserving the canonical order.
    return PURGEABLE_RETENTION_TABLES.filter((table) => requested.includes(table));
  }

  /**
   * Execute an explicitly confirmed purge. Recomputes the preview inside the
   * transaction (synchronous, so nothing can change between count and delete).
   */
  purge(input: { confirm?: unknown; targets?: unknown; previewToken?: unknown; actor: string }): RetentionPurgeResult {
    if (input.confirm !== true) {
      throw badRequest('PURGE_CONFIRMATION_REQUIRED', 'Retention purge requires the explicit body field confirm:true.');
    }
    const targets = this.validateTargets(input.targets);
    const retentionDays = this.retentionDays();
    if (retentionDays <= 0) {
      throw conflict('RETENTION_DISABLED', 'Retention is disabled because ASG_AUDIT_RETENTION_DAYS is not a positive number; nothing was purged.');
    }
    const suppliedToken = input.previewToken;
    if (suppliedToken !== undefined && suppliedToken !== null && suppliedToken !== '') {
      if (typeof suppliedToken !== 'string') throw badRequest('INVALID_PREVIEW_TOKEN', 'previewToken must be a string returned by GET /api/retention/preview.');
    }

    let preview = this.preview();
    if (typeof suppliedToken === 'string' && suppliedToken !== '') {
      if (suppliedToken !== preview.previewToken) {
        throw conflict('PREVIEW_TOKEN_MISMATCH', 'Retention preview is stale: counts or cutoff changed since the preview. Refresh GET /api/retention/preview and confirm again.');
      }
    }
    if (!preview.policy.enabled) {
      throw conflict('RETENTION_DISABLED', 'Retention is disabled; nothing was purged.');
    }
    const planned: Record<PurgeableRetentionTable, number> = {
      threats: preview.counts.threats,
      incidents: preview.counts.incidents,
      incident_notes: preview.counts.incident_notes,
    };
    const deleted: Record<PurgeableRetentionTable, number> = { threats: 0, incidents: 0, incident_notes: 0 };
    const runId = randomId('ret');
    const createdAt = new Date().toISOString();
    // Recompute at the last possible moment so the latest preview token/cutoff is
    // what the transaction actually applies.
    preview = this.preview();
    if (typeof suppliedToken === 'string' && suppliedToken !== '' && suppliedToken !== preview.previewToken) {
      throw conflict('PREVIEW_TOKEN_MISMATCH', 'Retention preview is stale: counts or cutoff changed since the preview. Refresh and confirm again.');
    }
    const appliedCutoff = preview.policy.cutoff;

    let auditEventId = '';
    this.db.tx(() => {
      // 1) Incidents: delete eligible incidents and cascade their (all-old) notes first.
      if (targets.includes('incidents')) {
        const oldIncidents = this.db.all<{ id: string }>(
          `SELECT i.id FROM incidents i WHERE COALESCE(i.updated_at, i.created_at) < ? AND NOT EXISTS (SELECT 1 FROM incident_notes n WHERE n.incident_id = i.id AND n.created_at >= ?)`,
          appliedCutoff,
          appliedCutoff,
        );
        const ids = oldIncidents.map((row) => row.id);
        if (ids.length > 0) {
          const placeholders = ids.map(() => '?').join(',');
          deleted.incident_notes += Number(this.db.run(`DELETE FROM incident_notes WHERE incident_id IN (${placeholders})`, ...ids).changes);
          deleted.incidents += Number(this.db.run(`DELETE FROM incidents WHERE id IN (${placeholders})`, ...ids).changes);
        }
      }
      // 2) incident_notes older than the cutoff (remaining ones when incidents were also targeted).
      if (targets.includes('incident_notes')) {
        deleted.incident_notes += Number(this.db.run('DELETE FROM incident_notes WHERE created_at < ?', appliedCutoff).changes);
      }
      // 3) threats older than the cutoff.
      if (targets.includes('threats')) {
        deleted.threats = Number(this.db.run('DELETE FROM threats WHERE timestamp < ?', appliedCutoff).changes);
      }

      const auditEvent = this.audit.append({
        event_type: 'retention.purged',
        stage: 'system',
        action: 'Retention purge executed',
        summary: `Retention purge by ${input.actor}: deleted ${deleted.threats} threat(s), ${deleted.incidents} incident(s) and ${deleted.incident_notes} incident note(s) older than ${appliedCutoff} (${retentionDays}d). audit_events were retained (append-only).`,
        outcome: 'success',
        actor: input.actor,
        metadata_json: JSON.stringify({
          runId,
          cutoff: appliedCutoff,
          retentionDays,
          targets,
          planned,
          deleted,
          previewTokenUsed: typeof suppliedToken === 'string' && suppliedToken !== '',
          auditPurge: 'disabled_by_design',
          auditEventsDeleted: 0,
        }),
      });
      auditEventId = auditEvent.event_id;
      this.db.run(
        `INSERT INTO retention_runs (id, cutoff, retention_days, targets_json, preview_token, counts_json, deleted_json, audit_event_id, actor, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        runId,
        appliedCutoff,
        retentionDays,
        JSON.stringify(targets),
        typeof suppliedToken === 'string' && suppliedToken !== '' ? suppliedToken : null,
        JSON.stringify(planned),
        JSON.stringify(deleted),
        auditEventId,
        input.actor,
        createdAt,
      );
    });
    const run: RetentionRun = {
      id: runId,
      cutoff: appliedCutoff,
      retentionDays,
      targets,
      planned,
      deleted,
      auditEventId,
      actor: input.actor,
      createdAt,
    };
    return { run, preview, deleted, auditEventId };
  }

  /** Recent retention runs, newest first (read-only helper for the audit page). */
  listRuns(limit = 20): RetentionRun[] {
    const rows = this.db.all<RetentionRunRow>('SELECT * FROM retention_runs ORDER BY created_at DESC LIMIT ?', Math.min(Math.max(limit, 1), 200));
    return rows.map((row) => {
      let targets: PurgeableRetentionTable[] = [];
      let planned: Record<PurgeableRetentionTable, number> = { threats: 0, incidents: 0, incident_notes: 0 };
      let deleted: Record<PurgeableRetentionTable, number> = { threats: 0, incidents: 0, incident_notes: 0 };
      try {
        targets = JSON.parse(row.targets_json) as PurgeableRetentionTable[];
        planned = JSON.parse(row.counts_json) as Record<PurgeableRetentionTable, number>;
        deleted = JSON.parse(row.deleted_json) as Record<PurgeableRetentionTable, number>;
      } catch {
        // leave defaults on malformed historical run rows
      }
      return {
        id: row.id,
        cutoff: row.cutoff,
        retentionDays: row.retention_days,
        targets,
        planned,
        deleted,
        auditEventId: row.audit_event_id,
        actor: row.actor,
        createdAt: row.created_at,
      };
    });
  }
}
