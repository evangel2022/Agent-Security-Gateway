import path from 'node:path';
import type { Express, NextFunction, Request, Response } from 'express';
import type { AppServices } from '../app';
import { badRequest } from '../http/errors';
import type { AdminSession } from '../services/identity-service';
import { AuditArchiveService } from '../services/audit-archive-service';
import { RetentionService } from '../services/retention-service';
import {
  permissionGate,
  requirePermission,
  sessionFromRequest,
  type V11AuthDeps,
} from './v11-auth';

function wrap(handler: (req: Request, res: Response, next: NextFunction) => unknown | Promise<unknown>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function actorOf(res: Response): string {
  const session = res.locals.adminSession as AdminSession | undefined;
  return session?.admin.displayName ?? 'Unknown operator';
}

/** Allow any one of several permissions (used for retention preview: audit.retention OR ops.maintenance). */
function requireAnyPermission(deps: V11AuthDeps, permissions: string[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const current = sessionFromRequest(deps, req);
    if (!current) {
      res.status(401).json({ error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } });
      return;
    }
    const allowed = permissions.some((permission) => deps.rbac.hasPermission(current.session.admin.role, permission));
    if (!allowed) {
      res.status(403).json({
        error: {
          code: 'FORBIDDEN',
          message: `Role "${current.session.admin.role}" lacks any of the required permissions: ${permissions.join(', ')}.`,
          details: { permissions },
        },
      });
      return;
    }
    res.locals.adminSession = current.session;
    res.locals.sessionToken = current.token;
    res.locals.permissions = deps.rbac.permissionsFor(current.session.admin.role);
    next();
  };
}

function parseEventIdQuery(raw: unknown, name: string): number | undefined {
  if (raw === undefined || raw === null || raw === '') return undefined;
  if (typeof raw !== 'string') throw badRequest('INVALID_EXPORT_RANGE', `${name} must be a single integer audit event id.`);
  const text = raw.trim();
  if (!/^\d+$/.test(text)) throw badRequest('INVALID_EXPORT_RANGE', `${name} must be a non-negative integer audit event id.`);
  const value = Number(text);
  if (!Number.isSafeInteger(value)) throw badRequest('INVALID_EXPORT_RANGE', `${name} is outside the supported integer range.`);
  return value;
}

function displayArchiveRoot(root: string): string {
  const relative = path.relative(process.cwd(), root);
  return (!relative || relative.startsWith('..') ? root : relative).replace(/\\/g, '/');
}

function rejectNonObjectBody(req: Request): Record<string, unknown> {
  const body = (req.body ?? {}) as unknown;
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw badRequest('INVALID_REQUEST_BODY', 'Request body must be a JSON object.');
  }
  return body as Record<string, unknown>;
}

/**
 * V1.1 audit operations:
 *  - audit archive batches + manifest verification + optional external anchor
 *  - audit event export (JSON / JSONL)
 *  - retention preview + explicitly confirmed, guarded purge (audit never purged)
 *  - incident false-positive, merge and evidence export
 *
 * Every mutation is gated by a backend permission AND the V1.1 CSRF check.
 * Reads that need a special permission are gated by permission only (no CSRF).
 * `GET /api/audit/export` and `GET /api/incidents/:id/evidence-export` append an
 * audit event after building their snapshot (they are audited evidence access).
 */
export function registerAuditOpsRoutes(app: Express, services: AppServices): void {
  const deps: V11AuthDeps = { auth: services.auth, rbac: services.rbac, db: services.db };
  const archiveService = new AuditArchiveService(services.db, services.config, services.audit);
  const retentionService = new RetentionService(services.db, services.config, services.audit);

  /* ------------------------------ Audit archive ---------------------------- */

  app.post(
    '/api/audit/archive',
    ...permissionGate(deps, 'audit.archive'),
    wrap(async (req, res) => {
      const body = rejectNonObjectBody(req);
      let label: string | undefined;
      if (body.label !== undefined && body.label !== null) {
        if (typeof body.label !== 'string') throw badRequest('INVALID_ARCHIVE_LABEL', 'label must be a string.');
        const trimmed = body.label.trim();
        if (trimmed.length > 120) throw badRequest('INVALID_ARCHIVE_LABEL', 'label must be at most 120 characters.');
        if (trimmed.length > 0) label = trimmed;
      }
      const result = await archiveService.createArchive({ label, actor: actorOf(res) });
      res.status(201).json(result);
    }),
  );

  app.get(
    '/api/audit/archives',
    requirePermission(deps, 'audit.read'),
    wrap((_req, res) => {
      res.json({
        archives: archiveService.listArchives(),
        archiveRoot: displayArchiveRoot(archiveService.archiveRoot),
      });
    }),
  );

  app.get(
    '/api/audit/archives/:id',
    requirePermission(deps, 'audit.read'),
    wrap((req, res) => {
      const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
      if (!id) throw badRequest('INVALID_ARCHIVE_ID', 'Archive id is required.');
      res.json(archiveService.getArchive(id));
    }),
  );

  app.get(
    '/api/audit/archive-status',
    requirePermission(deps, 'audit.read'),
    wrap((_req, res) => {
      res.json(
        archiveService.archiveStatus({
          intervalSeconds: services.config.auditArchiveIntervalSeconds ?? 0,
          webhookConfigured: Boolean(services.config.auditAlertWebhookUrl),
        }),
      );
    }),
  );

  app.post(
    '/api/audit/archives/verify-continuity',
    ...permissionGate(deps, 'audit.verify'),
    wrap((req, res) => {
      const result = archiveService.verifyArchiveContinuity();
      try {
        services.audit.append({
          event_type: 'audit.archive_continuity_checked',
          stage: 'admin',
          action: 'Verify audit archive batch continuity',
          summary: `Archive continuity check by ${actorOf(res)}: ${result.checkedBatches} batch(es), ${result.failures.length} failure(s).`,
          outcome: result.ok ? 'success' : 'failed',
          actor: actorOf(res),
          route: req.path,
          metadata_json: JSON.stringify({ checkedBatches: result.checkedBatches, failures: result.failures.slice(0, 20) }),
        });
      } catch {
        // Continuity result remains valid even if the advisory audit append fails.
      }
      res.json(result);
    }),
  );

  app.post(
    '/api/audit/archives/:id/verify',
    ...permissionGate(deps, 'audit.verify'),
    wrap((req, res) => {
      const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
      if (!id) throw badRequest('INVALID_ARCHIVE_ID', 'Archive id is required.');
      res.json(archiveService.verifyArchive(id, actorOf(res)));
    }),
  );

  /* ------------------------------ Audit export ----------------------------- */

  app.get(
    '/api/audit/export',
    requirePermission(deps, 'audit.export'),
    wrap((req, res) => {
      const rawFormat = req.query.format;
      let format: 'json' | 'jsonl';
      if (rawFormat !== undefined && rawFormat !== '') {
        if (typeof rawFormat !== 'string') throw badRequest('INVALID_EXPORT_FORMAT', 'format must be "json" or "jsonl".');
        const normalized = rawFormat.trim().toLowerCase();
        if (normalized === 'json') format = 'json';
        else if (normalized === 'jsonl' || normalized === 'ndjson') format = 'jsonl';
        else throw badRequest('INVALID_EXPORT_FORMAT', 'format must be "json" or "jsonl".');
      } else {
        const accept = String(req.headers.accept ?? '').toLowerCase();
        format = accept.includes('application/x-ndjson') || accept.includes('application/jsonl') ? 'jsonl' : 'json';
      }
      const from = parseEventIdQuery(req.query.from, 'from');
      const to = parseEventIdQuery(req.query.to, 'to');
      const actor = actorOf(res);
      const result = archiveService.exportAuditEvents({ from, to, format, actor });
      for (const [header, value] of Object.entries(result.headers)) res.setHeader(header, value);
      res.setHeader('Content-Type', format === 'jsonl' ? 'application/x-ndjson; charset=utf-8' : 'application/json; charset=utf-8');
      const download = req.query.download === '1' || req.query.download === 'true';
      if (format === 'jsonl' || download) {
        res.setHeader('Content-Disposition', `attachment; filename="audit-export-${result.export.fromId}-${result.export.toId}.${format === 'jsonl' ? 'jsonl' : 'json'}"`);
      }
      res.status(200).send(result.body);
    }),
  );

  /* -------------------------------- Retention ------------------------------- */

  app.get(
    '/api/retention/preview',
    requireAnyPermission(deps, ['audit.retention', 'ops.maintenance']),
    wrap((_req, res) => {
      res.json(retentionService.preview());
    }),
  );

  app.get(
    '/api/retention/runs',
    requireAnyPermission(deps, ['audit.retention', 'ops.maintenance']),
    wrap((req, res) => {
      const rawLimit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 20;
      const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 100) : 20;
      res.json({ runs: retentionService.listRuns(limit) });
    }),
  );

  app.post(
    '/api/retention/purge',
    ...permissionGate(deps, 'ops.maintenance'),
    wrap((req, res) => {
      const body = rejectNonObjectBody(req);
      const result = retentionService.purge({
        confirm: body.confirm,
        targets: body.targets,
        previewToken: body.previewToken,
        actor: actorOf(res),
      });
      res.json(result);
    }),
  );

  /* ------------------------- Incident triage enhancements ------------------ */

  app.patch(
    '/api/incidents/:id/false-positive',
    ...permissionGate(deps, 'incidents.write'),
    wrap((req, res) => {
      const body = rejectNonObjectBody(req);
      const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
      if (!id) throw badRequest('INVALID_INCIDENT_ID', 'Incident id is required.');
      const incident = services.incidents.setFalsePositive(id, { falsePositive: body.falsePositive, reason: body.reason }, actorOf(res));
      res.json({ incident });
    }),
  );

  app.post(
    '/api/incidents/:id/merge',
    ...permissionGate(deps, 'incidents.write'),
    wrap((req, res) => {
      const body = rejectNonObjectBody(req);
      const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
      if (!id) throw badRequest('INVALID_INCIDENT_ID', 'Incident id is required.');
      const result = services.incidents.mergeIncident(id, { intoIncidentId: body.intoIncidentId }, actorOf(res));
      res.json(result);
    }),
  );

  app.get(
    '/api/incidents/:id/evidence-export',
    requirePermission(deps, 'incidents.export'),
    wrap((req, res) => {
      const id = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
      if (!id) throw badRequest('INVALID_INCIDENT_ID', 'Incident id is required.');
      const result = services.incidents.exportEvidence(id, actorOf(res));
      if (req.query.download === '1' || req.query.download === 'true') {
        const stamp = result.manifest.exportedAt.replace(/[-:.]/g, '');
        res.setHeader('Content-Disposition', `attachment; filename="incident-${id}-evidence-${stamp}.json"`);
      }
      res.json(result);
    }),
  );
}
