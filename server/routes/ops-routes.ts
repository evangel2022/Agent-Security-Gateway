/**
 * V1.1 Reliability / ops routes.
 *
 * Mounted by `server/routes/v11.ts` via `registerV11Routes`. Permission matrix:
 *   GET  /api/ops/status             ops.read
 *   GET  /api/ops/config-check       ops.read
 *   GET  /api/ops/backups            ops.read
 *   GET  /api/ops/metrics            ops.read            (Prometheus text)
 *   POST /api/ops/backups            ops.backup   + CSRF
 *   POST /api/ops/backups/verify     ops.read     + CSRF
 *   POST /api/ops/maintenance        ops.maintenance + CSRF
 *
 * Restore is deliberately NOT exposed over HTTP; use scripts/restore-db.mjs
 * with `--confirm` while the gateway is stopped.
 */
import type { Express, NextFunction, Request, Response } from 'express';
import type { AppServices } from '../app';
import { OpsService } from '../services/ops-service';
import { badRequest } from '../http/errors';
import { permissionGate, requirePermission, type V11AuthDeps } from './v11-auth';

function wrap(handler: (req: Request, res: Response, next: NextFunction) => unknown | Promise<unknown>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function adminActor(res: Response): string {
  const session = res.locals.adminSession as { admin?: { displayName?: string } } | undefined;
  return session?.admin?.displayName ?? 'Admin';
}

export function registerOpsRoutes(app: Express, services: AppServices): void {
  // AppServices structurally satisfies V11AuthDeps ({auth, rbac, db}).
  const authDeps: V11AuthDeps = services;
  const ops = new OpsService({
    db: services.db,
    config: services.config,
    audit: services.audit,
    backupDir: services.config.backupDir,
    concurrency: () => ({ max: services.limiter.max, inFlight: services.limiter.inFlight }),
  });

  const read = requirePermission(authDeps, 'ops.read');

  /* --------------------------------- Reads -------------------------------- */
  app.get(
    '/api/ops/status',
    read,
    wrap((_req, res) => {
      res.json(ops.status());
    }),
  );

  app.get(
    '/api/ops/config-check',
    read,
    wrap((_req, res) => {
      res.json(ops.configCheck());
    }),
  );

  app.get(
    '/api/ops/backups',
    read,
    wrap((_req, res) => {
      res.json(ops.listBackups());
    }),
  );

  app.get(
    '/api/ops/metrics',
    read,
    wrap((_req, res) => {
      res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
      res.status(200).send(ops.metrics());
    }),
  );

  /* -------------------------------- Backups ------------------------------- */
  app.post(
    '/api/ops/backups',
    ...permissionGate(authDeps, 'ops.backup'),
    wrap((_req, res) => {
      const result = ops.createBackup(adminActor(res));
      res.status(201).json(result);
    }),
  );

  app.post(
    '/api/ops/backups/verify',
    ...permissionGate(authDeps, 'ops.read'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (body.sha256 !== undefined && (typeof body.sha256 !== 'string' || !/^[a-fA-F0-9]{64}$/.test(body.sha256))) {
        throw badRequest('INVALID_SHA256', 'sha256 must be a 64-character hex digest when supplied.');
      }
      const expectedSha256 = typeof body.sha256 === 'string' ? body.sha256.toLowerCase() : undefined;
      res.json(ops.verifyBackup(body.file, { actor: adminActor(res), ...(expectedSha256 ? { expectedSha256 } : {}) }));
    }),
  );

  /* ------------------------------ Maintenance ----------------------------- */
  app.post(
    '/api/ops/maintenance',
    ...permissionGate(authDeps, 'ops.maintenance'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const action = body.action === undefined ? undefined : body.action;
      res.json(ops.runMaintenance(action, adminActor(res)));
    }),
  );
}
