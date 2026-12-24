/**
 * V1.1 provider administration API (provider-v11, contract section 2).
 *
 *   GET    /api/providers                              providers.read
 *   PUT    /api/providers/:providerId/connection       providers.write
 *   DELETE /api/providers/:providerId/connection       providers.write
 *   POST   /api/providers/:providerId/test             providers.test
 *   GET    /api/provider-calls?limit=&providerId=&status=  providers.read
 *
 * Mutations require an authenticated admin session + CSRF token; permissions
 * are enforced server-side by server/routes/v11-auth.ts. Response payloads
 * never contain provider API keys or ciphertext (see ProviderService).
 */
import type { Express, NextFunction, Request, Response } from 'express';
import type { AppServices } from '../app';
import type { AdminSession } from '../services/identity-service';
import { ProviderService, type ProviderActor } from '../services/provider-service';
import { permissionGate, requirePermission } from './v11-auth';

function wrap(handler: (req: Request, res: Response, next: NextFunction) => unknown | Promise<unknown>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function param(req: Request, key: string): string {
  const value = (req.params as Record<string, string | string[]>)[key];
  return Array.isArray(value) ? value[0] ?? '' : value ?? '';
}

function clientIp(req: Request): string {
  const raw = req.socket.remoteAddress ?? 'unknown';
  return raw.replace(/^::ffff:/, '');
}

function actorOf(req: Request, res: Response): ProviderActor {
  const session = res.locals.adminSession as AdminSession | undefined;
  return { displayName: session?.admin.displayName ?? 'Administrator', sourceIp: clientIp(req) };
}

export function registerProviderRoutes(app: Express, services: AppServices): void {
  const providers = new ProviderService(services.db, services.config, services.audit);
  const deps = { auth: services.auth, rbac: services.rbac, db: services.db };

  app.get(
    '/api/providers',
    requirePermission(deps, 'providers.read'),
    wrap((_req, res) => {
      res.json(providers.listProviders());
    }),
  );

  app.put(
    '/api/providers/:providerId/connection',
    ...permissionGate(deps, 'providers.write'),
    wrap((req, res) => {
      const result = providers.upsertConnection(param(req, 'providerId'), req.body, actorOf(req, res));
      res.json(result);
    }),
  );

  app.delete(
    '/api/providers/:providerId/connection',
    ...permissionGate(deps, 'providers.write'),
    wrap((req, res) => {
      const purge = req.query.purge === 'true' || req.query.purge === '1';
      const result = providers.disconnectConnection(param(req, 'providerId'), { purge }, actorOf(req, res));
      res.json(result);
    }),
  );

  app.post(
    '/api/providers/:providerId/test',
    ...permissionGate(deps, 'providers.test'),
    wrap(async (req, res) => {
      const result = await providers.testConnection(param(req, 'providerId'), actorOf(req, res));
      res.json(result);
    }),
  );

  app.get(
    '/api/provider-calls',
    requirePermission(deps, 'providers.read'),
    wrap((req, res) => {
      res.json(
        providers.listProviderCalls({
          limit: req.query.limit,
          providerId: req.query.providerId,
          status: req.query.status,
        }),
      );
    }),
  );
}
