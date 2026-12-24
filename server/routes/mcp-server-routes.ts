import type { Express, NextFunction, Request, Response } from 'express';
import type { AdminSession } from '../services/identity-service';
import type { AppServices } from '../app';
import { permissionGate, requirePermission, sessionFromRequest } from './v11-auth';
import { McpServerRegistry, type RegistryActor } from '../services/mcp-server-registry';

function wrap(handler: (req: Request, res: Response, next: NextFunction) => unknown | Promise<unknown>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function param(req: Request, key: string): string {
  const value = (req.params as Record<string, string | string[]>)[key];
  return Array.isArray(value) ? value[0] ?? '' : value ?? '';
}

/**
 * V1.1 MCP registry / discovery admin API.
 *
 * Permissions: GET → mcp.read; POST/PATCH → mcp.write + CSRF; discover/test →
 * mcp.test + CSRF. There is intentionally NO endpoint that executes a remote
 * MCP tool directly: remote execution is only available through the agent
 * gateway `/mcp` endpoint (API key + allowlist + policy + approval + audit).
 */
export function registerMcpServerRoutes(app: Express, services: AppServices): void {
  const authDeps = { auth: services.auth, rbac: services.rbac, db: services.db };
  const registry = new McpServerRegistry({ db: services.db, config: services.config, audit: services.audit });
  const read = requirePermission(authDeps, 'mcp.read');
  const write = permissionGate(authDeps, 'mcp.write');
  const test = permissionGate(authDeps, 'mcp.test');

  function actorFor(req: Request): RegistryActor {
    const current = sessionFromRequest(authDeps, req);
    const session = (current?.session ?? (resLocals(req) as AdminSession | undefined)) ?? null;
    return { name: session?.admin.displayName ?? 'Administrator', identityId: session?.admin.identityId ?? null };
  }

  function resLocals(req: Request): unknown {
    return (req as unknown as { res?: { locals?: { adminSession?: AdminSession } } }).res?.locals?.adminSession;
  }

  app.get(
    '/api/mcp-servers',
    read,
    wrap((_req, res) => {
      const { items, servers } = registry.listServers();
      res.json({ items, servers, source: 'mcp-registry', registry: 'live-gateway-sqlite' });
    }),
  );

  app.post(
    '/api/mcp-servers',
    ...write,
    wrap((req, res) => {
      const server = registry.createServer(req.body ?? {}, actorFor(req));
      res.status(201).json({ server });
    }),
  );

  // Explicit refusal for direct remote execution attempts. Remote tools may only be called
  // through POST /mcp with an agent API key and the full policy/approval/audit path.
  for (const path of ['/api/mcp-servers/:id/call', '/api/mcp-servers/:id/tools/call', '/api/mcp-servers/:id/execute']) {
    app.post(
      path,
      read,
      wrap((_req, res) => {
        res.status(403).json({
          error: {
            code: 'DIRECT_REMOTE_EXECUTION_FORBIDDEN',
            message: 'Remote MCP tools cannot be executed through the admin API. Use the agent gateway POST /mcp endpoint with an agent API key; policy, approval and audit enforcement apply there.',
          },
        });
      }),
    );
  }

  app.get(
    '/api/mcp-servers/:id/tools',
    read,
    wrap((req, res) => {
      res.json(registry.listServerTools(param(req, 'id')));
    }),
  );

  app.get(
    '/api/mcp-servers/:id',
    read,
    wrap((req, res) => {
      res.json({ server: registry.getServer(param(req, 'id')) });
    }),
  );

  app.patch(
    '/api/mcp-servers/:id',
    ...write,
    wrap((req, res) => {
      const server = registry.updateServer(param(req, 'id'), req.body ?? {}, actorFor(req));
      res.json({ server });
    }),
  );

  app.post(
    '/api/mcp-servers/:id/discover',
    ...test,
    wrap(async (req, res) => {
      const controller = new AbortController();
      res.on('close', () => {
        if (!res.writableEnded) controller.abort();
      });
      const result = await registry.discoverServer(param(req, 'id'), actorFor(req), { signal: controller.signal });
      res.json(result);
    }),
  );

  app.post(
    '/api/mcp-servers/:id/test',
    ...test,
    wrap(async (req, res) => {
      const controller = new AbortController();
      res.on('close', () => {
        if (!res.writableEnded) controller.abort();
      });
      const result = await registry.testServer(param(req, 'id'), actorFor(req), { signal: controller.signal });
      res.json(result);
    }),
  );
}
