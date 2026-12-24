import type { NextFunction, Request, Response } from 'express';
import type { AdminSession, AuthService } from '../services/identity-service';
import type { RbacService } from '../services/rbac-service';
import type { AppDatabase } from '../db/database';

export interface V11AuthDeps {
  auth: AuthService;
  rbac: RbacService;
  db: AppDatabase;
}

export function parseSessionCookie(req: Request): string | undefined {
  const header = req.headers.cookie;
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    if (part.slice(0, index).trim() !== 'asg_session') continue;
    try {
      return decodeURIComponent(part.slice(index + 1).trim());
    } catch {
      return part.slice(index + 1).trim();
    }
  }
  return undefined;
}

export function sessionFromRequest(deps: V11AuthDeps, req: Request): { session: AdminSession; token: string } | null {
  const token = parseSessionCookie(req);
  const session = deps.auth.getSession(token);
  if (!session || !token) return null;
  return { session, token };
}

/** V1.1 backend permission gate: authenticates the admin session and enforces a real permission. */
export function requirePermission(deps: V11AuthDeps, permission: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const current = sessionFromRequest(deps, req);
    if (!current) {
      res.status(401).json({ error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } });
      return;
    }
    if (!deps.rbac.hasPermission(current.session.admin.role, permission)) {
      res.status(403).json({ error: { code: 'FORBIDDEN', message: `Role "${current.session.admin.role}" lacks permission "${permission}".`, details: { permission } } });
      return;
    }
    res.locals.adminSession = current.session;
    res.locals.sessionToken = current.token;
    res.locals.permissions = deps.rbac.permissionsFor(current.session.admin.role);
    next();
  };
}

/** Authenticate the admin session only; no additional permission is required (self-service account routes). */
export function requireAuthenticated(deps: V11AuthDeps) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const current = sessionFromRequest(deps, req);
    if (!current) {
      res.status(401).json({ error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } });
      return;
    }
    res.locals.adminSession = current.session;
    res.locals.sessionToken = current.token;
    res.locals.permissions = deps.rbac.permissionsFor(current.session.admin.role);
    next();
  };
}

/** Authenticate when the caller needs any one of several permissions (e.g. users.read OR settings.read). */
export function requireAnyPermission(deps: V11AuthDeps, permissions: string[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const current = sessionFromRequest(deps, req);
    if (!current) {
      res.status(401).json({ error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } });
      return;
    }
    if (!permissions.some((permission) => deps.rbac.hasPermission(current.session.admin.role, permission))) {
      res.status(403).json({ error: { code: 'FORBIDDEN', message: `Role "${current.session.admin.role}" lacks the required permission (${permissions.join(' or ')}).`, details: { permissions } } });
      return;
    }
    res.locals.adminSession = current.session;
    res.locals.sessionToken = current.token;
    res.locals.permissions = deps.rbac.permissionsFor(current.session.admin.role);
    next();
  };
}

/** CSRF gate for V1.1 admin mutations (must run after a permission/session middleware). */
export function requireV11Csrf(deps: V11AuthDeps) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const session = res.locals.adminSession as AdminSession | undefined;
    if (!session) {
      res.status(401).json({ error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } });
      return;
    }
    const csrf = Array.isArray(req.headers['x-asg-csrf']) ? req.headers['x-asg-csrf'][0] : req.headers['x-asg-csrf'];
    const origin = Array.isArray(req.headers.origin) ? req.headers.origin[0] : req.headers.origin;
    try {
      deps.auth.requireAdminCsrf(session, csrf, origin);
      next();
    } catch (error) {
      next(error);
    }
  };
}

/** Convenience for V1.1 route modules: authenticate + enforce permission. */
export function permissionGate(deps: V11AuthDeps, permission: string) {
  return [requirePermission(deps, permission), requireV11Csrf(deps)];
}
