import type { Express, NextFunction, Request, Response } from 'express';
import type { AppServices } from '../app';
import type { AdminActorContext, AdminSession, CreateAdminUserInput, UpdateAdminUserInput } from '../services/identity-service';
import { MfaService } from '../services/mfa-service';
import { PolicyChangeService } from '../services/policy-change-service';
import { OidcService } from '../services/oidc-service';
import {
  requireAnyPermission,
  requireAuthenticated,
  requirePermission,
  requireV11Csrf,
} from './v11-auth';
import { PERMISSIONS } from '../security/rbac';
import { hashSessionToken } from '../security/crypto';
import { badRequest, conflict, forbidden, notFound } from '../http/errors';

function wrap(handler: (req: Request, res: Response, next: NextFunction) => unknown | Promise<unknown>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function param(req: Request, key: string): string {
  const value = (req.params as Record<string, string | string[]>)[key];
  return Array.isArray(value) ? value[0] ?? '' : value ?? '';
}

function queryString(req: Request, key: string): string | undefined {
  const value = req.query[key];
  if (typeof value === 'string') return value;
  if (Array.isArray(value) && typeof value[0] === 'string') return value[0];
  return undefined;
}

function bodyObject(req: Request): Record<string, unknown> {
  const body = req.body as unknown;
  if (body === undefined || body === null) return {};
  if (typeof body !== 'object' || Array.isArray(body)) throw badRequest('INVALID_BODY', 'Request body must be a JSON object.');
  return body as Record<string, unknown>;
}

function actorFrom(res: Response): AdminActorContext {
  const session = res.locals.adminSession as AdminSession;
  return { id: session.admin.id, identityId: session.admin.identityId, role: session.admin.role, displayName: session.admin.displayName };
}

function clientIp(req: Request): string {
  return (req.socket.remoteAddress ?? 'unknown').replace(/^::ffff:/, '');
}

function userAgent(req: Request): string {
  const value = req.headers['user-agent'];
  return (Array.isArray(value) ? value[0] : value) ?? '';
}

function setSessionCookie(res: Response, services: AppServices, token: string): void {
  const secure = Boolean(services.config.publicOrigin?.startsWith('https://'));
  const parts = [`asg_session=${encodeURIComponent(token)}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${services.config.sessionTtlHours * 3600}`];
  if (secure) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

/** V1.1 identity workstream: RBAC admin APIs, TOTP MFA, OIDC SSO, approver assignment, maker-checker policy changes. */
export function registerIdentityV11Routes(app: Express, services: AppServices): void {
  const deps = { auth: services.auth, rbac: services.rbac, db: services.db };
  const mfa = new MfaService(services.db, services.config, services.audit);
  const policyChanges = new PolicyChangeService(services.db, services.audit, services.policies);
  const oidc = new OidcService({ db: services.db, config: services.config, audit: services.audit, auth: services.auth });

  const read = (permission: string) => requirePermission(deps, permission);
  const write = (permission: string) => [requirePermission(deps, permission), requireV11Csrf(deps)];
  const selfWrite = [requireAuthenticated(deps), requireV11Csrf(deps)];

  /* ------------------------------ Own account ------------------------------ */

  app.get(
    '/api/account/mfa',
    requireAuthenticated(deps),
    wrap((_req, res) => {
      const session = res.locals.adminSession as AdminSession;
      res.json(mfa.status(session.admin.id));
    }),
  );
  app.post(
    '/api/account/mfa/setup',
    ...selfWrite,
    wrap((_req, res) => {
      const session = res.locals.adminSession as AdminSession;
      res.json(mfa.setup(session.admin.id));
    }),
  );
  app.post(
    '/api/account/mfa/enable',
    ...selfWrite,
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      const body = bodyObject(req);
      res.json(mfa.enable(session.admin.id, String(body.code ?? ''), session.admin.displayName));
    }),
  );
  app.post(
    '/api/account/mfa/disable',
    ...selfWrite,
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      const body = bodyObject(req);
      res.json(mfa.disable(session.admin.id, String(body.currentPassword ?? ''), String(body.code ?? ''), session.admin.displayName));
    }),
  );
  app.post(
    '/api/account/password',
    ...selfWrite,
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      const body = bodyObject(req);
      const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
      const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
      if (!currentPassword || !newPassword) throw badRequest('INVALID_PASSWORD_CHANGE', 'currentPassword and newPassword are required.');
      const result = services.auth.changeOwnPassword(session.admin.id, currentPassword, newPassword, hashSessionToken(res.locals.sessionToken as string));
      res.json(result);
    }),
  );

  /* -------------------------------- Roles ---------------------------------- */

  app.get(
    '/api/rbac/roles',
    read('roles.read'),
    wrap((_req, res) => {
      res.json({ roles: services.rbac.listRoles(), permissions: [...PERMISSIONS] });
    }),
  );
  app.patch(
    '/api/rbac/roles/:key',
    read('roles.write'),
    requireV11Csrf(deps),
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      if (session.admin.role !== 'super_admin') {
        throw forbidden('SUPER_ADMIN_REQUIRED', 'Only a super_admin may modify role definitions.');
      }
      const key = param(req, 'key');
      const body = bodyObject(req);
      const before = services.rbac.getRole(key);
      if (!before) throw notFound('ROLE_NOT_FOUND', `Role "${key.slice(0, 40)}" was not found.`);
      let role;
      services.db.tx(() => {
        role = services.rbac.updateRole(key, { permissions: body.permissions, name: body.name, description: body.description });
        services.audit.append({
          event_type: 'rbac.role_updated',
          stage: 'system',
          action: 'RBAC role updated',
          summary: `${session.admin.displayName} updated role "${key}" (${role.name}). Permissions: ${role.permissions.length}.`,
          outcome: 'success',
          actor: session.admin.displayName,
          identity_id: session.admin.identityId,
          metadata_json: JSON.stringify({
            roleKey: key,
            before: { name: before.name, description: before.description, permissions: before.permissions },
            after: { name: role.name, description: role.description, permissions: role.permissions },
          }),
        });
      });
      res.json({ role });
    }),
  );

  /* --------------------------- Administrator users ------------------------- */

  app.get(
    '/api/admin/users',
    read('users.read'),
    wrap((_req, res) => {
      res.json({ users: services.auth.listAdminUsers() });
    }),
  );
  app.post(
    '/api/admin/users',
    ...write('users.write'),
    wrap((req, res) => {
      const body = bodyObject(req);
      const input: CreateAdminUserInput = {
        username: typeof body.username === 'string' ? body.username : '',
        displayName: typeof body.displayName === 'string' ? body.displayName : '',
        ...(body.email !== undefined ? { email: typeof body.email === 'string' ? body.email : null } : {}),
        role: typeof body.role === 'string' ? body.role : '',
        ...(body.password !== undefined ? { password: typeof body.password === 'string' ? body.password : '' } : {}),
        ...(body.generatePassword !== undefined ? { generatePassword: Boolean(body.generatePassword) } : {}),
        ...(body.identityId !== undefined ? { identityId: typeof body.identityId === 'string' ? body.identityId : null } : {}),
      };
      const result = services.auth.createAdminUser(input, actorFrom(res));
      res.status(201).json(result);
    }),
  );
  app.patch(
    '/api/admin/users/:id',
    ...write('users.write'),
    wrap((req, res) => {
      const body = bodyObject(req);
      const input: UpdateAdminUserInput = {};
      if (body.displayName !== undefined) input.displayName = String(body.displayName);
      if (body.email !== undefined) input.email = body.email === null ? null : String(body.email);
      if (body.role !== undefined) input.role = String(body.role);
      if (body.status !== undefined) {
        if (body.status !== 'active' && body.status !== 'disabled') throw badRequest('INVALID_STATUS', 'status must be "active" or "disabled".');
        input.status = body.status;
      }
      const user = services.auth.updateAdminUser(param(req, 'id'), input, actorFrom(res));
      res.json({ user });
    }),
  );
  app.post(
    '/api/admin/users/:id/disable',
    ...write('users.write'),
    wrap((req, res) => {
      res.json({ user: services.auth.setAdminUserStatus(param(req, 'id'), 'disabled', actorFrom(res)) });
    }),
  );
  app.post(
    '/api/admin/users/:id/enable',
    ...write('users.write'),
    wrap((req, res) => {
      res.json({ user: services.auth.setAdminUserStatus(param(req, 'id'), 'active', actorFrom(res)) });
    }),
  );
  app.post(
    '/api/admin/users/:id/reset-password',
    ...write('users.write'),
    wrap((req, res) => {
      const body = bodyObject(req);
      const result = services.auth.resetAdminUserPassword(
        param(req, 'id'),
        {
          ...(body.password !== undefined ? { password: typeof body.password === 'string' ? body.password : '' } : {}),
          ...(body.generatePassword !== undefined ? { generatePassword: Boolean(body.generatePassword) } : {}),
          ...(body.requireChange !== undefined ? { requireChange: Boolean(body.requireChange) } : {}),
        },
        actorFrom(res),
      );
      res.json(result);
    }),
  );
  app.post(
    '/api/admin/users/:id/revoke-sessions',
    read('sessions.revoke'),
    requireV11Csrf(deps),
    wrap((req, res) => {
      const result = services.auth.revokeAdminUserSessions(param(req, 'id'), actorFrom(res));
      res.json({ ok: true, revoked: result.revoked, user: result.user });
    }),
  );
  app.post(
    '/api/admin/users/:id/unlock',
    ...write('users.write'),
    wrap((req, res) => {
      res.json({ user: services.auth.unlockAdminUser(param(req, 'id'), actorFrom(res)) });
    }),
  );

  /* --------------------------- Approver assignment ------------------------- */

  app.get(
    '/api/approvers',
    read('approvals.read'),
    wrap((_req, res) => {
      const approvers = services.auth.listActiveApprovers((role) => services.rbac.hasPermission(role, 'approvals.decide'));
      res.json({ approvers });
    }),
  );
  app.post(
    '/api/approvals/:id/assign',
    ...write('approvals.assign'),
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      const approvalId = param(req, 'id');
      const body = bodyObject(req);
      const approverIdentityId = typeof body.approverIdentityId === 'string' ? body.approverIdentityId.trim() : '';
      if (!approverIdentityId) throw badRequest('INVALID_APPROVER', 'approverIdentityId is required.');
      const row = services.approvals.getRow(approvalId);
      if (!row) throw notFound('APPROVAL_NOT_FOUND', `Approval ${approvalId} was not found.`);
      if (row.status !== 'pending') throw conflict('APPROVAL_NOT_PENDING', `Approval ${approvalId} is already ${row.status}.`);
      if (row.expires_at <= new Date().toISOString()) {
        services.approvals.expireDueApprovals(session.admin.displayName);
        throw conflict('APPROVAL_EXPIRED', `Approval ${approvalId} has expired and cannot be reassigned.`);
      }
      const approver = services.auth.findAdminByIdentity(approverIdentityId);
      if (!approver || approver.status !== 'active' || !services.rbac.hasPermission(approver.role, 'approvals.decide')) {
        throw badRequest('INVALID_APPROVER', 'Approver must be an active administrator whose role grants approvals.decide.');
      }
      if (approver.identityId === row.identity_id) {
        throw forbidden('SELF_APPROVAL_FORBIDDEN', 'Approvals cannot be assigned to the requester identity.');
      }
      const now = new Date().toISOString();
      services.db.tx(() => {
        const result = services.db.run(
          "UPDATE approvals SET approver = ?, approver_identity_id = ?, updated_at = ? WHERE id = ? AND status = 'pending'",
          approver.displayName,
          approver.identityId,
          now,
          approvalId,
        );
        if (result.changes !== 1) throw conflict('APPROVAL_NOT_PENDING', `Approval ${approvalId} is no longer pending.`);
        services.audit.append({
          event_type: 'approval.assigned',
          stage: 'system',
          action: 'Approval reassigned to eligible approver',
          summary: `${session.admin.displayName} assigned pending approval ${approvalId} to ${approver.displayName} (${approver.role}). Only the assigned active admin identity may decide it.`,
          outcome: 'success',
          actor: session.admin.displayName,
          identity_id: approver.identityId,
          approval_id: approvalId,
          agent_id: row.agent_id,
          request_id: row.request_id,
          trace_id: row.trace_id,
          metadata_json: JSON.stringify({
            approvalId,
            previousApproverIdentityId: row.approver_identity_id,
            approverIdentityId: approver.identityId,
            approverAdminId: approver.id,
            approverDisplayName: approver.displayName,
            approverRole: approver.role,
            assignedByAdminId: session.admin.id,
          }),
        });
      });
      const updated = services.approvals.getRow(approvalId);
      res.json({ approval: services.approvals.serialize(updated!) });
    }),
  );

  /* ---------------------- Policy change requests (maker-checker) ----------- */

  app.post(
    '/api/policies/:id/change-requests',
    ...write('policies.write'),
    wrap((req, res) => {
      const body = bodyObject(req);
      const changeRequest = policyChanges.create(param(req, 'id'), { changeNote: body.changeNote, fields: body.fields }, actorFrom(res));
      res.status(201).json({ changeRequest });
    }),
  );
  app.get(
    '/api/policy-change-requests',
    read('policies.read'),
    wrap((req, res) => {
      const changeRequests = policyChanges.list({ status: queryString(req, 'status'), policyId: queryString(req, 'policyId') });
      res.json({ changeRequests });
    }),
  );
  app.get(
    '/api/policy-change-requests/:id',
    read('policies.read'),
    wrap((req, res) => {
      res.json({ changeRequest: policyChanges.get(param(req, 'id')) });
    }),
  );
  app.post(
    '/api/policy-change-requests/:id/decision',
    read('policies.approve'),
    requireV11Csrf(deps),
    wrap((req, res) => {
      const body = bodyObject(req);
      res.json(policyChanges.decide(param(req, 'id'), { decision: body.decision, note: body.note }, actorFrom(res)));
    }),
  );

  /* ------------------------------- OIDC SSO -------------------------------- */

  app.get(
    '/api/sso/providers',
    requireAnyPermission(deps, ['users.read', 'settings.read']),
    wrap((_req, res) => {
      res.json({ providers: oidc.listProviders() });
    }),
  );
  app.post(
    '/api/sso/providers',
    ...write('users.write'),
    wrap((req, res) => {
      const provider = oidc.createProvider(bodyObject(req), actorFrom(res));
      res.status(201).json({ provider });
    }),
  );
  app.patch(
    '/api/sso/providers/:id',
    ...write('users.write'),
    wrap((req, res) => {
      res.json({ provider: oidc.updateProvider(param(req, 'id'), bodyObject(req), actorFrom(res)) });
    }),
  );
  app.delete(
    '/api/sso/providers/:id',
    ...write('users.write'),
    wrap((req, res) => {
      res.json({ provider: oidc.disableProvider(param(req, 'id'), actorFrom(res)) });
    }),
  );
  app.post(
    '/api/sso/providers/:id/test',
    ...write('users.write'),
    wrap(async (req, res) => {
      res.json(await oidc.testProvider(param(req, 'id')));
    }),
  );

  /* --------------------------- Public OIDC flow ---------------------------- */

  app.get(
    '/api/auth/oidc/providers',
    wrap((_req, res) => {
      res.json({ providers: oidc.listEnabledPublic() });
    }),
  );
  app.get(
    '/api/auth/oidc/:id/start',
    wrap(async (req, res) => {
      const origin = services.config.publicOrigin?.replace(/\/+$/, '') ?? `${req.protocol}://${req.get('host')}`;
      const result = await oidc.start(param(req, 'id'), origin, clientIp(req), userAgent(req));
      res.redirect(302, result.redirectUrl);
    }),
  );
  app.get(
    '/api/auth/oidc/:id/callback',
    wrap(async (req, res) => {
      const result = await oidc.callback(
        param(req, 'id'),
        { code: queryString(req, 'code'), state: queryString(req, 'state'), error: queryString(req, 'error') },
        clientIp(req),
        userAgent(req),
      );
      if (result.session) setSessionCookie(res, services, result.session.token);
      res.redirect(302, result.redirectUrl);
    }),
  );
}
