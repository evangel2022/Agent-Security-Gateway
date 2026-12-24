import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import { existsSync } from 'node:fs';
import path from 'node:path';
import type { AppConfig } from './config';
import { openDatabase, type AppDatabase } from './db/database';
import { seedDatabase } from './db/seed';
import { AuditService } from './services/audit-service';
import { PolicyService } from './services/policy-service';
import { AuthService, roleDisplayName, type AdminUser, type AdminSession } from './services/identity-service';
import { ApprovalService, ApprovalBindingError } from './services/approval-service';
import { IncidentService } from './services/incident-service';
import { ChatGateway } from './services/chat-gateway';
import { McpGateway } from './services/mcp-gateway';
import { buildBootstrap, buildDashboard, serializeAuditRow, type ConsoleDeps } from './services/console-service';
import { updateSettings, readSettings } from './services/settings-service';
import { runSimulation, type SimulationInput } from './services/simulation-service';
import { HttpError, badRequest, notFound } from './http/errors';
import { PolicyEvaluationError } from './security/policy-engine';
import { ConcurrencyLimiter } from './security/concurrency';
import { randomId } from './security/crypto';
import { RbacService } from './services/rbac-service';
import { registerV11Routes } from './routes/v11';
import { SlidingWindowLimiter, createAdminRateLimitMiddleware, createGatewayRateLimitMiddleware, resolveRateLimitConfig } from './security/rate-limiter';

export interface AppServices extends ConsoleDeps {
  chat: ChatGateway;
  mcp: McpGateway;
  limiter: ConcurrencyLimiter;
  rbac: RbacService;
}

export interface AppInstance {
  app: Express;
  db: AppDatabase;
  config: AppConfig;
  services: AppServices;
  close(): void;
}

function parseCookies(header: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!header) return result;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    try {
      result[key] = decodeURIComponent(value);
    } catch {
      result[key] = value;
    }
  }
  return result;
}

function clientIp(req: Request): string {
  // With a configured trusted proxy list, Express resolves req.ip from X-Forwarded-For only
  // when the immediate peer is in that list; otherwise req.ip is the socket address.
  const raw = req.ip || req.socket.remoteAddress || 'unknown';
  return raw.replace(/^::ffff:/, '');
}

function headerString(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

function param(req: Request, key: string): string {
  const value = (req.params as Record<string, string | string[]>)[key];
  return Array.isArray(value) ? value[0] ?? '' : value ?? '';
}

function wrap(handler: (req: Request, res: Response, next: NextFunction) => unknown | Promise<unknown>) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function requireAdmin(services: AppServices) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const token = parseCookies(req.headers.cookie).asg_session;
    const session = services.auth.getSession(token);
    if (!session) {
      res.status(401).json({ error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } });
      return;
    }
    res.locals.adminSession = session;
    res.locals.sessionToken = token;
    next();
  };
}

function requireCsrf(services: AppServices) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const session = res.locals.adminSession as AdminSession | undefined;
    if (!session) {
      res.status(401).json({ error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } });
      return;
    }
    try {
      services.auth.requireAdminCsrf(session, headerString(req.headers['x-asg-csrf']), headerString(req.headers.origin));
      next();
    } catch (error) {
      next(error);
    }
  };
}

function requireAgent(services: AppServices, req: Request, res: Response, endpoint: string) {
  const auth = services.auth.authenticateAgent(headerString(req.headers.authorization), headerString(req.headers['x-api-key']), clientIp(req), endpoint);
  if (!auth) {
    res.status(401).json({ error: { message: 'Valid agent API key required.', type: 'authentication_error', code: 'UNAUTHENTICATED' } });
    return null;
  }
  return auth;
}

/**
 * V1.1 backend permission gate for legacy V1.0 admin routes. The bootstrap
 * super_admin has the wildcard and keeps every V1.0 capability; other roles are
 * constrained by the DB-backed role catalog.
 */
function requirePermissions(services: AppServices, permissions: string[], mode: 'all' | 'any' = 'all') {
  return (req: Request, res: Response, next: NextFunction): void => {
    const token = parseCookies(req.headers.cookie).asg_session;
    const session = services.auth.getSession(token);
    if (!session) {
      res.status(401).json({ error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } });
      return;
    }
    const allowed = mode === 'any'
      ? permissions.some((permission) => services.rbac.hasPermission(session.admin.role, permission))
      : permissions.every((permission) => services.rbac.hasPermission(session.admin.role, permission));
    if (!allowed) {
      res.status(403).json({
        error: {
          code: 'FORBIDDEN',
          message: `Role "${session.admin.role}" lacks the required permission (${permissions.join(', ')}).`,
          details: { permissions, mode },
        },
      });
      return;
    }
    res.locals.adminSession = session;
    res.locals.sessionToken = token;
    res.locals.permissions = services.rbac.permissionsFor(session.admin.role);
    next();
  };
}

function permRead(services: AppServices, permission: string, mode: 'all' | 'any' = 'all') {
  return [requirePermissions(services, [permission], mode)];
}

function permWrite(services: AppServices, permission: string, mode: 'all' | 'any' = 'all') {
  return [requirePermissions(services, [permission], mode), requireCsrf(services)];
}

/**
 * Direct policy publish is an emergency super_admin-only capability in V1.1.
 * Other roles (even with policies.write) must use the maker-checker change-request flow.
 */
function requireDirectPublish(services: AppServices) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const token = parseCookies(req.headers.cookie).asg_session;
    const session = services.auth.getSession(token);
    if (!session) {
      res.status(401).json({ error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } });
      return;
    }
    if (!services.rbac.hasPermission(session.admin.role, 'policies.write') && !services.rbac.hasPermission(session.admin.role, 'policies.approve')) {
      res.status(403).json({ error: { code: 'FORBIDDEN', message: `Role "${session.admin.role}" lacks permission "policies.write".`, details: { permission: 'policies.write' } } });
      return;
    }
    if (session.admin.role !== 'super_admin') {
      services.audit.append({
        event_type: 'policy.direct_publish_denied',
        stage: 'system',
        action: 'Direct policy publish denied',
        summary: `${session.admin.displayName} (${session.admin.role}) attempted a direct policy publish. Only super_admin may publish directly; maker-checker change requests are required for other roles.`,
        outcome: 'blocked',
        actor: session.admin.displayName,
        route: req.path,
        error_code: 'DIRECT_PUBLISH_FORBIDDEN',
        metadata_json: JSON.stringify({ policyId: req.params.id ?? null, role: session.admin.role }),
      });
      res.status(403).json({
        error: { code: 'DIRECT_PUBLISH_FORBIDDEN', message: 'Direct policy publish is limited to super_admin. Submit a policy change request for maker-checker approval instead.' },
      });
      return;
    }
    res.locals.adminSession = session;
    res.locals.sessionToken = token;
    res.locals.permissions = services.rbac.permissionsFor(session.admin.role);
    next();
  };
}

function rejectBusy(services: AppServices, res: Response, auth: { agent: { id: string }; identity: { id: string } }, endpoint: string, sourceIp: string): void {
  const requestId = randomId('req');
  const traceId = randomId('trc');
  try {
    services.audit.append({
      event_type: 'gateway.request_rejected',
      stage: 'system',
      action: 'Request load-shed — concurrency limit',
      summary: `Gateway concurrency limit (${services.limiter.max}) reached; request was rejected before policy evaluation or any execution. No upstream call or tool ran.`,
      outcome: 'blocked',
      actor: 'Gateway Runtime',
      agent_id: auth.agent.id,
      identity_id: auth.identity.id,
      request_id: requestId,
      trace_id: traceId,
      source_ip: sourceIp,
      route: endpoint,
      error_code: 'CONCURRENCY_LIMIT',
      execution_result: 'not_executed',
      metadata_json: JSON.stringify({ maxConcurrency: services.limiter.max, inFlight: services.limiter.inFlight }),
    });
  } catch {
    // If audit persistence fails under load, still reject with 503 and never execute.
  }
  res.set('Retry-After', '1').status(503).json({
    error: {
      message: 'Gateway concurrency limit reached; request was not executed (fail closed). Retry shortly.',
      type: 'gateway_error',
      code: 'CONCURRENCY_LIMIT',
      requestId,
      traceId,
    },
  });
}

function setSessionCookie(res: Response, token: string, config: AppConfig, maxAgeSeconds: number): void {
  const secure = Boolean(config.publicOrigin?.startsWith('https://'));
  const parts = [`asg_session=${encodeURIComponent(token)}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${maxAgeSeconds}`];
  if (secure) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res: Response, config: AppConfig): void {
  const secure = Boolean(config.publicOrigin?.startsWith('https://'));
  res.setHeader('Set-Cookie', `asg_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? '; Secure' : ''}`);
}

function userView(services: AppServices, admin: AdminUser): Record<string, unknown> {
  const permissions = admin.role === 'super_admin' ? ['*', ...services.rbac.permissionsFor(admin.role)] : services.rbac.permissionsFor(admin.role);
  return {
    id: admin.id,
    username: admin.username,
    displayName: admin.displayName,
    name: admin.displayName,
    role: admin.role,
    roleName: roleDisplayName(admin.role),
    identityId: admin.identityId,
    email: admin.email ?? null,
    mfaEnabled: Boolean(admin.mfaEnabled),
    permissions,
  };
}

function adminUser(services: AppServices, session: AdminSession): Record<string, unknown> {
  return userView(services, session.admin);
}

export function createApp(config: AppConfig, existingDb?: AppDatabase): AppInstance {
  const db = existingDb ?? openDatabase(config);
  seedDatabase(db, config);
  const audit = new AuditService(db, config);
  const policies = new PolicyService(db, audit);
  const approvals = new ApprovalService(db, config, audit, policies);
  const incidents = new IncidentService(db, audit);
  const auth = new AuthService(db, config, audit);
  const rbac = new RbacService(db);
  rbac.ensureSeeded();
  const services: AppServices = { db, config, audit, policies, approvals, incidents, auth, rbac, chat: undefined as unknown as ChatGateway, mcp: undefined as unknown as McpGateway, limiter: new ConcurrencyLimiter(config.maxConcurrency) };
  services.chat = new ChatGateway(services);
  services.mcp = new McpGateway(services);
  audit.verifyChain();

  const app = express();
  app.disable('x-powered-by');
  // Never trust proxy headers unconditionally: only the explicitly configured IP/CIDR list.
  const trustedProxies = config.trustedProxies ?? [];
  if (trustedProxies.some((entry) => entry === '*' || entry === 'true' || entry === 'all')) {
    throw new Error('ASG_TRUSTED_PROXIES must list explicit proxy IPs/CIDRs; wildcard/all is not allowed.');
  }
  app.set('trust proxy', trustedProxies.length > 0 ? trustedProxies : false);

  // V1.1 request rate limits (in-process sliding window; 0 disables). Login has its own
  // stricter limiter; bounded concurrency remains a separate protection.
  const rateConfig = resolveRateLimitConfig(config);
  if (rateConfig.adminPerMin > 0) {
    app.use('/api', createAdminRateLimitMiddleware(new SlidingWindowLimiter({ max: rateConfig.adminPerMin, windowMs: rateConfig.windowMs })));
  }
  if (rateConfig.gatewayPerMin > 0) {
    app.use(['/v1', '/mcp'], createGatewayRateLimitMiddleware(new SlidingWindowLimiter({ max: rateConfig.gatewayPerMin, windowMs: rateConfig.windowMs })));
  }

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    if (config.publicOrigin?.startsWith('https://')) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    if (req.path.startsWith('/api') || req.path.startsWith('/v1') || req.path === '/mcp') res.setHeader('Cache-Control', 'no-store');
    next();
  });

  app.use(express.json({ limit: config.maxBodyBytes, type: ['application/json', 'application/*+json'] }));

  // Lightweight access logging. Never logs Authorization headers, cookies, bodies or keys.
  app.use((req, res, next) => {
    if (config.env === 'test') return next();
    const started = Date.now();
    res.on('finish', () => {
      const routePath = req.path.split('?')[0];
      if (routePath === '/health' || routePath.startsWith('/assets/')) return;
      console.log(`[http] ${req.method} ${routePath} ${res.statusCode} ${Date.now() - started}ms`);
    });
    next();
  });

  /* ----------------------------- Public health ---------------------------- */
  const healthPayload = () => {
    let dbOk = true;
    let policyCount = 0;
    try {
      db.get('SELECT 1 AS ok');
      policyCount = db.get<{ count: number }>('SELECT COUNT(*) AS count FROM policies')?.count ?? 0;
    } catch {
      dbOk = false;
    }
    return {
      status: dbOk ? 'ok' : 'degraded',
      service: 'agent-security-gateway',
      version: '1.1.0',
      mode: 'single-node-local',
      nodeId: 'node-local-01',
      time: new Date().toISOString(),
      uptimeSeconds: Math.round(process.uptime()),
      database: dbOk ? 'ok' : 'unavailable',
      policies: policyCount,
      defaultDeny: true,
      failClosed: true,
      mockUpstream: config.enableMockUpstream,
      auditIntegrity: readSettings(db).auditIntegrityStatus,
    };
  };
  app.get('/health', (_req, res) => {
    const payload = healthPayload();
    res.status(payload.status === 'ok' ? 200 : 503).json(payload);
  });
  app.get('/health/ready', (_req, res) => {
    try {
      db.get('SELECT 1 AS ok');
      const policies = db.get<{ count: number }>('SELECT COUNT(*) AS count FROM policies')?.count ?? 0;
      const enabled = db.get<{ count: number }>('SELECT COUNT(*) AS count FROM policies WHERE enabled = 1')?.count ?? 0;
      if (policies === 0 || enabled === 0) {
        res.status(503).json({ status: 'not_ready', reason: 'No enabled policy chain', policies, enabled });
        return;
      }
      res.json({ status: 'ready', database: 'ok', policies, enabledPolicies: enabled, nodeId: 'node-local-01' });
    } catch {
      res.status(503).json({ status: 'not_ready', reason: 'Database unavailable' });
    }
  });
  app.get('/api/health', (_req, res) => {
    const payload = healthPayload();
    res.status(payload.status === 'ok' ? 200 : 503).json(payload);
  });

  /* ------------------------------- Admin auth ------------------------------ */
  app.post(
    '/api/auth/login',
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const username = typeof body.username === 'string' ? body.username.trim().slice(0, 80) : '';
      const password = typeof body.password === 'string' ? body.password : '';
      if (!username || !password) throw badRequest('INVALID_CREDENTIALS', 'Username and password are required.');
      const result = auth.login(username, password, clientIp(req), headerString(req.headers['user-agent']) ?? '');
      if ('mfaRequired' in result) {
        // MFA-enabled account: password verified, challenge issued, deliberately NO session cookie yet.
        res.json({ mfaRequired: true, challengeToken: result.challengeToken, expiresAt: result.expiresAt });
        return;
      }
      setSessionCookie(res, result.token, config, config.sessionTtlHours * 3600);
      res.json({ authenticated: true, user: userView(services, result.user), csrfToken: result.csrfToken, expiresAt: result.expiresAt });
    }),
  );
  app.post(
    '/api/auth/mfa',
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const challengeToken = typeof body.challengeToken === 'string' ? body.challengeToken : '';
      if (!challengeToken) throw badRequest('MFA_CHALLENGE_REQUIRED', 'challengeToken is required.');
      const result = auth.verifyMfaChallenge(
        challengeToken,
        {
          code: typeof body.code === 'string' ? body.code : undefined,
          recoveryCode: typeof body.recoveryCode === 'string' ? body.recoveryCode : undefined,
        },
        clientIp(req),
        headerString(req.headers['user-agent']) ?? '',
      );
      setSessionCookie(res, result.token, config, config.sessionTtlHours * 3600);
      res.json({ authenticated: true, user: userView(services, result.user), csrfToken: result.csrfToken, expiresAt: result.expiresAt });
    }),
  );
  app.get('/api/auth/me', (req, res) => {
    const token = parseCookies(req.headers.cookie).asg_session;
    const session = auth.getSession(token);
    if (!session) {
      res.json({ authenticated: false });
      return;
    }
    res.json({ authenticated: true, user: userView(services, session.admin), csrfToken: session.csrfToken, expiresAt: session.expiresAt });
  });
  app.post(
    '/api/auth/logout',
    requireAdmin(services),
    requireCsrf(services),
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      auth.logout(res.locals.sessionToken as string, session.admin.displayName, clientIp(req));
      clearSessionCookie(res, config);
      res.json({ ok: true });
    }),
  );

  /* ------------------------------ Admin reads ------------------------------ */
  app.get(
    '/api/bootstrap',
    ...permRead(services, 'dashboard.read'),
    wrap((_req, res) => {
      const session = res.locals.adminSession as AdminSession;
      res.json(buildBootstrap(services, adminUser(services, session)));
    }),
  );
  app.get(
    '/api/dashboard',
    ...permRead(services, 'dashboard.read'),
    wrap((req, res) => {
      res.json(buildDashboard(db, typeof req.query.range === 'string' ? req.query.range : '24h'));
    }),
  );
  for (const [endpoint, key] of [
    ['agents', 'agents'],
    ['models', 'models'],
    ['tools', 'tools'],
    ['data-sources', 'dataSources'],
    ['identities', 'identities'],
    ['role-bindings', 'roleBindings'],
    ['gateway-routes', 'gatewayRoutes'],
    ['gateway-nodes', 'gatewayNodes'],
  ] as const) {
    app.get(
      `/api/${endpoint}`,
      ...permRead(services, 'assets.read'),
      wrap((_req, res) => {
        const session = res.locals.adminSession as AdminSession;
        const data = buildBootstrap(services, adminUser(services, session)) as Record<string, unknown>;
        res.json({ items: data[key], source: 'live-local-gateway-sqlite' });
      }),
    );
  }
  app.get('/api/settings', ...permRead(services, 'settings.read'), (_req, res) => {
    res.json({ settings: readSettings(db) });
  });
  app.get(
    '/api/policies',
    ...permRead(services, 'policies.read'),
    wrap((_req, res) => {
      res.json({ policies: policies.listRows().map((row) => policies.serializePolicy(row)) });
    }),
  );
  app.get(
    '/api/policies/:id',
    ...permRead(services, 'policies.read'),
    wrap((req, res) => {
      const row = policies.getRow(param(req, 'id'));
      if (!row) throw notFound('POLICY_NOT_FOUND', 'Policy not found.');
      res.json({ policy: policies.serializePolicy(row) });
    }),
  );
  app.get(
    '/api/approvals',
    ...permRead(services, 'approvals.read'),
    wrap((_req, res) => {
      res.json({ approvals: approvals.listRows().map((row) => approvals.serialize(row)) });
    }),
  );
  app.get(
    '/api/incidents',
    ...permRead(services, 'incidents.read'),
    wrap((_req, res) => {
      res.json({ incidents: incidents.listIncidents().map((row) => incidents.serializeIncident(row)) });
    }),
  );
  app.post(
    '/api/incidents',
    ...permWrite(services, 'incidents.write'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const session = res.locals.adminSession as AdminSession;
      const incident = incidents.createManual(
        {
          title: typeof body.title === 'string' ? body.title : undefined,
          summary: typeof body.summary === 'string' ? body.summary : undefined,
          severity: typeof body.severity === 'string' ? body.severity : undefined,
          owner: typeof body.owner === 'string' ? body.owner : undefined,
          impact: typeof body.impact === 'string' ? body.impact : undefined,
        },
        session.admin.displayName,
      );
      res.status(201).json({ incident });
    }),
  );
  app.get(
    '/api/incidents/:id',
    ...permRead(services, 'incidents.read'),
    wrap((req, res) => {
      const row = incidents.getIncidentRow(param(req, 'id'));
      if (!row) throw notFound('INCIDENT_NOT_FOUND', 'Incident not found.');
      res.json({ incident: incidents.serializeIncident(row) });
    }),
  );
  app.get(
    '/api/audit',
    ...permRead(services, 'audit.read'),
    wrap((req, res) => {
      const limit = Math.min(Math.max(Number(req.query.limit ?? 500), 1), 5000);
      res.json({ events: audit.list(limit).map(serializeAuditRow), chainVerified: readSettings(db).auditIntegrityStatus === 'verified' });
    }),
  );
  app.get(
    '/api/tool-executions',
    ...permRead(services, 'audit.read'),
    wrap((req, res) => {
      const limit = Math.min(Math.max(Number(req.query.limit ?? 100), 1), 500);
      const rows = db.all<Record<string, unknown>>('SELECT * FROM tool_executions ORDER BY started_at DESC LIMIT ?', limit);
      res.json({ items: rows.map((row) => ({ ...row, params_redacted: JSON.parse(String(row.params_redacted_json ?? '{}')), params_redacted_json: undefined })) });
    }),
  );
  app.get(
    '/api/requests/:id',
    ...permRead(services, 'audit.read'),
    wrap((req, res) => {
      const request = db.get<Record<string, unknown>>('SELECT * FROM requests WHERE request_id = ?', param(req, 'id'));
      if (!request) throw notFound('REQUEST_NOT_FOUND', 'Request not found.');
      const decisions = db.all<Record<string, unknown>>('SELECT * FROM decisions WHERE request_id = ? ORDER BY timestamp ASC', param(req, 'id')).map((row) => ({
        ...row,
        matched_rules: JSON.parse(String(row.matched_rules_json ?? '[]')),
        matched_rules_json: undefined,
        redactions: JSON.parse(String(row.redactions_json ?? '[]')),
        redactions_json: undefined,
      }));
      const threats = db.all<Record<string, unknown>>('SELECT * FROM threats WHERE request_id = ? ORDER BY timestamp ASC', param(req, 'id')).map((row) => incidents.serializeThreat(row as unknown as import('./services/incident-service').ThreatRow));
      const events = audit.byRequest(param(req, 'id')).map(serializeAuditRow);
      const executions = db.all<Record<string, unknown>>('SELECT * FROM tool_executions WHERE request_id = ? ORDER BY started_at ASC', param(req, 'id'));
      const approval = request.approval_id ? db.get<Record<string, unknown>>('SELECT * FROM approvals WHERE id = ?', String(request.approval_id)) : undefined;
      res.json({ request, decisions, threats, auditEvents: events, toolExecutions: executions, approval: approval ? approvals.serialize(approval as unknown as import('./services/approval-service').ApprovalRow) : null });
    }),
  );
  app.get(
    '/api/keys',
    ...permRead(services, 'keys.read'),
    wrap((req, res) => {
      const agentId = typeof req.query.agentId === 'string' ? req.query.agentId : undefined;
      res.json({ keys: auth.listKeys(agentId) });
    }),
  );

  /* ----------------------------- Admin mutations --------------------------- */
  app.patch(
    '/api/policies/:id',
    ...permWrite(services, 'policies.write'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.enabled !== 'boolean') throw badRequest('INVALID_POLICY_UPDATE', 'Only { "enabled": boolean } is accepted on this endpoint; edit definitions via the draft endpoint.');
      const session = res.locals.adminSession as AdminSession;
      const row = policies.setEnabled(param(req, 'id'), body.enabled, session.admin.displayName);
      res.json({ policy: policies.serializePolicy(row) });
    }),
  );
  app.put(
    '/api/policies/:id/draft',
    ...permWrite(services, 'policies.write'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (body.conditions !== undefined && !Array.isArray(body.conditions)) throw badRequest('INVALID_DRAFT', 'conditions must be an array.');
      const allowed = ['name', 'description', 'priority', 'action', 'severity', 'owner', 'scope', 'conditions'];
      const draft = Object.fromEntries(Object.entries(body).filter(([key]) => allowed.includes(key)));
      const session = res.locals.adminSession as AdminSession;
      const result = policies.saveDraft(param(req, 'id'), draft, session.admin.displayName);
      res.json({ draft: result.draft, policy: policies.serializePolicy(policies.getRow(param(req, 'id')) as import('./services/policy-service').PolicyRow) });
    }),
  );
  app.delete(
    '/api/policies/:id/draft',
    ...permWrite(services, 'policies.write'),
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      const row = policies.discardDraft(param(req, 'id'), session.admin.displayName);
      res.json({ policy: policies.serializePolicy(row) });
    }),
  );
  app.post(
    '/api/policies/:id/publish',
    requireDirectPublish(services),
    requireCsrf(services),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const changeNote = typeof body.changeNote === 'string' ? body.changeNote : '';
      const fields = body.fields && typeof body.fields === 'object' && !Array.isArray(body.fields) ? (body.fields as Record<string, unknown>) : undefined;
      if (fields?.conditions !== undefined && !Array.isArray(fields.conditions)) throw badRequest('INVALID_PUBLISH', 'fields.conditions must be an array.');
      const allowed = ['name', 'description', 'priority', 'action', 'severity', 'owner', 'scope', 'conditions'];
      const cleanFields = fields ? Object.fromEntries(Object.entries(fields).filter(([key]) => allowed.includes(key))) : undefined;
      const session = res.locals.adminSession as AdminSession;
      const row = policies.publish(param(req, 'id'), changeNote, session.admin.displayName, cleanFields as import('./services/policy-service').PolicyDraftShape | undefined);
      // Explicit emergency/direct-publish audit marker (the policy.published event is emitted by PolicyService).
      audit.append({
        event_type: 'policy.direct_published',
        stage: 'system',
        action: 'Policy published directly (super_admin emergency)',
        summary: `${session.admin.displayName} (super_admin) directly published ${row.id} as ${row.version}. Direct publish is restricted to super_admin; maker-checker change requests are the standard path.`,
        outcome: 'success',
        actor: session.admin.displayName,
        policy_id: row.id,
        route: req.path,
        metadata_json: JSON.stringify({ policyId: row.id, version: row.version, actorRole: session.admin.role, emergency_direct_publish: true, direct_publish: true, emergency: true }),
      });
      res.json({ policy: policies.serializePolicy(row) });
    }),
  );
  app.post(
    '/api/policies/:id/rollback',
    ...permWrite(services, 'policies.write'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.targetVersion !== 'string') throw badRequest('INVALID_ROLLBACK', 'targetVersion is required.');
      const session = res.locals.adminSession as AdminSession;
      const row = policies.rollback(param(req, 'id'), body.targetVersion, typeof body.reason === 'string' ? body.reason : '', session.admin.displayName);
      res.json({ policy: policies.serializePolicy(row) });
    }),
  );
  app.post(
    '/api/policies/simulate',
    ...permWrite(services, 'policies.read'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as SimulationInput;
      res.json(runSimulation(services, body));
    }),
  );
  app.post(
    '/api/approvals/:id/decision',
    ...permWrite(services, 'approvals.decide'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (body.decision !== 'approved' && body.decision !== 'denied') throw badRequest('INVALID_DECISION', 'decision must be "approved" or "denied".');
      const session = res.locals.adminSession as AdminSession;
      const row = approvals.decide(param(req, 'id'), body.decision, typeof body.note === 'string' ? body.note : undefined, session.admin.displayName, session.admin.identityId);
      res.json({ approval: approvals.serialize(row) });
    }),
  );
  app.post(
    '/api/approvals/:id/preview',
    ...permWrite(services, 'approvals.read'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const params = body.params && typeof body.params === 'object' && !Array.isArray(body.params) ? (body.params as Record<string, unknown>) : undefined;
      res.json(approvals.preview(param(req, 'id'), params));
    }),
  );
  app.patch(
    '/api/incidents/:id',
    ...permWrite(services, 'incidents.write'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const changes: { status?: 'open' | 'investigating' | 'contained' | 'resolved'; owner?: string; closeNote?: string; note?: string } = {};
      if (body.status !== undefined) {
        if (!['open', 'investigating', 'contained', 'resolved'].includes(String(body.status))) throw badRequest('INVALID_STATUS', 'Invalid incident status.');
        changes.status = body.status as typeof changes.status;
      }
      if (typeof body.owner === 'string') changes.owner = body.owner;
      if (typeof body.closeNote === 'string') changes.closeNote = body.closeNote;
      if (typeof body.note === 'string') changes.note = body.note;
      const session = res.locals.adminSession as AdminSession;
      const incident = incidents.updateIncident(param(req, 'id'), changes, session.admin.displayName);
      res.json({ incident });
    }),
  );
  app.post(
    '/api/incidents/:id/notes',
    ...permWrite(services, 'incidents.write'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.note !== 'string' || body.note.trim().length < 2) throw badRequest('INVALID_NOTE', 'note is required.');
      const session = res.locals.adminSession as AdminSession;
      const incident = incidents.updateIncident(param(req, 'id'), { note: body.note }, session.admin.displayName);
      res.json({ incident });
    }),
  );
  app.post(
    '/api/audit/verify',
    ...permWrite(services, 'audit.verify'),
    wrap((_req, res) => {
      res.json(audit.verifyChain());
    }),
  );
  app.patch(
    '/api/settings',
    ...permWrite(services, 'settings.write'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const session = res.locals.adminSession as AdminSession;
      const settings = updateSettings(db, audit, body, session.admin.displayName);
      res.json({ settings });
    }),
  );
  app.post(
    '/api/agents/:agentId/keys',
    ...permWrite(services, 'keys.write'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const session = res.locals.adminSession as AdminSession;
      const result = auth.createKey(param(req, 'agentId'), { name: typeof body.name === 'string' ? body.name : '', scopes: Array.isArray(body.scopes) ? body.scopes.map(String) : undefined, expiresAt: typeof body.expiresAt === 'string' ? body.expiresAt : null }, session.admin.displayName);
      res.status(201).json({ key: result.key, plaintext: result.plaintext, notice: 'This secret is shown once and is not stored in plaintext. Copy it now.' });
    }),
  );
  app.post(
    '/api/keys/:id/rotate',
    ...permWrite(services, 'keys.write'),
    wrap((req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const session = res.locals.adminSession as AdminSession;
      const result = auth.rotateKey(param(req, 'id'), session.admin.displayName, { expiresAt: typeof body.expiresAt === 'string' ? body.expiresAt : undefined, name: typeof body.name === 'string' ? body.name : undefined });
      res.json({ key: result.key, plaintext: result.plaintext, rotatedFrom: result.rotatedFrom, notice: 'Old key is now unusable. New secret is shown once and is not stored in plaintext.' });
    }),
  );
  app.post(
    '/api/keys/:id/disable',
    ...permWrite(services, 'keys.write'),
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      res.json({ key: auth.setKeyStatus(param(req, 'id'), 'disable', session.admin.displayName) });
    }),
  );
  app.post(
    '/api/keys/:id/enable',
    ...permWrite(services, 'keys.write'),
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      res.json({ key: auth.setKeyStatus(param(req, 'id'), 'enable', session.admin.displayName) });
    }),
  );
  app.post(
    '/api/keys/:id/revoke',
    ...permWrite(services, 'keys.write'),
    wrap((req, res) => {
      const session = res.locals.adminSession as AdminSession;
      const body = (req.body ?? {}) as Record<string, unknown>;
      res.json({ key: auth.setKeyStatus(param(req, 'id'), 'revoke', session.admin.displayName, typeof body.reason === 'string' ? body.reason : undefined) });
    }),
  );

  /* ------------------------------- Gateway API ----------------------------- */
  app.post(
    '/v1/chat/completions',
    wrap(async (req, res) => {
      const auth = requireAgent(services, req, res, req.path);
      if (!auth) return;
      const release = services.limiter.tryAcquire();
      if (!release) {
        rejectBusy(services, res, auth, req.path, clientIp(req));
        return;
      }
      try {
      const controller = new AbortController();
      res.on('close', () => {
        if (!res.writableEnded) controller.abort();
      });
      const rawBytes = Buffer.byteLength(JSON.stringify(req.body ?? {}), 'utf8');
      const result = await services.chat.handle({
        auth,
        body: req.body,
        rawBytes,
        endpoint: '/v1/chat/completions',
        sourceIp: clientIp(req),
        userAgent: headerString(req.headers['user-agent']) ?? '',
        externalSignal: controller.signal,
      });
      if (result.cancelled || res.writableEnded || res.destroyed) return;
      res.status(result.status);
      if (result.headers) res.set(result.headers);
      if (result.sse !== undefined) res.send(result.sse);
      else res.json(result.body);
      } finally {
        release();
      }
    }),
  );
  app.post(
    '/v1/agents/:agentSlug/chat',
    wrap(async (req, res) => {
      const auth = requireAgent(services, req, res, req.path);
      if (!auth) return;
      const release = services.limiter.tryAcquire();
      if (!release) {
        rejectBusy(services, res, auth, req.path, clientIp(req));
        return;
      }
      try {
      const route = db.get<{ id: string }>('SELECT id FROM gateway_routes WHERE path = ?', req.path);
      const controller = new AbortController();
      res.on('close', () => {
        if (!res.writableEnded) controller.abort();
      });
      const rawBytes = Buffer.byteLength(JSON.stringify(req.body ?? {}), 'utf8');
      const result = await services.chat.handle({
        auth,
        body: req.body,
        rawBytes,
        endpoint: req.path,
        routeId: route?.id ?? null,
        sourceIp: clientIp(req),
        userAgent: headerString(req.headers['user-agent']) ?? '',
        externalSignal: controller.signal,
      });
      if (result.cancelled || res.writableEnded || res.destroyed) return;
      res.status(result.status);
      if (result.headers) res.set(result.headers);
      if (result.sse !== undefined) res.send(result.sse);
      else res.json(result.body);
      } finally {
        release();
      }
    }),
  );
  app.get(
    '/v1/models',
    wrap((req, res) => {
      const auth = requireAgent(services, req, res, req.path);
      if (!auth) return;
      if (!auth.key.scopes.includes('models:invoke')) {
        res.status(403).json({ error: { message: 'API key lacks models:invoke scope.', type: 'authorization_error', code: 'KEY_SCOPE_DENIED' } });
        return;
      }
      const models = auth.agent.allowedModelIds
        .map((id) => db.get<{ id: string; name: string; status: string; provider: string }>('SELECT id, name, status, provider FROM models WHERE id = ?', id))
        .filter((model): model is { id: string; name: string; status: string; provider: string } => Boolean(model && model.status === 'approved'));
      res.json({ object: 'list', data: models.map((model) => ({ id: model.id, object: 'model', owned_by: model.provider, created: 0, display_name: model.name })) });
    }),
  );
  app.post(
    '/mcp',
    wrap(async (req, res) => {
      const auth = services.auth.authenticateAgent(headerString(req.headers.authorization), headerString(req.headers['x-api-key']), clientIp(req), '/mcp');
      if (!auth) {
        res.status(401).json({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Valid agent API key required.', data: { code: 'UNAUTHENTICATED' } } });
        return;
      }
      const toolCall = Boolean(req.body && typeof req.body === 'object' && !Array.isArray(req.body) && (req.body as { method?: unknown }).method === 'tools/call');
      const release = toolCall ? services.limiter.tryAcquire() : null;
      if (toolCall && !release) {
        const requestId = randomId('req');
        const traceId = randomId('trc');
        try {
          services.audit.append({
            event_type: 'gateway.request_rejected',
            stage: 'system',
            action: 'MCP tool call load-shed — concurrency limit',
            summary: `Gateway concurrency limit (${services.limiter.max}) reached; tools/call was rejected before policy evaluation or tool execution.`,
            outcome: 'blocked',
            actor: 'Gateway Runtime',
            agent_id: auth.agent.id,
            identity_id: auth.identity.id,
            request_id: requestId,
            trace_id: traceId,
            source_ip: clientIp(req),
            route: '/mcp',
            error_code: 'CONCURRENCY_LIMIT',
            execution_result: 'not_executed',
            metadata_json: JSON.stringify({ maxConcurrency: services.limiter.max }),
          });
        } catch {
          // still fail closed
        }
        res.status(503).set('Retry-After', '1').json({
          jsonrpc: '2.0',
          id: req.body && typeof req.body === 'object' && 'id' in req.body ? (req.body as { id?: string | number | null }).id ?? null : null,
          error: { code: -32000, message: 'Gateway concurrency limit reached; tool was not executed (fail closed). Retry shortly.', data: { code: 'CONCURRENCY_LIMIT', requestId, traceId, execution: 'not_executed' } },
        });
        return;
      }
      try {
      const controller = new AbortController();
      res.on('close', () => {
        if (!res.writableEnded) controller.abort();
      });
      const rawBytes = Buffer.byteLength(JSON.stringify(req.body ?? {}), 'utf8');
      const result = await services.mcp.handle({
        auth,
        body: req.body,
        rawBytes,
        sourceIp: clientIp(req),
        userAgent: headerString(req.headers['user-agent']) ?? '',
        approvalIdHeader: headerString(req.headers['x-asg-approval-id']),
        signal: controller.signal,
      });
      res.status(result.status);
      if (result.headers) res.set(result.headers);
      if (result.noContent) res.end();
      else res.json(result.body);
      } finally {
        release?.();
      }
    }),
  );
  app.delete('/mcp', (_req, res) => {
    res.status(204).end();
  });
  app.get('/mcp', (_req, res) => {
    res.status(405).set('Allow', 'POST, DELETE').json({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'GET SSE stream is not offered; use POST for Streamable HTTP requests.' } });
  });

  /* ----------------------------- V1.1 routes ------------------------------- */
  registerV11Routes(app, services);

  /* ------------------------- Static Web Console (prod) --------------------- */
  if (config.serveStatic && existsSync(config.staticDir)) {
    app.use(express.static(config.staticDir, { index: false, maxAge: '1h' }));
    app.use((req, res, next) => {
      if (req.method !== 'GET' && req.method !== 'HEAD') return next();
      if (req.path.startsWith('/api') || req.path.startsWith('/v1') || req.path === '/mcp' || req.path.startsWith('/health')) return next();
      res.setHeader('Cache-Control', 'no-store');
      res.sendFile(path.join(config.staticDir, 'index.html'));
    });
  }

  app.use((req, res) => {
    res.status(404).json({ error: { code: 'NOT_FOUND', message: `No route for ${req.method} ${req.path}` } });
  });

  app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) {
      if (!res.writableEnded) res.end();
      return;
    }
    if (error instanceof HttpError) {
      res.status(error.status);
      if (error.headers) res.set(error.headers);
      res.json({ error: { code: error.code, message: error.message, ...(error.details !== undefined ? { details: error.details } : {}) } });
      return;
    }
    if (error instanceof ApprovalBindingError) {
      res.status(409).json({ error: { code: error.code, message: error.message } });
      return;
    }
    if (error instanceof PolicyEvaluationError) {
      res.status(400).json({ error: { code: 'INVALID_POLICY_DEFINITION', message: error.message } });
      return;
    }
    const err = error as { type?: string; status?: number; statusCode?: number; message?: string };
    if (err?.type === 'entity.too.large' || err?.status === 413) {
      res.status(413).json({ error: { code: 'BODY_TOO_LARGE', message: 'Request body exceeds the configured size limit.' } });
      return;
    }
    if (err?.type === 'entity.parse.failed' || err?.status === 400) {
      res.status(400).json({ error: { code: 'INVALID_JSON', message: 'Request body is not valid JSON.' } });
      return;
    }
    // Never echo raw error details that might contain request data or secrets.
    const errorName = (err as { name?: string } | undefined)?.name ?? 'Error';
    console.error(`[error] ${errorName}: ${String(err?.message ?? 'internal').slice(0, 160)}`);
    res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'Internal gateway error. No success is reported.' } });
  });

  return {
    app,
    db,
    config,
    services,
    close: () => db.close(),
  };
}
