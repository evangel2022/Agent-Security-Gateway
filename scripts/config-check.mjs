#!/usr/bin/env node
/**
 * Release-safe configuration + health preflight for Agent Security Gateway.
 *
 *   node scripts/config-check.mjs            # validate env + probe local /health and /health/ready
 *   node scripts/config-check.mjs --json     # single machine-readable JSON object
 *   node scripts/config-check.mjs --skip-health
 *   node scripts/config-check.mjs --strict-prod   # treat production-mode warnings as errors
 *
 * Mirrors the checks of GET /api/ops/config-check (server/services/ops-service.ts)
 * using only the environment, so it can run before the gateway starts. Secret
 * VALUES are never printed or included in the JSON: only presence, length and
 * placeholder/shape findings.
 *
 * Exit codes: 0 no errors (warnings allowed), 1 errors found.
 */
import 'dotenv/config';
import { accessSync, constants as fsConstants, existsSync, statSync } from 'node:fs';
import path from 'node:path';

const USAGE = [
  'Usage: node scripts/config-check.mjs [options]',
  '',
  'Options:',
  '  --json           Print a single JSON object {ok,warnings,errors,checks,...}.',
  '  --skip-health    Do not probe /health and /health/ready.',
  '  --strict-prod    Treat warnings as errors when ASG_ENV=production (for release gates).',
  '  --help           Show this help.',
  '',
  'Reads .env via dotenv (existing environment variables take precedence).',
].join('\n');

function parseArgs(argv) {
  const parsed = { json: false, skipHealth: false, strictProd: false, help: false, unknown: undefined };
  for (const arg of argv) {
    if (arg === '--json') parsed.json = true;
    else if (arg === '--skip-health') parsed.skipHealth = true;
    else if (arg === '--strict-prod') parsed.strictProd = true;
    else if (arg === '--help' || arg === '-h') parsed.help = true;
    else parsed.unknown = arg;
  }
  return parsed;
}

function errorCode(error) {
  if (!error) return 'unknown';
  return String(error.code || error.name || 'error').slice(0, 60);
}

function isLoopbackHost(host) {
  const normalized = String(host).trim().toLowerCase().replace(/^\[|\]$/g, '');
  return normalized === 'localhost' || normalized === '::1' || normalized === '0:0:0:0:0:0:0:1' || /^127(?:\.\d{1,3}){3}$/.test(normalized);
}

function looksLikePlaceholder(value) {
  const candidate = String(value ?? '').trim();
  if (!candidate) return true;
  return (
    /replace[-_ ]?with/i.test(candidate) ||
    /change[-_ ]?me/i.test(candidate) ||
    /^changeme/i.test(candidate) ||
    /placeholder/i.test(candidate) ||
    /^your[-_]/i.test(candidate) ||
    /<[^>]+>/.test(candidate) ||
    /^example[-_]/i.test(candidate) ||
    /^todo/i.test(candidate) ||
    /^x{8,}$/i.test(candidate) ||
    /^0{8,}$/i.test(candidate) ||
    /not[-_ ]?a[-_ ]?real/i.test(candidate)
  );
}

function nearestExistingDir(target) {
  let current = path.resolve(target);
  for (let i = 0; i < 64; i += 1) {
    if (existsSync(current)) {
      try {
        return statSync(current).isDirectory() ? current : null;
      } catch {
        return null;
      }
    }
    const parent = path.dirname(current);
    if (parent === current) return null;
    current = parent;
  }
  return null;
}

function isWritableDir(dir) {
  try {
    accessSync(dir, fsConstants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function booleanEnv(env, name, fallback) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(raw).toLowerCase());
}

async function main(argv) {
  const args = parseArgs(argv);
  if (args.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (args.unknown) {
    process.stderr.write(`Unknown option: ${args.unknown}\n${USAGE}\n`);
    return 2;
  }

  const env = process.env;
  const checks = [];
  const add = (id, label, status, detail) => checks.push({ id, label, status, detail });

  // --- Effective configuration (mirrors server/config.ts; never throws). ---
  const numericErrors = [];
  const intEnv = (name, fallback) => {
    const raw = env[name];
    if (raw === undefined || raw === '') return fallback;
    const value = Number(raw);
    if (!Number.isFinite(value) || value < 0 || !Number.isInteger(value)) {
      numericErrors.push(`${name} must be a non-negative integer`);
      return fallback;
    }
    return value;
  };
  const appEnv = env.ASG_ENV ?? (env.NODE_ENV === 'production' ? 'production' : 'local');
  const host = env.ASG_HOST?.trim() || '127.0.0.1';
  const port = intEnv('ASG_PORT', 8787);
  const sessionTtlHours = intEnv('ASG_SESSION_TTL_HOURS', 8);
  void sessionTtlHours;
  intEnv('ASG_UPSTREAM_TIMEOUT_MS', 15_000);
  intEnv('ASG_MOCK_UPSTREAM_PORT', 8092);
  intEnv('ASG_MOCK_IDP_PORT', 8094);
  intEnv('ASG_LOCAL_MCP_PORT', 8093);
  intEnv('ASG_MOCK_DETECTOR_PORT', 8095);
  const maxBodyBytes = intEnv('ASG_MAX_BODY_BYTES', 1_048_576);
  const maxConcurrency = intEnv('ASG_MAX_CONCURRENCY', 32);
  const approvalTtlSeconds = intEnv('ASG_APPROVAL_TTL_SECONDS', 1800);
  const auditRetentionDays = intEnv('ASG_AUDIT_RETENTION_DAYS', 30);
  const gatewayRatePerMin = intEnv('ASG_GATEWAY_RATE_PER_MIN', 600);
  const adminRatePerMin = intEnv('ASG_ADMIN_RATE_PER_MIN', 1200);
  void maxBodyBytes;
  void maxConcurrency;

  const dataDir = path.resolve(env.ASG_DATA_DIR ?? './data');
  const dbPath = path.resolve(env.ASG_DB_PATH ?? path.join(dataDir, 'asg.sqlite'));
  const backupDir = path.resolve(env.ASG_BACKUP_DIR ?? './artifacts/backups');
  const staticDir = path.resolve(env.ASG_STATIC_DIR ?? './dist');
  const serveStatic = booleanEnv(env, 'ASG_SERVE_STATIC', true);
  const enableMockUpstream = booleanEnv(env, 'ASG_ENABLE_MOCK_UPSTREAM', true);
  const enableMockIdp = booleanEnv(env, 'ASG_ENABLE_MOCK_IDP', false);
  const enableLocalMcp = booleanEnv(env, 'ASG_ENABLE_LOCAL_MCP', false);
  const enableMockDetector = booleanEnv(env, 'ASG_ENABLE_MOCK_DETECTOR', false);
  const publicOrigin = env.ASG_PUBLIC_ORIGIN?.trim() || undefined;
  const adminUsername = env.ASG_ADMIN_USERNAME?.trim() || 'admin';
  const sessionSecret = (env.ASG_SESSION_SECRET ?? '').trim();
  const apiKeyPepper = (env.ASG_API_KEY_PEPPER ?? '').trim();
  const adminPassword = (env.ASG_ADMIN_PASSWORD ?? '').trim();
  const explicitCredentialKey = (env.ASG_CREDENTIAL_KEY ?? '').trim();
  const credentialKey = explicitCredentialKey || `derived:${apiKeyPepper}`;
  const baseUrlRaw = env.ASG_BASE_URL?.trim() || undefined;

  // --- Checks (same ids/labels as GET /api/ops/config-check where applicable). ---
  add('env.mode', 'Runtime environment', 'info', `ASG_ENV=${appEnv}${appEnv === 'production' ? ' (production-like safeguards enforced)' : ''}.`);

  const secretCheck = (id, label, value, minLength) => {
    if (!value) {
      add(id, label, 'error', `${label} is missing.`);
      return;
    }
    if (looksLikePlaceholder(value)) {
      add(id, label, 'error', `${label} still looks like a placeholder; replace it with a unique random value.`);
      return;
    }
    if (value.length < minLength) {
      add(id, label, 'error', `${label} is too short (${value.length} characters; minimum ${minLength}).`);
      return;
    }
    add(id, label, 'ok', `${label} is set (${value.length} characters; value not displayed).`);
  };

  secretCheck('secret.session', 'Session signing secret', sessionSecret, 32);
  secretCheck('secret.apiKeyPepper', 'API key pepper', apiKeyPepper, 32);

  if (!adminPassword) {
    add('secret.adminPassword', 'Bootstrap admin password', 'error', 'Bootstrap admin password is missing.');
  } else if (looksLikePlaceholder(adminPassword)) {
    add('secret.adminPassword', 'Bootstrap admin password', 'error', 'Bootstrap admin password still looks like a placeholder; replace it.');
  } else if (adminPassword.length < 12) {
    add('secret.adminPassword', 'Bootstrap admin password', appEnv === 'production' ? 'error' : 'warn', `Bootstrap admin password is short (${adminPassword.length} characters; production requires at least 12).`);
  } else {
    add('secret.adminPassword', 'Bootstrap admin password', 'ok', `Bootstrap admin password is set (${adminPassword.length} characters; value not displayed).`);
  }

  if (!explicitCredentialKey) {
    add(
      'secret.credentialKey',
      'Credential encryption key',
      'warn',
      'ASG_CREDENTIAL_KEY is not explicitly set; encrypted provider/MCP/SSO secrets use the supported fallback derived from ASG_API_KEY_PEPPER. Set a dedicated random key for production.',
    );
  } else if (looksLikePlaceholder(explicitCredentialKey)) {
    add('secret.credentialKey', 'Credential encryption key', 'error', 'ASG_CREDENTIAL_KEY still looks like a placeholder; replace it.');
  } else if (explicitCredentialKey.length < 32) {
    add('secret.credentialKey', 'Credential encryption key', 'error', `ASG_CREDENTIAL_KEY is too short (${explicitCredentialKey.length} characters; minimum 32).`);
  } else {
    add('secret.credentialKey', 'Credential encryption key', 'ok', `ASG_CREDENTIAL_KEY is set (${explicitCredentialKey.length} characters; value not displayed).`);
  }
  void credentialKey;

  if (appEnv === 'production' && adminUsername === 'admin') {
    add('admin.username', 'Bootstrap admin username', 'warn', 'Bootstrap admin username is the well-known default "admin"; change ASG_ADMIN_USERNAME for a production deployment.');
  } else {
    add('admin.username', 'Bootstrap admin username', 'ok', `Bootstrap admin username is "${adminUsername}".`);
  }

  const loopback = isLoopbackHost(host);
  if (loopback) {
    add('network.bind', 'Loopback bind', 'ok', `ASG_HOST=${host} (loopback only).`);
  } else {
    add('network.bind', 'Loopback bind', 'warn', `ASG_HOST=${host} is not loopback; the gateway listens on a non-loopback interface. Restrict it with a host firewall and terminate TLS at a trusted reverse proxy (see docs/DEPLOYMENT.md).`);
  }

  if (publicOrigin) {
    let parsed = null;
    try {
      parsed = new URL(publicOrigin);
    } catch {
      parsed = null;
    }
    if (!parsed) add('network.tlsOrigin', 'Public origin / TLS', 'error', 'ASG_PUBLIC_ORIGIN is not a valid absolute URL.');
    else if (parsed.protocol === 'https:') add('network.tlsOrigin', 'Public origin / TLS', 'ok', `ASG_PUBLIC_ORIGIN=${publicOrigin} (HTTPS; session cookies are marked Secure and Origin checks use this host).`);
    else if (parsed.protocol === 'http:') {
      if (loopback) add('network.tlsOrigin', 'Public origin / TLS', 'info', 'ASG_PUBLIC_ORIGIN uses http:// for loopback/local use; Secure session cookies are disabled. Use https:// for any non-loopback deployment.');
      else add('network.tlsOrigin', 'Public origin / TLS', 'error', 'ASG_PUBLIC_ORIGIN uses http:// while ASG_HOST is non-loopback; HTTPS is required for a network-exposed deployment.');
    } else add('network.tlsOrigin', 'Public origin / TLS', 'warn', `ASG_PUBLIC_ORIGIN uses unsupported scheme "${parsed.protocol}"; expected https://.`);
  } else if (loopback) {
    add('network.tlsOrigin', 'Public origin / TLS', 'info', 'ASG_PUBLIC_ORIGIN is not set; plain HTTP loopback only, Secure session cookies are disabled. Set https://<public-host> when serving behind a TLS reverse proxy.');
  } else {
    add('network.tlsOrigin', 'Public origin / TLS', 'warn', `ASG_HOST=${host} is non-loopback but ASG_PUBLIC_ORIGIN is not set. Set ASG_PUBLIC_ORIGIN=https://<public-host> so Secure cookies and Origin checks apply.`);
  }

  const fixtureCheck = (id, label, enabled, envName, fixture) => {
    if (!enabled) {
      add(id, label, 'ok', `${envName} is disabled.`);
      return;
    }
    if (appEnv === 'production') add(id, label, 'error', `${envName} is enabled in production; the ${fixture} is a local/test fixture and must be disabled for production-like operation.`);
    else add(id, label, 'warn', `${envName} is enabled (${fixture}; local/test fixture only — do not expose it as a real upstream, IdP, MCP server or detector).`);
  };
  fixtureCheck('mock.upstream', 'Mock upstream', enableMockUpstream, 'ASG_ENABLE_MOCK_UPSTREAM', 'built-in mock OpenAI-compatible upstream');
  fixtureCheck('mock.idp', 'Mock OIDC IdP', enableMockIdp, 'ASG_ENABLE_MOCK_IDP', 'local OIDC test IdP');
  fixtureCheck('mock.localMcp', 'Local MCP fixture server', enableLocalMcp, 'ASG_ENABLE_LOCAL_MCP', 'local MCP notes fixture server');
  fixtureCheck('mock.detector', 'Mock detector', enableMockDetector, 'ASG_ENABLE_MOCK_DETECTOR', 'local detector fixture server');

  if (!Number.isFinite(approvalTtlSeconds) || approvalTtlSeconds <= 0) add('security.approvalTtl', 'Approval TTL', 'error', 'ASG_APPROVAL_TTL_SECONDS must be a positive integer.');
  else if (approvalTtlSeconds < 60 || approvalTtlSeconds > 86_400) add('security.approvalTtl', 'Approval TTL', 'warn', `ASG_APPROVAL_TTL_SECONDS=${approvalTtlSeconds} is outside the recommended 60–86400 second range.`);
  else add('security.approvalTtl', 'Approval TTL', 'ok', `Approval requests expire after ${approvalTtlSeconds} seconds.`);

  if (!Number.isFinite(auditRetentionDays) || auditRetentionDays <= 0) add('security.auditRetentionDays', 'Retention window', 'error', 'ASG_AUDIT_RETENTION_DAYS must be a positive integer.');
  else if (auditRetentionDays < 7 || auditRetentionDays > 365) add('security.auditRetentionDays', 'Retention window', 'warn', `ASG_AUDIT_RETENTION_DAYS=${auditRetentionDays} is outside the recommended 7–365 day range (audit events themselves are never purged by the gateway).`);
  else add('security.auditRetentionDays', 'Retention window', 'ok', `Retention window is ${auditRetentionDays} days (audit events are append-only and not purged by the gateway).`);

  if (serveStatic) {
    const indexFile = path.join(staticDir, 'index.html');
    if (existsSync(indexFile)) add('static', 'Static Web Console', 'ok', `Static console enabled from ${staticDir}.`);
    else add('static', 'Static Web Console', 'warn', `ASG_SERVE_STATIC=true but ${indexFile} was not found; build the Web Console (npm run build:web) or set ASG_SERVE_STATIC=false.`);
  } else {
    add('static', 'Static Web Console', 'info', 'ASG_SERVE_STATIC is disabled; the API is served without the Web Console (use the Vite dev server or a reverse proxy in front).');
  }

  if (dbPath === ':memory:') {
    add('storage.database', 'Database path', appEnv === 'production' ? 'error' : 'info', 'ASG_DB_PATH is :memory: (non-durable; intended for tests/demo only, never for a deployment that needs backups or restore).');
  } else {
    const dbDir = nearestExistingDir(path.dirname(dbPath));
    const dbWritable = dbDir ? isWritableDir(dbDir) : false;
    if (!dbWritable) add('storage.database', 'Database path', 'error', `Database directory for ${dbPath} does not exist and cannot be created (no writable parent directory).`);
    else if (existsSync(dbPath)) add('storage.database', 'Database path', 'ok', `Database file exists at ${dbPath}.`);
    else add('storage.database', 'Database path', 'info', `Database file does not exist yet at ${dbPath}; it will be created on first start (SQLite WAL mode).`);
  }

  try {
    if (existsSync(backupDir)) {
      const st = statSync(backupDir);
      if (!st.isDirectory()) add('storage.backupDir', 'Backup directory', 'error', `Backup directory path is not a directory: ${backupDir}.`);
      else if (isWritableDir(backupDir)) add('storage.backupDir', 'Backup directory', 'ok', `Backup directory is writable: ${backupDir}.`);
      else add('storage.backupDir', 'Backup directory', 'error', `Backup directory is not writable: ${backupDir}.`);
    } else {
      const parent = nearestExistingDir(backupDir);
      if (parent && isWritableDir(parent)) add('storage.backupDir', 'Backup directory', 'info', `Backup directory does not exist yet (${backupDir}); it will be created on first backup.`);
      else add('storage.backupDir', 'Backup directory', 'error', `Backup directory cannot be created because no writable parent directory exists for ${backupDir}.`);
    }
  } catch (error) {
    add('storage.backupDir', 'Backup directory', 'error', `Backup directory could not be inspected (${errorCode(error)}).`);
  }

  if (numericErrors.length > 0) add('config.numeric', 'Numeric environment values', 'error', `Invalid numeric configuration: ${numericErrors.join('; ')}.`);
  else add('config.numeric', 'Numeric environment values', 'ok', 'Numeric environment values are valid non-negative integers.');

  const rateLimitsDisabled = gatewayRatePerMin === 0 || adminRatePerMin === 0;
  const rateDetail = `Gateway ${gatewayRatePerMin === 0 ? 'disabled (0)' : `${gatewayRatePerMin}/min`}, admin ${adminRatePerMin === 0 ? 'disabled (0)' : `${adminRatePerMin}/min`}; in-process sliding window, counted per node.`;
  if (appEnv === 'production' && rateLimitsDisabled) add('rateLimit', 'Rate limits', 'warn', `${rateDetail} Enabling in-process limits and edge proxy limits is recommended for production.`);
  else if (gatewayRatePerMin === 0 && adminRatePerMin === 0) add('rateLimit', 'Rate limits', 'info', `${rateDetail} Both are disabled (0).`);
  else add('rateLimit', 'Rate limits', 'ok', rateDetail);

  // --- Optional live health probe. ---
  if (!args.skipHealth) {
    let base = baseUrlRaw || `http://${loopback ? host : '127.0.0.1'}:${port}`;
    if (loopback && host === 'localhost') base = baseUrlRaw || `http://127.0.0.1:${port}`;
    let displayBase;
    try {
      const parsed = new URL(base);
      parsed.username = '';
      parsed.password = '';
      displayBase = parsed.toString().replace(/\/+$/, '');
      base = displayBase;
    } catch {
      displayBase = '(invalid ASG_BASE_URL)';
    }
    for (const [id, label, endpoint] of [
      ['health.live', 'Live health probe', '/health'],
      ['health.ready', 'Readiness probe', '/health/ready'],
    ]) {
      try {
        const response = await fetch(`${base}${endpoint}`, { signal: AbortSignal.timeout(2500) });
        let body = null;
        try {
          body = await response.json();
        } catch {
          body = null;
        }
        if (response.ok) add(id, label, 'ok', `GET ${endpoint} at ${displayBase} returned HTTP ${response.status}${body && body.status ? ` (status: ${body.status})` : ''}.`);
        else add(id, label, 'error', `GET ${endpoint} at ${displayBase} returned HTTP ${response.status}${body && body.status ? ` (status: ${body.status})` : ''}; the server is reachable but not healthy/ready.`);
      } catch (error) {
        const reason = error && error.name === 'TimeoutError' ? 'timeout' : 'connection failed';
        add(id, label, 'warn', `GET ${endpoint} at ${displayBase} could not be reached (${reason}); if the gateway is not running this is expected.`);
      }
    }
  }

  const warnings = checks.filter((check) => check.status === 'warn').map((check) => `${check.id}: ${check.detail}`);
  const errors = checks.filter((check) => check.status === 'error').map((check) => `${check.id}: ${check.detail}`);
  if (args.strictProd && appEnv === 'production') errors.push(...warnings.map((warning) => `strict-prod: ${warning}`));
  const result = { ok: errors.length === 0, warnings, errors, checks, generatedAt: new Date().toISOString(), env: appEnv };

  if (args.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    for (const check of checks) {
      const tag = check.status === 'ok' ? ' OK ' : check.status === 'warn' ? 'WARN' : check.status === 'error' ? 'FAIL' : 'INFO';
      process.stdout.write(`[${tag}] ${check.id} — ${check.detail}\n`);
    }
    process.stdout.write(`\n${result.ok ? 'Config check PASSED' : 'Config check FAILED'}: ${errors.length} error(s), ${warnings.length} warning(s).\n`);
    process.stdout.write(`Warnings/errors never include secret values. Full result: GET /api/ops/config-check (ops.read).\n`);
  }
  return result.ok ? 0 : 1;
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error) => {
    process.stderr.write(`config-check failed unexpectedly: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
