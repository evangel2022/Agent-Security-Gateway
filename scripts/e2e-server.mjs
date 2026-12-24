/**
 * Playwright webServer entrypoint for V1 E2E.
 * Starts the built gateway on 127.0.0.1:8790 with an isolated E2E database and
 * the built-in mock upstream, then stays alive with the child process.
 * E2E specs seed real demo traffic via scripts/seed-demo.mjs in beforeAll.
 */
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, rmSync } from 'node:fs';
import path from 'node:path';

if (!existsSync('dist-server/index.mjs') || !existsSync('dist/index.html')) {
  console.error('E2E requires built artifacts. Run "npm run build" first.');
  process.exit(1);
}
const root = process.cwd();
const dataDir = path.resolve('test-results/v1-e2e/data');
// Only the dedicated E2E artifact directory is reset; no user data or source is touched.
if (!dataDir.startsWith(path.join(root, 'test-results'))) {
  console.error('Refusing to reset an unexpected directory.');
  process.exit(1);
}
rmSync(dataDir, { recursive: true, force: true });
mkdirSync(dataDir, { recursive: true });

const env = {
  ...process.env,
  ASG_ENV: 'test',
  ASG_HOST: '127.0.0.1',
  ASG_PORT: '8790',
  ASG_DATA_DIR: dataDir,
  ASG_DB_PATH: path.join(dataDir, 'asg.sqlite'),
  ASG_ADMIN_USERNAME: 'admin',
  ASG_ADMIN_PASSWORD: 'E2E-Local-Admin-Password-2026!',
  ASG_SESSION_SECRET: 'e2e-session-secret-0123456789abcdef0123456789abcdef',
  ASG_API_KEY_PEPPER: 'e2e-api-key-pepper-0123456789abcdef0123456789abcdef',
  ASG_UPSTREAM_API_KEY: 'e2e-mock-upstream-key',
  ASG_ENABLE_MOCK_UPSTREAM: 'true',
  ASG_MOCK_UPSTREAM_PORT: '0',
  ASG_UPSTREAM_TIMEOUT_MS: '15000',
  ASG_MAX_CONCURRENCY: '32',
  ASG_APPROVAL_TTL_SECONDS: '1800',
  ASG_AUDIT_RETENTION_DAYS: '30',
  ASG_NETWORK_ALLOWLIST: 'docs.asg.demo',
  ASG_SERVE_STATIC: 'true',
  ASG_STATIC_DIR: path.resolve('dist'),
  // V1.1 isolated auxiliary servers on dedicated E2E ports (never collide with a local 8787 demo).
  ASG_CREDENTIAL_KEY: 'e2e-credential-key-0123456789abcdef0123456789abcdef',
  ASG_ENABLE_LOCAL_MCP: 'true',
  ASG_LOCAL_MCP_PORT: '8096',
  ASG_ENABLE_MOCK_IDP: 'true',
  ASG_MOCK_IDP_PORT: '8097',
  ASG_ENABLE_MOCK_DETECTOR: 'true',
  ASG_MOCK_DETECTOR_PORT: '8098',
  ASG_BACKUP_DIR: path.resolve('test-results/v1-e2e/backups'),
  ASG_GATEWAY_RATE_PER_MIN: '0',
  ASG_ADMIN_RATE_PER_MIN: '0',
  ASG_SEED_PROVIDER_CONNECTION: 'false',
};
const child = spawn(process.execPath, ['dist-server/index.mjs'], { cwd: root, env, stdio: 'inherit' });
const shutdown = (signal) => {
  if (child.exitCode === null) child.kill(signal);
};
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
child.on('exit', (code) => process.exit(code ?? 0));
