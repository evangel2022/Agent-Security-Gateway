/**
 * Builds a self-contained local deployment package under release/:
 *   release/agent-security-gateway-v<version>/  (runtime + built artifacts + source + docs + tests + prod node_modules)
 *   release/agent-security-gateway-v<version>.zip
 *   release/MANIFEST-<version>.json + release/SHA256SUMS-<version>.txt
 * V1.0 release files (zip/folder/MANIFEST.json/SHA256SUMS.txt) are left untouched.
 * Run after `npm run build` and final docs/tests are complete.
 */
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import path from 'node:path';

const root = process.cwd();
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const version = pkg.version;
const folder = `agent-security-gateway-v${version}`;
const releaseRoot = path.join(root, 'release');
const stage = path.join(releaseRoot, folder);
const zipPath = path.join(releaseRoot, `${folder}.zip`);

for (const required of ['dist/index.html', 'dist-server/index.mjs', 'dist-server/migrations', 'README.md', '.env.example']) {
  if (!existsSync(required)) {
    console.error(`Missing required build artifact or file: ${required}. Run "npm run build" and finalize docs first.`);
    process.exit(1);
  }
}

mkdirSync(releaseRoot, { recursive: true });
rmSync(stage, { recursive: true, force: true });
mkdirSync(stage, { recursive: true });

const copy = (source, destination = source) => {
  if (!existsSync(source)) {
    console.warn(`warn: missing ${source}; skipped`);
    return;
  }
  cpSync(source, path.join(stage, destination), { recursive: true });
};

for (const item of [
  'dist',
  'dist-server',
  'src',
  'server',
  'public',
  'scripts',
  'docs',
  'deploy',
  'tests',
  'playwright.config.ts',
  'README.md',
  'README.zh-CN.md',
  'CHANGELOG.md',
  'CONTRIBUTING.md',
  'SECURITY.md',
  'THIRD-PARTY-NOTICES.md',
  '.env.example',
  'package.json',
  'package-lock.json',
  'tsconfig.json',
  'tsconfig.app.json',
  'tsconfig.node.json',
  'tsconfig.server.json',
  'vite.config.ts',
  'eslint.config.js',
  'index.html',
]) {
  copy(item);
}

// Post-seal verification artifacts (archive hashes, smoke logs, secret scans) are delivered
// alongside the archive in release/ and are not part of the public source tree.

// Include only the production dependency tree for runtime (express/dotenv/zod + transitive).
console.log('Installing production dependencies into the release staging directory...');
const install = spawnSync('npm', ['ci', '--omit=dev', '--ignore-scripts', '--no-audit', '--no-fund'], {
  cwd: stage,
  stdio: 'inherit',
  shell: process.platform === 'win32',
});
if (install.status !== 0) {
  console.error('Production dependency install failed; release staging kept for inspection.');
  process.exit(1);
}

// Never ship operator secrets or local runtime data.
for (const forbidden of ['.env', '.env.pg-test', '.env.local', '.env.production', 'data', 'artifacts', 'test-results', 'release/node_modules']) {
  if (existsSync(path.join(stage, forbidden))) rmSync(path.join(stage, forbidden), { recursive: true, force: true });
}

// Remove development-only scripts that reference dev dependencies not present in the runtime package.
for (const devOnly of ['scripts/dev.mjs', 'scripts/build-server.mjs', 'scripts/build-release.mjs', 'scripts/generate-pg-migrations.mjs']) {
  if (existsSync(path.join(stage, devOnly))) rmSync(path.join(stage, devOnly), { force: true });
}

// Runtime package exposes only scripts that work with production dependencies.
const stagePkgPath = path.join(stage, 'package.json');
const stagePkg = JSON.parse(readFileSync(stagePkgPath, 'utf8'));
stagePkg.scripts = {
  setup: 'node scripts/setup-local.mjs',
  'setup:local': 'node scripts/setup-local.mjs',
  start: 'node dist-server/index.mjs',
  health: 'node scripts/health-check.mjs',
  backup: 'node scripts/backup-db.mjs',
  'db:migrate': 'node scripts/db-migrate.mjs',
  'seed:demo': 'node scripts/seed-demo.mjs',
  'verify-backup': 'node scripts/verify-backup.mjs',
  'restore-db': 'node scripts/restore-db.mjs',
  'config-check': 'node scripts/config-check.mjs',
  'pg:migrate': 'node scripts/pg-migrate.mjs',
  'pg:backup': 'node scripts/pg-backup.mjs',
  'pg:restore': 'node scripts/pg-restore.mjs',
  'migrate:sqlite-to-pg': 'node scripts/sqlite-to-postgres.mjs',
};
writeFileSync(stagePkgPath, JSON.stringify(stagePkg, null, 2) + '\n', 'utf8');

const manifestFiles = [];
function walk(dir, relative = '') {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    const rel = relative ? `${relative}/${entry.name}` : entry.name;
    if (entry.isDirectory()) walk(full, rel);
    else manifestFiles.push({ path: rel, bytes: statSync(full).size });
  }
}
walk(stage);
manifestFiles.sort((a, b) => a.path.localeCompare(b.path));

writeFileSync(
  path.join(stage, 'RELEASE-MANIFEST.json'),
  JSON.stringify(
    {
      name: pkg.name,
      version,
      builtAt: new Date().toISOString(),
      node: process.version,
      runtime: 'single-node local; node dist-server/index.mjs; built Web Console served from dist/',
  included: ['dist', 'dist-server', 'server source', 'src source', 'scripts (runtime ops)', 'public docs and images (docs/)', 'deploy templates', 'tests source (requires devDependencies to run)', 'README (EN + zh-CN)', 'CHANGELOG', 'CONTRIBUTING', 'SECURITY', 'THIRD-PARTY-NOTICES', 'production node_modules'],
      excluded: ['.env (secrets)', 'data/ (local runtime DB)', 'test-results/', 'artifacts/', 'devDependencies'],
      files: manifestFiles,
      fileCountExcludingNodeModules: manifestFiles.length,
    },
    null,
    2,
  ),
  'utf8',
);

if (existsSync(zipPath)) rmSync(zipPath, { force: true });
console.log('Creating zip archive...');
const zipCommand = `Compress-Archive -Path '${stage}' -DestinationPath '${zipPath}' -CompressionLevel Optimal -Force`;
const zipped = spawnSync('pwsh', ['-NoProfile', '-Command', zipCommand], { stdio: 'inherit' });
if (zipped.status !== 0 && zipped.status !== null) {
  console.error('Zip creation failed. Release folder is still available.');
  process.exit(1);
}

function sha256(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}
const zipHash = sha256(zipPath);
const zipBytes = statSync(zipPath).size;
writeFileSync(
  path.join(releaseRoot, `MANIFEST-${version}.json`),
  JSON.stringify({ name: pkg.name, version, builtAt: new Date().toISOString(), folder, archive: path.basename(zipPath), archiveBytes: zipBytes, archiveSha256: zipHash, fileCountExcludingNodeModules: manifestFiles.length, system: { node: process.version, platform: process.platform, arch: process.arch } }, null, 2),
  'utf8',
);
writeFileSync(path.join(releaseRoot, `SHA256SUMS-${version}.txt`), `${zipHash}  ${path.basename(zipPath)}\n`, 'utf8');
console.log(`\nRelease folder: ${stage}`);
console.log(`Release archive: ${zipPath} (${(zipBytes / 1024 / 1024).toFixed(2)} MiB)`);
console.log(`SHA-256: ${zipHash}`);
