#!/usr/bin/env node
/**
 * Build the clean V1.1.0 PUBLIC source release package from tracked Git files only.
 *
 *   node scripts/build-public-release.mjs [--out <directory>]
 *
 * Output (refuses to overwrite existing files):
 *   agent-security-gateway-v1.1.0-public.zip
 *   MANIFEST-1.1.0-PUBLIC.json
 *   SHA256SUMS-1.1.0-PUBLIC.txt
 *
 * The archive contains tracked source, tests, public docs/images, configuration templates and the
 * lockfile. It intentionally contains NO .git, node_modules, dist, .env, runtime data, audit files,
 * internal documentation, prior release archives, certificates/keys or test output.
 * PUBLIC-RELEASE-VERIFICATION.json is generated after extraction testing and kept alongside the ZIP.
 * Requires a clean worktree on a committed HEAD; build from a source checkout with dev tools available.
 */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);
const outIndex = args.indexOf('--out');
const outDir = path.resolve(outIndex >= 0 ? args[outIndex + 1] : 'release/public');
const version = JSON.parse(readFileSync('package.json', 'utf8')).version;
if (version !== '1.1.0') { console.error(`Unexpected package version ${version}; this builder targets the V1.1.0 public release.`); process.exit(1); }
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
if (pkg.license !== 'Apache-2.0' || !existsSync('LICENSE')) { console.error('Apache-2.0 LICENSE and package.json license are required before building a public release.'); process.exit(1); }

const git = (a, opts = {}) => execFileSync('git', a, { encoding: 'utf8', maxBuffer: 100 * 1024 * 1024, ...opts });
if (git(['status', '--porcelain']).trim() !== '') { console.error('Refusing to build: worktree is not clean. Commit or stash changes first.'); process.exit(1); }
const sourceCommit = git(['rev-parse', 'HEAD']).trim();
const sourceTree = git(['rev-parse', 'HEAD^{tree}']).trim();
const branch = git(['branch', '--show-current']).trim();
if (branch !== 'main') { console.error(`Refusing to build: expected branch main, got ${branch || '(detached)'}.`); process.exit(1); }

const allowedRoot = /^(\.env\.example|\.gitattributes|\.gitignore|CHANGELOG\.md|CONTRIBUTING\.md|LICENSE|NOTICE|README\.md|README\.zh-CN\.md|SECURITY\.md|THIRD-PARTY-NOTICES\.md|deploy|docs|eslint\.config\.js|index\.html|package-lock\.json|package\.json|playwright\.config\.ts|public|scripts|server|src|tests|tsconfig\.app\.json|tsconfig\.json|tsconfig\.node\.json|tsconfig\.server\.json|vite\.config\.ts)(\/|$)/;
const forbidden = [/(^|\/)\.env($|\.)/, /^data\//, /^artifacts\//, /^audit\//, /^release\//, /^test-results\//, /^node_modules\//, /^dist\//, /^dist-server\//, /^\.git\//, /(^|\/)_smoke\//, /\.(sqlite|sqlite-wal|sqlite-shm|pem|key|crt|p12|pfx|zip)$/i, /demo-credentials/, /(^|\/)\.DS_Store$/, /(^|\/)\.pg-test$/, /^\.env\.pg-test$/];
const tracked = git(['ls-tree', '-r', '-l', 'HEAD']).trim().split(/\r?\n/).filter(Boolean).map((line) => {
  const m = /^(\d+) (\w+) ([0-9a-f]+) +(\d+)\t(.+)$/.exec(line);
  if (!m) throw new Error(`Unable to parse git ls-tree line: ${line}`);
  return { mode: m[1], type: m[2], sha: m[3], bytes: Number(m[4]), path: m[5] };
});
if (tracked.length === 0) { console.error('No tracked files found.'); process.exit(1); }
const bad = tracked.filter((f) => !allowedRoot.test(f.path) || (f.path !== '.env.example' && forbidden.some((re) => re.test(f.path))));
if (bad.length) { console.error(`Refusing to build: tracked files outside the public whitelist:\n${bad.map((b) => b.path).join('\n')}`); process.exit(1); }
const huge = tracked.filter((f) => f.bytes > 10 * 1024 * 1024);
if (huge.length) { console.error(`Refusing to build: unexpectedly large tracked files:\n${huge.map((h) => `${h.path} (${h.bytes})`).join('\n')}`); process.exit(1); }

const folder = `agent-security-gateway-v${version}-public`;
const zipName = `${folder}.zip`;
const manifestName = `MANIFEST-${version}-PUBLIC.json`;
const sumsName = `SHA256SUMS-${version}-PUBLIC.txt`;
const zipPath = path.join(outDir, zipName);
const manifestPath = path.join(outDir, manifestName);
const sumsPath = path.join(outDir, sumsName);
for (const p of [zipPath, manifestPath, sumsPath]) { if (existsSync(p)) { console.error(`Refusing to overwrite existing release file: ${p}`); process.exit(1); } }
mkdirSync(outDir, { recursive: true });
const sha256 = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');

const tempZip = `${zipPath}.tmp`;
rmSync(tempZip, { force: true });
const builtAt = new Date().toISOString();
try {
  git(['archive', '--format=zip', `--prefix=${folder}/`, '-o', tempZip, 'HEAD'], { stdio: ['ignore', 'ignore', 'inherit'] });
  renameSync(tempZip, zipPath);
} catch (error) {
  rmSync(tempZip, { force: true });
  console.error(`git archive failed: ${error?.message ?? error}`);
  process.exit(1);
}
const bytes = statSync(zipPath).size;
const archiveSha256 = sha256(zipPath);
const manifest = {
  name: pkg.name,
  version,
  license: pkg.license,
  author: 'Lei Meng',
  builtAt,
  archive: zipName,
  archiveBytes: bytes,
  archiveSha256,
  folder,
  sourceCommit,
  sourceTree,
  fileCount: tracked.length,
  files: tracked.map((f) => ({ path: f.path, bytes: f.bytes })),
  included: ['application source (server/, src/)', 'tests source and test configuration', 'public docs, images and provenance manifest', 'README (EN + zh-CN), LICENSE, NOTICE, CHANGELOG, CONTRIBUTING, SECURITY, THIRD-PARTY-NOTICES', 'build and runtime configuration (package.json, package-lock.json, tsconfig*, vite/eslint/playwright config, .gitattributes/.gitignore)', 'deployment templates (deploy/)', 'runtime, PostgreSQL, backup/restore, test and release scripts', 'static public assets (public/, index.html)'],
  excluded: ['.git history/objects', 'node_modules and dist/dist-server build output', '.env and local environment files', 'data/, runtime databases, backups and logs', 'artifacts/, audit/, internal documentation and pre-public evidence', 'prior release ZIPs and verification records', 'certificates/private keys and local cookies', 'test-results/, coverage/, playwright reports, _smoke scratch data'],
  verification: { status: 'PENDING_EXTRACTION_VERIFICATION', record: 'PUBLIC-RELEASE-VERIFICATION.json (generated after extraction testing)' },
};
writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
writeFileSync(sumsPath, `${archiveSha256}  ${zipName}\n`, 'utf8');
console.log(`Public source release built: ${zipPath}`);
console.log(`Bytes: ${bytes} | SHA-256: ${archiveSha256}`);
console.log(`Source commit: ${sourceCommit} | Tree: ${sourceTree} | Files: ${tracked.length}`);
console.log(`Manifest: ${manifestPath}`);
console.log(`Checksums: ${sumsPath}`);
