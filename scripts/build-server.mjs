import { build } from 'esbuild';
import { cpSync, existsSync, mkdirSync, rmSync } from 'node:fs';

await build({
  entryPoints: ['server/index.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  outfile: 'dist-server/index.mjs',
  packages: 'external',
  sourcemap: false,
  logLevel: 'info',
});

// V1.1 external isolated MCP server (standalone loopback process entry, when present).
if (existsSync('server/mcp-upstream-entry.ts')) {
  await build({
    entryPoints: ['server/mcp-upstream-entry.ts'],
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    outfile: 'dist-server/mcp-upstream.mjs',
    packages: 'external',
    sourcemap: false,
    logLevel: 'info',
  });
}

// SQL migrations are runtime assets read relative to the compiled entrypoint.
rmSync('dist-server/migrations', { recursive: true, force: true });
mkdirSync('dist-server', { recursive: true });
cpSync('server/db/migrations', 'dist-server/migrations', { recursive: true });
// PostgreSQL bridge worker + migrations are runtime assets read relative to the compiled entrypoint.
cpSync('server/db/migrations-postgres', 'dist-server/migrations-postgres', { recursive: true });
cpSync('server/db/postgres-worker.mjs', 'dist-server/postgres-worker.mjs');
console.log('Server bundle built: dist-server/index.mjs (+ SQLite/PostgreSQL migrations and PostgreSQL bridge worker copied).');
