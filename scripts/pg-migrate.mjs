#!/usr/bin/env node
/** Apply versioned PostgreSQL migrations: node scripts/pg-migrate.mjs (uses ASG_POSTGRES_URL). */
import 'dotenv/config';
import pg from 'pg';
import { applyPgMigrations, redactPgUrl } from './lib/pg-migrations.mjs';

const url = process.env.ASG_POSTGRES_URL;
if (!url) {
  console.error('ASG_POSTGRES_URL is required (PostgreSQL connection URL).');
  process.exit(2);
}
const client = new pg.Client({ connectionString: url, connectionTimeoutMillis: 5000, statement_timeout: 30000 });
try {
  await client.connect();
  const result = await applyPgMigrations(client, { log: (line) => console.log(line) });
  console.log(JSON.stringify({ ok: true, target: redactPgUrl(url), ...result }));
} catch (error) {
  console.error(`PostgreSQL migration failed: ${error.message}`);
  process.exitCode = 1;
} finally {
  await client.end().catch(() => {});
}
