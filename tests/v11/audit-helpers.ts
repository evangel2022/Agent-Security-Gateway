/**
 * Shared helpers for the V1.1 audit/retention/incident test files.
 * No production code is imported for side effects; every harness owns its own
 * isolated in-memory/temp SQLite database and ephemeral loopback port.
 */
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { hashPassword } from '../../server/security/crypto';
import { AGENTS, chatBody, MODELS, injectionPrompt, type Harness } from '../helpers/v1-harness';

export const ROLE_TEST_PASSWORD = 'Test-Role-Password-2026!';

/**
 * Create (once) an admin user with the given RBAC role and log in as them.
 * Used to exercise backend permission gates without depending on V1.1 user
 * management endpoints. The user is attached to the existing human identity.
 */
export async function loginAsRole(h: Harness, role: string, username = `audit-test-${role}`): Promise<void> {
  const existing = h.one<{ id: string }>('SELECT id FROM admin_users WHERE username = ?', username);
  if (!existing) {
    h.db.run(
      'INSERT INTO admin_users (id, username, display_name, password_hash, role, identity_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      `adm-${username}`,
      username,
      `Test ${role}`,
      hashPassword(ROLE_TEST_PASSWORD),
      role,
      'idn-avery-morgan',
      'active',
      new Date().toISOString(),
    );
  }
  await h.login(username, ROLE_TEST_PASSWORD);
}

/** Create an isolated archive directory under the OS temp dir and point the app at it. */
export function makeArchiveDir(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'asg-audit-archive-'));
  process.env.ASG_AUDIT_ARCHIVE_DIR = dir;
  return dir;
}

export function cleanupArchiveDir(dir: string | null | undefined): void {
  delete process.env.ASG_AUDIT_ARCHIVE_DIR;
  if (dir) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // best-effort cleanup of our own temp dir only
    }
  }
}

export interface OpenedIncident {
  requestId: string;
  traceId: string;
  incidentId: string;
  threatId: string;
}

/** Drive a real blocked prompt-injection request and return the auto-opened incident. */
export async function openInjectionIncident(h: Harness, key: string, nonce: string): Promise<OpenedIncident> {
  const blocked = await h.chat(key, chatBody(MODELS.gpt52, injectionPrompt(nonce)));
  if (blocked.status !== 403) throw new Error(`expected blocked injection request, got HTTP ${blocked.status}: ${blocked.text.slice(0, 200)}`);
  const requestId = blocked.body.error.requestId as string;
  const traceId = blocked.body.error.traceId as string;
  const threat = h.one<{ id: string; incident_id: string | null }>('SELECT id, incident_id FROM threats WHERE request_id = ? ORDER BY rowid DESC LIMIT 1', requestId);
  if (!threat?.incident_id) throw new Error('blocked injection request did not auto-open an incident');
  return { requestId, traceId, incidentId: threat.incident_id, threatId: threat.id };
}

export async function heroKey(h: Harness): Promise<string> {
  return (await h.createAgentKey(AGENTS.atlas)).plaintext;
}
