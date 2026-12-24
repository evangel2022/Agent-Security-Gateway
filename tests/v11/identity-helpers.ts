/**
 * Shared helpers for the V1.1 identity tests (RBAC / MFA / OIDC / maker-checker).
 * Uses the V1.0 harness (isolated in-memory DB + ephemeral server per test).
 */
import { expect } from 'vitest';
import { createHarness, type Harness } from '../helpers/v1-harness';
import { generateTotp } from '../../server/security/totp';

export const USER_PASSWORD = 'Test-Password-2026!';
export const NEW_PASSWORD = 'Rotated-Password-2026!';

export interface TestSession {
  cookie: string;
  csrf: string;
  user: any;
  setCookie: string;
}

export interface UserHandle {
  user: any;
  password: string;
  session: TestSession;
}

export async function freshHarness(): Promise<Harness> {
  return createHarness();
}

export async function loginAs(h: Harness, username: string, password: string): Promise<TestSession> {
  const response = await h.api('/api/auth/login', { method: 'POST', body: { username, password } });
  if (response.status !== 200) throw new Error(`loginAs(${username}) failed: HTTP ${response.status} ${response.text.slice(0, 300)}`);
  const setCookie = (response.headers.getSetCookie?.() ?? []).find((value: string) => value.startsWith('asg_session=')) ?? '';
  return { cookie: setCookie.split(';')[0], csrf: response.body.csrfToken, user: response.body.user, setCookie };
}

/** Call an admin API as an explicit session (the harness session is left untouched). */
export async function as(
  h: Harness,
  session: TestSession,
  pathname: string,
  options: { method?: string; body?: unknown; csrf?: string | null; cookie?: string; origin?: string; headers?: Record<string, string> } = {},
): Promise<any> {
  return h.adminApi(pathname, {
    ...options,
    cookie: options.cookie ?? session.cookie,
    csrf: options.csrf === undefined ? session.csrf : options.csrf,
  });
}

export async function superAdminSession(h: Harness): Promise<TestSession> {
  return loginAs(h, h.config.adminUsername, h.config.adminPassword);
}

export async function createUser(
  h: Harness,
  actor: TestSession,
  input: { username: string; role: string; displayName?: string; email?: string; password?: string; generatePassword?: boolean; identityId?: string },
): Promise<{ user: any; password?: string; temporaryPassword?: string; response: any }> {
  const body: Record<string, unknown> = {
    username: input.username,
    displayName: input.displayName ?? input.username.replace(/[._-]/g, ' ').replace(/\b\w/g, (char) => char.toUpperCase()),
    role: input.role,
    ...(input.email !== undefined ? { email: input.email } : {}),
    ...(input.identityId !== undefined ? { identityId: input.identityId } : {}),
  };
  if (input.generatePassword) body.generatePassword = true;
  else body.password = input.password ?? USER_PASSWORD;
  const response = await as(h, actor, '/api/admin/users', { method: 'POST', body });
  if (response.status !== 201) throw new Error(`createUser(${input.username}) failed: HTTP ${response.status} ${response.text.slice(0, 300)}`);
  return {
    user: response.body.user,
    password: input.generatePassword ? response.body.temporaryPassword : input.password ?? USER_PASSWORD,
    temporaryPassword: response.body.temporaryPassword,
    response,
  };
}

export async function createAndLogin(
  h: Harness,
  actor: TestSession,
  input: { username: string; role: string; displayName?: string; email?: string; password?: string },
): Promise<UserHandle> {
  const { user, password } = await createUser(h, actor, input);
  const session = await loginAs(h, input.username, password as string);
  return { user, password: password as string, session };
}

/** Enroll TOTP MFA for a logged-in admin session; returns the pending/enrolled secret and recovery codes. */
export async function enrollMfa(h: Harness, session: TestSession, timestamp?: number): Promise<{ secret: string; recoveryCodes: string[]; code: string }> {
  const setup = await as(h, session, '/api/account/mfa/setup', { method: 'POST', body: {} });
  expect(setup.status, `mfa setup: ${setup.text.slice(0, 200)}`).toBe(200);
  const secret = setup.body.secret as string;
  const code = generateTotp(secret, timestamp !== undefined ? { timestamp } : {});
  const enable = await as(h, session, '/api/account/mfa/enable', { method: 'POST', body: { code } });
  expect(enable.status, `mfa enable: ${enable.text.slice(0, 200)}`).toBe(200);
  return { secret, recoveryCodes: enable.body.recoveryCodes, code };
}

/** Start an MFA login: returns the challenge token (asserts no session cookie is set). */
export async function startMfaLogin(h: Harness, username: string, password: string): Promise<{ challengeToken: string; expiresAt: string; response: any }> {
  const response = await h.api('/api/auth/login', { method: 'POST', body: { username, password } });
  expect(response.status, `mfa login start: ${response.text.slice(0, 200)}`).toBe(200);
  expect(response.body.mfaRequired).toBe(true);
  expect(response.body.challengeToken).toBeTruthy();
  const setCookies = response.headers.getSetCookie?.() ?? [];
  expect(setCookies.some((value: string) => value.startsWith('asg_session='))).toBe(false);
  return { challengeToken: response.body.challengeToken, expiresAt: response.body.expiresAt, response };
}

export async function completeMfaLogin(h: Harness, username: string, password: string, secret: string): Promise<TestSession> {
  const { challengeToken } = await startMfaLogin(h, username, password);
  const response = await h.api('/api/auth/mfa', { method: 'POST', body: { challengeToken, code: generateTotp(secret) } });
  expect(response.status, `mfa verify: ${response.text.slice(0, 200)}`).toBe(200);
  expect(response.body.authenticated).toBe(true);
  const setCookie = (response.headers.getSetCookie?.() ?? []).find((value: string) => value.startsWith('asg_session=')) ?? '';
  expect(setCookie).toMatch(/^asg_session=/);
  return { cookie: setCookie.split(';')[0], csrf: response.body.csrfToken, user: response.body.user, setCookie };
}

export function auditEvents(h: Harness, eventType: string): any[] {
  return h.all("SELECT * FROM audit_events WHERE event_type = ? ORDER BY id ASC", eventType);
}
