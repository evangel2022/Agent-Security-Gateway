/**
 * Local mock OpenID Connect identity provider for V1.1 SSO tests and local demos.
 *
 * NOT a production IdP: it auto-approves a configured test user, keeps authorization
 * codes in memory, signs RS256 ID tokens with an ephemeral key and supports explicit
 * test-only tampering hooks (wrong nonce/audience/issuer/expired/signature) used by
 * negative tests. Real enterprise IdPs are NOT_TESTED (no credentials).
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createHash, randomBytes } from 'node:crypto';
import { SignJWT, exportJWK, generateKeyPair, type JWTPayload } from 'jose';

export interface MockOidcUser {
  sub?: string;
  email: string;
  username?: string;
  name?: string;
  emailVerified?: boolean;
}

/** Test-only hooks that intentionally make the issued ID token invalid in a specific way. */
export interface MockOidcTamper {
  nonce?: boolean;
  audience?: string;
  issuer?: string;
  signature?: boolean;
  expired?: boolean;
}

export interface MockOidcIdpOptions {
  port?: number;
  users?: MockOidcUser[];
  clientId?: string;
  clientSecret?: string;
  idTokenLifetimeSeconds?: number;
  tamper?: MockOidcTamper;
  extraClaims?: Record<string, unknown>;
}

export interface MockOidcIdp {
  port: number;
  baseUrl: string;
  clientId: string;
  clientSecret: string;
  close(): Promise<void>;
}

interface AuthCodeRecord {
  clientId: string;
  redirectUri: string;
  nonce: string;
  codeChallenge: string;
  user: MockOidcUser;
  expiresAt: number;
}

const KEY_ID = 'mock-idp-rs256-1';
const DEFAULT_USERS: MockOidcUser[] = [
  { sub: 'mock-sub-001', email: 'oidc.user@example.test', username: 'oidc.user', name: 'OIDC Test User', emailVerified: true },
];
const DEFAULT_CLIENT_ID = 'asg-mock-client';
const DEFAULT_CLIENT_SECRET = 'asg-mock-client-secret';

function json(res: http.ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(payload) });
  res.end(payload);
}

function html(res: http.ServerResponse, status: number, body: string): void {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}

function isLoopbackHostname(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
}

async function readBody(req: http.IncomingMessage, limitBytes = 131_072): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buffer = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    total += buffer.length;
    if (total > limitBytes) throw new Error('request body too large');
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');
  if (left.length !== right.length) return false;
  // Lengths are equal here; timingSafeEqual via crypto would also work.
  let diff = 0;
  for (let i = 0; i < left.length; i += 1) diff |= left[i] ^ right[i];
  return diff === 0;
}

export async function startMockOidcIdp(options: MockOidcIdpOptions = {}): Promise<MockOidcIdp> {
  const users = options.users && options.users.length > 0 ? options.users : DEFAULT_USERS;
  const clientId = options.clientId ?? DEFAULT_CLIENT_ID;
  const clientSecret = options.clientSecret ?? DEFAULT_CLIENT_SECRET;
  const lifetime = options.idTokenLifetimeSeconds ?? 300;
  const { publicKey, privateKey } = await generateKeyPair('RS256', { extractable: true });
  const publicJwk = { ...(await exportJWK(publicKey)), kid: KEY_ID, alg: 'RS256', use: 'sig' };
  const codes = new Map<string, AuthCodeRecord>();
  let baseUrl = '';

  const selectUser = (hint: string | null): MockOidcUser | undefined => {
    if (!hint) return users[0];
    const needle = hint.trim().toLowerCase();
    return users.find((user) => (user.email ?? '').toLowerCase() === needle || (user.username ?? '').toLowerCase() === needle || (user.sub ?? '').toLowerCase() === needle);
  };

  const signIdToken = async (record: AuthCodeRecord): Promise<string> => {
    const now = Math.floor(Date.now() / 1000);
    const tamper = options.tamper ?? {};
    const claims: Record<string, unknown> = {
      iss: baseUrl,
      sub: record.user.sub ?? `mock-${record.user.username ?? record.user.email}`,
      aud: clientId,
      iat: now,
      exp: tamper.expired ? now - 60 : now + lifetime,
      email: record.user.email,
      email_verified: record.user.emailVerified ?? true,
      preferred_username: record.user.username ?? record.user.email.split('@')[0],
      name: record.user.name ?? record.user.username ?? record.user.email,
      nonce: record.nonce,
      ...(options.extraClaims ?? {}),
    };
    if (tamper.nonce) claims.nonce = 'tampered-nonce-value';
    if (tamper.audience) claims.aud = tamper.audience;
    if (tamper.issuer) claims.iss = tamper.issuer;
    let jwt = await new SignJWT(claims as JWTPayload)
      .setProtectedHeader({ alg: 'RS256', kid: KEY_ID, typ: 'JWT' })
      .sign(privateKey);
    if (tamper.signature) {
      // Flip one character in the middle of the signature segment (not the base64url padding bits).
      const dot = jwt.lastIndexOf('.');
      const signature = jwt.slice(dot + 1);
      const index = Math.min(10, signature.length - 2);
      const flipped = `${signature.slice(0, index)}${signature[index] === 'A' ? 'B' : 'A'}${signature.slice(index + 1)}`;
      jwt = `${jwt.slice(0, dot + 1)}${flipped}`;
    }
    return jwt;
  };

  const handler = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const url = new URL(req.url ?? '/', baseUrl || 'http://127.0.0.1');
      const pathname = url.pathname;

      if (method === 'GET' && pathname === '/.well-known/openid-configuration') {
        json(res, 200, {
          issuer: baseUrl,
          authorization_endpoint: `${baseUrl}/authorize`,
          token_endpoint: `${baseUrl}/token`,
          jwks_uri: `${baseUrl}/jwks`,
          response_types_supported: ['code'],
          subject_types_supported: ['public'],
          id_token_signing_alg_values_supported: ['RS256'],
          scopes_supported: ['openid', 'email', 'profile'],
          token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
          code_challenge_methods_supported: ['S256'],
          claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'nonce', 'email', 'email_verified', 'preferred_username', 'name'],
        });
        return;
      }
      if (method === 'GET' && pathname === '/jwks') {
        json(res, 200, { keys: [publicJwk] });
        return;
      }
      if (method === 'GET' && pathname === '/health') {
        json(res, 200, { status: 'ok', service: 'mock-oidc-idp', issuer: baseUrl, users: users.length });
        return;
      }
      if (method === 'GET' && pathname === '/authorize') {
        const query = url.searchParams;
        const linkClientId = query.get('client_id') ?? '';
        const redirectUri = query.get('redirect_uri') ?? '';
        const responseType = query.get('response_type') ?? '';
        const state = query.get('state') ?? '';
        const nonce = query.get('nonce') ?? '';
        const codeChallenge = query.get('code_challenge') ?? '';
        const codeChallengeMethod = query.get('code_challenge_method') ?? '';
        if (linkClientId !== clientId) {
          json(res, 400, { error: 'invalid_client', error_description: 'Unknown client_id.' });
          return;
        }
        let parsedRedirect: URL;
        try {
          parsedRedirect = new URL(redirectUri);
        } catch {
          json(res, 400, { error: 'invalid_request', error_description: 'redirect_uri is required.' });
          return;
        }
        if (parsedRedirect.protocol !== 'https:' && !(parsedRedirect.protocol === 'http:' && isLoopbackHostname(parsedRedirect.hostname))) {
          json(res, 400, { error: 'invalid_request', error_description: 'redirect_uri must be https or loopback http.' });
          return;
        }
        if (responseType !== 'code') {
          json(res, 400, { error: 'unsupported_response_type', error_description: 'Only response_type=code is supported.' });
          return;
        }
        if (!state || !nonce || !codeChallenge || codeChallengeMethod !== 'S256') {
          json(res, 400, { error: 'invalid_request', error_description: 'state, nonce and PKCE S256 code_challenge are required.' });
          return;
        }
        const interactive = query.get('interactive') === '1';
        const hint = query.get('user') ?? query.get('login_hint');
        if (interactive && !hint) {
          // Minimal consent / account chooser form for manual local demos.
          const options = users
            .map((user) => `<option value="${encodeURIComponent(user.email)}">${user.email.replace(/[<>&"]/g, '')}</option>`)
            .join('');
          const formQuery = new URLSearchParams();
          for (const key of ['client_id', 'redirect_uri', 'response_type', 'scope', 'state', 'nonce', 'code_challenge', 'code_challenge_method']) {
            const value = query.get(key);
            if (value !== null) formQuery.set(key, value);
          }
          html(
            res,
            200,
            `<!doctype html><html><head><meta charset="utf-8"><title>Mock OIDC IdP</title></head><body><h1>Mock OIDC IdP sign-in</h1><p>Local test identity provider — no real credentials.</p><form method="get" action="/authorize"><input type="hidden" name="interactive" value="1"><input type="hidden" name="client_id" value="${linkClientId.replace(/[<>&"]/g, '')}"><input type="hidden" name="redirect_uri" value="${redirectUri.replace(/[<>&"]/g, '')}"><input type="hidden" name="response_type" value="code"><input type="hidden" name="scope" value="${(query.get('scope') ?? 'openid email profile').replace(/[<>&"]/g, '')}"><input type="hidden" name="state" value="${state.replace(/[<>&"]/g, '')}"><input type="hidden" name="nonce" value="${nonce.replace(/[<>&"]/g, '')}"><input type="hidden" name="code_challenge" value="${codeChallenge.replace(/[<>&"]/g, '')}"><input type="hidden" name="code_challenge_method" value="S256"><label>Test user <select name="user">${options}</select></label> <button type="submit">Approve (auto)</button></form></body></html>`,
          );
          return;
        }
        const user = selectUser(hint);
        if (!user) {
          json(res, 400, { error: 'invalid_request', error_description: 'Unknown mock test user.' });
          return;
        }
        const code = randomBytes(24).toString('base64url');
        codes.set(code, { clientId, redirectUri, nonce, codeChallenge, user, expiresAt: Date.now() + 60_000 });
        // Bound the in-memory code store.
        if (codes.size > 500) {
          for (const [key, value] of codes) {
            if (value.expiresAt <= Date.now()) codes.delete(key);
          }
        }
        const target = new URL(redirectUri);
        target.searchParams.set('code', code);
        target.searchParams.set('state', state);
        res.writeHead(302, { Location: target.toString(), 'Cache-Control': 'no-store' });
        res.end();
        return;
      }
      if (method === 'POST' && pathname === '/token') {
        const raw = await readBody(req);
        const contentType = String(req.headers['content-type'] ?? '');
        let params: URLSearchParams;
        if (contentType.includes('application/json')) {
          const parsed = JSON.parse(raw || '{}') as Record<string, unknown>;
          params = new URLSearchParams(Object.entries(parsed).map(([key, value]) => [key, String(value)]));
        } else {
          params = new URLSearchParams(raw);
        }
        let presentedClientId = params.get('client_id') ?? '';
        let presentedSecret = params.get('client_secret') ?? '';
        const authorization = String(req.headers.authorization ?? '');
        if (authorization.toLowerCase().startsWith('basic ')) {
          const decoded = Buffer.from(authorization.slice(6).trim(), 'base64').toString('utf8');
          const separator = decoded.indexOf(':');
          if (separator >= 0) {
            presentedClientId = decodeURIComponent(decoded.slice(0, separator));
            presentedSecret = decodeURIComponent(decoded.slice(separator + 1));
          }
        }
        if (presentedClientId !== clientId || !safeEqual(presentedSecret, clientSecret)) {
          json(res, 401, { error: 'invalid_client', error_description: 'Client authentication failed.' });
          return;
        }
        if (params.get('grant_type') !== 'authorization_code') {
          json(res, 400, { error: 'unsupported_grant_type', error_description: 'Only authorization_code is supported.' });
          return;
        }
        const code = params.get('code') ?? '';
        const record = codes.get(code);
        if (!record || record.expiresAt <= Date.now()) {
          codes.delete(code);
          json(res, 400, { error: 'invalid_grant', error_description: 'Authorization code is invalid or expired.' });
          return;
        }
        // Authorization codes are single-use: consume before validating the rest.
        codes.delete(code);
        if ((params.get('redirect_uri') ?? '') !== record.redirectUri) {
          json(res, 400, { error: 'invalid_grant', error_description: 'redirect_uri does not match the authorization request.' });
          return;
        }
        const verifier = params.get('code_verifier') ?? '';
        const challenge = createHash('sha256').update(verifier, 'utf8').digest('base64url');
        if (!verifier || challenge !== record.codeChallenge) {
          json(res, 400, { error: 'invalid_grant', error_description: 'PKCE code_verifier does not match code_challenge.' });
          return;
        }
        const idToken = await signIdToken(record);
        json(res, 200, {
          access_token: randomBytes(24).toString('base64url'),
          token_type: 'Bearer',
          expires_in: lifetime,
          scope: 'openid email profile',
          id_token: idToken,
        });
        return;
      }
      json(res, 404, { error: 'not_found', error_description: `No mock IdP route for ${method} ${pathname}` });
    } catch (error) {
      json(res, 500, { error: 'server_error', error_description: error instanceof Error ? error.message.slice(0, 160) : 'Mock IdP error' });
    }
  };

  const server = http.createServer((req, res) => {
    void handler(req, res);
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 0, '127.0.0.1', () => resolve());
  });
  const address = server.address() as AddressInfo | null;
  const port = address?.port ?? options.port ?? 0;
  baseUrl = `http://127.0.0.1:${port}`;
  return {
    port,
    baseUrl,
    clientId,
    clientSecret,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeAllConnections?.();
    },
  };
}
