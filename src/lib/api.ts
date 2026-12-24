/* -------------------------------------------------------------------------- */
/*  Same-origin API client for the local V1 admin backend.                    */
/*  - sends the HttpOnly session cookie (credentials: same-origin)            */
/*  - attaches the per-session CSRF header on mutating requests               */
/*  - normalizes the backend { error: { code, message, details } } envelope   */
/*  - notifies the AuthProvider on 401 so the console can redirect to /login  */
/* -------------------------------------------------------------------------- */

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const MUTATING_METHODS = new Set(['POST', 'PATCH', 'PUT', 'DELETE']);

let csrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setApiCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function setApiUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export interface ApiRequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  body?: unknown;
  /** Do not invoke the global 401 handler (used by /api/auth/login and /me probes). */
  skipUnauthorizedHandler?: boolean;
  signal?: AbortSignal;
}

function extractError(payload: unknown, status: number): { code: string; message: string; details?: unknown } {
  if (payload && typeof payload === 'object') {
    const record = payload as Record<string, unknown>;
    const nested = record.error;
    if (nested && typeof nested === 'object') {
      const error = nested as Record<string, unknown>;
      return {
        code: typeof error.code === 'string' ? error.code : `HTTP_${status}`,
        message: typeof error.message === 'string' ? error.message : `Request failed with HTTP ${status}.`,
        details: error.details,
      };
    }
    if (typeof record.message === 'string') {
      return { code: typeof record.code === 'string' ? record.code : `HTTP_${status}`, message: record.message };
    }
  }
  return { code: `HTTP_${status}`, message: `Request failed with HTTP ${status}.` };
}

export async function apiRequest<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (options.body !== undefined) headers['Content-Type'] = 'application/json';
  if (MUTATING_METHODS.has(method) && csrfToken) headers['X-ASG-CSRF'] = csrfToken;

  let response: Response;
  try {
    response = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiError(0, 'NETWORK_ERROR', 'The local gateway could not be reached. Check that the backend is running on 127.0.0.1:8787.');
  }

  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text) as unknown;
    } catch {
      payload = null;
    }
  }

  if (response.status === 401) {
    if (!options.skipUnauthorizedHandler) {
      csrfToken = null;
      unauthorizedHandler?.();
    }
    const parsed = extractError(payload, 401);
    throw new ApiError(401, parsed.code, parsed.message, parsed.details);
  }

  if (!response.ok) {
    const parsed = extractError(payload, response.status);
    throw new ApiError(response.status, parsed.code, parsed.message, parsed.details);
  }

  return payload as T;
}

export function apiGet<T>(path: string, options: Omit<ApiRequestOptions, 'method' | 'body'> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: 'GET' });
}

export function apiPost<T>(path: string, body: unknown = {}, options: Omit<ApiRequestOptions, 'method' | 'body'> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: 'POST', body });
}

export function apiPatch<T>(path: string, body: unknown, options: Omit<ApiRequestOptions, 'method' | 'body'> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: 'PATCH', body });
}

export function apiPut<T>(path: string, body: unknown, options: Omit<ApiRequestOptions, 'method' | 'body'> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: 'PUT', body });
}

export function apiDelete<T>(path: string, options: Omit<ApiRequestOptions, 'method' | 'body'> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: 'DELETE' });
}

export function apiErrorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return 'Unexpected error. Nothing was changed.';
}

export function apiErrorCode(error: unknown): string | null {
  return error instanceof ApiError ? error.code : null;
}
