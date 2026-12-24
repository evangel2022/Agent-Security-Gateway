import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  apiErrorMessage,
  apiPost,
  apiRequest,
  setApiCsrfToken,
  setApiUnauthorizedHandler,
} from './api';

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

describe('V1 API client', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
    setApiCsrfToken(null);
    setApiUnauthorizedHandler(null);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setApiCsrfToken(null);
    setApiUnauthorizedHandler(null);
  });

  it('sends credentials, JSON body and the per-session CSRF header on mutations', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { policy: { id: 'pol-1' } }));
    setApiCsrfToken('csrf-abc');
    const result = await apiPost<{ policy: { id: string } }>('/api/policies/pol-1', { enabled: false });

    expect(result.policy.id).toBe('pol-1');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/policies/pol-1');
    expect(init?.method).toBe('POST');
    expect(init?.credentials).toBe('same-origin');
    const headers = init?.headers as Record<string, string>;
    expect(headers['X-ASG-CSRF']).toBe('csrf-abc');
    expect(headers['Content-Type']).toBe('application/json');
    expect(JSON.parse(String(init?.body))).toEqual({ enabled: false });
  });

  it('does not attach CSRF headers to GET requests and never attaches a stale token', async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { ok: true }));
    await apiRequest('/api/bootstrap');
    const headers = fetchMock.mock.calls[0][1]?.headers as Record<string, string>;
    expect(headers['X-ASG-CSRF']).toBeUndefined();

    fetchMock.mockResolvedValueOnce(jsonResponse(200, { ok: true }));
    await apiPost('/api/audit/verify', {});
    const mutatingHeaders = fetchMock.mock.calls[1][1]?.headers as Record<string, string>;
    expect(mutatingHeaders['X-ASG-CSRF']).toBeUndefined();
  });

  it('normalizes the backend error envelope into an ApiError', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(409, { error: { code: 'APPROVAL_NOT_PENDING', message: 'Approval is already approved.' } }),
    );
    await expect(apiPost('/api/approvals/apr-1/decision', { decision: 'approved', note: 'x' })).rejects.toMatchObject({
      name: 'ApiError',
      status: 409,
      code: 'APPROVAL_NOT_PENDING',
      message: 'Approval is already approved.',
    });
  });

  it('reports validation errors with their backend message', async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(400, { error: { code: 'CLOSE_NOTE_REQUIRED', message: 'A close reason is required when resolving an incident.' } }),
    );
    try {
      await apiPost('/api/incidents/inc-1', { status: 'resolved' });
      throw new Error('expected rejection');
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      expect(apiErrorMessage(error)).toBe('A close reason is required when resolving an incident.');
    }
  });

  it('clears CSRF state and notifies the auth layer on 401', async () => {
    const onUnauthorized = vi.fn();
    setApiCsrfToken('csrf-abc');
    setApiUnauthorizedHandler(onUnauthorized);
    fetchMock.mockResolvedValueOnce(jsonResponse(401, { error: { code: 'UNAUTHENTICATED', message: 'Administrator session required.' } }));

    await expect(apiRequest('/api/bootstrap')).rejects.toMatchObject({ status: 401, code: 'UNAUTHENTICATED' });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);

    // The stale token must not be re-used on a later request.
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { ok: true }));
    await apiPost('/api/audit/verify', {});
    const headers = fetchMock.mock.calls[1][1]?.headers as Record<string, string>;
    expect(headers['X-ASG-CSRF']).toBeUndefined();
  });

  it('does not invoke the auth handler for skipped 401 probes such as login', async () => {
    const onUnauthorized = vi.fn();
    setApiUnauthorizedHandler(onUnauthorized);
    fetchMock.mockResolvedValueOnce(jsonResponse(401, { error: { code: 'INVALID_CREDENTIALS', message: 'Invalid username or password.' } }));

    await expect(
      apiRequest('/api/auth/login', { method: 'POST', body: { username: 'a', password: 'b' }, skipUnauthorizedHandler: true }),
    ).rejects.toMatchObject({ status: 401, code: 'INVALID_CREDENTIALS' });
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('surfaces network failures as a typed error with a helpful message', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    await expect(apiRequest('/api/bootstrap')).rejects.toMatchObject({ status: 0, code: 'NETWORK_ERROR' });
  });
});
