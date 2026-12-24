/**
 * OpenAI-compatible provider adapter (V1.1, provider-v11).
 *
 * One small, auditable transport layer used by the chat gateway for both
 * V1.0 config fallback traffic and V1.1 per-provider connections:
 *   - non-streaming JSON completions
 *   - SSE (`text/event-stream`) completions, assembled and inspected before
 *     any bytes are released to the client
 *   - health checks (`GET {baseUrl}/models`)
 *   - timeout (overall + connect), client abort, no redirect following,
 *     bounded response reading and explicit error classification
 *
 * No retry / failover logic lives here: a failed call is reported once and is
 * never replayed. Upstream error bodies are never echoed to clients or logs.
 */
import { randomId } from '../security/crypto';

export interface ProviderMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
}

export interface ProviderCompletionRequest {
  /** Model name sent upstream (models.upstream_model). */
  model: string;
  /** Client-facing model id used for response.model and token fallbacks. Defaults to `model`. */
  clientModel?: string;
  messages: ProviderMessage[];
  stream: boolean;
  temperature?: number;
  max_tokens?: number;
}

export interface ProviderToolCall {
  name: string;
  id?: string;
}

export interface ProviderUsage {
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
}

export interface ProviderCompletion {
  id: string;
  model: string;
  created: number;
  content: string;
  toolCalls: ProviderToolCall[];
  finishReason: string;
  usage: ProviderUsage;
}

export interface OpenAICompatibleProviderOptions {
  /** Base URL without trailing slash, e.g. `https://api.openai.com/v1` or `http://127.0.0.1:8092/v1`. */
  baseUrl: string;
  apiKey?: string | null;
  /** Overall request deadline in milliseconds. */
  timeoutMs: number;
  /** Deadline for receiving response headers; defaults to min(timeoutMs, timeoutMs). */
  connectTimeoutMs?: number;
  /** Maximum accepted 2xx response body size in bytes (default 4 MB, same as V1.0). */
  maxResponseBytes?: number;
  requestId?: string;
  traceId?: string;
}

export type ProviderErrorKind =
  | 'timeout'
  | 'aborted'
  | 'http'
  | 'network'
  | 'invalid_response'
  | 'too_large'
  | 'redirect';

export class ProviderRequestError extends Error {
  readonly kind: ProviderErrorKind;
  readonly status: number | null;

  constructor(kind: ProviderErrorKind, message: string, status: number | null = null) {
    super(message);
    this.name = 'ProviderRequestError';
    this.kind = kind;
    this.status = status;
  }
}

export const DEFAULT_MAX_RESPONSE_BYTES = 4_000_000;
export const MAX_HEALTH_RESPONSE_BYTES = 1_000_000;
const MAX_ERROR_BODY_BYTES = 16_384;

export interface ProviderHealthResult {
  healthy: boolean;
  httpStatus: number | null;
  latencyMs: number;
  errorCode: string | null;
  error: string | null;
  checkedAt: string;
}

interface RawResponse {
  status: number;
  contentType: string;
  body: string;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function normalizeBaseUrl(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, '');
}

/**
 * Reads a response body with a hard byte cap. For 2xx success bodies exceeding
 * the cap we throw `too_large`; for error bodies we truncate and discard the
 * remainder so a hostile upstream cannot exhaust gateway memory.
 */
async function readBody(response: Response, maxBytes: number, truncate: boolean): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        if (!truncate) {
          try {
            await reader.cancel();
          } catch {
            // best-effort cancel of the oversized stream
          }
          throw new ProviderRequestError('too_large', `upstream response exceeded ${maxBytes} byte safety limit`);
        }
        // Error bodies are diagnostic only: keep the prefix, drop the rest.
        const remaining = maxBytes - (total - value.byteLength);
        if (remaining > 0) chunks.push(Buffer.from(value.subarray(0, remaining)));
        try {
          await reader.cancel();
        } catch {
          // best-effort cancel
        }
        break;
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // reader may already be closed/cancelled
    }
  }
  return Buffer.concat(chunks).toString('utf8');
}

export class OpenAICompatibleProvider {
  readonly baseUrl: string;
  private readonly apiKey: string | null;
  private readonly timeoutMs: number;
  private readonly connectTimeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly requestId: string | undefined;
  private readonly traceId: string | undefined;

  constructor(options: OpenAICompatibleProviderOptions) {
    this.baseUrl = normalizeBaseUrl(options.baseUrl);
    const key = (options.apiKey ?? '').trim();
    this.apiKey = key || null;
    this.timeoutMs = Math.max(1, Math.floor(options.timeoutMs));
    const connect = options.connectTimeoutMs === undefined ? this.timeoutMs : Math.max(1, Math.floor(options.connectTimeoutMs));
    // A connect deadline longer than the overall deadline is meaningless.
    this.connectTimeoutMs = Math.min(connect, this.timeoutMs);
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.requestId = options.requestId;
    this.traceId = options.traceId;
  }

  /**
   * Performs one HTTP request. Timeout, client abort and bounded body reading
   * are handled here so callers only have to classify the thrown error.
   * Non-2xx/3xx responses are returned (with a truncated body) rather than thrown.
   */
  private async performRequest(
    url: string,
    init: { method: 'GET' | 'POST'; headers: Record<string, string>; body?: string },
    signal: AbortSignal | undefined,
    maxBytes: number,
  ): Promise<RawResponse> {
    const controller = new AbortController();
    let timedOut = false;
    let connectTimedOut = false;
    let clientAborted = false;
    let headersReceived = false;

    const onExternalAbort = (): void => {
      clientAborted = true;
      controller.abort();
    };
    if (signal?.aborted) {
      clientAborted = true;
      controller.abort();
    } else {
      signal?.addEventListener('abort', onExternalAbort, { once: true });
    }

    const connectTimer = setTimeout(() => {
      if (!headersReceived && !timedOut) {
        timedOut = true;
        connectTimedOut = true;
        controller.abort();
      }
    }, this.connectTimeoutMs);
    const totalTimer = setTimeout(() => {
      if (!timedOut) {
        timedOut = true;
        controller.abort();
      }
    }, this.timeoutMs);

    try {
      const response = await fetch(url, {
        method: init.method,
        headers: init.headers,
        ...(init.body !== undefined ? { body: init.body } : {}),
        signal: controller.signal,
        redirect: 'manual',
      });
      headersReceived = true;
      clearTimeout(connectTimer);
      const contentType = response.headers.get('content-type') ?? '';
      if (response.status >= 300 && response.status < 400) {
        // Never follow upstream redirects (SSRF / credential-forwarding boundary).
        try {
          await response.body?.cancel();
        } catch {
          // ignore cancel failures
        }
        return { status: response.status, contentType, body: '' };
      }
      if (!response.ok) {
        let body = '';
        try {
          body = await readBody(response, MAX_ERROR_BODY_BYTES, true);
        } catch {
          body = '';
        }
        return { status: response.status, contentType, body };
      }
      const body = await readBody(response, maxBytes, false);
      return { status: response.status, contentType, body };
    } catch (error) {
      if (error instanceof ProviderRequestError) throw error;
      if (clientAborted) throw new ProviderRequestError('aborted', 'client aborted the upstream request');
      if (timedOut) {
        throw new ProviderRequestError('timeout', connectTimedOut ? 'upstream connection timed out' : 'upstream request timed out');
      }
      throw new ProviderRequestError('network', 'upstream network request failed');
    } finally {
      clearTimeout(connectTimer);
      clearTimeout(totalTimer);
      signal?.removeEventListener('abort', onExternalAbort);
    }
  }

  /** One non-streaming or SSE chat completion. No retries; one POST only. */
  async chatCompletion(request: ProviderCompletionRequest, options: { signal?: AbortSignal } = {}): Promise<ProviderCompletion> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: request.stream ? 'text/event-stream' : 'application/json',
    };
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    if (this.requestId) headers['X-ASG-Request-Id'] = this.requestId;
    if (this.traceId) headers['X-ASG-Trace-Id'] = this.traceId;

    const upstreamBody: Record<string, unknown> = {
      model: request.model,
      messages: request.messages,
      stream: request.stream,
    };
    if (request.temperature !== undefined) upstreamBody.temperature = request.temperature;
    if (request.max_tokens !== undefined) upstreamBody.max_tokens = request.max_tokens;

    const raw = await this.performRequest(
      `${this.baseUrl}/chat/completions`,
      { method: 'POST', headers, body: JSON.stringify(upstreamBody) },
      options.signal,
      this.maxResponseBytes,
    );

    if (raw.status >= 300 && raw.status < 400) {
      throw new ProviderRequestError('redirect', 'upstream redirect is not followed', raw.status);
    }
    if (raw.status < 200 || raw.status >= 300) {
      // Deliberately do not propagate the upstream error body or its message.
      throw new ProviderRequestError('http', `upstream returned HTTP ${raw.status}`, raw.status);
    }

    const clientModel = request.clientModel ?? request.model;
    const streamMode = request.stream && (raw.contentType.includes('text/event-stream') || raw.body.trimStart().startsWith('data:'));
    try {
      return streamMode
        ? parseSseCompletion(raw.body, clientModel, clientModel)
        : parseJsonCompletion(raw.body, clientModel, clientModel);
    } catch (error) {
      if (error instanceof ProviderRequestError) throw error;
      throw new ProviderRequestError('invalid_response', 'upstream returned an invalid chat completion');
    }
  }

  /**
   * Real provider health check: `GET {baseUrl}/models` with the configured
   * bearer key (if any). A 2xx response must be parseable JSON to count as
   * healthy, so an HTML/SPA fallback page cannot masquerade as a model list.
   */
  async healthCheck(options: { signal?: AbortSignal } = {}): Promise<ProviderHealthResult> {
    const checkedAt = new Date().toISOString();
    const startedAt = performance.now();
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    if (this.requestId) headers['X-ASG-Request-Id'] = this.requestId;
    if (this.traceId) headers['X-ASG-Trace-Id'] = this.traceId;
    try {
      const raw = await this.performRequest(`${this.baseUrl}/models`, { method: 'GET', headers }, options.signal, MAX_HEALTH_RESPONSE_BYTES);
      const latencyMs = Math.round(performance.now() - startedAt);
      if (raw.status >= 300 && raw.status < 400) {
        return { healthy: false, httpStatus: raw.status, latencyMs, errorCode: 'PROVIDER_REDIRECT_BLOCKED', error: 'Health check received an upstream redirect; redirects are not followed.', checkedAt };
      }
      if (raw.status < 200 || raw.status >= 300) {
        const errorCode = raw.status === 401 || raw.status === 403 ? 'PROVIDER_AUTH_FAILED' : raw.status === 429 ? 'PROVIDER_RATE_LIMITED' : 'PROVIDER_HTTP_ERROR';
        return { healthy: false, httpStatus: raw.status, latencyMs, errorCode, error: `Health check returned HTTP ${raw.status}.`, checkedAt };
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw.body);
      } catch {
        return { healthy: false, httpStatus: raw.status, latencyMs, errorCode: 'PROVIDER_INVALID_RESPONSE', error: 'Health check response was not valid JSON.', checkedAt };
      }
      if (parsed === null || typeof parsed !== 'object') {
        return { healthy: false, httpStatus: raw.status, latencyMs, errorCode: 'PROVIDER_INVALID_RESPONSE', error: 'Health check response was not a JSON object.', checkedAt };
      }
      return { healthy: true, httpStatus: raw.status, latencyMs, errorCode: null, error: null, checkedAt };
    } catch (error) {
      const latencyMs = Math.round(performance.now() - startedAt);
      if (error instanceof ProviderRequestError) {
        if (error.kind === 'timeout') {
          return { healthy: false, httpStatus: null, latencyMs, errorCode: 'PROVIDER_TIMEOUT', error: 'Health check timed out.', checkedAt };
        }
        if (error.kind === 'too_large') {
          return { healthy: false, httpStatus: null, latencyMs, errorCode: 'PROVIDER_INVALID_RESPONSE', error: 'Health check response exceeded the safety limit.', checkedAt };
        }
        if (error.kind === 'aborted') {
          return { healthy: false, httpStatus: null, latencyMs, errorCode: 'PROVIDER_TIMEOUT', error: 'Health check was aborted.', checkedAt };
        }
      }
      return { healthy: false, httpStatus: null, latencyMs, errorCode: 'PROVIDER_UNREACHABLE', error: 'Provider could not be reached.', checkedAt };
    }
  }
}

/**
 * Parses a non-streaming OpenAI-compatible chat completion. A response without
 * a non-empty `choices` array and a `message` object is rejected as malformed
 * instead of being reported as an empty successful completion.
 */
export function parseJsonCompletion(text: string, model: string, requestedModel: string = model): ProviderCompletion {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new ProviderRequestError('invalid_response', 'upstream returned invalid JSON');
  }
  const record = asRecord(data);
  if (!record) throw new ProviderRequestError('invalid_response', 'upstream returned an invalid chat completion');
  const choices = Array.isArray(record.choices) ? record.choices : [];
  const first = asRecord(choices[0]);
  if (!first) throw new ProviderRequestError('invalid_response', 'upstream returned an invalid chat completion');
  const message = asRecord(first.message);
  if (!message) throw new ProviderRequestError('invalid_response', 'upstream returned an invalid chat completion');
  const content = typeof message.content === 'string' ? message.content : '';
  const toolCalls = Array.isArray(message.tool_calls)
    ? message.tool_calls.map((item) => {
        const call = asRecord(item) ?? {};
        const fn = asRecord(call.function) ?? {};
        return { name: String(fn.name ?? 'unknown_tool'), id: typeof call.id === 'string' ? call.id : undefined };
      })
    : [];
  const usageRecord = asRecord(record.usage) ?? {};
  return {
    id: typeof record.id === 'string' ? record.id : `chatcmpl-${randomId('', 5).slice(1)}`,
    model,
    created: typeof record.created === 'number' ? record.created : Math.floor(Date.now() / 1000),
    content,
    toolCalls,
    finishReason: typeof first.finish_reason === 'string' ? first.finish_reason : toolCalls.length ? 'tool_calls' : 'stop',
    usage: {
      prompt_tokens: Number(usageRecord.prompt_tokens ?? Math.ceil(requestedModel.length)),
      completion_tokens: Number(usageRecord.completion_tokens ?? Math.ceil(content.length / 4)),
      total_tokens: Number(usageRecord.total_tokens ?? Math.ceil((content.length + requestedModel.length) / 4)),
    },
  };
}

/**
 * Assembles an OpenAI-compatible SSE stream into one completion. Malformed
 * data lines are skipped (matching V1.0), but a stream with no parseable
 * choice chunk is rejected as empty/malformed.
 */
export function parseSseCompletion(text: string, model: string, requestedModel: string = model): ProviderCompletion {
  let content = '';
  let id = `chatcmpl-${randomId('', 5).slice(1)}`;
  let created = Math.floor(Date.now() / 1000);
  let finishReason = 'stop';
  const toolCalls: ProviderToolCall[] = [];
  let usage: ProviderUsage | null = null;
  let sawChoice = false;
  const lines = text.split(/\r?\n/);
  for (const line of lines) {
    if (!line.startsWith('data:')) continue;
    const payload = line.slice(5).trim();
    if (!payload || payload === '[DONE]') continue;
    let chunk: Record<string, unknown>;
    try {
      const parsed = JSON.parse(payload) as unknown;
      const record = asRecord(parsed);
      if (!record) continue;
      chunk = record;
    } catch {
      continue;
    }
    if (typeof chunk.id === 'string') id = chunk.id;
    if (typeof chunk.created === 'number') created = chunk.created;
    const choices = Array.isArray(chunk.choices) ? chunk.choices : [];
    if (choices.length > 0) sawChoice = true;
    const first = asRecord(choices[0]) ?? {};
    const delta = asRecord(first.delta) ?? {};
    if (typeof delta.content === 'string') content += delta.content;
    if (Array.isArray(delta.tool_calls)) {
      for (const item of delta.tool_calls) {
        const call = asRecord(item) ?? {};
        const fn = asRecord(call.function) ?? {};
        if (typeof fn.name === 'string' && fn.name) toolCalls.push({ name: fn.name, id: typeof call.id === 'string' ? call.id : undefined });
      }
    }
    if (typeof first.finish_reason === 'string' && first.finish_reason) finishReason = first.finish_reason;
    if (asRecord(chunk.usage)) {
      const u = asRecord(chunk.usage) as Record<string, unknown>;
      usage = { prompt_tokens: Number(u.prompt_tokens ?? 0), completion_tokens: Number(u.completion_tokens ?? 0), total_tokens: Number(u.total_tokens ?? 0) };
    }
  }
  if (!sawChoice) throw new ProviderRequestError('invalid_response', 'upstream returned an empty or malformed event stream');
  if (!usage) {
    usage = {
      prompt_tokens: Math.ceil(requestedModel.length / 4),
      completion_tokens: Math.ceil(content.length / 4),
      total_tokens: Math.ceil((content.length + requestedModel.length) / 4),
    };
  }
  return { id, model, created, content, toolCalls, finishReason, usage };
}

/**
 * Builds the gateway's client-facing SSE response from the inspected/redacted
 * final content (streaming is never relayed byte-for-byte from upstream).
 */
export function buildSseResponse(input: { id: string; created: number; model: string; content: string; finishReason: string; usage: ProviderUsage }): string {
  const chunks: string[] = [];
      const base = { id: input.id, object: 'chat.completion.chunk', created: input.created, model: input.model, system_fingerprint: 'asg-v1.1.0' };
  const emit = (payload: Record<string, unknown>): void => {
    chunks.push(`data: ${JSON.stringify(payload)}\n\n`);
  };
  emit({ ...base, choices: [{ index: 0, delta: { role: 'assistant', content: '' }, finish_reason: null }] });
  const size = 48;
  for (let index = 0; index < input.content.length; index += size) {
    emit({ ...base, choices: [{ index: 0, delta: { content: input.content.slice(index, index + size) }, finish_reason: null }] });
  }
  emit({ ...base, choices: [{ index: 0, delta: {}, finish_reason: input.finishReason }], usage: input.usage });
  chunks.push('data: [DONE]\n\n');
  return chunks.join('');
}
