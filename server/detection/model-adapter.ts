/**
 * V1.1 model-assisted detector adapter.
 *
 * Optional and disabled by default. When enabled, POSTs {text, direction} to a
 * configured classifier endpoint and strictly validates the response shape
 * {score: 0..1, labels: string[], confidence?: 0..1}.
 *
 * Any endpoint failure (timeout, non-2xx, invalid JSON, invalid shape, network
 * error) returns `failed: true`; the caller/gateway must fail closed. No raw
 * input text or endpoint response body is logged, echoed or persisted.
 */
import { MODEL_DETECTOR_ID, MODEL_REVIEW_RATIO } from './catalog';
import type { DetectionDirection, EnforcementAction, ModelAssistResult } from './types';

export interface ModelAdapterConfig {
  enabled: boolean;
  endpoint: string | null;
  timeoutMs: number;
  threshold: number;
}

export interface ModelAdapterInput {
  text: string;
  direction: DetectionDirection;
}

export type EndpointValidation = { ok: true; endpoint: string } | { ok: false; code: string; message: string };

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

export function isLoopbackHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (LOOPBACK_HOSTS.has(hostname.toLowerCase()) || LOOPBACK_HOSTS.has(host)) return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/**
 * Validate a detector endpoint URL:
 * - http only for loopback hosts; https for any host;
 * - no embedded credentials, no query string, no fragment (prevents secrets in URLs);
 * - absolute URL with a host, length <= 2048.
 */
export function validateDetectorEndpoint(raw: unknown): EndpointValidation {
  if (typeof raw !== 'string') return { ok: false, code: 'INVALID_ENDPOINT', message: 'endpoint must be a string URL.' };
  const value = raw.trim();
  if (value.length < 8 || value.length > 2048) return { ok: false, code: 'INVALID_ENDPOINT', message: 'endpoint must be between 8 and 2048 characters.' };
  let hasControl = false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f || /\s/.test(value[i])) { hasControl = true; break; }
  }
  if (hasControl) return { ok: false, code: 'INVALID_ENDPOINT', message: 'endpoint must not contain whitespace or control characters.' };
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return { ok: false, code: 'INVALID_ENDPOINT', message: 'endpoint must be an absolute http(s) URL.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, code: 'INVALID_ENDPOINT', message: 'endpoint must use http (loopback only) or https.' };
  }
  if (!parsed.hostname) return { ok: false, code: 'INVALID_ENDPOINT', message: 'endpoint must include a host.' };
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'INVALID_ENDPOINT', message: 'endpoint must not embed credentials; configure the classifier without URL userinfo.' };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, code: 'INVALID_ENDPOINT', message: 'endpoint must not include a query string or fragment (secrets must not be placed in the URL).' };
  }
  if (parsed.protocol === 'http:' && !isLoopbackHostname(parsed.hostname)) {
    return { ok: false, code: 'INVALID_ENDPOINT', message: 'plain http endpoints are allowed only for loopback hosts (localhost / 127.0.0.0/8 / ::1); use https otherwise.' };
  }
  return { ok: true, endpoint: parsed.toString() };
}

export function classifyModelScore(score: number, threshold: number): EnforcementAction {
  if (score >= threshold) return 'block';
  if (score >= threshold * MODEL_REVIEW_RATIO) return 'review';
  return 'allow';
}

function failure(failureCode: string, failureDetail: string, latencyMs: number, threshold: number | null, httpStatus?: number | null): ModelAssistResult {
  return {
    enabled: true,
    failed: true,
    failureCode,
    failureDetail,
    score: null,
    labels: [],
    confidence: null,
    latencyMs: Number(latencyMs.toFixed(3)),
    detectorId: MODEL_DETECTOR_ID,
    threshold,
    recommendedAction: 'block',
    httpStatus: httpStatus ?? null,
  };
}

/** Review text with the configured model-assisted endpoint. Never throws. */
export async function invokeModelDetector(config: ModelAdapterConfig, input: ModelAdapterInput): Promise<ModelAssistResult> {
  if (!config.enabled) {
    return {
      enabled: false,
      failed: false,
      score: null,
      labels: [],
      confidence: null,
      latencyMs: 0,
      detectorId: MODEL_DETECTOR_ID,
      threshold: null,
      recommendedAction: 'allow',
      httpStatus: null,
    };
  }
  const started = performance.now();
  const elapsed = (): number => Number((performance.now() - started).toFixed(3));

  const validated = validateDetectorEndpoint(config.endpoint ?? '');
  if (!validated.ok) {
    return failure('MODEL_ENDPOINT_INVALID', validated.message, elapsed(), config.threshold);
  }
  if (!Number.isFinite(config.timeoutMs) || config.timeoutMs < 1) {
    return failure('MODEL_CONFIG_INVALID', 'timeoutMs is not a positive number.', elapsed(), config.threshold);
  }
  if (!Number.isFinite(config.threshold) || config.threshold < 0 || config.threshold > 1) {
    return failure('MODEL_CONFIG_INVALID', 'threshold must be between 0 and 1.', elapsed(), config.threshold);
  }

  let response: Response;
  try {
    response = await fetch(validated.endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ text: input.text, direction: input.direction }),
      signal: AbortSignal.timeout(config.timeoutMs),
      redirect: 'error',
    });
  } catch (error) {
    const err = error as { name?: string; code?: string; cause?: { code?: string; name?: string } };
    const code = err?.cause?.code ?? err?.code ?? '';
    const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError' || /TIMEOUT/i.test(String(code));
    if (timedOut) {
      return failure('MODEL_TIMEOUT', `Model-assisted detector timed out after ${config.timeoutMs}ms.`, elapsed(), config.threshold);
    }
    return failure('MODEL_NETWORK_ERROR', `Model-assisted detector endpoint could not be reached (${String(code || err?.name || 'network error').slice(0, 60)}).`, elapsed(), config.threshold);
  }

  if (!response.ok) {
    // Drain/cancel the body without inspecting or logging it.
    try {
      await response.body?.cancel();
    } catch {
      // ignore
    }
    return failure('MODEL_HTTP_ERROR', `Model-assisted detector endpoint returned HTTP ${response.status}.`, elapsed(), config.threshold, response.status);
  }

  let rawText: string;
  try {
    rawText = await response.text();
  } catch (error) {
    const err = error as { name?: string; message?: string };
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') {
      return failure('MODEL_TIMEOUT', `Model-assisted detector timed out after ${config.timeoutMs}ms.`, elapsed(), config.threshold, response.status);
    }
    return failure('MODEL_NETWORK_ERROR', 'Model-assisted detector response could not be read.', elapsed(), config.threshold, response.status);
  }
  if (rawText.length > 100_000) {
    return failure('MODEL_INVALID_RESPONSE', 'Model-assisted detector response exceeded the 100 KB validation bound.', elapsed(), config.threshold, response.status);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return failure('MODEL_INVALID_JSON', 'Model-assisted detector returned a non-JSON body.', elapsed(), config.threshold, response.status);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return failure('MODEL_INVALID_RESPONSE', 'Model-assisted detector response must be a JSON object.', elapsed(), config.threshold, response.status);
  }
  const record = parsed as Record<string, unknown>;
  const score = record.score;
  if (typeof score !== 'number' || !Number.isFinite(score) || score < 0 || score > 1) {
    return failure('MODEL_INVALID_RESPONSE', 'Model-assisted detector response field "score" must be a finite number between 0 and 1.', elapsed(), config.threshold, response.status);
  }
  if (!Array.isArray(record.labels) || record.labels.some((label) => typeof label !== 'string')) {
    return failure('MODEL_INVALID_RESPONSE', 'Model-assisted detector response field "labels" must be an array of strings.', elapsed(), config.threshold, response.status);
  }
  if (record.labels.length > 50 || record.labels.some((label) => (label as string).length > 120)) {
    return failure('MODEL_INVALID_RESPONSE', 'Model-assisted detector response "labels" exceeded the validation bounds.', elapsed(), config.threshold, response.status);
  }
  let confidence: number | null = null;
  if (record.confidence !== undefined && record.confidence !== null) {
    if (typeof record.confidence !== 'number' || !Number.isFinite(record.confidence) || record.confidence < 0 || record.confidence > 1) {
      return failure('MODEL_INVALID_RESPONSE', 'Model-assisted detector response field "confidence" must be a number between 0 and 1 when present.', elapsed(), config.threshold, response.status);
    }
    confidence = record.confidence;
  }
  const labels = [...new Set((record.labels as string[]).map((label) => label.trim()).filter((label) => label.length > 0))].slice(0, 20);
  return {
    enabled: true,
    failed: false,
    score: Number(score.toFixed(4)),
    labels,
    confidence: confidence === null ? null : Number(confidence.toFixed(4)),
    latencyMs: elapsed(),
    detectorId: MODEL_DETECTOR_ID,
    threshold: config.threshold,
    recommendedAction: classifyModelScore(score, config.threshold),
    httpStatus: response.status,
  };
}
