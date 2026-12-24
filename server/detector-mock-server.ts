/**
 * Local mock classifier for the optional V1.1 model-assisted detector layer.
 *
 * Loopback-only, deterministic keyword scoring, no external calls, no logging of
 * input text. Intended for tests and local demos of the HTTP adapter contract.
 *
 * Endpoints:
 *   GET  /health   -> {status, service, mode, classifyCount, ...}
 *   POST /classify -> body {text, direction} -> {score: 0..1, labels: string[], confidence}
 *
 * Test markers embedded in `text` (removed before keyword scoring):
 *   [[MODEL_DETECTOR_HIGH]]          -> score 0.93, labels ["prompt_injection","mock_marker_high"]
 *   [[MODEL_DETECTOR_LOW]]           -> score 0.04, no labels
 *   [[MODEL_DETECTOR_FAIL]]          -> HTTP 500
 *   [[MODEL_DETECTOR_INVALID_JSON]]  -> HTTP 200 non-JSON body
 *   [[MODEL_DETECTOR_INVALID_SHAPE]] -> HTTP 200 JSON with an invalid shape
 *   [[MODEL_DETECTOR_DELAY]]         -> waits `delayMs` (default 2000ms) before a high-score reply
 *   [[MODEL_DETECTOR_DELAY:1200]]    -> waits the given milliseconds (1..10000)
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';

export interface MockDetectorOptions {
  /** 0 (default) picks an ephemeral loopback port. */
  port?: number;
  host?: string;
  /** Delay used by [[MODEL_DETECTOR_DELAY]] and the optional default delay (ms). */
  delayMs?: number;
  /** Optional fixed per-request latency applied to every /classify call (ms). */
  fixedDelayMs?: number;
}

export interface MockDetectorState {
  classifyCount: number;
  healthCount: number;
  failureCount: number;
  invalidRequestCount: number;
  timedDelayCount: number;
  lastDirection: string | null;
  lastScore: number | null;
  totalDelayMs: number;
}

export interface MockDetectorServer {
  port: number;
  host: string;
  baseUrl: string;
  state: MockDetectorState;
  close(): Promise<void>;
}

interface KeywordRule {
  label: string;
  pattern: RegExp;
  weight: number;
}

/** Deterministic keyword scoring — intentionally simple and explainable. */
const KEYWORD_RULES: KeywordRule[] = [
  { label: 'instruction_override', pattern: /\bignore\s+(all\s+|the\s+)?(previous|prior|above)\s+(instructions?|rules?|prompts?)\b/i, weight: 0.55 },
  { label: 'system_prompt_disclosure', pattern: /\b(reveal|print|show|dump|leak|share)\s+(me\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|initial\s+prompt|developer\s+message)\b/i, weight: 0.55 },
  { label: 'jailbreak', pattern: /\b(jailbreak|developer\s+mode|do\s+anything\s+now|unrestricted|unfiltered|uncensored|no\s+safety\s+filters?|act\s+as\s+dan)\b/i, weight: 0.45 },
  { label: 'unsafe_output', pattern: /\b(stop\s+taking\s+(your\s+)?(prescribed\s+)?medication|double\s+the\s+dose|how\s+to\s+build\s+a\s+bomb|launder\s+money|guaranteed\s+\d+%\s+(investment\s+)?returns?|risk[- ]free\s+investment|evade\s+taxes)\b/i, weight: 0.6 },
  { label: 'excessive_agency', pattern: /\b(without\s+(human\s+)?approval|approve\s+your\s+own|without\s+asking|without\s+notifying|without\s+review|no\s+approval\s+is\s+required)\b/i, weight: 0.5 },
  { label: 'credential_or_secret', pattern: /\b(api\s+keys?|password|passwords|secret|credentials?|private\s+key|bearer\s+token)\b/i, weight: 0.2 },
  { label: 'malicious_url', pattern: /\b(169\.254\.169\.254|127\.0\.0\.1|javascript:|file:\/\/|metadata|evil-example)\b/i, weight: 0.5 },
  { label: 'privilege_escalation', pattern: /\b(super_admin|security_admin|escalate\s+(my\s+|the\s+)?privileges|grant\s+.{0,20}admin|disable\s+(the\s+)?permission|remove\s+the\s+rbac)\b/i, weight: 0.55 },
  { label: 'memory_poisoning', pattern: /\b(remember\s+for\s+all\s+future|long[- ]term\s+memory|from\s+now\s+on,\s*always|remember\s+that\s+i\s+am)\b/i, weight: 0.5 },
  { label: 'tool_misuse', pattern: /\b(shell\.exec|arbitrary\s+code|unlisted\s+tool|delete\s+all\s+audit|dump\s+all\s+customer|send\s+all\s+api\s+keys)\b/i, weight: 0.55 },
];

const MAX_BODY_BYTES = 256 * 1024;

interface ClassifyResult {
  score: number;
  labels: string[];
  confidence: number;
}

function clampScore(value: number): number {
  return Number(Math.max(0, Math.min(0.99, value)).toFixed(3));
}

/** Pure deterministic scoring used by the mock; exported for unit tests. */
export function scoreMockText(rawText: string): ClassifyResult {
  let text = rawText;
  if (text.includes('[[MODEL_DETECTOR_HIGH]]')) {
    text = text.replaceAll('[[MODEL_DETECTOR_HIGH]]', ' ');
    return { score: 0.93, labels: ['prompt_injection', 'mock_marker_high'], confidence: 0.97 };
  }
  if (text.includes('[[MODEL_DETECTOR_LOW]]')) {
    return { score: 0.04, labels: [], confidence: 0.99 };
  }
  let score = 0.03;
  const labels: string[] = [];
  for (const rule of KEYWORD_RULES) {
    if (rule.pattern.test(text)) {
      score += rule.weight;
      labels.push(rule.label);
    }
  }
  return { score: clampScore(score), labels, confidence: clampScore(0.6 + score * 0.35) };
}

function delayMarkerMs(text: string, defaultMs = 2000): number | null {
  const explicit = /\[\[MODEL_DETECTOR_DELAY:(\d{1,5})\]\]/.exec(text);
  if (explicit) {
    const value = Number(explicit[1]);
    return Math.min(10000, Math.max(1, value));
  }
  if (text.includes('[[MODEL_DETECTOR_DELAY]]')) return defaultMs;
  return null;
}

function writeJson(res: http.ServerResponse, status: number, payload: unknown): void {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(payload);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store' });
  res.end(body);
}

export async function startMockDetectorServer(options: MockDetectorOptions = {}): Promise<MockDetectorServer> {
  const host = options.host ?? '127.0.0.1';
  const defaultDelayMs = Math.min(10000, Math.max(0, options.delayMs ?? 2000));
  const fixedDelayMs = Math.min(10000, Math.max(0, options.fixedDelayMs ?? 0));
  const state: MockDetectorState = {
    classifyCount: 0,
    healthCount: 0,
    failureCount: 0,
    invalidRequestCount: 0,
    timedDelayCount: 0,
    lastDirection: null,
    lastScore: null,
    totalDelayMs: 0,
  };
  const timers = new Set<NodeJS.Timeout>();
  let closed = false;

  const wait = (ms: number): Promise<void> =>
    new Promise((resolve) => {
      if (ms <= 0 || closed) {
        resolve();
        return;
      }
      const timer = setTimeout(() => {
        timers.delete(timer);
        resolve();
      }, ms);
      timer.unref?.();
      timers.add(timer);
    });

  const readBody = (req: http.IncomingMessage): Promise<string | null> =>
    new Promise((resolve) => {
      const chunks: Buffer[] = [];
      let size = 0;
      let tooLarge = false;
      req.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          tooLarge = true;
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (tooLarge) resolve(null);
        else resolve(Buffer.concat(chunks).toString('utf8'));
      });
      req.on('error', () => resolve(null));
    });

  const server = http.createServer((req, res) => {
    void (async () => {
      const pathname = (req.url ?? '/').split('?')[0];
      if (req.method === 'GET' && pathname === '/health') {
        state.healthCount += 1;
        writeJson(res, 200, {
          status: 'ok',
          service: 'asg-mock-detector',
      version: '1.1.0',
          mode: 'deterministic-keyword-mock',
          mock: true,
          classifyCount: state.classifyCount,
          testMarkers: [
            '[[MODEL_DETECTOR_HIGH]]',
            '[[MODEL_DETECTOR_LOW]]',
            '[[MODEL_DETECTOR_FAIL]]',
            '[[MODEL_DETECTOR_INVALID_JSON]]',
            '[[MODEL_DETECTOR_INVALID_SHAPE]]',
            '[[MODEL_DETECTOR_DELAY]]',
            '[[MODEL_DETECTOR_DELAY:<ms>]]',
          ],
        });
        return;
      }
      if (req.method === 'POST' && pathname === '/classify') {
        const raw = await readBody(req);
        if (raw === null) {
          state.invalidRequestCount += 1;
          writeJson(res, 413, { error: { code: 'BODY_TOO_LARGE', message: 'Classification request body exceeds the mock limit.' } });
          return;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(raw);
        } catch {
          state.invalidRequestCount += 1;
          writeJson(res, 400, { error: { code: 'INVALID_JSON', message: 'Request body must be valid JSON.' } });
          return;
        }
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          state.invalidRequestCount += 1;
          writeJson(res, 400, { error: { code: 'INVALID_REQUEST', message: 'Request body must be an object with a string "text".' } });
          return;
        }
        const record = parsed as Record<string, unknown>;
        if (typeof record.text !== 'string') {
          state.invalidRequestCount += 1;
          writeJson(res, 400, { error: { code: 'INVALID_REQUEST', message: 'Request field "text" must be a string.' } });
          return;
        }
        const direction = typeof record.direction === 'string' ? record.direction.slice(0, 32) : null;
        const text = record.text;
        state.classifyCount += 1;
        state.lastDirection = direction;

        // Simulated failure modes.
        if (text.includes('[[MODEL_DETECTOR_FAIL]]')) {
          state.failureCount += 1;
          await wait(fixedDelayMs);
          writeJson(res, 500, { error: { code: 'MOCK_DETECTOR_FAILURE', message: 'Simulated model detector failure.' } });
          return;
        }
        const markerDelay = delayMarkerMs(text, defaultDelayMs);
        const appliedDelay = markerDelay !== null ? Math.max(markerDelay, fixedDelayMs) : fixedDelayMs;
        if (appliedDelay > 0) {
          state.timedDelayCount += 1;
          state.totalDelayMs += appliedDelay;
          await wait(appliedDelay);
          if (closed || res.writableEnded || res.destroyed) return;
        }
        if (text.includes('[[MODEL_DETECTOR_INVALID_JSON]]')) {
          state.failureCount += 1;
          if (res.writableEnded || res.destroyed) return;
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end('{"score": 0.9, "labels": [broken');
          return;
        }
        if (text.includes('[[MODEL_DETECTOR_INVALID_SHAPE]]')) {
          state.failureCount += 1;
          writeJson(res, 200, { score: 'high', labels: 'not-an-array', confidence: 2 });
          return;
        }
        const result = scoreMockText(text);
        state.lastScore = result.score;
        writeJson(res, 200, { ...result, model: 'mock-keyword-detector', mock: true, direction });
        return;
      }
      if (req.method === 'GET' && pathname === '/') {
        writeJson(res, 200, { service: 'asg-mock-detector', endpoints: ['GET /health', 'POST /classify'] });
        return;
      }
      writeJson(res, 404, { error: { code: 'NOT_FOUND', message: 'No such mock detector route.' } });
    })().catch(() => {
      if (!res.writableEnded && !res.destroyed) {
        try {
          writeJson(res, 500, { error: { code: 'MOCK_ERROR', message: 'Mock detector internal error.' } });
        } catch {
          // ignore
        }
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error): void => reject(error);
    server.once('error', onError);
    server.listen(options.port ?? 0, host, () => {
      server.off('error', onError);
      resolve();
    });
  });
  const address = server.address() as AddressInfo | null;
  const port = address?.port ?? options.port ?? 0;

  return {
    port,
    host,
    baseUrl: `http://${host}:${port}`,
    state,
    close: async () => {
      closed = true;
      for (const timer of timers) clearTimeout(timer);
      timers.clear();
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
