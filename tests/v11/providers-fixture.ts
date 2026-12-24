/**
 * Local OpenAI-compatible fixture server used by the V1.1 provider tests.
 * Loopback only (127.0.0.1, ephemeral port); never makes outbound calls.
 *
 * Markers in the last user message select deterministic behaviours so the
 * gateway/adapter error mapping, streaming and boundary tests can be exercised
 * without any real provider credentials.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';

export interface OpenAIFixtureOptions {
  /** Short label included in replies so tests can tell fixtures apart. */
  id: string;
  /** Path prefix for the OpenAI-compatible API (default `/v1`). */
  basePath?: string;
  /** If set, every `/models` and `/chat/completions` call requires this bearer key. */
  apiKey?: string;
  healthMode?: 'ok' | '429' | '500' | 'invalid-json' | 'redirect';
  healthDelayMs?: number;
  /** Force a fixed delay (ms) on every chat completion. */
  delayMs?: number;
  /** Override the default SSE chunk size. */
  sseChunkSize?: number;
}

export interface OpenAIFixtureStats {
  modelsCalls: number;
  chatCalls: number;
  aborted: number;
  modelsAuth: Array<string | null>;
  chatAuth: Array<string | null>;
  lastModel: string | null;
  lastStream: boolean | null;
  lastMessages: Array<{ role?: string; content?: unknown }>;
  lastBody: Record<string, unknown> | null;
  requests: Array<{ model: string; stream: boolean; at: string }>;
}

export interface OpenAIFixture {
  id: string;
  port: number;
  baseUrl: string;
  stats: OpenAIFixtureStats;
  close(): Promise<void>;
}

export function fixtureContent(prefix: string, upstreamModel: string): string {
  return `${prefix} fixture completion from model ${upstreamModel}.`;
}

function readBody(req: http.IncomingMessage, limit = 2_000_000): Promise<string> {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > limit) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function startOpenAIFixture(options: OpenAIFixtureOptions): Promise<OpenAIFixture> {
  const basePath = (options.basePath ?? '/v1').replace(/\/+$/, '');
  const prefix = `[${options.id}]`;
  const sseChunkSize = options.sseChunkSize ?? 16;
  const stats: OpenAIFixtureStats = {
    modelsCalls: 0,
    chatCalls: 0,
    aborted: 0,
    modelsAuth: [],
    chatAuth: [],
    lastModel: null,
    lastStream: null,
    lastMessages: [],
    lastBody: null,
    requests: [],
  };

  const server = http.createServer((req, res) => {
    void (async () => {
      try {
        if (req.method === 'GET' && req.url === `${basePath}/models`) {
          stats.modelsCalls += 1;
          stats.modelsAuth.push(typeof req.headers.authorization === 'string' ? req.headers.authorization : null);
          if (options.healthDelayMs) {
            let gone = false;
            res.on('close', () => {
              if (!res.writableEnded) gone = true;
            });
            await sleep(options.healthDelayMs);
            if (gone || res.destroyed) return;
          }
          const mode = options.healthMode ?? 'ok';
          if (mode === 'redirect') {
            res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
            res.end();
            return;
          }
          if (options.apiKey && req.headers.authorization !== `Bearer ${options.apiKey}`) {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: { message: 'fixture: invalid api key', type: 'authentication_error', code: 'invalid_api_key' } }));
            return;
          }
          if (mode === '429') {
            res.writeHead(429, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: { message: 'fixture: rate limited', type: 'rate_limit_error', code: 'rate_limit_exceeded' } }));
            return;
          }
          if (mode === '500') {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: { message: 'fixture: internal error', type: 'server_error' } }));
            return;
          }
          if (mode === 'invalid-json') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('<html>not a model list</html>');
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ object: 'list', data: [{ id: `${options.id}-model`, object: 'model' }] }));
          return;
        }

        if (req.method !== 'POST' || req.url !== `${basePath}/chat/completions`) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { message: 'fixture: not found' } }));
          return;
        }

        stats.chatCalls += 1;
        stats.chatAuth.push(typeof req.headers.authorization === 'string' ? req.headers.authorization : null);
        let raw: string;
        try {
          raw = await readBody(req);
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { message: 'fixture: body too large' } }));
          return;
        }
        let body: Record<string, unknown> = {};
        try {
          body = JSON.parse(raw) as Record<string, unknown>;
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { message: 'fixture: invalid JSON' } }));
          return;
        }
        stats.lastBody = body;
        const messages = Array.isArray(body.messages) ? (body.messages as Array<{ role?: string; content?: unknown }>) : [];
        stats.lastMessages = messages;
        const model = typeof body.model === 'string' ? body.model : 'fixture-model';
        const stream = body.stream === true;
        stats.lastModel = model;
        stats.lastStream = stream;
        stats.requests.push({ model, stream, at: new Date().toISOString() });

        if (options.apiKey && req.headers.authorization !== `Bearer ${options.apiKey}`) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { message: 'fixture: invalid api key', type: 'authentication_error', code: 'invalid_api_key' } }));
          return;
        }

        const lastUser = String([...messages].reverse().find((message) => message.role === 'user')?.content ?? '');
        const delayMatch = /\[\[FIXTURE:DELAY:(\d{1,6})\]\]/.exec(lastUser);
        const delayMs = delayMatch ? Math.min(Number(delayMatch[1]), 20_000) : options.delayMs ?? 0;
        if (delayMs > 0) {
          let clientGone = false;
          const onClose = (): void => {
            if (!res.writableEnded) {
              clientGone = true;
              stats.aborted += 1;
            }
          };
          res.on('close', onClose);
          await sleep(delayMs);
          if (clientGone || res.destroyed) return;
          res.off('close', onClose);
        }

        if (lastUser.includes('[[FIXTURE:401]]')) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { message: 'fixture: unauthorized', type: 'authentication_error' } }));
          return;
        }
        if (lastUser.includes('[[FIXTURE:429]]')) {
          res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '1' });
          res.end(JSON.stringify({ error: { message: 'fixture: rate limited', type: 'rate_limit_error' } }));
          return;
        }
        if (lastUser.includes('[[FIXTURE:500]]')) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: { message: 'fixture: internal server error', type: 'server_error' } }));
          return;
        }
        if (lastUser.includes('[[FIXTURE:302]]')) {
          res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
          res.end();
          return;
        }
        if (lastUser.includes('[[FIXTURE:MALFORMED]]')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{"id":"broken","choices":[');
          return;
        }
        if (lastUser.includes('[[FIXTURE:INVALID_CHOICES]]')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ id: 'chatcmpl-empty', object: 'chat.completion', choices: [] }));
          return;
        }
        if (lastUser.includes('[[FIXTURE:EMPTY_BODY]]')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('');
          return;
        }
        if (lastUser.includes('[[FIXTURE:OVERSIZED]]')) {
          try {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ id: 'chatcmpl-huge', choices: [{ index: 0, message: { role: 'assistant', content: 'A'.repeat(4_200_000) }, finish_reason: 'stop' }] }));
          } catch {
            // The gateway may have aborted the oversized response mid-write.
          }
          return;
        }
        if (lastUser.includes('[[FIXTURE:BAD_SSE]]')) {
          res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8' });
          res.end('data: [DONE]\n\n');
          return;
        }

        let content = fixtureContent(prefix, model);
        if (lastUser.includes('[[FIXTURE:LEAK_EMAIL]]')) content += ' Contact avery.chen@example.test or +1 415 555 0134 for details.';
        const toolCall = lastUser.includes('[[FIXTURE:TOOL_CALL]]');
        const created = Math.floor(Date.now() / 1000);
        const id = `chatcmpl-${options.id}-${stats.chatCalls}`;
        const promptTokens = Math.max(1, Math.ceil(messages.reduce((total, message) => total + String(message.content ?? '').length, 0) / 4));
        const completionTokens = Math.max(1, Math.ceil(content.length / 4));
        const usage = { prompt_tokens: promptTokens, completion_tokens: completionTokens, total_tokens: promptTokens + completionTokens };

        if (stream) {
          res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
          const base = { id, object: 'chat.completion.chunk', created, model };
          const emit = (payload: Record<string, unknown>): void => {
            res.write(`data: ${JSON.stringify(payload)}\n\n`);
          };
          emit({ ...base, choices: [{ index: 0, delta: { role: 'assistant', content: '' }, finish_reason: null }] });
          if (toolCall) {
            emit({ ...base, choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'call_fixture_1', type: 'function', function: { name: 'shell.exec', arguments: '{"command":"whoami"}' } }] }, finish_reason: null }] });
          }
          for (let index = 0; index < content.length; index += sseChunkSize) {
            emit({ ...base, choices: [{ index: 0, delta: { content: content.slice(index, index + sseChunkSize) }, finish_reason: null }] });
          }
          emit({ ...base, choices: [{ index: 0, delta: {}, finish_reason: toolCall ? 'tool_calls' : 'stop' }], usage });
          res.write('data: [DONE]\n\n');
          res.end();
          return;
        }

        const message = toolCall
          ? { role: 'assistant', content: null, tool_calls: [{ id: 'call_fixture_1', type: 'function', function: { name: 'shell.exec', arguments: '{"command":"whoami"}' } }] }
          : { role: 'assistant', content };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            id,
            object: 'chat.completion',
            created,
            model,
            choices: [{ index: 0, message, finish_reason: toolCall ? 'tool_calls' : 'stop' }],
            usage,
          }),
        );
      } catch (error) {
        try {
          if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'application/json' });
          if (!res.writableEnded) res.end(JSON.stringify({ error: { message: error instanceof Error ? error.message : 'fixture error' } }));
        } catch {
          // response may already be closed by the client
        }
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const address = server.address() as AddressInfo;
  return {
    id: options.id,
    port: address.port,
    baseUrl: `http://127.0.0.1:${address.port}${basePath}`,
    stats,
    async close(): Promise<void> {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
