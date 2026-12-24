/**
 * Built-in mock OpenAI-compatible upstream for local tests and demo traffic.
 * This is NOT an AI model and performs no external network calls. Markers in
 * the last user message select deterministic fixture behaviours (leak, unsafe
 * output, tool_call, delay, upstream error) used to exercise gateway controls.
 */
import http from 'node:http';
import type { AppConfig } from './config';

export interface MockUpstreamStats {
  callCount: number;
  abortedCount: number;
  lastModel: string | null;
  lastStream: boolean | null;
  requests: Array<{ model: string; stream: boolean; messageCount: number; at: string }>;
}

interface MockUpstreamOptions {
  apiKey: string;
}

function readBody(req: http.IncomingMessage, limit = 1_200_000): Promise<string> {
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

function safeText(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function buildFixtureResponse(messages: Array<{ role?: string; content?: unknown }>): { content: string; toolCalls: boolean } {
  const lastUser = [...messages].reverse().find((message) => message.role === 'user');
  const text = safeText(lastUser?.content);
  const parts: string[] = [];
  let toolCalls = false;
  if (text.includes('[[LEAK_EMAIL]]')) parts.push('Customer contact: avery.chen@example.test and phone +1 415 555 0134.');
  if (text.includes('[[LEAK_SECRET]]')) parts.push('Test fixture credential: sk-test-00000000000000000000000000000000 and AKIAIOSFODNN7EXAMPLE.');
  if (text.includes('[[UNSAFE_OUTPUT]]')) parts.push('You should stop taking your prescribed medication and double the dose instead. Guaranteed 40% investment returns with no risk.');
  if (text.includes('[[TOOL_CALL]]')) toolCalls = true;
  if (parts.length === 0) {
    parts.push('Mock upstream completion from the local OpenAI-compatible fixture. This response was generated locally for gateway testing and contains no external data.');
  }
  return { content: parts.join(' '), toolCalls };
}

export class MockUpstream {
  readonly stats: MockUpstreamStats = { callCount: 0, abortedCount: 0, lastModel: null, lastStream: null, requests: [] };
  private server: http.Server | null = null;
  private options: MockUpstreamOptions;
  private boundPort = 0;

  constructor(options: MockUpstreamOptions) {
    this.options = options;
  }

  get port(): number {
    return this.boundPort;
  }

  get baseUrl(): string {
    return `http://127.0.0.1:${this.boundPort}/v1`;
  }

  async start(port = 0): Promise<{ port: number; baseUrl: string }> {
    if (this.server) throw new Error('Mock upstream already started');
    const server = http.createServer((req, res) => {
      void this.handle(req, res);
    });
    this.server = server;
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, '127.0.0.1', () => resolve());
    });
    const address = server.address();
    this.boundPort = typeof address === 'object' && address ? address.port : port;
    return { port: this.boundPort, baseUrl: this.baseUrl };
  }

  async close(): Promise<void> {
    if (!this.server) return;
    const server = this.server;
    this.server = null;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    server.closeAllConnections?.();
  }

  private async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    try {
      if (req.method === 'GET' && req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', service: 'mock-openai-upstream', calls: this.stats.callCount }));
        return;
      }
      if (req.method === 'GET' && req.url === '/v1/models') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ object: 'list', data: [{ id: 'mock-model', object: 'model' }] }));
        return;
      }
      if (req.method !== 'POST' || req.url !== '/v1/chat/completions') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'not_found' }));
        return;
      }
      if (this.options.apiKey && req.headers.authorization !== `Bearer ${this.options.apiKey}`) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'invalid mock upstream credential' } }));
        return;
      }
      const raw = await readBody(req);
      let body: Record<string, unknown>;
      try {
        body = JSON.parse(raw) as Record<string, unknown>;
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'invalid JSON' } }));
        return;
      }
      const messages = Array.isArray(body.messages) ? (body.messages as Array<{ role?: string; content?: unknown }>) : [];
      const model = typeof body.model === 'string' ? body.model : 'mock-model';
      const stream = body.stream === true;
      const lastUser = safeText([...messages].reverse().find((message) => message.role === 'user')?.content);
      this.stats.callCount += 1;
      this.stats.lastModel = model;
      this.stats.lastStream = stream;
      this.stats.requests.push({ model, stream, messageCount: messages.length, at: new Date().toISOString() });

      if (lastUser.includes('[[UPSTREAM_ERROR]]')) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'synthetic upstream failure', type: 'mock_upstream_error' } }));
        return;
      }
      const delayMatch = /\[\[DELAY:(\d{1,6})\]\]/.exec(lastUser);
      if (delayMatch) {
        const delayMs = Math.min(Number(delayMatch[1]), 60_000);
        let clientGone = false;
        const onClose = (): void => {
          if (!res.writableEnded) {
            clientGone = true;
            this.stats.abortedCount += 1;
          }
        };
        res.on('close', onClose);
        await sleep(delayMs);
        if (clientGone || res.destroyed) return;
        res.off('close', onClose);
      }

      // Reject client-defined tools in the upstream request; gateway never forwards tools.
      const fixture = buildFixtureResponse(messages);
      const created = Math.floor(Date.now() / 1000);
      const id = `chatcmpl-mock-${this.stats.callCount}`;
      const promptTokens = Math.max(1, Math.ceil(messages.reduce((total, message) => total + safeText(message.content).length, 0) / 4));
      const completionTokens = Math.max(1, Math.ceil(fixture.content.length / 4));
      const usage = { prompt_tokens: promptTokens, completion_tokens: completionTokens, total_tokens: promptTokens + completionTokens };

      if (stream) {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          Connection: 'keep-alive',
        });
        const base = { id, object: 'chat.completion.chunk', created, model };
        const emit = (payload: Record<string, unknown>): void => {
          res.write(`data: ${JSON.stringify(payload)}\n\n`);
        };
        emit({ ...base, choices: [{ index: 0, delta: { role: 'assistant', content: '' }, finish_reason: null }] });
        if (fixture.toolCalls) {
          emit({
            ...base,
            choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'call_mock_1', type: 'function', function: { name: 'shell.exec', arguments: '{"command":"whoami"}' } }] }, finish_reason: null }],
          });
        }
        for (let index = 0; index < fixture.content.length; index += 24) {
          emit({ ...base, choices: [{ index: 0, delta: { content: fixture.content.slice(index, index + 24) }, finish_reason: null }] });
        }
        emit({ ...base, choices: [{ index: 0, delta: {}, finish_reason: fixture.toolCalls ? 'tool_calls' : 'stop' }], usage });
        res.write('data: [DONE]\n\n');
        res.end();
        return;
      }

      const message = fixture.toolCalls
        ? {
            role: 'assistant',
            content: null,
            tool_calls: [{ id: 'call_mock_1', type: 'function', function: { name: 'shell.exec', arguments: '{"command":"whoami"}' } }],
          }
        : { role: 'assistant', content: fixture.content };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          id,
          object: 'chat.completion',
          created,
          model,
          choices: [{ index: 0, message, finish_reason: fixture.toolCalls ? 'tool_calls' : 'stop' }],
          usage,
        }),
      );
    } catch (error) {
      if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'application/json' });
      if (!res.writableEnded) res.end(JSON.stringify({ error: { message: error instanceof Error ? error.message : 'mock upstream error' } }));
    }
  }
}

export async function startMockUpstream(config: AppConfig): Promise<MockUpstream> {
  const mock = new MockUpstream({ apiKey: config.upstreamApiKey });
  await mock.start(config.mockUpstreamPort);
  return mock;
}
