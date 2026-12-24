import http from 'node:http';
import os from 'node:os';
import type { AddressInfo } from 'node:net';
import type { AppConfig } from './config';
import { createApp, type AppInstance } from './app';
import { MockUpstream } from './mock-upstream';
import { startLocalMcpServer, type LocalMcpServerHandle } from './mcp-upstream-server';
import { startMockOidcIdp, type MockOidcIdp } from './oidc-mock-idp';
import { startMockDetectorServer, type MockDetectorServer } from './detector-mock-server';
import { getDetectionService } from './services/detection-service';
import { AuditArchiveService } from './services/audit-archive-service';

export interface StartedServer {
  app: AppInstance;
  server: http.Server;
  port: number;
  baseUrl: string;
  mock: MockUpstream | null;
  localMcp: LocalMcpServerHandle | null;
  mockIdp: MockOidcIdp | null;
  mockDetector: MockDetectorServer | null;
  config: AppConfig;
  close(): Promise<void>;
}

function heartbeatLoop(app: AppInstance): NodeJS.Timeout {
  let previousCpu = process.cpuUsage();
  let previousAt = Date.now();
  const tick = (): void => {
    try {
      const now = Date.now();
      const elapsedUs = Math.max(1, (now - previousAt) * 1000);
      const cpu = process.cpuUsage(previousCpu);
      previousCpu = process.cpuUsage();
      previousAt = now;
      const cpuPct = Math.max(0, Math.min(100, Number((((cpu.user + cpu.system) / elapsedUs) * 100).toFixed(1))));
      const memoryPct = Math.max(0, Math.min(100, Number(((process.memoryUsage().rss / os.totalmem()) * 100).toFixed(1))));
      const since = new Date(now - 60_000).toISOString();
      const recent = app.db.all<{ latency_ms: number | null }>('SELECT latency_ms FROM requests WHERE timestamp >= ?', since);
      const latencies = recent.map((row) => Number(row.latency_ms ?? 0)).filter((value) => value > 0).sort((a, b) => a - b);
      const p95 = latencies.length ? latencies[Math.min(latencies.length - 1, Math.ceil(latencies.length * 0.95) - 1)] : 0;
      app.db.run(
        "UPDATE gateway_nodes SET cpu_pct = ?, memory_pct = ?, requests_per_min = ?, p95_ms = ?, last_heartbeat = ?, status = 'healthy' WHERE id = 'node-local-01'",
        cpuPct,
        memoryPct,
        recent.length,
        Number(p95.toFixed(1)),
        new Date(now).toISOString(),
      );
    } catch {
      // Heartbeat telemetry must never crash the gateway; health endpoints reflect DB state.
    }
  };
  tick();
  return setInterval(tick, 5_000).unref();
}

async function raiseArchiveAlert(app: AppInstance, config: AppConfig, payload: { type: string; error: string; at: string; batchNo?: number }): Promise<void> {
  let delivered = false;
  let webhookError: string | null = null;
  if (config.auditAlertWebhookUrl) {
    try {
      const res = await fetch(config.auditAlertWebhookUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ service: 'agent-security-gateway', ...payload }),
        signal: AbortSignal.timeout(1500),
      });
      delivered = res.ok;
      if (!res.ok) webhookError = `http_${res.status}`;
    } catch (error) {
      webhookError = error instanceof Error ? error.name : 'webhook_failed';
    }
  }
  try {
    app.services.audit.append({
      event_type: 'audit.archive_alert',
      stage: 'system',
      action: 'Audit archive failure alert',
      summary: `Audit archive alert (${payload.type}): ${payload.error.slice(0, 180)}. Alert webhook ${config.auditAlertWebhookUrl ? (delivered ? 'delivered' : 'delivery failed') : 'not configured'}.`,
      outcome: 'failed',
      actor: 'Audit Archive Scheduler',
      error_code: payload.type,
      metadata_json: JSON.stringify({ ...payload, webhookConfigured: Boolean(config.auditAlertWebhookUrl), webhookDelivered: delivered, ...(webhookError ? { webhookError } : {}) }),
    });
  } catch {
    // DB may be unavailable; the scheduler must not throw from the timer callback.
  }
  if (config.auditAlertWebhookUrl && !delivered) {
    try {
      app.services.audit.append({
        event_type: 'audit.archive_alert_delivery_failed',
        stage: 'system',
        action: 'Audit archive alert webhook delivery failed',
        summary: `The audit archive alert webhook could not be delivered (${webhookError ?? 'unknown error'}). Local alert evidence was recorded in the audit log.`,
        outcome: 'failed',
        actor: 'Audit Archive Scheduler',
        error_code: 'ALERT_WEBHOOK_FAILED',
        metadata_json: JSON.stringify({ type: payload.type, webhookError }),
      });
    } catch { /* best effort */ }
  }
}

/** Periodic audit archive scheduler with failure alerts; disabled when interval is 0. */
function archiveSchedulerLoop(app: AppInstance, config: AppConfig): NodeJS.Timeout | null {
  const intervalSeconds = config.auditArchiveIntervalSeconds ?? 0;
  if (!intervalSeconds || intervalSeconds <= 0) return null;
  let running = false;
  const tick = async (): Promise<void> => {
    if (running) return;
    running = true;
    try {
      const service = new AuditArchiveService(app.db, config, app.services.audit);
      let result: Awaited<ReturnType<AuditArchiveService['createArchive']>>;
      try {
        result = await service.createArchive({ label: 'Scheduled archive', actor: 'Audit Archive Scheduler' });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (/NO_NEW_AUDIT_EVENTS|no new audit events/i.test(message)) return;
        await raiseArchiveAlert(app, config, { type: 'AUDIT_ARCHIVE_FAILED', error: message, at: new Date().toISOString() });
        return;
      }
      if (result.archive.anchorStatus === 'anchor_failed') {
        const anchorError = String((result.archive.anchor as { error?: string } | undefined)?.error ?? 'external anchor failed');
        await raiseArchiveAlert(app, config, { type: 'AUDIT_ANCHOR_FAILED', error: anchorError, at: new Date().toISOString(), batchNo: Number(result.archive.batchNo ?? 0) });
      }
    } finally {
      running = false;
    }
  };
  const timer = setInterval(() => { void tick(); }, Math.max(250, Math.min(intervalSeconds, 3600) * 1000));
  timer.unref();
  return timer;
}

export async function startServer(config: AppConfig, options: { startMock?: boolean } = {}): Promise<StartedServer> {
  let effectiveConfig: AppConfig = { ...config };
  let mock: MockUpstream | null = null;
  let localMcp: LocalMcpServerHandle | null = null;
  let mockIdp: MockOidcIdp | null = null;
  let mockDetector: MockDetectorServer | null = null;
  try {
    if (config.enableLocalMcp) {
      localMcp = await startLocalMcpServer({ port: config.localMcpPort, dataDir: config.dataDir });
      effectiveConfig = { ...effectiveConfig, localMcpPort: localMcp.port };
    }
    if (config.enableMockIdp) {
      mockIdp = await startMockOidcIdp({ port: config.mockIdpPort });
      effectiveConfig = { ...effectiveConfig, mockIdpPort: mockIdp.port };
    }
    if (config.enableMockDetector) {
      mockDetector = await startMockDetectorServer({ port: config.mockDetectorPort });
      effectiveConfig = { ...effectiveConfig, mockDetectorPort: mockDetector.port };
    }
  } catch (error) {
    if (mockDetector) await mockDetector.close();
    if (mockIdp) await mockIdp.close();
    if (localMcp) await localMcp.close();
    throw error;
  }
  if (config.enableMockUpstream && options.startMock !== false) {
    mock = new MockUpstream({ apiKey: config.upstreamApiKey });
    const started = await mock.start(config.mockUpstreamPort);
    effectiveConfig = { ...effectiveConfig, mockUpstreamPort: started.port, upstreamBaseUrl: started.baseUrl };
  }
  const app = createApp(effectiveConfig);
  if (mockDetector) {
    // Local development/demo convenience: enable the optional model-assisted layer against
    // the isolated local mock detector. Production/default remains disabled unless explicitly configured.
    const detection = getDetectionService({ db: app.db, config: effectiveConfig, audit: app.services.audit });
    const mockEndpoint = `${mockDetector.baseUrl}/classify`;
    if (detection.getConfig().endpoint !== mockEndpoint || !detection.getConfig().modelAssistedEnabled) {
      detection.updateConfig({ enabled: true, endpoint: mockEndpoint }, 'System (local mock detector)', { route: 'startup' });
    }
  }
  const server = http.createServer(app.app);
  server.requestTimeout = 0;
  server.headersTimeout = 30_000;
  server.keepAliveTimeout = 65_000;
  try {
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(effectiveConfig.port, effectiveConfig.host, () => resolve());
    });
  } catch (error) {
    app.close();
    if (mock) await mock.close();
    if (mockDetector) await mockDetector.close();
    if (mockIdp) await mockIdp.close();
    if (localMcp) await localMcp.close();
    throw error;
  }
  const address = server.address() as AddressInfo | null;
  const port = address?.port ?? effectiveConfig.port;
  effectiveConfig = { ...effectiveConfig, port };
  const heartbeat = heartbeatLoop(app);
  const archiveScheduler = archiveSchedulerLoop(app, effectiveConfig);
  return {
    app,
    server,
    port,
    baseUrl: `http://${effectiveConfig.host}:${port}`,
    mock,
    localMcp,
    mockIdp,
    mockDetector,
    config: effectiveConfig,
    close: async () => {
      clearInterval(heartbeat);
      if (archiveScheduler) clearInterval(archiveScheduler);
      await new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeAllConnections?.();
      if (mock) await mock.close();
      if (mockDetector) await mockDetector.close();
      if (mockIdp) await mockIdp.close();
      if (localMcp) await localMcp.close();
      app.close();
    },
  };
}
