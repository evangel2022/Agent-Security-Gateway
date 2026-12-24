import { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, CheckCircle2, Cpu, RefreshCw, Save, ShieldCheck, XCircle } from 'lucide-react';
import { Button, PageHeader } from '../components/ui';
import { apiDelete, apiErrorMessage, apiGet, apiPost, apiPut } from '../lib/api';
import { useAuth } from '../state/AuthContext';
import '../styles/v11-enterprise.css';

interface ProviderConnection {
  providerId: string;
  configured?: boolean;
  baseUrl?: string | null;
  apiKeyHint?: string | null;
  keyConfigured?: boolean;
  timeoutMs?: number;
  enabled?: boolean;
  healthStatus?: string;
  lastHealthAt?: string | null;
  lastError?: string | null;
  lastLatencyMs?: number | null;
  routingMode?: string;
}
interface Provider {
  providerId: string;
  name: string;
  shortName?: string;
  status?: string;
  approved?: boolean;
  riskLevel?: string;
  region?: string;
  connection: ProviderConnection;
  models: Array<{ id: string; name: string; upstreamModel: string; status: string; routingMode?: string }>;
}
interface CallRow {
  requestId?: string;
  traceId?: string;
  providerId?: string;
  modelId?: string;
  upstreamModel?: string;
  status?: string;
  httpStatus?: number | null;
  latencyMs?: number | null;
  errorCode?: string | null;
  timestamp?: string;
  streaming?: boolean;
}
interface EditState {
  providerId: string;
  name: string;
  baseUrl: string;
  apiKey: string;
  timeoutMs: string;
  enabled: boolean;
  hasExistingKey: boolean;
}

function healthTone(health?: string): string {
  if (health === 'healthy') return 'ent-pill ent-pill--ok';
  if (health === 'degraded') return 'ent-pill ent-pill--warn';
  if (health === 'error' || health === 'unhealthy') return 'ent-pill ent-pill--bad';
  return 'ent-pill';
}

export default function Providers() {
  const { can } = useAuth();
  const [providers, setProviders] = useState<Provider[]>([]);
  const [calls, setCalls] = useState<CallRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [edit, setEdit] = useState<EditState | null>(null);
  const [editError, setEditError] = useState<string | null>(null);

  const canWrite = can('providers.write');
  const canTest = can('providers.test');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [providerRes, callRes] = await Promise.all([
        apiGet<{ providers: Provider[] }>('/api/providers'),
        apiGet<{ calls: CallRow[] }>('/api/provider-calls?limit=50').catch(() => ({ calls: [] as CallRow[] })),
      ]);
      setProviders(providerRes.providers ?? []);
      setCalls(callRes.calls ?? []);
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => void load(), 0);
    return () => window.clearTimeout(timer);
  }, [load]);

  const summary = useMemo(() => {
    const configured = providers.filter((p) => p.connection?.configured).length;
    const healthy = providers.filter((p) => p.connection?.healthStatus === 'healthy').length;
    const failing = calls.filter((c) => c.status === 'error' || c.status === 'timeout').length;
    return { configured, healthy, failing };
  }, [providers, calls]);

  const beginEdit = (p: Provider) => {
    setEditError(null);
    setEdit({
      providerId: p.providerId,
      name: p.name,
      baseUrl: p.connection?.baseUrl ?? 'http://127.0.0.1:8092/v1',
      apiKey: '',
      timeoutMs: String(p.connection?.timeoutMs ?? 30000),
      enabled: p.connection?.enabled ?? true,
      hasExistingKey: Boolean(p.connection?.keyConfigured),
    });
  };

  const saveConnection = async () => {
    if (!edit) return;
    setEditError(null);
    const timeout = Number(edit.timeoutMs);
    if (!Number.isFinite(timeout) || timeout < 1000 || timeout > 120000) {
      setEditError('Timeout must be between 1000 and 120000 ms.');
      return;
    }
    if (!edit.baseUrl.trim()) {
      setEditError('Base URL is required (https for non-loopback providers; http is allowed only for loopback fixtures).');
      return;
    }
    setBusy(edit.providerId);
    try {
      const body: Record<string, unknown> = { baseUrl: edit.baseUrl.trim(), timeoutMs: Math.round(timeout), enabled: edit.enabled };
      if (edit.apiKey.trim()) body.apiKey = edit.apiKey.trim();
      await apiPut(`/api/providers/${encodeURIComponent(edit.providerId)}/connection`, body);
      setNotice(`Connection saved for ${edit.name}. The API key is stored encrypted and is never returned by the API.`);
      setEdit(null);
      await load();
    } catch (err) {
      setEditError(apiErrorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const testConnection = async (p: Provider) => {
    setBusy(p.providerId);
    setNotice(null);
    setError(null);
    try {
      const res = await apiPost<{ healthy?: boolean; httpStatus?: number; latencyMs?: number; errorCode?: string | null; error?: string | null }>(
        `/api/providers/${encodeURIComponent(p.providerId)}/test`,
        {},
      );
      setNotice(
        res.healthy
          ? `${p.name}: real health check passed (HTTP ${res.httpStatus ?? 200}, ${res.latencyMs ?? 0} ms). No API key was returned.`
          : `${p.name}: health check failed${res.errorCode ? ` (${res.errorCode})` : ''}. ${res.error ?? 'Inspect the error and retry.'}`,
      );
      await load();
    } catch (err) {
      setNotice(`${p.name}: ${apiErrorMessage(err)}`);
    } finally {
      setBusy(null);
    }
  };

  const clearConnection = async (p: Provider) => {
    setBusy(p.providerId);
    setNotice(null);
    try {
      await apiDelete(`/api/providers/${encodeURIComponent(p.providerId)}/connection`);
      setNotice(`${p.name}: connection disabled and stored API key cleared. Requests to this provider now fail closed (no config fallback).`);
      setEdit(null);
      await load();
    } catch (err) {
      setNotice(`${p.name}: ${apiErrorMessage(err)}`);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="page ent-page">
      <PageHeader
        eyebrow="V1.1 · Provider adapters"
        title="Model Providers"
        description="Encrypted provider connections, real health checks and explicit model-to-provider routing. No automatic retries or silent failover; a disabled connection fails closed."
        actions={
          <Button variant="secondary" icon={<RefreshCw size={14} />} onClick={() => void load()} loading={loading}>
            Refresh
          </Button>
        }
      />
      <div className="ent-notice">
        <strong>Real provider verification:</strong> configured connections are called through the OpenAI-compatible adapter. Local fixture providers are used for
        integration tests; no paid or external production provider is contacted by this RC without explicit operator configuration. API keys are write-only, encrypted at rest and never shown in lists, audit or logs.
      </div>
      {error && <div className="ent-notice ent-notice--bad" role="alert">{error}</div>}
      {notice && <div className="ent-notice" role="status">{notice}</div>}

      <div className="ent-grid" aria-label="Provider summary">
        <div className="ent-card"><span className="ent-muted">Providers</span><strong style={{ fontSize: 24 }}>{providers.length}</strong><span className="ent-muted">registered model routes</span></div>
        <div className="ent-card"><span className="ent-muted">Connections configured</span><strong style={{ fontSize: 24 }}>{summary.configured}</strong><span className="ent-muted">encrypted connection records</span></div>
        <div className="ent-card"><span className="ent-muted">Healthy (last check)</span><strong style={{ fontSize: 24 }}>{summary.healthy}</strong><span className="ent-muted">real /models health probes</span></div>
        <div className="ent-card"><span className="ent-muted">Recent failed calls</span><strong style={{ fontSize: 24 }}>{summary.failing}</strong><span className="ent-muted">in the latest 50 provider calls</span></div>
      </div>

      {loading && providers.length === 0 ? (
        <div className="ent-card"><span className="ent-muted">Loading provider registry…</span></div>
      ) : providers.length === 0 ? (
        <div className="ent-card"><span className="ent-muted">No providers returned by the backend.</span></div>
      ) : (
        <div className="ent-grid">
          {providers.map((p) => {
            const conn = p.connection ?? { providerId: p.providerId };
            const mode = conn.routingMode ?? (conn.configured ? (conn.enabled ? 'connection' : 'disabled') : 'config_fallback');
            return (
              <div className="ent-card" key={p.providerId} data-testid={`provider-${p.providerId}`}>
                <div className="ent-card__head">
                  <div>
                    <h2 className="ent-card__title"><Cpu size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />{p.name}</h2>
                    <p className="ent-card__sub"><span className="ent-code">{p.providerId}</span> · {p.region ?? 'region n/a'} · risk {p.riskLevel ?? 'n/a'}</p>
                  </div>
                  <div className="ent-actions">
                    <span className={mode === 'connection' ? 'ent-pill ent-pill--ok' : mode === 'disabled' ? 'ent-pill ent-pill--bad' : 'ent-pill ent-pill--warn'}>{mode}</span>
                    {conn.configured && <span className={healthTone(conn.healthStatus)}>{conn.healthStatus ?? 'unknown'}</span>}
                  </div>
                </div>
                <div className="ent-kv">
                  <div><span className="ent-kv__label">Base URL</span><span className="ent-kv__value ent-code">{conn.baseUrl || 'V1.0 config fallback'}</span></div>
                  <div><span className="ent-kv__label">Credential</span><span className="ent-kv__value">{conn.keyConfigured ? `configured · ${conn.apiKeyHint ?? '••••'}` : 'not configured (fallback uses env)'}</span></div>
                  <div><span className="ent-kv__label">Timeout</span><span className="ent-kv__value">{conn.timeoutMs ?? 30000} ms</span></div>
                  <div><span className="ent-kv__label">Last health</span><span className="ent-kv__value">{conn.lastHealthAt ? new Date(conn.lastHealthAt).toLocaleString() : 'never'}{conn.lastLatencyMs != null ? ` · ${conn.lastLatencyMs} ms` : ''}</span></div>
                </div>
                {conn.lastError && <div className="ent-error"><XCircle size={12} /> {conn.lastError}</div>}
                <div className="ent-muted">Models: {p.models.length ? p.models.map((m) => `${m.id} → ${m.upstreamModel}`).join(' · ') : 'no approved models'}</div>
                <div className="ent-actions">
                  {canWrite && <Button size="sm" variant="secondary" icon={<Save size={13} />} onClick={() => beginEdit(p)}>Configure connection</Button>}
                  {canTest && <Button size="sm" variant="outline" icon={<Activity size={13} />} loading={busy === p.providerId} disabled={!conn.configured} onClick={() => void testConnection(p)}>Test health</Button>}
                </div>
                {edit?.providerId === p.providerId && (
                  <div className="ent-card" style={{ marginTop: 4 }}>
                    <h3 className="ent-card__title">Provider connection · {p.name}</h3>
                    <div className="ent-form">
                      <label className="ent-field ent-field--wide">Base URL
                        <input className="input" value={edit.baseUrl} onChange={(e) => setEdit({ ...edit, baseUrl: e.target.value })} placeholder="https://provider.example/v1 or http://127.0.0.1:8092/v1" />
                      </label>
                      <label className="ent-field">API key (write-only)
                        <input className="input" type="password" autoComplete="new-password" value={edit.apiKey} onChange={(e) => setEdit({ ...edit, apiKey: e.target.value })} placeholder={edit.hasExistingKey ? 'Leave blank to keep existing key' : 'Enter provider API key'} />
                      </label>
                      <label className="ent-field">Timeout (ms)
                        <input className="input" type="number" min={1000} max={120000} value={edit.timeoutMs} onChange={(e) => setEdit({ ...edit, timeoutMs: e.target.value })} />
                      </label>
                      <label className="ent-check"><input type="checkbox" checked={edit.enabled} onChange={(e) => setEdit({ ...edit, enabled: e.target.checked })} /> Connection enabled</label>
                    </div>
                    <span className="ent-muted">Only loopback http URLs are accepted; non-loopback providers require HTTPS. Credentials are encrypted with AES-256-GCM before storage. Leaving the key blank keeps the existing encrypted key.</span>
                    {editError && <div className="ent-error" role="alert">{editError}</div>}
                    <div className="ent-actions">
                      <Button size="sm" variant="primary" icon={<CheckCircle2 size={13} />} loading={busy === p.providerId} onClick={() => void saveConnection()}>Save connection</Button>
                      <Button size="sm" variant="ghost" onClick={() => setEdit(null)}>Cancel</Button>
                      {conn.configured && <Button size="sm" variant="danger" onClick={() => void clearConnection(p)} disabled={busy === p.providerId}>Disable &amp; clear key</Button>}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      <div className="ent-card ent-card--wide">
        <div className="ent-card__head">
          <div>
            <h2 className="ent-card__title"><ShieldCheck size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Recent provider calls</h2>
            <p className="ent-card__sub">Metadata only: no prompts, responses, headers or credentials are logged. Provider calls are recorded through the gateway routing layer.</p>
          </div>
          <span className="ent-pill">{calls.length} calls</span>
        </div>
        <div className="ent-table-wrap">
          <table className="ent-table">
            <thead><tr><th>Time</th><th>Request</th><th>Provider</th><th>Model → upstream</th><th>Status</th><th>HTTP</th><th>Latency</th><th>Error</th></tr></thead>
            <tbody>
              {calls.length === 0 ? (
                <tr><td colSpan={8} className="ent-muted">No provider calls recorded yet. Send a gateway request or run the health check.</td></tr>
              ) : calls.map((c, idx) => (
                <tr key={`${c.requestId ?? idx}-${c.timestamp ?? idx}`}>
                  <td>{c.timestamp ? new Date(c.timestamp).toLocaleString() : '—'}</td>
                  <td className="ent-code">{c.requestId ?? '—'}</td>
                  <td className="ent-code">{c.providerId ?? '—'}</td>
                  <td>{c.modelId ?? '—'} → <span className="ent-code">{c.upstreamModel ?? '—'}</span></td>
                  <td><span className={c.status === 'succeeded' ? 'ent-pill ent-pill--ok' : c.status === 'error' || c.status === 'timeout' ? 'ent-pill ent-pill--bad' : 'ent-pill ent-pill--warn'}>{c.status ?? 'unknown'}</span></td>
                  <td>{c.httpStatus ?? '—'}</td>
                  <td>{c.latencyMs != null ? `${c.latencyMs} ms` : '—'}</td>
                  <td className="ent-code">{c.errorCode ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
