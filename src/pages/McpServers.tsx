import { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, CheckCircle2, Plug, Plus, RefreshCw, Save, Server, ShieldAlert, Wrench } from 'lucide-react';
import { Button, PageHeader } from '../components/ui';
import { apiErrorMessage, apiGet, apiPatch, apiPost } from '../lib/api';
import { useAuth } from '../state/AuthContext';
import '../styles/v11-enterprise.css';

interface ToolSummary {
  id: string;
  name?: string;
  mcpName?: string;
  description?: string;
  type?: string;
  riskLevel?: string;
  status?: string;
  requiresApproval?: boolean;
  targetPattern?: string;
  remote?: boolean;
  source?: string;
}
interface McpServer {
  id: string;
  name: string;
  description?: string;
  endpoint?: string | null;
  transport?: string;
  authMode?: string;
  status?: string;
  trust?: string;
  riskLevel?: string;
  version?: string;
  enabled?: boolean;
  kind?: string;
  authConfigured?: boolean;
  authHint?: string | null;
  timeoutMs?: number;
  toolCount?: number;
  discoveredToolCount?: number;
  lastSeen?: string | null;
  lastDiscoveredAt?: string | null;
  lastError?: string | null;
  lastLatencyMs?: number | null;
  protocolVersion?: string | null;
  capabilities?: unknown;
  tools?: ToolSummary[];
  discoveredTools?: ToolSummary[];
}
interface ServerForm {
  id?: string;
  name: string;
  endpoint: string;
  authToken: string;
  timeoutMs: string;
  enabled: boolean;
  trust: string;
}

const EMPTY_FORM: ServerForm = { name: '', endpoint: '', authToken: '', timeoutMs: '5000', enabled: true, trust: 'verified' };

function statusTone(status?: string): string {
  if (status === 'connected' || status === 'healthy') return 'ent-pill ent-pill--ok';
  if (status === 'degraded' || status === 'review' || status === 'unverified') return 'ent-pill ent-pill--warn';
  if (status === 'error' || status === 'failed' || status === 'offline') return 'ent-pill ent-pill--bad';
  return 'ent-pill';
}

export default function McpServers() {
  const { can } = useAuth();
  const [servers, setServers] = useState<McpServer[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState<ServerForm>(EMPTY_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);

  const canWrite = can('mcp.write');
  const canTest = can('mcp.test');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiGet<{ servers?: McpServer[]; items?: McpServer[] }>('/api/mcp-servers');
      const list = res.servers ?? res.items ?? [];
      setServers(list);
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
    const remote = servers.filter((s) => s.endpoint && s.kind !== 'catalog').length;
    const enabled = servers.filter((s) => s.enabled !== false).length;
    const discovered = servers.reduce((sum, s) => sum + (s.discoveredToolCount ?? 0), 0);
    const errors = servers.filter((s) => Boolean(s.lastError)).length;
    return { remote, enabled, discovered, errors };
  }, [servers]);

  const openAdd = () => {
    setForm(EMPTY_FORM);
    setFormError(null);
    setShowForm(true);
  };
  const openEdit = (s: McpServer) => {
    setForm({
      id: s.id,
      name: s.name,
      endpoint: s.endpoint ?? '',
      authToken: '',
      timeoutMs: String(s.timeoutMs ?? 5000),
      enabled: s.enabled !== false,
      trust: s.trust ?? 'verified',
    });
    setFormError(null);
    setShowForm(true);
  };

  const saveServer = async () => {
    setFormError(null);
    const timeout = Number(form.timeoutMs);
    if (!form.name.trim()) { setFormError('Name is required.'); return; }
    if (!form.endpoint.trim()) { setFormError('Endpoint URL is required (https, or http only for loopback fixtures).'); return; }
    if (!Number.isFinite(timeout) || timeout < 200 || timeout > 60000) { setFormError('Timeout must be between 200 and 60000 ms.'); return; }
    setBusy(form.id ?? 'new');
    try {
      if (form.id) {
        const body: Record<string, unknown> = { name: form.name.trim(), endpoint: form.endpoint.trim(), timeoutMs: Math.round(timeout), enabled: form.enabled, trust: form.trust };
        if (form.authToken.trim()) body.authToken = form.authToken.trim();
        await apiPatch(`/api/mcp-servers/${encodeURIComponent(form.id)}`, body);
        setNotice(`Updated ${form.name}. Endpoint or credential changes mark previously discovered tools unverified until rediscovery.`);
      } else {
        await apiPost('/api/mcp-servers', {
          name: form.name.trim(), endpoint: form.endpoint.trim(), transport: 'streamable-http',
          timeoutMs: Math.round(timeout), enabled: form.enabled, trust: form.trust,
          ...(form.authToken.trim() ? { authToken: form.authToken.trim() } : {}),
        });
        setNotice(`Registered remote MCP server ${form.name}. Run Discover to perform the real MCP handshake and import its tools.`);
      }
      setShowForm(false);
      await load();
    } catch (err) {
      setFormError(apiErrorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const discover = async (s: McpServer) => {
    setBusy(s.id);
    setNotice(null);
    try {
      const res = await apiPost<{ tools?: unknown[]; discovered?: unknown[] }>(`/api/mcp-servers/${encodeURIComponent(s.id)}/discover`, {});
      const count = res.tools?.length ?? res.discovered?.length ?? 0;
      setNotice(`${s.name}: real initialize → tools/list handshake completed; ${count} discovered tools synchronized into the gateway tool registry (idempotent).`);
      setSelected(s.id);
      await load();
    } catch (err) {
      setNotice(`${s.name}: discovery failed — ${apiErrorMessage(err)}`);
      await load();
    } finally {
      setBusy(null);
    }
  };

  const testServer = async (s: McpServer) => {
    setBusy(s.id);
    setNotice(null);
    try {
      await apiPost(`/api/mcp-servers/${encodeURIComponent(s.id)}/test`, {});
      setNotice(`${s.name}: MCP handshake/ping test passed over the configured endpoint.`);
      await load();
    } catch (err) {
      setNotice(`${s.name}: MCP test failed — ${apiErrorMessage(err)}`);
      await load();
    } finally {
      setBusy(null);
    }
  };

  const displayServers = servers.filter((s) => s.endpoint || s.kind !== 'catalog');

  return (
    <div className="page ent-page">
      <PageHeader
        eyebrow="V1.1 · External MCP integration"
        title="MCP Servers"
        description="Register isolated real MCP servers, run the real initialize + tools/list handshake, and import discovered tools into the gateway registry. Agents still call only the gateway /mcp endpoint; policy, approval, output inspection and audit remain mandatory."
        actions={
          <div className="ent-actions">
            <Button variant="secondary" icon={<RefreshCw size={14} />} onClick={() => void load()} loading={loading}>Refresh</Button>
            {canWrite && <Button variant="primary" icon={<Plus size={14} />} onClick={openAdd}>Add remote server</Button>}
          </div>
        }
      />
      <div className="ent-notice">
        <strong>Gateway-mediated execution:</strong> discovered tools are upserted with deterministic IDs. The local <span className="ent-code">notes.create</span> tool requires single-use approval
        consumed before the remote call; <span className="ent-code">notes.delete</span> is restricted and not allowlisted. Remote server failures, timeouts and cancellations are recorded as failed
        executions and never as success. There is no direct HTTP API for remote tool execution.
      </div>
      {error && <div className="ent-notice ent-notice--bad" role="alert">{error}</div>}
      {notice && <div className="ent-notice" role="status">{notice}</div>}

      <div className="ent-grid" aria-label="MCP summary">
        <div className="ent-card"><span className="ent-muted">Servers with endpoints</span><strong style={{ fontSize: 24 }}>{summary.remote}</strong><span className="ent-muted">local isolated + registered remote</span></div>
        <div className="ent-card"><span className="ent-muted">Enabled</span><strong style={{ fontSize: 24 }}>{summary.enabled}</strong><span className="ent-muted">disabled servers hide and block remote tools</span></div>
        <div className="ent-card"><span className="ent-muted">Discovered tools</span><strong style={{ fontSize: 24 }}>{summary.discovered}</strong><span className="ent-muted">imported into the gateway registry</span></div>
        <div className="ent-card"><span className="ent-muted">Servers with last error</span><strong style={{ fontSize: 24 }}>{summary.errors}</strong><span className="ent-muted">failures are visible and audited</span></div>
      </div>

      {showForm && (
        <div className="ent-card ent-card--wide">
          <div className="ent-card__head">
            <div><h2 className="ent-card__title">{form.id ? 'Edit MCP server' : 'Register remote MCP server'}</h2><p className="ent-card__sub">Only Streamable HTTP endpoints over HTTPS (or loopback HTTP for local fixtures) are accepted. Auth tokens are write-only and encrypted at rest.</p></div>
          </div>
          <div className="ent-form">
            <label className="ent-field">Name<input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="e.g. Local Notes MCP" /></label>
            <label className="ent-field ent-field--wide">Endpoint<input className="input" value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })} placeholder="http://127.0.0.1:8093/mcp or https://mcp.example/mcp" /></label>
            <label className="ent-field">Bearer token (write-only)<input className="input" type="password" autoComplete="new-password" value={form.authToken} onChange={(e) => setForm({ ...form, authToken: e.target.value })} placeholder={form.id ? 'Leave blank to keep existing token' : 'Optional (loopback server may not require auth)'} /></label>
            <label className="ent-field">Timeout (ms)<input className="input" type="number" min={200} max={60000} value={form.timeoutMs} onChange={(e) => setForm({ ...form, timeoutMs: e.target.value })} /></label>
            <label className="ent-field">Trust<select className="input" value={form.trust} onChange={(e) => setForm({ ...form, trust: e.target.value })}><option value="verified">verified</option><option value="review">review</option><option value="untrusted">untrusted</option></select></label>
            <label className="ent-check"><input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> Enabled</label>
          </div>
          {formError && <div className="ent-error" role="alert">{formError}</div>}
          <div className="ent-actions">
            <Button size="sm" variant="primary" icon={<Save size={13} />} loading={busy === (form.id ?? 'new')} onClick={() => void saveServer()}>{form.id ? 'Save changes' : 'Register server'}</Button>
            <Button size="sm" variant="ghost" onClick={() => setShowForm(false)}>Cancel</Button>
          </div>
        </div>
      )}

      {loading && servers.length === 0 ? (
        <div className="ent-card"><span className="ent-muted">Loading MCP registry…</span></div>
      ) : displayServers.length === 0 ? (
        <div className="ent-card"><span className="ent-muted">No endpoint-backed MCP servers are registered. Start the gateway with the local isolated MCP server enabled or add a remote server.</span></div>
      ) : (
        <div className="ent-grid">
          {displayServers.map((s) => {
            const tools = s.discoveredTools ?? s.tools ?? [];
            const isLocal = s.kind === 'local';
            return (
              <div className="ent-card ent-card--wide" key={s.id} data-testid={`mcp-server-${s.id}`}>
                <div className="ent-card__head">
                  <div>
                    <h2 className="ent-card__title"><Server size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />{s.name} <span className="ent-code ent-muted" style={{ fontWeight: 400 }}>{s.id}</span></h2>
                    <p className="ent-card__sub">{s.description}</p>
                  </div>
                  <div className="ent-actions">
                    <span className="ent-pill">{isLocal ? 'local isolated' : s.kind ?? 'remote'}</span>
                    {s.enabled === false && <span className="ent-pill ent-pill--warn">disabled</span>}
                    <span className={statusTone(s.lastError ? 'error' : s.status)}>{s.lastError ? 'error' : s.status ?? 'review'}</span>
                    <span className="ent-pill">{s.discoveredToolCount ?? s.toolCount ?? 0} tools</span>
                  </div>
                </div>
                <div className="ent-kv">
                  <div><span className="ent-kv__label">Endpoint</span><span className="ent-kv__value ent-code">{s.endpoint || '—'}</span></div>
                  <div><span className="ent-kv__label">Transport</span><span className="ent-kv__value">{s.transport ?? 'Streamable HTTP'}</span></div>
                  <div><span className="ent-kv__label">Auth</span><span className="ent-kv__value">{s.authConfigured ? `bearer configured · ${s.authHint ?? '••••'}` : 'no bearer token configured'}</span></div>
                  <div><span className="ent-kv__label">Timeout</span><span className="ent-kv__value">{s.timeoutMs ?? 5000} ms</span></div>
                  <div><span className="ent-kv__label">Last discovered</span><span className="ent-kv__value">{s.lastDiscoveredAt ? new Date(s.lastDiscoveredAt).toLocaleString() : 'never'}</span></div>
                  <div><span className="ent-kv__label">Last seen</span><span className="ent-kv__value">{s.lastSeen ? new Date(s.lastSeen).toLocaleString() : 'never'}</span></div>
                </div>
                {s.lastError && <div className="ent-error"><ShieldAlert size={12} /> {s.lastError}</div>}
                <div className="ent-actions">
                  {canTest && s.endpoint && <Button size="sm" variant="primary" icon={<Plug size={13} />} loading={busy === s.id} onClick={() => void discover(s)}>Discover &amp; sync tools</Button>}
                  {canTest && s.endpoint && <Button size="sm" variant="outline" icon={<Activity size={13} />} loading={busy === s.id} onClick={() => void testServer(s)}>Handshake test</Button>}
                  {canWrite && <Button size="sm" variant="secondary" icon={<Wrench size={13} />} onClick={() => openEdit(s)}>Edit endpoint / auth</Button>}
                  {s.endpoint && <Button size="sm" variant="ghost" onClick={() => setSelected(selected === s.id ? null : s.id)}>{selected === s.id ? 'Hide tools' : 'Inspect tools'}</Button>}
                </div>
                {selected === s.id && (
                  <div className="ent-table-wrap">
                    <table className="ent-table">
                      <thead><tr><th>Tool ID</th><th>MCP name</th><th>Type</th><th>Risk</th><th>Approval</th><th>Status</th><th>Target pattern</th></tr></thead>
                      <tbody>
                        {tools.length === 0 ? (
                          <tr><td colSpan={7} className="ent-muted">No discovered tools yet. Run Discover to perform the real MCP handshake; remote tools stay default-deny until discovered and allowlisted.</td></tr>
                        ) : tools.map((t) => (
                          <tr key={t.id}>
                            <td className="ent-code">{t.id}</td>
                            <td className="ent-code">{t.mcpName ?? t.name ?? '—'}</td>
                            <td>{t.type ?? '—'}</td>
                            <td>{t.riskLevel ?? '—'}</td>
                            <td>{t.requiresApproval ? <span className="ent-pill ent-pill--warn">required</span> : 'no'}</td>
                            <td><span className={t.status === 'approved' ? 'ent-pill ent-pill--ok' : t.status === 'restricted' ? 'ent-pill ent-pill--bad' : 'ent-pill'}>{t.status ?? '—'}</span></td>
                            <td className="ent-code">{t.targetPattern ?? '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
      <div className="ent-notice">
        <CheckCircle2 size={13} style={{ verticalAlign: '-2px', marginRight: 5 }} />
        Remote MCP clients and external servers are isolated from the gateway data plane: agents only use <span className="ent-code">/mcp</span> with a scoped API key. MCP calls are evaluated by the same policy engine, approval bindings and output inspection as built-in tools.
      </div>
    </div>
  );
}
