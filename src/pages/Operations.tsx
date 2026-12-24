import { useCallback, useEffect, useState } from 'react';
import { Activity, CheckCircle2, DatabaseBackup, HardDrive, RefreshCw, ShieldCheck, Wrench, XCircle } from 'lucide-react';
import { Button, PageHeader } from '../components/ui';
import { apiErrorMessage, apiGet, apiPost } from '../lib/api';
import { useAuth } from '../state/AuthContext';
import '../styles/v11-enterprise.css';

interface OpsStatus {
  service?: string;
  version?: string;
  environment?: string;
  mode?: string;
  time?: string;
  uptimeSeconds?: number;
  process?: { nodeVersion?: string; pid?: number };
  memory?: { rssBytes?: number; heapUsedBytes?: number; systemTotalBytes?: number; rssPctOfSystem?: number };
  cpu?: { percent?: number; cores?: number };
  database?: { backend?: string; engine?: string; path?: string; available?: boolean; sizeBytes?: number; walSizeBytes?: number; journalMode?: string; sqliteVersion?: string; serverVersion?: string | null; databaseName?: string | null; pool?: { total?: number; idle?: number; waiting?: number } };
  disk?: { available?: boolean; freeBytes?: number | null; totalBytes?: number | null; freePct?: number | null; path?: string | null };
  audit?: { verified?: boolean; checkedEvents?: number; headHash?: string };
  counts?: Record<string, number>;
  rateLimits?: { gatewayPerMin?: number; adminPerMin?: number; windowMs?: number };
  backups?: { count?: number; latest?: { file?: string } | null };
  providerHealth?: unknown;
  mcpHealth?: unknown;
  warnings?: string[];
}
interface ConfigCheck {
  ok?: boolean;
  warnings?: string[];
  errors?: string[];
  checks?: Array<{ id: string; label: string; status: string; detail: string }>;
}
interface BackupFile {
  file?: string;
  name?: string;
  sizeBytes?: number;
  size?: number;
  modifiedAt?: string;
  sha256?: string;
}
interface BackupList {
  backups?: BackupFile[];
  directory?: string;
  count?: number;
  latest?: BackupFile | null;
}
interface BackupVerify {
  file?: string;
  sha256?: string;
  verified?: boolean;
  integrity?: { ok?: boolean; results?: string[] };
  audit?: { ok?: boolean; verified?: boolean; eventCount?: number; checkedEvents?: number; firstBrokenReason?: string };
  error?: string;
}

function formatBytes(value?: number | null): string {
  if (value == null || !Number.isFinite(value)) return '—';
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  if (value < 1024 * 1024 * 1024) return `${(value / 1024 / 1024).toFixed(1)} MB`;
  return `${(value / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function checkTone(status: string): string {
  if (status === 'ok' || status === 'pass') return 'ent-check-item ent-check-item--ok';
  if (status === 'warn' || status === 'warning') return 'ent-check-item ent-check-item--warn';
  if (status === 'error' || status === 'fail') return 'ent-check-item ent-check-item--error';
  return 'ent-check-item';
}

export default function Operations() {
  const { can } = useAuth();
  const [status, setStatus] = useState<OpsStatus | null>(null);
  const [config, setConfig] = useState<ConfigCheck | null>(null);
  const [backups, setBackups] = useState<BackupList | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<BackupVerify | null>(null);
  const [selectedFile, setSelectedFile] = useState<string | null>(null);

  const canBackup = can('ops.backup');
  const canMaintain = can('ops.maintenance');
  const isPostgres = status?.database?.backend === 'postgres';
  const dbVersionLabel = isPostgres ? (status?.database?.serverVersion ?? 'PostgreSQL') : `SQLite ${status?.database?.sqliteVersion ?? '—'}`;

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [s, c, b] = await Promise.all([
        apiGet<OpsStatus>('/api/ops/status'),
        apiGet<ConfigCheck>('/api/ops/config-check').catch(() => null),
        apiGet<BackupList>('/api/ops/backups').catch(() => null),
      ]);
      setStatus(s);
      setConfig(c);
      setBackups(b);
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

  const createBackup = async () => {
    setBusy('backup');
    setError(null);
    setNotice(null);
    try {
      const res = await apiPost<{ file?: string; backup?: BackupFile; sha256?: string }>('/api/ops/backups', {});
      setNotice(`Online backup created: ${res.backup?.file ?? res.file ?? 'backup'}. SHA-256 ${String(res.backup?.sha256 ?? res.sha256 ?? '').slice(0, 24)}… The backup stays inside the configured backup directory.`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const verifyBackup = async (file: string) => {
    setBusy(`verify:${file}`);
    setError(null);
    setNotice(null);
    setSelectedFile(file);
    try {
      const res = await apiPost<BackupVerify>('/api/ops/backups/verify', { file });
      setVerifyResult(res);
      setNotice(`Backup ${file}: ${res.verified || (res.integrity?.ok && res.audit?.ok) ? 'verified (integrity + audit chain)' : 'verification FAILED'}.`);
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const maintenance = async (action: 'checkpoint' | 'optimize' | 'quick-check') => {
    setBusy(`maint:${action}`);
    setError(null);
    setNotice(null);
    try {
      const res = await apiPost<Record<string, unknown>>('/api/ops/maintenance', { action });
      setNotice(`Maintenance ${action} completed: ${JSON.stringify(res.result ?? res.detail ?? res.ok ?? res)}`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const bList = backups?.backups ?? [];
  const checks = config?.checks ?? [];
  const warnings = [...(config?.warnings ?? []), ...(status?.warnings ?? [])];

  return (
    <div className="page ent-page">
      <PageHeader
        eyebrow="V1.1 · Operations & reliability"
        title="Operations & Health"
        description="Single-node runtime health, configuration validation, online backups with integrity/audit verification, and safe maintenance actions. Read-only status; no secrets are exposed and restore is CLI-only with explicit confirmation while stopped."
        actions={<Button variant="secondary" icon={<RefreshCw size={14} />} onClick={() => void load()} loading={loading}>Refresh</Button>}
      />
      {error && <div className="ent-notice ent-notice--bad" role="alert">{error}</div>}
      {notice && <div className="ent-notice" role="status">{notice}</div>}

      {status && (
        <>
          <div className="ent-grid" aria-label="Runtime status">
            <div className="ent-card">
              <div className="ent-card__head"><div><h2 className="ent-card__title"><Activity size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Runtime</h2><p className="ent-card__sub">{status.service} · {status.version}</p></div><span className={status.audit?.verified ? 'ent-pill ent-pill--ok' : 'ent-pill ent-pill--bad'}>{status.audit?.verified ? 'audit OK' : 'audit check needed'}</span></div>
              <div className="ent-kv">
                <div><span className="ent-kv__label">Mode</span><span className="ent-kv__value">{status.mode ?? 'single-node-local'} · {status.environment}</span></div>
                <div><span className="ent-kv__label">Uptime</span><span className="ent-kv__value">{Math.floor((status.uptimeSeconds ?? 0) / 60)} min {Math.floor((status.uptimeSeconds ?? 0) % 60)} s</span></div>
                <div><span className="ent-kv__label">Node</span><span className="ent-kv__value">{status.process?.nodeVersion ?? '—'} · PID {status.process?.pid ?? '—'}</span></div>
                <div><span className="ent-kv__label">CPU</span><span className="ent-kv__value">{status.cpu?.percent ?? 0}% · {status.cpu?.cores ?? '—'} logical cores</span></div>
                <div><span className="ent-kv__label">Memory (RSS)</span><span className="ent-kv__value">{formatBytes(status.memory?.rssBytes)} · {status.memory?.rssPctOfSystem ?? 0}% of system</span></div>
                <div><span className="ent-kv__label">Audit events</span><span className="ent-kv__value">{status.audit?.checkedEvents ?? status.counts?.auditEvents ?? 0} checked</span></div>
              </div>
              <div className="ent-progress" aria-label="System memory usage"><div className="ent-progress__bar" style={{ width: `${Math.min(100, status.memory?.rssPctOfSystem ?? 0)}%` }} /></div>
            </div>
            <div className="ent-card">
              <div className="ent-card__head"><div><h2 className="ent-card__title"><HardDrive size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Storage</h2><p className="ent-card__sub">{isPostgres ? 'PostgreSQL · logical backup via pg-backup.mjs' : 'SQLite WAL + online backups'}</p></div><span className="ent-pill">single node</span></div>
              <div className="ent-kv">
                <div><span className="ent-kv__label">Database</span><span className="ent-kv__value ent-code">{status.database?.path ?? '—'}{isPostgres && status.database?.databaseName ? ` · ${status.database.databaseName}` : ''}</span></div>
                <div><span className="ent-kv__label">{isPostgres ? 'DB size / pool' : 'DB / WAL size'}</span><span className="ent-kv__value">{isPostgres ? `${formatBytes(status.database?.sizeBytes)} · pool ${status.database?.pool?.total ?? '—'} total / ${status.database?.pool?.idle ?? '—'} idle / ${status.database?.pool?.waiting ?? '—'} waiting` : `${formatBytes(status.database?.sizeBytes)} / ${formatBytes(status.database?.walSizeBytes)}`}</span></div>
                <div><span className="ent-kv__label">{isPostgres ? 'Engine' : 'Journal'}</span><span className="ent-kv__value">{status.database?.journalMode ?? '—'} · {dbVersionLabel}</span></div>
                <div><span className="ent-kv__label">Disk free</span><span className="ent-kv__value">{status.disk?.available ? `${formatBytes(status.disk.freeBytes)} free (${status.disk.freePct ?? 0}% of ${formatBytes(status.disk.totalBytes)})` : 'unavailable'}</span></div>
                <div><span className="ent-kv__label">Backups</span><span className="ent-kv__value">{backups?.count ?? status.backups?.count ?? 0} · latest {backups?.latest?.file ?? status.backups?.latest?.file ?? 'none'}</span></div>
                <div><span className="ent-kv__label">Rate limits</span><span className="ent-kv__value">gateway {status.rateLimits?.gatewayPerMin ?? '—'}/min · admin {status.rateLimits?.adminPerMin ?? '—'}/min</span></div>
              </div>
              {status.disk?.available && status.disk.freePct != null && (
                <div className="ent-progress" aria-label="Disk free"><div className="ent-progress__bar" style={{ width: `${Math.max(0, Math.min(100, status.disk.freePct))}%` }} /></div>
              )}
            </div>
          </div>
          <div className="ent-card ent-card--wide">
            <div className="ent-card__head"><div><h2 className="ent-card__title"><ShieldCheck size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Configuration validation</h2><p className="ent-card__sub">{config?.ok ? 'No blocking configuration errors.' : 'Review warnings/errors below.'} Secrets are validated by presence/length only and never returned.</p></div><span className={config?.errors?.length ? 'ent-pill ent-pill--bad' : warnings.length ? 'ent-pill ent-pill--warn' : 'ent-pill ent-pill--ok'}>{config?.errors?.length ? `${config.errors.length} errors` : warnings.length ? `${warnings.length} warnings` : 'clean'}</span></div>
            {warnings.length > 0 && <div className="ent-notice ent-notice--warn">{warnings.map((w, i) => <div key={i}>• {w}</div>)}</div>}
            {config?.errors && config.errors.length > 0 && <div className="ent-notice ent-notice--bad">{config.errors.map((w, i) => <div key={i}>• {w}</div>)}</div>}
            <ul className="ent-check-list">
              {checks.map((c) => (
                <li key={c.id} className={checkTone(c.status)}>
                  {c.status === 'error' || c.status === 'fail' ? <XCircle size={14} /> : <CheckCircle2 size={14} />}
                  <div><strong>{c.label}</strong> <span className="ent-code ent-muted">{c.id}</span><div className="ent-muted">{c.detail}</div></div>
                </li>
              ))}
            </ul>
            <div className="ent-actions">
              {canMaintain && !isPostgres && <Button size="sm" variant="secondary" icon={<Wrench size={13} />} loading={busy === 'maint:checkpoint'} onClick={() => void maintenance('checkpoint')}>WAL checkpoint</Button>}
              {canMaintain && !isPostgres && <Button size="sm" variant="outline" loading={busy === 'maint:optimize'} onClick={() => void maintenance('optimize')}>PRAGMA optimize</Button>}
              {canMaintain && !isPostgres && <Button size="sm" variant="outline" loading={busy === 'maint:quick-check'} onClick={() => void maintenance('quick-check')}>Quick integrity check</Button>}
              <span className="ent-muted">{isPostgres ? 'PostgreSQL maintenance (vacuum/backup/PITR) is managed with PostgreSQL tooling; gateway SQLite PRAGMA actions are hidden for this backend. Restore is never exposed over HTTP.' : 'Maintenance requires ops.maintenance + CSRF and is audited. Restore is never exposed over HTTP.'}</span>
            </div>
          </div>
        </>
      )}

      <div className="ent-card ent-card--wide">
        <div className="ent-card__head">
          <div><h2 className="ent-card__title"><DatabaseBackup size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Backups</h2><p className="ent-card__sub">{isPostgres ? <>Directory: <span className="ent-code">{backups?.directory ?? 'artifacts/pg-backups'}</span>. PostgreSQL uses logical backups with SHA-256 manifest: <span className="ent-code">node scripts/pg-backup.mjs</span>; verify with <span className="ent-code">--verify &lt;file&gt;</span>; restore with <span className="ent-code">node scripts/pg-restore.mjs &lt;file&gt; --confirm</span> while the gateway is stopped. SQLite VACUUM INTO backups are not used for PostgreSQL.</> : <>Directory: <span className="ent-code">{backups?.directory ?? 'artifacts/backups'}</span>. Create uses online VACUUM INTO; verify checks SHA-256, PRAGMA integrity_check and the audit chain on a read-only copy. Restore: <span className="ent-code">node scripts/restore-db.mjs &lt;backup&gt; --confirm</span> with the gateway stopped.</>}</p></div>
          {canBackup && !isPostgres && <Button size="sm" variant="primary" icon={<DatabaseBackup size={13} />} loading={busy === 'backup'} onClick={() => void createBackup()}>Create online backup</Button>}
        </div>
        <div className="ent-table-wrap">
          <table className="ent-table">
            <thead><tr><th>File</th><th>Size</th><th>Modified</th><th>SHA-256</th><th>Actions</th></tr></thead>
            <tbody>
              {bList.length === 0 ? <tr><td colSpan={5} className="ent-muted">No backups in the configured backup directory yet. Create one or run npm run backup.</td></tr> : bList.map((b) => {
                const file = b.file ?? b.name ?? '';
                return (
                  <tr key={file}>
                    <td className="ent-code">{file}</td>
                    <td>{formatBytes(b.sizeBytes ?? b.size)}</td>
                    <td>{b.modifiedAt ? new Date(b.modifiedAt).toLocaleString() : '—'}</td>
                    <td className="ent-code">{b.sha256 ? `${b.sha256.slice(0, 20)}…` : '—'}</td>
                    <td>{isPostgres ? <span className="ent-muted">CLI verify</span> : <Button size="sm" variant="outline" loading={busy === `verify:${file}`} onClick={() => void verifyBackup(file)}>Verify</Button>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {verifyResult && (
          <div className="ent-notice" role="status">
            <strong>{verifyResult.file ?? selectedFile}</strong> · integrity {verifyResult.integrity?.ok ? 'OK' : 'FAILED'} · audit chain {verifyResult.audit?.verified || verifyResult.audit?.ok ? 'verified' : 'FAILED'} ({verifyResult.audit?.checkedEvents ?? verifyResult.audit?.eventCount ?? 0} events)
            {verifyResult.error ? ` · ${verifyResult.error}` : ''}. SHA-256 <span className="ent-code">{verifyResult.sha256 ?? '—'}</span>.
          </div>
        )}
      </div>
    </div>
  );
}
