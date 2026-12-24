import { useCallback, useEffect, useState } from 'react';
import { Archive, CheckCircle2, Download, RefreshCw, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react';
import { Button, PageHeader } from '../components/ui';
import { apiErrorMessage, apiGet, apiPost } from '../lib/api';
import { useAuth } from '../state/AuthContext';
import '../styles/v11-enterprise.css';

interface ArchiveRow {
  id: string;
  batchId?: string;
  batchNo?: number;
  label?: string | null;
  fromId?: number;
  toId?: number;
  eventCount?: number;
  sha256Events?: string;
  manifestSha256?: string;
  hmacSignature?: string;
  prevBatchHash?: string;
  anchorStatus?: string;
  createdAt?: string;
  createdBy?: string;
  path?: string;
  lastVerification?: { verified: boolean; checkedAt?: string; failures?: string[] } | null;
}
interface VerifyResult {
  verified: boolean;
  checkedEvents: number;
  headHash?: string;
  checkedAt?: string;
  brokenAtEventId?: number | string | null;
  firstBrokenReason?: string | null;
  sourceCounts?: { gateway: number; admin: number; system: number };
  subjects?: Record<string, number>;
  distinctSubjects?: Record<string, number>;
  duplicates?: unknown;
  sequenceGaps?: unknown;
  anomalies?: { duplicateEventIds?: string[]; duplicateEventHashes?: string[]; sequenceGaps?: unknown[] };
}
interface RetentionPreview {
  policy?: { retentionDays?: number; cutoff?: string; enabled?: boolean; automaticPurge?: boolean };
  previewToken?: string;
  counts?: Record<string, number>;
  purgeable?: string[];
  protectedTables?: string[];
  auditPurge?: unknown;
  notes?: string[];
}
interface ArchiveVerifyResponse {
  verification?: { verified?: boolean; checkedAt?: string; failures?: string[]; checks?: Array<{ name: string; passed: boolean; detail?: string }> };
  archive?: ArchiveRow;
}

const TARGETS = ['threats', 'incidents', 'incident_notes'];

export default function AuditArchive() {
  const { can } = useAuth();
  const [verify, setVerify] = useState<VerifyResult | null>(null);
  const [archives, setArchives] = useState<ArchiveRow[]>([]);
  const [archiveRoot, setArchiveRoot] = useState('');
  const [preview, setPreview] = useState<RetentionPreview | null>(null);
  const [label, setLabel] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [lastArchiveVerify, setLastArchiveVerify] = useState<Record<string, ArchiveVerifyResponse>>({});
  const [confirmPurge, setConfirmPurge] = useState(false);
  const [targets, setTargets] = useState<string[]>(TARGETS);

  const canVerify = can('audit.verify');
  const canArchive = can('audit.archive');
  const canExport = can('audit.export');
  const canPreviewRetention = can('audit.retention') || can('ops.maintenance');
  const canPurge = can('ops.maintenance');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [archiveRes, previewRes] = await Promise.all([
        apiGet<{ archives?: ArchiveRow[]; archiveRoot?: string }>('/api/audit/archives').catch(() => ({ archives: [], archiveRoot: '' })),
        apiGet<RetentionPreview>('/api/retention/preview').catch(() => null),
      ]);
      setArchives(archiveRes.archives ?? []);
      setArchiveRoot(archiveRes.archiveRoot ?? '');
      setPreview(previewRes);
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

  const verifyChain = async () => {
    setBusy('verify');
    setError(null);
    setNotice(null);
    try {
      const res = await apiPost<VerifyResult>('/api/audit/verify', {});
      setVerify(res);
      setNotice(res.verified ? `Audit chain verified: ${res.checkedEvents} events, head ${String(res.headHash ?? '').slice(0, 16)}…` : `Audit chain FAILED verification${res.firstBrokenReason ? `: ${res.firstBrokenReason}` : ''}.`);
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const createArchive = async () => {
    setBusy('archive');
    setError(null);
    setNotice(null);
    try {
      const res = await apiPost<{ archive?: ArchiveRow; manifest?: Record<string, unknown> }>('/api/audit/archive', { ...(label.trim() ? { label: label.trim() } : {}) });
      const ar = res.archive;
      setNotice(`Archive batch ${ar?.batchNo ?? ''} created (${ar?.eventCount ?? 0} events, IDs ${ar?.fromId ?? '?'}–${ar?.toId ?? '?'}). Manifest SHA-256 ${String(ar?.manifestSha256 ?? '').slice(0, 16)}…; anchor status: ${ar?.anchorStatus ?? 'local_only'}.`);
      setLabel('');
      await load();
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const verifyArchive = async (ar: ArchiveRow) => {
    setBusy(ar.id);
    setError(null);
    try {
      const res = await apiPost<ArchiveVerifyResponse>(`/api/audit/archives/${encodeURIComponent(ar.id)}/verify`, {});
      setLastArchiveVerify((prev) => ({ ...prev, [ar.id]: res }));
      setNotice(`${ar.batchId ?? ar.id}: archive verification ${res.verification?.verified ? 'passed' : 'FAILED'}.`);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const purge = async () => {
    if (!confirmPurge || targets.length === 0) return;
    setBusy('purge');
    setError(null);
    setNotice(null);
    try {
      const res = await apiPost<{ deleted?: Record<string, number>; cutoff?: string; runId?: string }>('/api/retention/purge', {
        confirm: true,
        targets,
        ...(preview?.previewToken ? { previewToken: preview.previewToken } : {}),
      });
      setNotice(`Retention purge completed. Deleted: ${JSON.stringify(res.deleted ?? {})}. audit_events was not deleted (append-only); the purge itself is audited.`);
      setConfirmPurge(false);
      await load();
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="page ent-page">
      <PageHeader
        eyebrow="V1.1 · Audit integrity & retention"
        title="Audit Archive & Retention"
        description="Extended chain verification (duplicates, sequence gaps, source/subject attribution), sealed archive batches with manifest/HMAC and optional external anchor, evidence export, and guarded retention cleanup that never deletes the append-only audit log."
        actions={<Button variant="secondary" icon={<RefreshCw size={14} />} onClick={() => void load()} loading={loading}>Refresh</Button>}
      />
      {error && <div className="ent-notice ent-notice--bad" role="alert">{error}</div>}
      {notice && <div className="ent-notice" role="status">{notice}</div>}
      <div className="ent-notice ent-notice--warn">
        <strong>Trust boundary:</strong> archive HMAC/signature uses a local application key and an optional external anchor URL. Without an independently operated external anchor or trusted store, archives do not resist a host administrator who can rewrite both database and local files. No such resistance is claimed. The local chain remains append-only with insert/update/delete triggers.
      </div>

      <div className="ent-split">
        <div className="ent-card">
          <div className="ent-card__head">
            <div><h2 className="ent-card__title"><ShieldCheck size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Hash-chain &amp; integrity</h2><p className="ent-card__sub">Verifies SHA-256 links, prev-hash continuity, duplicate event IDs/hashes and sequence gaps. Old V1.0 audit rows remain verifiable.</p></div>
            {canVerify && <Button size="sm" variant="primary" icon={<ShieldCheck size={13} />} loading={busy === 'verify'} onClick={() => void verifyChain()}>Verify chain</Button>}
          </div>
          {verify ? (
            <>
              <div className={verify.verified ? 'ent-notice' : 'ent-notice ent-notice--bad'}>
                {verify.verified ? <CheckCircle2 size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} /> : <ShieldAlert size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />}
                {verify.verified ? 'Verified' : 'Verification failed'} · {verify.checkedEvents} events · {verify.checkedAt ? new Date(verify.checkedAt).toLocaleString() : ''}
                {verify.firstBrokenReason ? ` · reason: ${verify.firstBrokenReason}` : ''}{verify.brokenAtEventId ? ` · broken at ${verify.brokenAtEventId}` : ''}
              </div>
              <div className="ent-kv">
                <div><span className="ent-kv__label">Head hash</span><span className="ent-kv__value ent-code">{verify.headHash ?? '—'}</span></div>
                <div><span className="ent-kv__label">Source attribution</span><span className="ent-kv__value">gateway {verify.sourceCounts?.gateway ?? 0} · admin {verify.sourceCounts?.admin ?? 0} · system {verify.sourceCounts?.system ?? 0}</span></div>
                <div><span className="ent-kv__label">Subject links</span><span className="ent-kv__value">events with links {verify.subjects?.eventsWithLinks ?? 0} · without {verify.subjects?.eventsWithoutLinks ?? 0}</span></div>
                <div><span className="ent-kv__label">Anomalies</span><span className="ent-kv__value">duplicate IDs {verify.anomalies?.duplicateEventIds?.length ?? (Array.isArray(verify.duplicates) ? verify.duplicates.length : 0)} · duplicate hashes {verify.anomalies?.duplicateEventHashes?.length ?? 0} · sequence gaps {verify.anomalies?.sequenceGaps?.length ?? (Array.isArray(verify.sequenceGaps) ? verify.sequenceGaps.length : 0)}</span></div>
              </div>
            </>
          ) : (
            <span className="ent-muted">Run Verify chain to inspect the current audit log. This is a pure verification (plus integrity status update) and does not mutate event rows.</span>
          )}
        </div>

        <div className="ent-card">
          <div className="ent-card__head">
            <div><h2 className="ent-card__title"><Archive size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Create archive batch</h2><p className="ent-card__sub">Seals every audit event after the previously archived ID into a JSONL file + manifest. The archive event is appended after the boundary and belongs to the next batch.</p></div>
          </div>
          <label className="ent-field">Label (optional)<input className="input" value={label} maxLength={120} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. Pre-upgrade evidence snapshot" /></label>
          <div className="ent-actions">
            {canArchive ? <Button size="sm" variant="primary" icon={<Archive size={13} />} loading={busy === 'archive'} onClick={() => void createArchive()}>Create archive batch</Button> : <span className="ent-muted">Requires permission audit.archive.</span>}
            {canExport && <a className="btn btn--outline btn--sm" href="/api/audit/export?format=jsonl&download=1"><Download size={13} /> Export all audit events (JSONL)</a>}
          </div>
          <span className="ent-muted">Archive root: <span className="ent-code">{archiveRoot || 'artifacts/audit-archive'}</span>. Optional anchor target is configured via <span className="ent-code">ASG_AUDIT_ANCHOR_URL</span>; default status is <span className="ent-code">local_only</span>.</span>
        </div>
      </div>

      <div className="ent-card ent-card--wide">
        <div className="ent-card__head"><div><h2 className="ent-card__title">Archive batches</h2><p className="ent-card__sub">{archives.length} batch(es) recorded. Each batch chains to the previous manifest hash; verify recomputes file/manifest/HMAC and continuity.</p></div></div>
        <div className="ent-table-wrap">
          <table className="ent-table">
            <thead><tr><th>Batch</th><th>Events</th><th>ID range</th><th>Anchor</th><th>Created</th><th>Manifest SHA-256</th><th>Last verification</th><th>Actions</th></tr></thead>
            <tbody>
              {archives.length === 0 ? <tr><td colSpan={8} className="ent-muted">No archive batches yet. Create one to seal the current audit window.</td></tr> : archives.map((ar) => {
                const localVerify = lastArchiveVerify[ar.id]?.verification ?? ar.lastVerification;
                return (
                  <tr key={ar.id}>
                    <td><strong>#{ar.batchNo ?? '?'}</strong> {ar.label ? <span className="ent-muted">· {ar.label}</span> : null}<div className="ent-code ent-muted">{ar.batchId ?? ar.id}</div></td>
                    <td>{ar.eventCount ?? '—'}</td>
                    <td>{ar.fromId ?? '—'}–{ar.toId ?? '—'}</td>
                    <td><span className={ar.anchorStatus === 'anchored' ? 'ent-pill ent-pill--ok' : ar.anchorStatus === 'anchor_failed' ? 'ent-pill ent-pill--bad' : 'ent-pill ent-pill--warn'}>{ar.anchorStatus ?? 'local_only'}</span></td>
                    <td>{ar.createdAt ? new Date(ar.createdAt).toLocaleString() : '—'}</td>
                    <td className="ent-code">{ar.manifestSha256 ? `${ar.manifestSha256.slice(0, 20)}…` : '—'}</td>
                    <td>{localVerify ? <span className={localVerify.verified ? 'ent-pill ent-pill--ok' : 'ent-pill ent-pill--bad'}>{localVerify.verified ? 'verified' : 'FAILED'}</span> : <span className="ent-muted">not verified</span>}</td>
                    <td>{canVerify && <Button size="sm" variant="outline" loading={busy === ar.id} onClick={() => void verifyArchive(ar)}>Verify archive</Button>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      <div className="ent-card ent-card--wide">
        <div className="ent-card__head">
          <div><h2 className="ent-card__title"><Trash2 size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />Retention preview &amp; guarded cleanup</h2><p className="ent-card__sub">Retention policy: {preview?.policy?.retentionDays ?? '—'} days (from ASG_AUDIT_RETENTION_DAYS), cutoff {preview?.policy?.cutoff ? new Date(preview.policy.cutoff).toLocaleString() : '—'}. No automatic purge runs; audit_events is never deleted.</p></div>
          <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} onClick={() => void load()}>Refresh preview</Button>
        </div>
        {preview ? (
          <>
            <div className="ent-table-wrap">
              <table className="ent-table">
                <thead><tr><th>Table</th><th>Older than cutoff (preview count)</th><th>Retention handling</th></tr></thead>
                <tbody>
                  {Object.entries(preview.counts ?? {}).map(([table, count]) => (
                    <tr key={table}>
                      <td className="ent-code">{table}</td><td>{count}</td>
                      <td>{table === 'audit_events' ? <span className="ent-pill ent-pill--warn">protected · never purged (archive/export only)</span> : TARGETS.includes(table) ? (canPurge ? <label className="ent-check"><input type="checkbox" checked={targets.includes(table)} onChange={(e) => setTargets(e.target.checked ? [...targets, table] : targets.filter((t) => t !== table))} /> eligible for explicit purge</label> : 'eligible (requires ops.maintenance)') : 'not purgeable via retention API'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="ent-notice">
              {preview.notes?.map((n, i) => <div key={i}>• {n}</div>)}
            </div>
            {canPurge ? (
              <>
                <label className="ent-check"><input type="checkbox" checked={confirmPurge} onChange={(e) => setConfirmPurge(e.target.checked)} /> I understand this permanently deletes the selected old threat/incident records (not the audit log), requires an explicit target list, and is recorded as an audit event.</label>
                <div className="ent-actions">
                  <Button size="sm" variant="danger" icon={<Trash2 size={13} />} disabled={!confirmPurge || targets.length === 0 || busy === 'purge'} loading={busy === 'purge'} onClick={() => void purge()}>Purge selected old records</Button>
                  <span className="ent-muted">Targets: {targets.join(', ') || 'none selected'} · preview token bound to cutoff/counts.</span>
                </div>
              </>
            ) : (
              <span className="ent-muted">Destructive cleanup requires <span className="ent-code">ops.maintenance</span> and an explicit confirmation. Preview requires audit.retention or ops.maintenance.</span>
            )}
          </>
        ) : (
          <span className="ent-muted">{canPreviewRetention ? 'Retention preview unavailable (check permission or backend).' : 'Viewing the preview requires audit.retention or ops.maintenance.'}</span>
        )}
      </div>
    </div>
  );
}
