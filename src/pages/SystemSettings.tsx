import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Database,
  Download,
  Eye,
  History,
  Info,
  KeyRound,
  Layers,
  LockKeyhole,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type { ChainVerification, ConsoleSettings } from '../types';
import { useConsole } from '../state/ConsoleContext';
import { meta } from '../data';
import { downloadJson, formatDateTime, formatFullDateTime, formatNumber, formatRelative, formatTimeSeconds } from '../lib/format';
import { Badge, Button, CopyButton, DemoTag, FilterSelect, LoadingState, PageHeader, Toggle } from '../components/ui';
import '../styles/settings.css';

const LOGGING_OPTIONS = [
  { value: 'off', label: 'Off' },
  { value: 'metadata', label: 'Metadata only' },
];

const RETENTION_OPTIONS = [
  { value: '30', label: '30 days' },
  { value: '90', label: '90 days' },
  { value: '180', label: '180 days' },
  { value: '365', label: '365 days' },
];

const AUDIT_ACCESS_OPTIONS = [
  { value: 'least_privilege', label: 'Least privilege (recommended)' },
  { value: 'security_team', label: 'Security Operations team' },
  { value: 'all_admins', label: 'All console administrators' },
];

const LOGGING_COPY: Record<ConsoleSettings['promptResponseLogging'], { label: string; description: string; notice: string; tone: 'info' | 'warning' | 'neutral' }> = {
  off: {
    label: 'Off',
    description: 'No prompt or response content is retained. Request metadata, policy decisions and audit events still populate the audit trail.',
    notice: 'Prompt and response content is not stored. Audit logs retain request metadata, decisions and evidence references only.',
    tone: 'neutral',
  },
  metadata: {
    label: 'Metadata only',
    description: 'Only token counts, hashes, detector verdicts and classification labels are retained. Raw prompts and responses are withheld from ordinary logs.',
    notice: 'Enforced metadata-only evidence. Raw prompt/response bodies are never persisted; only metadata, hashes and verdicts are recorded.',
    tone: 'info',
  },
  full: {
    label: 'Full content (unavailable)',
    description: 'Full prompt/response persistence is intentionally not implemented in V1.0 RC.',
    notice: 'Full content logging is not available in V1.0 RC. The gateway rejects this preference with FULL_CONTENT_LOGGING_UNAVAILABLE.',
    tone: 'warning',
  },
};

const AUDIT_ACCESS_COPY: Record<ConsoleSettings['auditAccessControl'], string> = {
  least_privilege: 'Only the local Security Operations operator and explicitly granted auditors can view the audit trail. Recommended boundary.',
  security_team: 'Members of the Security Operations team may view audit events. In this single-node RC there is one local administrator session.',
  all_admins: 'Any console administrator can view audit events. This broadens access and is not recommended outside a controlled local deployment.',
};

function ScopeItem({ label, value, tone }: { label: string; value: string; tone: 'green' | 'amber' | 'red' }) {
  return (
    <li>
      <span className="settings-scope__label">{label}</span>
      <span className={`settings-scope__value settings-scope__value--${tone}`}>
        <span className="status-dot" aria-hidden="true" />
        {value}
      </span>
    </li>
  );
}

export default function SystemSettings() {
  const { policies, approvals, pendingApprovalCount, settings, updateSettings, verifyAuditIntegrity, pushToast } = useConsole();
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] = useState<ChainVerification | null>(null);

  const logging = LOGGING_COPY[settings.promptResponseLogging] ?? LOGGING_COPY.metadata;
  const enabledPolicies = policies.filter((policy) => policy.enabled).length;
  const allAdminsWarning = settings.auditAccessControl === 'all_admins';
  const runtime = meta?.runtime;
  const provenance = meta?.provenance;

  async function changeSetting(
    key: 'promptResponseLogging' | 'logRetentionDays' | 'auditAccessControl',
    value: string,
  ) {
    if (savingKey) return;
    setSavingKey(key);
    try {
      const patch =
        key === 'logRetentionDays'
          ? { logRetentionDays: Number(value) as ConsoleSettings['logRetentionDays'] }
          : key === 'promptResponseLogging'
            ? { promptResponseLogging: value as ConsoleSettings['promptResponseLogging'] }
            : { auditAccessControl: value as ConsoleSettings['auditAccessControl'] };
      await updateSettings(patch);
    } finally {
      setSavingKey(null);
    }
  }

  async function runVerification() {
    if (verifying) return;
    setVerifying(true);
    try {
      const result = await verifyAuditIntegrity();
      if (result) setVerification(result);
    } finally {
      setVerifying(false);
    }
  }

  function exportConfiguration() {
    downloadJson('asg-system-settings.json', {
      notice: 'V1.0 RC local gateway configuration snapshot. Runtime records are real local gateway activity; registry inventory is configured demo data.',
      exportedAt: new Date().toISOString(),
      runtime: runtime ?? null,
      provenance: provenance ?? null,
      settings,
      state: {
        enabledPolicies,
        totalPolicies: policies.length,
        pendingApprovals: pendingApprovalCount,
        totalApprovals: approvals.length,
        auditSealedEvents: settings.auditSealedEvents,
        auditIntegrityStatus: settings.auditIntegrityStatus,
      },
    });
    pushToast('Settings and runtime provenance exported as JSON.', 'info', 'Configuration exported');
  }

  if (!settings.controlledBy) {
    return (
      <div className="page settings-page">
        <PageHeader eyebrow="Administration" title="System Settings" description="Loading persisted gateway settings." />
        <LoadingState label="Loading persisted settings…" />
      </div>
    );
  }

  const previewRows = [
    {
      label: 'Prompt content',
      value:
        settings.promptResponseLogging === 'metadata'
          ? 'Withheld · hashes and detector verdicts only'
          : 'Not stored',
      tone: 'safe' as const,
    },
    {
      label: 'Response content',
      value:
        settings.promptResponseLogging === 'metadata'
          ? 'Withheld · verdict, classification and redaction record only'
          : 'Not stored',
      tone: 'safe' as const,
    },
    {
      label: 'Credentials & tokens',
      value: settings.credentialRedaction ? 'Redacted before persistence or display · enforced' : 'Enforced on — cannot be disabled',
      tone: 'safe' as const,
    },
    {
      label: 'PII & sensitive fields',
      value:
        settings.piiDetection && settings.sensitiveDataMasking
          ? 'Detected and masked before persistence · enforced'
          : 'Enforced on — cannot be disabled',
      tone: 'safe' as const,
    },
  ];

  return (
    <div className="page settings-page">
      <PageHeader
        eyebrow="Administration"
        title="System Settings"
        description="Persisted privacy, logging, retention and audit preferences for this local V1.0 RC gateway. Editable preferences are written to the backend and audited; security baseline controls are enforced and locked on."
        meta={
          <>
            <span>Configuration scope · Local single-node gateway</span>
            <span className="settings-meta-sep" aria-hidden="true" />
            <span className="settings-meta-sim">
          <Activity size={11} aria-hidden="true" /> LIVE LOCAL · persisted in the gateway database
            </span>
          </>
        }
        actions={
          <Button variant="secondary" icon={<Download size={14} />} onClick={exportConfiguration}>
            Export configuration
          </Button>
        }
      />

      <div className="settings-layout">
        <div className="settings-main">
          <section className="panel settings-card" aria-labelledby="settings-privacy-title">
            <div className="panel__header settings-card__header">
              <div className="settings-card__heading">
                <span className="settings-card__icon settings-card__icon--cyan" aria-hidden="true">
                  <Eye size={16} />
                </span>
                <div>
                  <h2 id="settings-privacy-title" className="panel__title">
                    Prompt &amp; response privacy
                    <DemoTag label="Persisted · audited" />
                  </h2>
                  <p className="panel__subtitle">
                    Control what ordinary logs retain. Prompt bodies, responses, tokens and sensitive parameters are withheld from audit
                    tables in every mode.
                  </p>
                </div>
              </div>
              <Badge tone="success" size="sm" dot>
                Persisted
              </Badge>
            </div>

            <div className="settings-card__body">
              <div className="settings-row settings-row--select">
                <div className="settings-row__copy">
                  <span className="settings-row__label">Prompt / response logging</span>
                  <span className="settings-row__description">{logging.description}</span>
                </div>
                <div className="settings-row__control">
                  <FilterSelect
                    value={settings.promptResponseLogging}
                    onChange={(value) => void changeSetting('promptResponseLogging', value)}
                    options={LOGGING_OPTIONS}
                    ariaLabel="Prompt / response logging"
                  />
                </div>
              </div>
              <p className="sec-sub" style={{ marginTop: -4 }}>
                <Info size={11} aria-hidden="true" /> {savingKey === 'promptResponseLogging' ? 'Saving to the local gateway…' : logging.notice}{' '}
                Full-content logging is intentionally unavailable in V1.0 RC; the API rejects <span className="mono">full</span>.
              </p>

              <div className="settings-divider" />

              <div className="settings-toggles">
                <Toggle
                  checked={settings.credentialRedaction}
                  onChange={() => pushToast('Credential redaction is a locked security baseline control and cannot be disabled.', 'warning', 'Control locked on')}
                  label="Credential redaction · LOCKED ON"
                  description="Masks API keys, bearer tokens, connection strings and secret-like patterns before logs or model context. Enforced by the gateway baseline."
                  disabled
                />
                <Toggle
                  checked={settings.piiDetection}
                  onChange={() => pushToast('PII detection is a locked security baseline control and cannot be disabled.', 'warning', 'Control locked on')}
                  label="PII detection · LOCKED ON"
                  description="Detects personal data in inbound prompts, outbound responses and tool output. Enforced by the gateway baseline."
                  disabled
                />
                <Toggle
                  checked={settings.sensitiveDataMasking}
                  onChange={() => pushToast('Sensitive data masking is a locked security baseline control and cannot be disabled.', 'warning', 'Control locked on')}
                  label="Sensitive data masking · LOCKED ON"
                  description="Applies field-level masking to Confidential and Restricted classifications before persistence or display. Enforced by the gateway baseline."
                  disabled
                />
              </div>

              <div className="settings-inline-notice settings-inline-notice--info">
                <LockKeyhole size={13} aria-hidden="true" />
                <p>
                  Credential redaction, PII detection, sensitive-data masking and default-deny are <strong>locked on</strong> in V1.0 RC.
                  The settings API rejects attempts to change them with <span className="mono">SECURITY_CONTROL_LOCKED</span>; toggles are
                  shown enabled and disabled rather than editable.
                </p>
              </div>

              <div className="settings-preview">
                <div className="settings-preview__head">
                  <div>
                    <p className="settings-preview__title">
                      <LockKeyhole size={13} aria-hidden="true" /> What ordinary logs retain
                    </p>
                    <p className="settings-preview__subtitle">Reflects the enforced baseline · audit tables never render raw prompts, responses, tokens or parameters</p>
                  </div>
                  <Badge tone="success" size="sm" mono>
                    ENFORCED
                  </Badge>
                </div>
                <ul className="settings-preview__list">
                  {previewRows.map((row) => (
                    <li key={row.label} className="settings-preview__row">
                      <span className="settings-preview__label">{row.label}</span>
                      <span className={`settings-preview__value settings-preview__value--${row.tone}`}>
                        <span className="status-dot" aria-hidden="true" />
                        {row.value}
                      </span>
                    </li>
                  ))}
                </ul>
                <p className="settings-preview__foot">
                  <Info size={11} aria-hidden="true" /> Audit evidence stored by the gateway is metadata-only; raw prompts, responses,
          credentials and tool parameters are not persisted in the gateway database.
                </p>
              </div>
            </div>
          </section>

          <section className="panel settings-card" aria-labelledby="settings-audit-title">
            <div className="panel__header settings-card__header">
              <div className="settings-card__heading">
                <span className="settings-card__icon settings-card__icon--violet" aria-hidden="true">
                  <Database size={16} />
                </span>
                <div>
                  <h2 id="settings-audit-title" className="panel__title">
                    Retention &amp; audit access
                    <DemoTag label="Persisted · audited" />
                  </h2>
                  <p className="panel__subtitle">
                    Retention and access posture for real audit events, plus the integrity state of the append-only SHA-256 hash chain.
                  </p>
                </div>
              </div>
              <Badge tone={settings.auditIntegrityStatus === 'verified' ? 'success' : 'warning'} size="sm" dot>
                {settings.auditIntegrityStatus === 'verified' ? 'Chain verified' : 'Review pending'}
              </Badge>
            </div>

            <div className="settings-card__body">
              <div className="settings-two-col">
                <div className="settings-row settings-row--select">
                  <div className="settings-row__copy">
                    <span className="settings-row__label">Log retention</span>
                    <span className="settings-row__description">
                      Retention window for audit events. {savingKey === 'logRetentionDays' ? 'Saving…' : 'Stored in the local gateway.'}
                    </span>
                  </div>
                  <div className="settings-row__control">
                    <FilterSelect
                      value={String(settings.logRetentionDays)}
                      onChange={(value) => void changeSetting('logRetentionDays', value)}
                      options={RETENTION_OPTIONS}
                      ariaLabel="Log retention"
                    />
                  </div>
                </div>
                <div className="settings-row settings-row--select">
                  <div className="settings-row__copy">
                    <span className="settings-row__label">Audit access control</span>
                    <span className="settings-row__description">
                      {AUDIT_ACCESS_COPY[settings.auditAccessControl] ?? ''} {savingKey === 'auditAccessControl' ? 'Saving…' : ''}
                    </span>
                  </div>
                  <div className="settings-row__control">
                    <FilterSelect
                      value={settings.auditAccessControl}
                      onChange={(value) => void changeSetting('auditAccessControl', value)}
                      options={AUDIT_ACCESS_OPTIONS}
                      ariaLabel="Audit access control"
                    />
                  </div>
                </div>
              </div>

              {allAdminsWarning && (
                <div className="settings-inline-notice settings-inline-notice--warning">
                  <AlertTriangle size={13} aria-hidden="true" />
                  <p>
                    Broad audit access selected. Every console administrator can view security evidence; this is persisted and recorded in
                    the audit trail. Revert to least privilege unless there is a documented need.
                  </p>
                </div>
              )}

              <div className="settings-divider" />

              <div className="settings-integrity">
                <div className="settings-integrity__head">
                  <div className="settings-integrity__title-wrap">
                    <span className={`settings-integrity__seal ${settings.auditIntegrityStatus === 'verified' ? 'is-verified' : 'is-pending'}`} aria-hidden="true">
                      <ShieldCheck size={20} />
                    </span>
                    <div>
                      <p className="settings-integrity__title">
                        Audit integrity status
                        <Badge tone={settings.auditIntegrityStatus === 'verified' ? 'success' : 'warning'} size="sm" dot>
                          {settings.auditIntegrityStatus === 'verified' ? 'Verified' : 'Pending review'}
                        </Badge>
                      </p>
                      <p className="settings-integrity__subtitle">
                        {runtime?.algorithm ?? 'SHA-256 hash chain'}. Append-only triggers protect audit rows; verification recomputes every
                        event hash from genesis.
                      </p>
                    </div>
                  </div>
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={<RefreshCw size={13} className={verifying ? 'spin' : undefined} />}
                    loading={verifying}
                    onClick={() => void runVerification()}
                  >
                    {verifying ? 'Verifying chain…' : 'Verify audit chain'}
                  </Button>
                </div>

                <div className="settings-integrity__grid" aria-live="polite">
                  <div className="settings-integrity__stat">
                    <span className="settings-integrity__stat-label">
                      <Clock size={11} aria-hidden="true" /> Last verified
                    </span>
                    <span className="settings-integrity__stat-value">
                      {settings.auditLastVerifiedAt ? formatRelative(settings.auditLastVerifiedAt) : '—'}
                      <span>{settings.auditLastVerifiedAt ? `${formatTimeSeconds(settings.auditLastVerifiedAt)} local` : ''}</span>
                    </span>
                    <span className="settings-integrity__stat-note">
                      {settings.auditLastVerifiedAt ? `${formatDateTime(settings.auditLastVerifiedAt)} · recorded by gateway` : 'Not verified yet'}
                    </span>
                  </div>
                  <div className="settings-integrity__stat">
                    <span className="settings-integrity__stat-label">
                      <Layers size={11} aria-hidden="true" /> Sealed events
                    </span>
                    <span className="settings-integrity__stat-value mono">{formatNumber(settings.auditSealedEvents)}</span>
                    <span className="settings-integrity__stat-note">Append-only audit chain · real gateway + system events</span>
                  </div>
                  <div className="settings-integrity__stat">
                    <span className="settings-integrity__stat-label">
                      <KeyRound size={11} aria-hidden="true" /> Latest chain hash
                    </span>
                    <span className="settings-integrity__stat-value mono settings-integrity__hash">
                      {settings.auditChainHash ? `${settings.auditChainHash.slice(0, 20)}…` : '—'}
                      {settings.auditChainHash && <CopyButton value={settings.auditChainHash} label="latest chain hash" />}
                    </span>
                    <span className="settings-integrity__stat-note">Head of the SHA-256 hash chain</span>
                  </div>
                </div>

                {verification && (
                  <div className={`settings-inline-notice settings-inline-notice--${verification.verified ? 'info' : 'warning'}`} role="status">
                    {verification.verified ? <CheckCircle2 size={13} aria-hidden="true" /> : <XCircle size={13} aria-hidden="true" />}
                    <p>
                      <strong>{verification.verified ? 'Chain verified' : 'Chain verification failed'}</strong> · checked{' '}
                      {formatNumber(verification.checkedEvents)} events at {formatFullDateTime(verification.checkedAt)}. Head hash{' '}
                      <span className="mono">{verification.headHash.slice(0, 24)}…</span>
                      {verification.brokenAtEventId ? ` · first break at ${verification.brokenAtEventId} (index ${verification.brokenAtIndex ?? '?'}).` : ' · no breaks detected.'}
                    </p>
                  </div>
                )}

                <div className="settings-integrity__foot">
                  <Info size={11} aria-hidden="true" />
                  <p>
                    “Verify audit chain” calls the live backend verification endpoint: it recomputes every event hash and previous-hash
                    link, then records the verification time and head hash. Any break is reported with the event identifier and index.
                  </p>
                </div>
              </div>
            </div>
          </section>
        </div>

        <aside className="settings-side">
          <section className="panel settings-card settings-scope" aria-labelledby="settings-scope-title">
            <div className="panel__header settings-card__header">
              <div className="settings-card__heading">
                <span className="settings-card__icon settings-card__icon--amber" aria-hidden="true">
                  <ShieldAlert size={16} />
                </span>
                <div>
                  <h2 id="settings-scope-title" className="panel__title">
                    Runtime boundary &amp; guardrails
                  </h2>
                  <p className="panel__subtitle">What this V1.0 RC deployment actually enforces.</p>
                </div>
              </div>
            </div>
            <div className="settings-card__body">
              <div className="settings-scope__alert">
                <LockKeyhole size={15} aria-hidden="true" />
                <p>
                  <strong>Single-node local deployment.</strong> Keep the gateway and console bound to <span className="mono">127.0.0.1</span>.
                  The upstream is the {runtime?.upstreamMode ?? 'built-in mock upstream'}; no external AI service is contacted.
                </p>
              </div>
              <ul className="settings-scope__list">
                <ScopeItem label="Deployment mode" value={runtime?.singleNode ? 'Single-node local RC' : 'Local'} tone="green" />
                <ScopeItem label="Authentication" value="Local operator session · HttpOnly cookie + CSRF" tone="green" />
                <ScopeItem label="Live traffic inspection" value={runtime?.gatewayLive ? 'Enabled on loopback' : 'Offline'} tone={runtime?.gatewayLive ? 'green' : 'red'} />
                <ScopeItem label="Policy execution" value={runtime?.defaultDeny ? 'Live · default-deny on' : 'Live'} tone="green" />
                <ScopeItem label="Approval execution" value="Bound, single-use; consumed atomically on execution" tone="green" />
                <ScopeItem label="Audit integrity" value={runtime?.auditIntegrity === 'verified' ? 'Hash chain verified' : 'Review pending'} tone={runtime?.auditIntegrity === 'verified' ? 'green' : 'amber'} />
                <ScopeItem label="Runtime records" value={meta?.labels.liveRuntime ?? 'LIVE LOCAL'} tone="green" />
                <ScopeItem label="Asset inventory" value={meta?.labels.registry ?? 'DEMO REGISTRY'} tone="amber" />
              </ul>
              <p className="settings-scope__foot">
                <Info size={11} aria-hidden="true" /> Registry configuration is synthetic; runtime evidence is produced by real local gateway activity.
              </p>
            </div>
          </section>

          <section className="panel settings-card" aria-labelledby="settings-state-title">
            <div className="panel__header settings-card__header">
              <div className="settings-card__heading">
                <span className="settings-card__icon settings-card__icon--cyan" aria-hidden="true">
                  <History size={16} />
                </span>
                <div>
                  <h2 id="settings-state-title" className="panel__title">
                    Gateway state
                  </h2>
                  <p className="panel__subtitle">Live counts from the current bootstrap snapshot.</p>
                </div>
              </div>
              <Badge tone="success" size="sm" mono>
                LIVE
              </Badge>
            </div>
            <div className="settings-card__body">
              <dl className="settings-state">
                <div>
                  <dt>Policies enabled</dt>
                  <dd>
                    <span className="mono">{enabledPolicies}</span> / {policies.length}
                    <span className="settings-state__hint">live policy chain</span>
                  </dd>
                </div>
                <div>
                  <dt>Pending tool approvals</dt>
                  <dd>
                    <span className="mono">{pendingApprovalCount}</span>
                    <span className="settings-state__hint">of {approvals.length} recorded approvals</span>
                  </dd>
                </div>
                <div>
                  <dt>Logging mode</dt>
                  <dd>
                    {logging.label}
                    <span className="settings-state__hint">persisted preference · metadata only</span>
                  </dd>
                </div>
                <div>
                  <dt>Retention window</dt>
                  <dd>
                    <span className="mono">{settings.logRetentionDays}</span> days
                    <span className="settings-state__hint">audit events</span>
                  </dd>
                </div>
                <div>
                  <dt>Audit events sealed</dt>
                  <dd>
                    <span className="mono">{formatNumber(settings.auditSealedEvents)}</span>
                    <span className="settings-state__hint">hash-chained</span>
                  </dd>
                </div>
              </dl>
              <div className="settings-state__notice">
                <Info size={12} aria-hidden="true" />
                <p>
          Preferences persist in the gateway database; changes are audited.
                  — runtime evidence is never deleted from the console.
                </p>
              </div>
            </div>
          </section>

          <section className="panel settings-card" aria-labelledby="settings-provenance-title">
            <div className="panel__header settings-card__header">
              <div className="settings-card__heading">
                <span className="settings-card__icon settings-card__icon--green" aria-hidden="true">
                  <Layers size={16} />
                </span>
                <div>
                  <h2 id="settings-provenance-title" className="panel__title">
                    Data provenance
                  </h2>
                  <p className="panel__subtitle">How to read the data shown across this console.</p>
                </div>
              </div>
            </div>
            <div className="settings-card__body">
              <div className="settings-preview">
                <ul className="settings-preview__list">
                  <li className="settings-preview__row">
                    <span className="settings-preview__label">Runtime records</span>
                    <span className="settings-preview__value settings-preview__value--safe">
                      <span className="status-dot" aria-hidden="true" /> LIVE LOCAL · real gateway activity
                    </span>
                  </li>
                  <li className="settings-preview__row">
                    <span className="settings-preview__label">Registry inventory</span>
                    <span className="settings-preview__value settings-preview__value--safe">
                      <span className="status-dot" aria-hidden="true" /> DEMO REGISTRY · synthetic configuration
                    </span>
                  </li>
                  <li className="settings-preview__row">
                    <span className="settings-preview__label">Upstream model</span>
                    <span className="settings-preview__value settings-preview__value--safe">
                      <span className="status-dot" aria-hidden="true" /> {provenance?.mockUpstream ? 'Built-in mock upstream' : 'Configured upstream'}
                    </span>
                  </li>
                  <li className="settings-preview__row">
                    <span className="settings-preview__label">External AI services</span>
                    <span className="settings-preview__value settings-preview__value--safe">
                      <span className="status-dot" aria-hidden="true" /> {provenance?.externalAiServices ? 'Configured' : 'None contacted'}
                    </span>
                  </li>
                  <li className="settings-preview__row">
                    <span className="settings-preview__label">Production data</span>
                    <span className="settings-preview__value settings-preview__value--safe">
                      <span className="status-dot" aria-hidden="true" /> {provenance?.productionData ? 'Present' : 'None'}
                    </span>
                  </li>
                </ul>
                <p className="settings-preview__foot">
                  <Info size={11} aria-hidden="true" /> {provenance?.runtimeNote ?? 'Runtime records are real local gateway activity.'}{' '}
                  {provenance?.registryNote ?? 'Registry records are synthetic configured inventory.'}
                </p>
              </div>
            </div>
          </section>
        </aside>
      </div>

      <div className="settings-disclaimer">
        <Activity size={12} aria-hidden="true" />
        <p>
          <strong>V1.0 RC notice.</strong> System Settings persists logging, retention and audit-access preferences to the local gateway.
          Security baseline controls are enforced and locked. Credentials, prompts, responses and raw tool parameters are never persisted
          as evidence; audit integrity is protected by a local SHA-256 hash chain.
        </p>
      </div>
    </div>
  );
}
