import {
  createContext,
  useCallback,
  useContext,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';
import {
  apiDelete,
  apiErrorMessage,
  apiPatch,
  apiPost,
  apiPut,
} from '../lib/api';
import { useData } from './DataContext';
import { approvals, policies, settings } from '../data/live';
import type {
  ApiKey,
  Approval,
  BindingPreview,
  ChainVerification,
  ConsoleSettings,
  Incident,
  Policy,
  PolicyDraft,
  SimulationResult,
} from '../types';

export type ToastTone = 'success' | 'info' | 'warning' | 'danger';

export interface ToastMessage {
  id: number;
  title: string;
  message: string;
  tone: ToastTone;
}

export interface CreatedKeyResult {
  key: ApiKey;
  plaintext: string;
  notice?: string;
  rotatedFrom?: string;
}

export interface PolicySimulationInput {
  scenario: 'chat' | 'tool' | 'outbound';
  agentId?: string;
  modelId?: string;
  toolName?: string;
  prompt?: string;
  args?: Record<string, unknown>;
  responseText?: string;
  identityAttestation?: 'verified' | 'pending' | 'failed';
  selectedPolicyId?: string;
}

export interface IncidentPatch {
  status?: Incident['status'];
  owner?: string;
  closeNote?: string;
  note?: string;
}

export interface CreateIncidentInput {
  title: string;
  summary: string;
  severity: Incident['severity'];
  owner?: string;
  impact?: string;
}

/** Increment the minor component of a `vX.Y` policy version (display helper only). */
export function nextPolicyVersion(version: string): string {
  const [majorRaw, minorRaw] = version.replace('v', '').split('.');
  return `v${Number(majorRaw)}.${Number(minorRaw) + 1}`;
}

export interface ConsoleContextValue {
  policies: Policy[];
  approvals: Approval[];
  settings: ConsoleSettings;
  pendingApprovalCount: number;
  toasts: ToastMessage[];
  pushToast: (message: string, tone?: ToastTone, title?: string) => void;
  dismissToast: (id: number) => void;
  /* Policies — every action calls the live backend, then refreshes bootstrap. */
  togglePolicy: (policyId: string, enabled?: boolean) => Promise<Policy | null>;
  publishPolicy: (policyId: string, changeNote: string, fields?: PolicyDraft) => Promise<Policy | null>;
  savePolicyDraft: (policyId: string, draft: PolicyDraft) => Promise<Policy | null>;
  discardPolicyDraft: (policyId: string) => Promise<Policy | null>;
  rollbackPolicy: (policyId: string, targetVersion: string, reason?: string) => Promise<Policy | null>;
  simulatePolicy: (input: PolicySimulationInput) => Promise<SimulationResult>;
  /* Approvals */
  previewApproval: (approvalId: string, params?: Record<string, unknown>) => Promise<BindingPreview>;
  decideApproval: (approvalId: string, decision: 'approved' | 'denied', note: string) => Promise<Approval | null>;
  /* Incidents */
  updateIncident: (incidentId: string, patch: IncidentPatch) => Promise<Incident | null>;
  addIncidentNote: (incidentId: string, note: string) => Promise<Incident | null>;
  createIncident: (input: CreateIncidentInput) => Promise<Incident | null>;
  /* Settings & audit */
  updateSettings: (patch: Partial<Pick<ConsoleSettings, 'promptResponseLogging' | 'logRetentionDays' | 'auditAccessControl'>>) => Promise<ConsoleSettings | null>;
  verifyAuditIntegrity: () => Promise<ChainVerification | null>;
  /* API keys (plaintext is returned once and never stored) */
  createApiKey: (agentId: string, input: { name: string; scopes?: string[]; expiresAt?: string | null }) => Promise<CreatedKeyResult | null>;
  rotateApiKey: (keyId: string, input?: { expiresAt?: string | null; name?: string }) => Promise<CreatedKeyResult | null>;
  setApiKeyStatus: (keyId: string, action: 'disable' | 'enable' | 'revoke', reason?: string) => Promise<ApiKey | null>;
}

const ConsoleContext = createContext<ConsoleContextValue | null>(null);

export function ConsoleProvider({ children }: { children: ReactNode }) {
  const { refresh } = useData();
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const toastCounter = useRef(0);
  const timers = useRef<number[]>([]);

  const dismissToast = useCallback((id: number) => {
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const pushToast = useCallback(
    (message: string, tone: ToastTone = 'success', title?: string) => {
      toastCounter.current += 1;
      const id = toastCounter.current;
      const fallbackTitle =
        tone === 'success' ? 'Action recorded' : tone === 'danger' ? 'Action failed' : tone === 'warning' ? 'Heads up' : 'Gateway update';
      setToasts((current) => [...current.slice(-3), { id, title: title ?? fallbackTitle, message, tone }]);
      const timer = window.setTimeout(() => dismissToast(id), 5600);
      timers.current.push(timer);
    },
    [dismissToast],
  );

  const fail = useCallback(
    (err: unknown, title: string) => {
      pushToast(apiErrorMessage(err), 'danger', title);
      return null;
    },
    [pushToast],
  );

  /* -------------------------------- Policies ------------------------------- */

  const togglePolicy = useCallback(
    async (policyId: string, enabled?: boolean): Promise<Policy | null> => {
      const target = policies.find((policy) => policy.id === policyId);
      if (!target) return null;
      const nextEnabled = enabled ?? !target.enabled;
      try {
        const res = await apiPatch<{ policy: Policy }>(`/api/policies/${encodeURIComponent(policyId)}`, { enabled: nextEnabled });
        await refresh();
        pushToast(
          `${res.policy.name} is now ${nextEnabled ? 'enabled' : 'disabled'} in the live policy chain. ${nextEnabled ? 'It will be evaluated on new gateway requests.' : 'It will be skipped on new gateway requests.'}`,
          nextEnabled ? 'success' : 'warning',
          nextEnabled ? 'Policy enabled' : 'Policy disabled',
        );
        return res.policy;
      } catch (err) {
        return fail(err, 'Policy update failed');
      }
    },
    [fail, pushToast, refresh],
  );

  const publishPolicy = useCallback(
    async (policyId: string, changeNote: string, fields?: PolicyDraft): Promise<Policy | null> => {
      const note = changeNote.trim();
      if (!note) {
        pushToast('A change note is required before publishing a new policy version.', 'warning', 'Change note required');
        return null;
      }
      try {
        const res = await apiPost<{ policy: Policy }>(`/api/policies/${encodeURIComponent(policyId)}/publish`, {
          changeNote: note,
          ...(fields ? { fields } : {}),
        });
        await refresh();
        pushToast(
          `${res.policy.name} is now live at ${res.policy.version}. New gateway evaluations use this version immediately.`,
          'success',
          'Policy version published',
        );
        return res.policy;
      } catch (err) {
        return fail(err, 'Publish failed');
      }
    },
    [fail, pushToast, refresh],
  );

  const savePolicyDraft = useCallback(
    async (policyId: string, draft: PolicyDraft): Promise<Policy | null> => {
      try {
        const res = await apiPut<{ policy: Policy }>(`/api/policies/${encodeURIComponent(policyId)}/draft`, draft);
        await refresh();
        pushToast(
          `Draft saved for ${res.policy.name}. The live version stays ${res.policy.version} until the draft is published.`,
          'info',
          'Draft saved',
        );
        return res.policy;
      } catch (err) {
        return fail(err, 'Draft save failed');
      }
    },
    [fail, pushToast, refresh],
  );

  const discardPolicyDraft = useCallback(
    async (policyId: string): Promise<Policy | null> => {
      try {
        const res = await apiDelete<{ policy: Policy }>(`/api/policies/${encodeURIComponent(policyId)}/draft`);
        await refresh();
        pushToast(`Draft discarded. ${res.policy.name} remains at ${res.policy.version}.`, 'info', 'Draft discarded');
        return res.policy;
      } catch (err) {
        return fail(err, 'Discard failed');
      }
    },
    [fail, pushToast, refresh],
  );

  const rollbackPolicy = useCallback(
    async (policyId: string, targetVersion: string, reason = ''): Promise<Policy | null> => {
      try {
        const res = await apiPost<{ policy: Policy }>(`/api/policies/${encodeURIComponent(policyId)}/rollback`, {
          targetVersion,
          reason,
        });
        await refresh();
        pushToast(
          `${res.policy.name} rolled back to the ${targetVersion} definition and recorded as ${res.policy.version}. The rollback is live for new evaluations.`,
          'success',
          'Policy rolled back',
        );
        return res.policy;
      } catch (err) {
        return fail(err, 'Rollback failed');
      }
    },
    [fail, pushToast, refresh],
  );

  const simulatePolicy = useCallback(async (input: PolicySimulationInput): Promise<SimulationResult> => {
    return apiPost<SimulationResult>('/api/policies/simulate', input);
  }, []);

  /* -------------------------------- Approvals ------------------------------ */

  const previewApproval = useCallback(async (approvalId: string, params?: Record<string, unknown>): Promise<BindingPreview> => {
    return apiPost<BindingPreview>(`/api/approvals/${encodeURIComponent(approvalId)}/preview`, params ? { params } : {});
  }, []);

  const decideApproval = useCallback(
    async (approvalId: string, decision: 'approved' | 'denied', note: string): Promise<Approval | null> => {
      try {
        const res = await apiPost<{ approval: Approval }>(`/api/approvals/${encodeURIComponent(approvalId)}/decision`, {
          decision,
          note,
        });
        await refresh();
        pushToast(
          decision === 'approved'
            ? `${approvalId} approved. The approval is single-use and remains bound to its original request, parameters and policy version.`
            : `${approvalId} denied. Executions referencing this approval will be rejected.`,
          decision === 'approved' ? 'success' : 'warning',
          decision === 'approved' ? 'Approval recorded' : 'Denial recorded',
        );
        return res.approval;
      } catch (err) {
        return fail(err, 'Decision failed');
      }
    },
    [fail, pushToast, refresh],
  );

  /* -------------------------------- Incidents ------------------------------ */

  const updateIncident = useCallback(
    async (incidentId: string, patch: IncidentPatch): Promise<Incident | null> => {
      try {
        const res = await apiPatch<{ incident: Incident }>(`/api/incidents/${encodeURIComponent(incidentId)}`, patch);
        await refresh();
        pushToast(
          `${incidentId.toUpperCase()} updated. ${patch.status ? `Status: ${patch.status}.` : ''}${patch.owner ? ` Owner: ${patch.owner}.` : ''}`.trim(),
          'success',
          'Incident updated',
        );
        return res.incident;
      } catch (err) {
        return fail(err, 'Incident update failed');
      }
    },
    [fail, pushToast, refresh],
  );

  const addIncidentNote = useCallback(
    async (incidentId: string, note: string): Promise<Incident | null> => {
      const trimmed = note.trim();
      if (trimmed.length < 2) {
        pushToast('Enter a handling note of at least 2 characters.', 'warning', 'Note required');
        return null;
      }
      try {
        const res = await apiPost<{ incident: Incident }>(`/api/incidents/${encodeURIComponent(incidentId)}/notes`, { note: trimmed });
        await refresh();
        pushToast(`Handling note added to ${incidentId.toUpperCase()}.`, 'success', 'Note recorded');
        return res.incident;
      } catch (err) {
        return fail(err, 'Note failed');
      }
    },
    [fail, pushToast, refresh],
  );

  const createIncident = useCallback(
    async (input: CreateIncidentInput): Promise<Incident | null> => {
      const title = input.title.trim();
      const summary = input.summary.trim();
      if (title.length < 5 || title.length > 160) {
        pushToast('Title must be between 5 and 160 characters.', 'warning', 'Title required');
        return null;
      }
      if (summary.length < 10 || summary.length > 1500) {
        pushToast('Summary must be between 10 and 1500 characters.', 'warning', 'Summary required');
        return null;
      }
      try {
        const res = await apiPost<{ incident: Incident }>('/api/incidents', {
          title,
          summary,
          severity: input.severity,
          ...(input.owner?.trim() ? { owner: input.owner.trim() } : {}),
          ...(input.impact?.trim() ? { impact: input.impact.trim() } : {}),
        });
        await refresh();
        pushToast(
          `${res.incident.id.toUpperCase()} opened manually. It is recorded with source "manual" and has no linked trace until evidence is associated; the opening is audited.`,
          'success',
          'Incident opened',
        );
        return res.incident;
      } catch (err) {
        return fail(err, 'Could not open incident');
      }
    },
    [fail, pushToast, refresh],
  );

  /* --------------------------- Settings & audit chain ----------------------- */

  const updateSettings = useCallback(
    async (
      patch: Partial<Pick<ConsoleSettings, 'promptResponseLogging' | 'logRetentionDays' | 'auditAccessControl'>>,
    ): Promise<ConsoleSettings | null> => {
      try {
        const res = await apiPatch<{ settings: ConsoleSettings }>('/api/settings', patch);
        await refresh();
        pushToast('Settings saved to the local gateway. The change is recorded in the audit trail.', 'success', 'Settings saved');
        return res.settings;
      } catch (err) {
        return fail(err, 'Setting not changed');
      }
    },
    [fail, pushToast, refresh],
  );

  const verifyAuditIntegrity = useCallback(async (): Promise<ChainVerification | null> => {
    try {
      const result = await apiPost<ChainVerification>('/api/audit/verify', {});
      await refresh();
      pushToast(
        result.verified
          ? `Hash chain verified across ${result.checkedEvents.toLocaleString('en-US')} sealed events. Head ${result.headHash.slice(0, 16)}…`
          : `Chain verification FAILED at event ${result.brokenAtEventId ?? 'unknown'} (index ${result.brokenAtIndex ?? '?'}).`,
        result.verified ? 'success' : 'danger',
        result.verified ? 'Audit integrity verified' : 'Audit chain broken',
      );
      return result;
    } catch (err) {
      return fail(err, 'Audit verification failed');
    }
  }, [fail, pushToast, refresh]);

  /* --------------------------------- API keys ------------------------------- */

  const createApiKey = useCallback(
    async (agentId: string, input: { name: string; scopes?: string[]; expiresAt?: string | null }): Promise<CreatedKeyResult | null> => {
      try {
        const res = await apiPost<CreatedKeyResult>(`/api/agents/${encodeURIComponent(agentId)}/keys`, input);
        await refresh();
        pushToast('API key created. The secret is shown once in the dialog and is never stored in plaintext.', 'success', 'API key created');
        return res;
      } catch (err) {
        return fail(err, 'Key creation failed');
      }
    },
    [fail, pushToast, refresh],
  );

  const rotateApiKey = useCallback(
    async (keyId: string, input: { expiresAt?: string | null; name?: string } = {}): Promise<CreatedKeyResult | null> => {
      try {
        const res = await apiPost<CreatedKeyResult>(`/api/keys/${encodeURIComponent(keyId)}/rotate`, input);
        await refresh();
        pushToast('API key rotated. The previous key is now unusable; copy the new secret from the dialog.', 'success', 'API key rotated');
        return res;
      } catch (err) {
        return fail(err, 'Key rotation failed');
      }
    },
    [fail, pushToast, refresh],
  );

  const setApiKeyStatus = useCallback(
    async (keyId: string, action: 'disable' | 'enable' | 'revoke', reason?: string): Promise<ApiKey | null> => {
      try {
        const res = await apiPost<{ key: ApiKey }>(
          `/api/keys/${encodeURIComponent(keyId)}/${action}`,
          reason ? { reason } : {},
        );
        await refresh();
        pushToast(
          `API key ${res.key.prefix}… ${action === 'disable' ? 'disabled' : action === 'enable' ? 're-enabled' : 'revoked'}.`,
          action === 'enable' ? 'success' : 'warning',
          'API key updated',
        );
        return res.key;
      } catch (err) {
        return fail(err, 'Key update failed');
      }
    },
    [fail, pushToast, refresh],
  );

  // Recomputed on each render; ConsoleProvider re-renders whenever bootstrap data is refreshed.
  const pendingApprovalCount = approvals.filter((approval) => approval.status === 'pending').length;

  // Built on every render so pages always receive the latest live bindings (approvals, policies, settings)
  // after a bootstrap refresh. The action callbacks are stable useCallbacks.
  const value: ConsoleContextValue = {
    policies,
    approvals,
    settings,
    pendingApprovalCount,
    toasts,
    pushToast,
    dismissToast,
    togglePolicy,
    publishPolicy,
    savePolicyDraft,
    discardPolicyDraft,
    rollbackPolicy,
    simulatePolicy,
    previewApproval,
    decideApproval,
    updateIncident,
    addIncidentNote,
    createIncident,
    updateSettings,
    verifyAuditIntegrity,
    createApiKey,
    rotateApiKey,
    setApiKeyStatus,
  };

  return (
    <ConsoleContext.Provider value={value}>
      {children}
      <div className="toast-stack" aria-live="polite" aria-label="Notifications">
        {toasts.map((toast) => (
          <div key={toast.id} className={`toast toast--${toast.tone}`} role="status">
            <span className="toast__icon" aria-hidden="true">
              {toast.tone === 'success' ? (
                <CheckCircle2 size={17} />
              ) : toast.tone === 'warning' ? (
                <AlertTriangle size={17} />
              ) : toast.tone === 'danger' ? (
                <XCircle size={17} />
              ) : (
                <Info size={17} />
              )}
            </span>
            <div className="toast__body">
              <p className="toast__title">{toast.title}</p>
              <p className="toast__message">{toast.message}</p>
            </div>
            <button
              type="button"
              className="toast__close"
              aria-label="Dismiss notification"
              onClick={() => dismissToast(toast.id)}
            >
              <X size={14} />
            </button>
          </div>
        ))}
      </div>
    </ConsoleContext.Provider>
  );
}

export function useConsole(): ConsoleContextValue {
  const context = useContext(ConsoleContext);
  if (!context) throw new Error('useConsole must be used inside <ConsoleProvider>');
  return context;
}
