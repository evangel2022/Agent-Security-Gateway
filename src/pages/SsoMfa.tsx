import { useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  CircleAlert,
  Globe,
  Info,
  KeyRound,
  Link2,
  Lock,
  Pencil,
  Plus,
  Power,
  PowerOff,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Users,
  XCircle,
} from 'lucide-react';
import {
  Badge,
  Button,
  CopyButton,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  PageHeader,
  SearchInput,
  Tabs,
  Toggle,
  type TabItem,
} from '../components/ui';
import { apiDelete, apiGet, apiPatch, apiPost } from '../lib/api';
import { cx, formatDateTime, formatFullDateTime, formatRelative } from '../lib/format';
import {
  errorWithCode,
  formatScopes,
  isForbiddenError,
  isTotpCode,
  isValidEmailDomain,
  mfaRequirement,
  MFA_POLICY_OPTIONS,
  parseEmailDomains,
  parseScopes,
  secretHintLabel,
  ssoTestOutcome,
  validateIssuerUrl,
} from '../lib/v11';
import { useAuth } from '../state/AuthContext';
import { useConsole } from '../state/ConsoleContext';
import { useApiResource } from '../state/useApiResource';
import type {
  AccountMfaStatus,
  MfaEnableResponse,
  MfaPolicy,
  MfaSetupResponse,
  PublicSsoProvidersResponse,
  RbacRole,
  RbacRolesResponse,
  SsoDiscoveryResult,
  SsoProvider,
  SsoProviderListResponse,
  SsoProviderMutationResponse,
} from '../types';
import '../styles/security.css';
import '../styles/admin-v11.css';

type SsoTab = 'sso' | 'mfa';

interface RoleOption {
  key: string;
  name: string;
}

const FALLBACK_ROLE_OPTIONS: RoleOption[] = [
  { key: 'security_admin', name: 'Security Admin' },
  { key: 'policy_admin', name: 'Policy Admin' },
  { key: 'approver', name: 'Approver' },
  { key: 'security_analyst', name: 'Security Analyst' },
  { key: 'auditor', name: 'Auditor' },
  { key: 'read_only', name: 'Read Only' },
];

function redirectUriFor(origin: string, providerId: string): string {
  return `${origin}/api/auth/oidc/${providerId}/callback`;
}

function validateRedirectUri(value: string): string | null {
  const input = value.trim();
  if (!input) return null;
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return 'Redirect URI must be a valid URL, or leave it blank to use the computed default.';
  }
  if (url.username || url.password) return 'Redirect URI must not contain credentials.';
  if (url.protocol === 'https:') return null;
  if (url.protocol === 'http:') {
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return null;
  }
  return 'Redirect URI must use https, except for loopback/localhost test providers.';
}

function roleLabel(roles: RoleOption[], key: string | null | undefined): string {
  if (!key) return 'None';
  return roles.find((role) => role.key === key)?.name ?? key.replace(/_/g, ' ');
}

/* -------------------------------------------------------------------------- */
/*  SSO provider create / edit modal                                           */
/* -------------------------------------------------------------------------- */

function SsoProviderModal({
  provider,
  roles,
  origin,
  onClose,
  onDone,
}: {
  provider: SsoProvider | null;
  roles: RoleOption[];
  origin: string;
  onClose: () => void;
  onDone: (provider: SsoProvider, created: boolean) => Promise<void> | void;
}) {
  const editing = provider !== null;
  const [name, setName] = useState(provider?.name ?? '');
  const [issuer, setIssuer] = useState(provider?.issuer ?? '');
  const [clientId, setClientId] = useState(provider?.clientId ?? '');
  const [clientSecret, setClientSecret] = useState('');
  const [redirectUri, setRedirectUri] = useState(provider?.redirectUri ?? '');
  const [scopesText, setScopesText] = useState(formatScopes(provider?.scopes) || 'openid profile email');
  const [enabled, setEnabled] = useState(provider?.enabled ?? true);
  const [autoProvisionRole, setAutoProvisionRole] = useState(provider?.autoProvisionRole ?? '');
  const [domainsText, setDomainsText] = useState((provider?.allowedEmailDomains ?? []).join(', '));
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const roleOptions = useMemo(() => {
    const list = roles.filter((role) => role.key !== 'super_admin');
    if (autoProvisionRole && !list.some((role) => role.key === autoProvisionRole)) {
      return [...list, { key: autoProvisionRole, name: autoProvisionRole.replace(/_/g, ' ') }];
    }
    return list;
  }, [roles, autoProvisionRole]);

  const domains = useMemo(() => parseEmailDomains(domainsText), [domainsText]);
  const computedRedirect = provider ? redirectUriFor(origin, provider.id) : `${origin}/api/auth/oidc/<provider-id>/callback`;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setFormError(null);
    const cleanName = name.trim();
    if (cleanName.length < 2 || cleanName.length > 80) {
      setFormError('Provider name must be between 2 and 80 characters.');
      return;
    }
    const issuerError = validateIssuerUrl(issuer);
    if (issuerError) {
      setFormError(issuerError);
      return;
    }
    if (!clientId.trim()) {
      setFormError('Client ID is required.');
      return;
    }
    if (!editing && !clientSecret.trim()) {
      setFormError('Enter the OIDC client secret. It is write-only and stored encrypted by the backend.');
      return;
    }
    const redirectError = validateRedirectUri(redirectUri);
    if (redirectError) {
      setFormError(redirectError);
      return;
    }
    const scopes = parseScopes(scopesText);
    if (scopes.length === 0 || !scopes.includes('openid')) {
      setFormError('Scopes must include "openid" (for example: openid profile email).');
      return;
    }
    const badDomain = domains.find((domain) => !isValidEmailDomain(domain));
    if (badDomain) {
      setFormError(`"${badDomain}" is not a valid email domain. Use domains like example.test, separated by commas.`);
      return;
    }
    const payload: Record<string, unknown> = {
      name: cleanName,
      issuer: issuer.trim(),
      clientId: clientId.trim(),
      scopes,
      enabled,
      autoProvisionRole: autoProvisionRole || null,
      allowedEmailDomains: domains,
    };
    if (clientSecret.trim()) payload.clientSecret = clientSecret.trim();
    const cleanRedirect = redirectUri.trim();
    if (cleanRedirect) payload.redirectUri = cleanRedirect;
    else if (editing && provider?.redirectUri) payload.redirectUri = '';

    setSubmitting(true);
    try {
      const result = editing
        ? await apiPatch<SsoProviderMutationResponse>(`/api/sso/providers/${encodeURIComponent(provider.id)}`, payload)
        : await apiPost<SsoProviderMutationResponse>('/api/sso/providers', payload);
      const saved = result.provider;
      if (!saved || !saved.id) throw new Error('The backend did not return the saved OIDC provider.');
      await onDone(saved, !editing);
    } catch (err) {
      setFormError(errorWithCode(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      open
      onClose={() => {
        if (!submitting) onClose();
      }}
      eyebrow={editing && provider ? `OIDC provider · ${provider.id}` : 'Enterprise single sign-on'}
      title={editing && provider ? `Edit ${provider.name}` : 'Add OIDC provider'}
      description="Configures a real OpenID Connect provider for browser sign-in. The client secret is write-only: it is encrypted by the backend and never returned by read APIs."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button type="submit" form="adm-sso-form" variant="primary" icon={<Check size={14} />} loading={submitting}>
            {editing ? 'Save provider' : 'Create provider'}
          </Button>
        </>
      }
    >
      <form id="adm-sso-form" className="adm-form" onSubmit={handleSubmit} noValidate>
        {formError && (
          <div className="notice notice--danger adm-form-error" role="alert">
            <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">The backend rejected this provider configuration</span>
              {formError}
            </div>
          </div>
        )}
        <div className="form-grid">
          <label className="field" htmlFor="adm-sso-name">
            <span className="field-label">
              Display name <span className="sec-required">required</span>
            </span>
            <input
              id="adm-sso-name"
              className="input"
              type="text"
              value={name}
              onChange={(event) => setName(event.target.value)}
              placeholder="e.g. Corporate Entra ID"
              disabled={submitting}
              data-autofocus
            />
            <span className="field-hint">Shown on the sign-in page button and in the provider list.</span>
          </label>
          <label className="field" htmlFor="adm-sso-issuer">
            <span className="field-label">
              Issuer URL <span className="sec-required">required</span>
            </span>
            <input
              id="adm-sso-issuer"
              className="input mono"
              type="url"
              value={issuer}
              onChange={(event) => setIssuer(event.target.value)}
              placeholder="https://idp.example.test"
              disabled={submitting}
              spellCheck={false}
            />
            <span className="field-hint">
              The backend reads <span className="mono">{'{issuer}/.well-known/openid-configuration'}</span> for discovery. https is required
              except on loopback for local testing.
            </span>
          </label>
          <label className="field" htmlFor="adm-sso-client-id">
            <span className="field-label">
              Client ID <span className="sec-required">required</span>
            </span>
            <input
              id="adm-sso-client-id"
              className="input mono"
              type="text"
              value={clientId}
              onChange={(event) => setClientId(event.target.value)}
              autoComplete="off"
              spellCheck={false}
              disabled={submitting}
            />
          </label>
          <label className="field" htmlFor="adm-sso-client-secret">
            <span className="field-label">
              Client secret {editing ? <span className="adm-sub">(write-only · leave blank to keep existing)</span> : <span className="sec-required">required</span>}
            </span>
            <input
              id="adm-sso-client-secret"
              className="input"
              type="password"
              value={clientSecret}
              onChange={(event) => setClientSecret(event.target.value)}
              autoComplete="new-password"
              placeholder={editing ? (provider.hasClientSecret ? 'Leave blank to keep the stored secret' : 'Enter a client secret') : 'Enter client secret'}
              disabled={submitting}
            />
            <span className="field-hint">
              {editing && provider
                ? `${secretHintLabel(provider.hasClientSecret, provider.clientSecretHint)}. A non-empty value replaces the encrypted secret.`
                : 'Sent once to the backend, encrypted at rest and never returned by GET /api/sso/providers.'}
            </span>
          </label>
          <label className="field" htmlFor="adm-sso-redirect">
            <span className="field-label">Redirect URI (optional)</span>
            <input
              id="adm-sso-redirect"
              className="input mono"
              type="url"
              value={redirectUri}
              onChange={(event) => setRedirectUri(event.target.value)}
              placeholder={computedRedirect}
              disabled={submitting}
              spellCheck={false}
            />
            <span className="field-hint">
              Leave blank to use the computed default <span className="mono">{computedRedirect}</span>. If your IdP requires an explicit
              value, register exactly the URI entered here.
            </span>
          </label>
          <label className="field" htmlFor="adm-sso-scopes">
            <span className="field-label">
              Scopes <span className="sec-required">required</span>
            </span>
            <input
              id="adm-sso-scopes"
              className="input mono"
              type="text"
              value={scopesText}
              onChange={(event) => setScopesText(event.target.value)}
              disabled={submitting}
              spellCheck={false}
            />
            <span className="field-hint">
              Space-separated. Must include <span className="mono">openid</span>; <span className="mono">profile email</span> are typical.
              Parsed: {parseScopes(scopesText).join(' ') || '—'}
            </span>
          </label>
        </div>

        <div className="adm-sso-form-row">
          <Toggle
            checked={enabled}
            onChange={setEnabled}
            label="Enabled"
            description="Enabled providers are offered on the public sign-in page and accept SSO start/callback requests."
            disabled={submitting}
          />
        </div>

        <div className="form-grid form-grid--2">
          <label className="field" htmlFor="adm-sso-auto-role">
            <span className="field-label">Auto-provision role (JIT)</span>
            <select
              id="adm-sso-auto-role"
              className="input"
              value={autoProvisionRole}
              onChange={(event) => setAutoProvisionRole(event.target.value)}
              disabled={submitting}
            >
              <option value="">No auto-provisioning (match existing admins only)</option>
              {roleOptions.map((role) => (
                <option key={role.key} value={role.key}>
                  {role.name} ({role.key})
                </option>
              ))}
            </select>
            <span className="field-hint">
              When set, a verified first-time SSO user whose email domain is allowed gets a new administrator account with this role. The
              backend never auto-provisions super_admin.
            </span>
          </label>
          <label className="field" htmlFor="adm-sso-domains">
            <span className="field-label">Allowed email domains</span>
            <input
              id="adm-sso-domains"
              className="input mono"
              type="text"
              value={domainsText}
              onChange={(event) => setDomainsText(event.target.value)}
              placeholder="example.test, corp.example.test"
              disabled={submitting}
              spellCheck={false}
            />
            <span className="field-hint">
              Comma- or space-separated allowlist for JIT provisioning. Existing admins are matched by email or username regardless.
              {domains.length > 0 && ` Parsed: ${domains.join(', ')}`}
            </span>
          </label>
        </div>

        {autoProvisionRole && domains.length === 0 && (
          <div className="notice notice--warning adm-inline-note" role="note">
            <AlertTriangle size={14} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">JIT role selected without an email-domain allowlist</span>
              Any email verified by this provider could be auto-provisioned as <strong>{roleLabel(roles, autoProvisionRole)}</strong>. Add
              allowed email domains to restrict who can be provisioned.
            </div>
          </div>
        )}

        <div className="notice adm-inline-note" role="note">
          <Lock size={14} className="notice__icon" aria-hidden="true" />
          <div>
            The issuer must serve a valid OIDC discovery document (issuer, authorization_endpoint, token_endpoint, jwks_uri). Use
            <strong> Test discovery </strong> after saving to check it against the live issuer. The local mock IdP used by automated tests is
            a loopback fixture, not an enterprise IdP.
          </div>
        </div>
      </form>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  SSO test result panel                                                      */
/* -------------------------------------------------------------------------- */

function SsoTestResultPanel({ result }: { result: SsoDiscoveryResult }) {
  const outcome = ssoTestOutcome(result);
  const discovery = result.discovery && typeof result.discovery === 'object' ? result.discovery : null;
  const entries: Array<[string, unknown]> = discovery
    ? (
        [
          ['issuer', discovery.issuer],
          ['authorization_endpoint', discovery.authorizationEndpoint],
          ['token_endpoint', discovery.tokenEndpoint],
          ['jwks_uri', discovery.jwksUri],
        ] as Array<[string, unknown]>
      ).filter(([, value]) => typeof value === 'string' && value.length > 0)
    : [];
  return (
    <div className={cx('adm-test-result', outcome.ok ? 'is-ok' : 'is-fail')} role="status">
      <div className="adm-test-result__head">
        {outcome.ok ? <CheckCircle2 size={15} aria-hidden="true" /> : <XCircle size={15} aria-hidden="true" />}
        <strong>{outcome.title}</strong>
        {typeof result.latencyMs === 'number' && <span className="adm-sub">{Math.round(result.latencyMs)} ms</span>}
      </div>
      <p>{outcome.detail}</p>
      {entries.length > 0 && (
        <dl className="adm-test-result__meta">
          {entries.map(([key, value]) => (
            <div key={key}>
              <dt>{key}</dt>
              <dd className="mono">{String(value)}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/*  Recovery codes modal                                                       */
/* -------------------------------------------------------------------------- */

function RecoveryCodesModal({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  return (
    <Modal
      open
      onClose={onClose}
      eyebrow="MFA enrollment complete"
      title="Save your recovery codes"
      description="These one-time recovery codes are shown once. Each code can be used once if you lose access to your authenticator app."
      tone="warning"
      size="md"
      footer={
        <>
          <Button variant="primary" onClick={onClose} icon={<Check size={14} />}>
            I have saved these codes
          </Button>
        </>
      }
    >
      <div className="adm-secret-panel">
        <div className="notice notice--warning" role="note">
          <AlertTriangle size={15} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">This is the only time the recovery codes are displayed</span>
            The backend stores only hashes. This console keeps the codes in page memory for this dialog and does not persist or log them.
            Closing this dialog clears them from the page.
          </div>
        </div>
        <div className="adm-recovery-grid" aria-label="Recovery codes">
          {codes.map((code) => (
            <code key={code} className="adm-recovery-code">
              {code}
            </code>
          ))}
        </div>
        <div className="adm-recovery-actions">
          <span className="adm-recovery-copy">
            <CopyButton value={codes.join('\n')} label="all recovery codes" />
            <span>Copy all {codes.length} codes</span>
          </span>
          <span className="adm-sub">
            <Info size={11} aria-hidden="true" /> Valid until used or MFA is re-enrolled.
          </span>
        </div>
      </div>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  Own MFA panel                                                              */
/* -------------------------------------------------------------------------- */

function MfaPanel({
  status,
  loading,
  error,
  onReload,
  onRecoveryCodes,
  pushToast,
}: {
  status: AccountMfaStatus | null;
  loading: boolean;
  error: unknown;
  onReload: () => Promise<unknown>;
  onRecoveryCodes: (codes: string[]) => void;
  pushToast: (message: string, tone?: 'success' | 'info' | 'warning' | 'danger', title?: string) => void;
}) {
  const { user, refreshMe, can } = useAuth();
  const [setup, setSetup] = useState<MfaSetupResponse | null>(null);
  const [setupError, setSetupError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [code, setCode] = useState('');
  const [enabling, setEnabling] = useState(false);
  const [showDisable, setShowDisable] = useState(false);
  const [disablePassword, setDisablePassword] = useState('');
  const [disableCode, setDisableCode] = useState('');
  const [disableError, setDisableError] = useState<string | null>(null);
  const [disabling, setDisabling] = useState(false);

  if (loading && !status) {
    return <LoadingState label="Loading your MFA status…" description="Reading /api/account/mfa from the local gateway." />;
  }
  if (error && !status) {
    return (
      <ErrorState
        title="Your MFA status could not be loaded"
        description={`The backend did not return /api/account/mfa. ${errorWithCode(error)}`}
        onRetry={() => void onReload()}
      />
    );
  }
  if (!status) return null;

  const requirement = mfaRequirement(user?.role ?? '', status.policy, status.mfaEnabled);

  async function startSetup() {
    if (starting) return;
    setStarting(true);
    setSetupError(null);
    try {
      const result = await apiPost<MfaSetupResponse>('/api/account/mfa/setup', {});
      setSetup(result);
      setCode('');
      await onReload();
    } catch (err) {
      setSetupError(errorWithCode(err));
    } finally {
      setStarting(false);
    }
  }

  async function handleEnable(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (enabling) return;
    setSetupError(null);
    const clean = code.replace(/\s+/g, '');
    if (!isTotpCode(clean)) {
      setSetupError('Enter the 6-digit code from your authenticator app.');
      return;
    }
    setEnabling(true);
    try {
      const result = await apiPost<MfaEnableResponse>('/api/account/mfa/enable', { code: clean });
      setSetup(null);
      setCode('');
      await onReload();
      await refreshMe();
      if (Array.isArray(result.recoveryCodes) && result.recoveryCodes.length > 0) {
        onRecoveryCodes(result.recoveryCodes);
      } else {
        pushToast('MFA is now enabled for your account. Recovery codes were not returned by the backend.', 'success', 'MFA enabled');
      }
    } catch (err) {
      setSetupError(errorWithCode(err));
    } finally {
      setEnabling(false);
    }
  }

  async function handleDisable(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabling) return;
    setDisableError(null);
    if (!disablePassword) {
      setDisableError('Enter your current password.');
      return;
    }
    const clean = disableCode.replace(/\s+/g, '');
    if (!isTotpCode(clean)) {
      setDisableError('Enter the current 6-digit code from your authenticator app.');
      return;
    }
    setDisabling(true);
    try {
      await apiPost('/api/account/mfa/disable', { currentPassword: disablePassword, code: clean });
      setDisablePassword('');
      setDisableCode('');
      setShowDisable(false);
      await onReload();
      await refreshMe();
      pushToast('MFA was disabled for your account. Future sign-ins use your password only, unless policy requires MFA.', 'warning', 'MFA disabled');
    } catch (err) {
      setDisableError(errorWithCode(err));
    } finally {
      setDisabling(false);
    }
  }

  return (
    <div className="adm-mfa-grid">
      <section className="panel adm-mfa-panel" aria-labelledby="adm-mfa-own-title">
        <div className="panel__header">
          <div>
            <h2 className="panel__title" id="adm-mfa-own-title">
              My multi-factor authentication
            </h2>
            <p className="panel__subtitle">
              TOTP (RFC 6238, SHA-1, 6 digits, 30 seconds) · source <span className="mono">/api/account/mfa</span>
            </p>
          </div>
          <Badge tone={status.mfaEnabled ? 'success' : 'neutral'} dot>
            {status.mfaEnabled ? 'MFA enabled' : 'MFA not enrolled'}
          </Badge>
        </div>
        <div className="panel__body">
          <div className="adm-mfa-facts">
            <div>
              <span className="meta-label">Account</span>
              <span className="adm-mfa-fact-value">
                {user?.displayName} <span className="adm-sub">· {user?.roleName ?? user?.role}</span>
              </span>
            </div>
            <div>
              <span className="meta-label">Recovery codes remaining</span>
              <span className="adm-mfa-fact-value tabular">{status.recoveryCodesRemaining}</span>
            </div>
            <div>
              <span className="meta-label">Current MFA policy</span>
              <span className="adm-mfa-fact-value">
                <Badge tone={status.policy === 'optional' ? 'neutral' : 'warning'} size="sm">
                  {MFA_POLICY_OPTIONS.find((item) => item.value === status.policy)?.label ?? status.policy}
                </Badge>
              </span>
            </div>
            <div>
              <span className="meta-label">Pending enrollment</span>
              <span className="adm-mfa-fact-value">{status.pendingEnrollment ? 'Yes — verify a code to activate' : 'No'}</span>
            </div>
          </div>

          {requirement.required ? (
            <div className="notice notice--warning adm-inline-note" role="note">
              <AlertTriangle size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">MFA is required for your account</span>
                {requirement.reason} The backend refuses password sign-in until MFA is enrolled, and it blocks disabling MFA while the
                policy requires it (403 MFA_REQUIRED_BY_POLICY).
              </div>
            </div>
          ) : status.mfaEnabled ? (
            <div className="notice notice--success adm-inline-note" role="note">
              <ShieldCheck size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">This account is protected by TOTP MFA</span>
                Sign-in with your password will require a 6-digit authenticator code or a one-time recovery code. You can disable MFA below;
                if you lose your authenticator, use a recovery code or ask another administrator to reset the account.
              </div>
            </div>
          ) : (
            <div className="notice adm-inline-note" role="note">
              <ShieldOff size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">Your account currently signs in with a password only</span>
                Enroll an authenticator app to add a second factor. Enrollment requires a 6-digit code from the app before MFA becomes
                active; nothing changes until you verify that code.
              </div>
            </div>
          )}

          {status.mfaEnabled ? (
            <div className="adm-mfa-active">
              {status.recoveryCodesRemaining === 0 && (
                <div className="notice notice--warning adm-inline-note" role="note">
                  <AlertTriangle size={14} className="notice__icon" aria-hidden="true" />
                  <div>
                    <span className="notice__title">No recovery codes remaining</span>
                    You have used all recovery codes. Disable and re-enroll MFA (when policy allows) to generate a new set.
                  </div>
                </div>
              )}
              {requirement.required ? (
                <p className="adm-sub adm-mfa-locked-note">
                  <Lock size={12} aria-hidden="true" /> Disabling MFA is blocked while the current policy requires it for your role.
                </p>
              ) : showDisable ? (
                <form className="adm-mfa-disable" onSubmit={handleDisable} noValidate>
                  <h3 className="adm-mfa-subtitle">Disable MFA for this account</h3>
                  <div className="form-grid form-grid--2">
                    <label className="field" htmlFor="adm-mfa-disable-password">
                      <span className="field-label">
                        Current password <span className="sec-required">required</span>
                      </span>
                      <input
                        id="adm-mfa-disable-password"
                        className="input"
                        type="password"
                        autoComplete="current-password"
                        value={disablePassword}
                        onChange={(event) => setDisablePassword(event.target.value)}
                        disabled={disabling}
                      />
                    </label>
                    <label className="field" htmlFor="adm-mfa-disable-code">
                      <span className="field-label">
                        Current authenticator code <span className="sec-required">required</span>
                      </span>
                      <input
                        id="adm-mfa-disable-code"
                        className="input mono"
                        type="text"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        maxLength={6}
                        placeholder="000000"
                        value={disableCode}
                        onChange={(event) => setDisableCode(event.target.value.replace(/[^\d]/g, '').slice(0, 6))}
                        disabled={disabling}
                      />
                    </label>
                  </div>
                  {disableError && (
                    <p className="sec-field-error" role="alert">
                      <CircleAlert size={13} aria-hidden="true" /> {disableError}
                    </p>
                  )}
                  <div className="adm-mfa-actions">
                    <Button type="submit" variant="danger" loading={disabling} icon={<ShieldOff size={14} />}>
                      Confirm disable MFA
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      disabled={disabling}
                      onClick={() => {
                        setShowDisable(false);
                        setDisablePassword('');
                        setDisableCode('');
                        setDisableError(null);
                      }}
                    >
                      Cancel
                    </Button>
                  </div>
                  <p className="adm-sub">
                    <Info size={11} aria-hidden="true" /> Disabling verifies both your password and a current authenticator code, clears the
                    enrolled secret and recovery codes on the backend, and is recorded in the audit trail.
                  </p>
                </form>
              ) : (
                <div className="adm-mfa-actions">
                  <Button variant="ghost" icon={<ShieldOff size={14} />} onClick={() => setShowDisable(true)}>
                    Disable MFA…
                  </Button>
                  <span className="adm-sub">
                    <Info size={11} aria-hidden="true" /> Requires your password and a current authenticator code.
                  </span>
                </div>
              )}
            </div>
          ) : (
            <div className="adm-mfa-enroll">
              {setup ? (
                <form className="adm-mfa-setup" onSubmit={handleEnable} noValidate>
                  <h3 className="adm-mfa-subtitle">1 · Add this account to your authenticator app</h3>
                  <p className="adm-sub">
                    Use the manual setup secret or the <span className="mono">otpauth://</span> URI below in any TOTP authenticator app
                    (Google Authenticator, 1Password, Authy, Microsoft Authenticator, etc.). No QR image is generated by this console and
                    no external service is contacted.
                  </p>
                  <div className="adm-mfa-secret-box">
                    <div className="adm-mfa-secret-box__copy">
                      <span className="meta-label">Manual setup secret (base32)</span>
                      <code className="adm-secret" data-testid="mfa-setup-secret">
                        {setup.secret}
                      </code>
                    </div>
                    <CopyButton value={setup.secret} label="MFA setup secret" />
                  </div>
                  <div className="adm-otpauth">
                    <div className="adm-otpauth__head">
                      <span className="meta-label">
                        <Link2 size={11} aria-hidden="true" /> otpauth URI
                      </span>
                      <div className="row gap-6">
                        <CopyButton value={setup.otpauthUrl} label="otpauth URI" />
                        <a className="link adm-otpauth__link" href={setup.otpauthUrl}>
                          Open otpauth link
                        </a>
                      </div>
                    </div>
                    <code className="adm-otpauth__uri">{setup.otpauthUrl}</code>
                  </div>
                  {setup.expiresAt && (
                    <p className="adm-sub">
                      <Info size={11} aria-hidden="true" /> This enrollment secret expires {formatFullDateTime(setup.expiresAt)} (
                      {formatRelative(setup.expiresAt)}). If it expires, restart setup for a fresh secret.
                    </p>
                  )}

                  <h3 className="adm-mfa-subtitle">2 · Verify a code to activate MFA</h3>
                  <div className="adm-mfa-verify-row">
                    <label className="field" htmlFor="adm-mfa-enable-code">
                      <span className="field-label">
                        6-digit code from the app <span className="sec-required">required</span>
                      </span>
                      <input
                        id="adm-mfa-enable-code"
                        className="input mono adm-code-input"
                        type="text"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        maxLength={6}
                        placeholder="000000"
                        value={code}
                        onChange={(event) => setCode(event.target.value.replace(/[^\d]/g, '').slice(0, 6))}
                        disabled={enabling}
                      />
                    </label>
                    <div className="adm-mfa-actions">
                      <Button type="submit" variant="primary" loading={enabling} icon={<ShieldCheck size={14} />}>
                        Verify and enable MFA
                      </Button>
                      <Button type="button" variant="ghost" loading={starting} icon={<RefreshCw size={13} />} onClick={() => void startSetup()}>
                        Restart setup
                      </Button>
                    </div>
                  </div>
                  {setupError && (
                    <p className="sec-field-error" role="alert">
                      <CircleAlert size={13} aria-hidden="true" /> {setupError}
                    </p>
                  )}
                  <p className="adm-sub">
                    <ShieldCheck size={11} aria-hidden="true" /> Nothing is enabled until a valid code is verified. The pending secret is
                    stored encrypted by the backend and is never logged or included in audit events.
                  </p>
                </form>
              ) : (
                <>
                  {status.pendingEnrollment && (
                    <div className="notice notice--warning adm-inline-note" role="note">
                      <AlertTriangle size={14} className="notice__icon" aria-hidden="true" />
                      <div>
                        <span className="notice__title">An enrollment is pending, but its secret is no longer available</span>
                        The setup secret is only returned once by the backend. Start a new setup to generate a fresh secret and verify it.
                      </div>
                    </div>
                  )}
                  {setupError && (
                    <div className="notice notice--danger adm-form-error" role="alert">
                      <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
                      <div>
                        <span className="notice__title">MFA setup could not start</span>
                        {setupError}
                      </div>
                    </div>
                  )}
                  <div className="adm-mfa-empty">
                    <span className="adm-mfa-empty__icon" aria-hidden="true">
                      <KeyRound size={22} />
                    </span>
                    <div className="adm-mfa-empty__copy">
                      <strong>Add a second factor to your account</strong>
                      <p>
                        You will get a base32 setup secret and an <span className="mono">otpauth://</span> URI, enter a 6-digit code from your
                        authenticator app to confirm, and receive 8 one-time recovery codes shown exactly once.
                      </p>
                    </div>
                    <Button variant="primary" icon={<KeyRound size={14} />} loading={starting} onClick={() => void startSetup()}>
                      {status.pendingEnrollment ? 'Restart MFA setup' : 'Set up authenticator app'}
                    </Button>
                  </div>
                </>
              )}
            </div>
          )}
        </div>
      </section>

      <aside className="adm-mfa-side">
        <MfaPolicyPanel
          policy={status.policy}
          canWrite={can('settings.write')}
          onSaved={async () => {
            await onReload();
            await refreshMe();
          }}
          pushToast={pushToast}
        />
        <ChangePasswordCard pushToast={pushToast} />
      </aside>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/*  MFA policy panel                                                           */
/* -------------------------------------------------------------------------- */

function MfaPolicyPanel({
  policy,
  canWrite,
  onSaved,
  pushToast,
}: {
  policy: MfaPolicy;
  canWrite: boolean;
  onSaved: () => Promise<void>;
  pushToast: (message: string, tone?: 'success' | 'info' | 'warning' | 'danger', title?: string) => void;
}) {
  const [saving, setSaving] = useState<MfaPolicy | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function choose(next: MfaPolicy) {
    if (next === policy || saving || !canWrite) return;
    setError(null);
    setSaving(next);
    try {
      await apiPatch<{ settings?: { mfaPolicy?: MfaPolicy } }>('/api/settings', { mfaPolicy: next });
      await onSaved();
      const label = MFA_POLICY_OPTIONS.find((item) => item.value === next)?.label ?? next;
      pushToast(`MFA policy is now “${label}”. The backend enforces it at sign-in and records the change in the audit trail.`, 'success', 'MFA policy updated');
    } catch (err) {
      setError(errorWithCode(err));
    } finally {
      setSaving(null);
    }
  }

  return (
    <section className="panel adm-policy-panel" aria-labelledby="adm-mfa-policy-title">
      <div className="panel__header">
        <div>
          <h2 className="panel__title" id="adm-mfa-policy-title">
            MFA policy
          </h2>
          <p className="panel__subtitle">
            Persisted via <span className="mono">PATCH /api/settings</span> · permission <span className="mono">settings.write</span>
          </p>
        </div>
        <Badge tone="warning" size="sm">
          Admin-wide
        </Badge>
      </div>
      <div className="panel__body">
        {!canWrite && (
          <div className="notice adm-inline-note" role="note">
            <Lock size={14} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Read-only policy view</span>
              Your role does not include <span className="mono">settings.write</span>. The backend rejects direct PATCH requests with 403.
            </div>
          </div>
        )}
        <div className="adm-policy-options" role="radiogroup" aria-label="MFA policy">
          {MFA_POLICY_OPTIONS.map((option) => {
            const selected = policy === option.value;
            return (
              <label key={option.value} className={cx('adm-policy-option', selected && 'is-active', !canWrite && 'is-readonly')}>
                <input
                  type="radio"
                  name="adm-mfa-policy"
                  value={option.value}
                  checked={selected}
                  disabled={!canWrite || saving !== null}
                  onChange={() => void choose(option.value)}
                />
                <span className="adm-policy-option__copy">
                  <span className="adm-policy-option__title">
                    {option.label}
                    {selected && (
                      <Badge tone="success" size="sm" dot>
                        Current
                      </Badge>
                    )}
                    {saving === option.value && <span className="adm-sub">Saving…</span>}
                  </span>
                  <span className="adm-policy-option__desc">{option.description}</span>
                </span>
              </label>
            );
          })}
        </div>
        {error && (
          <div className="notice notice--danger adm-form-error" role="alert">
            <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">MFA policy was not changed</span>
              {error}
            </div>
          </div>
        )}
        <p className="adm-sub adm-policy-foot">
          <Info size={11} aria-hidden="true" /> <strong>required_privileged</strong> applies to Super Admin, Security Admin, Policy Admin
          and Approver. Under a required policy the backend refuses password sign-in for unenrolled accounts with 403
          MFA_ENROLLMENT_REQUIRED; existing sessions are not retroactively revoked by this setting.
        </p>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/*  Change own password card                                                   */
/* -------------------------------------------------------------------------- */

function ChangePasswordCard({ pushToast }: { pushToast: (message: string, tone?: 'success' | 'info' | 'warning' | 'danger', title?: string) => void }) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [done, setDone] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving) return;
    setError(null);
    setDone(false);
    if (!currentPassword) {
      setError('Enter your current password.');
      return;
    }
    if (newPassword.length < 12) {
      setError('New password must be at least 12 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('The new password and confirmation do not match.');
      return;
    }
    if (newPassword === currentPassword) {
      setError('The new password must differ from the current password.');
      return;
    }
    setSaving(true);
    try {
      await apiPost('/api/account/password', { currentPassword, newPassword });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setDone(true);
      pushToast('Your password was changed. Other sessions were revoked; this session stays valid.', 'success', 'Password changed');
    } catch (err) {
      setError(errorWithCode(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="panel adm-password-panel" aria-labelledby="adm-password-title">
      <div className="panel__header">
        <div>
          <h2 className="panel__title" id="adm-password-title">
            Change my password
          </h2>
          <p className="panel__subtitle">
            <span className="mono">POST /api/account/password</span> · other sessions are revoked
          </p>
        </div>
        <Lock size={15} aria-hidden="true" />
      </div>
      <div className="panel__body">
        {done && (
          <div className="notice notice--success adm-inline-note" role="status">
            <CheckCircle2 size={14} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Password changed</span>
              Other sessions for your account were revoked. This session remains valid.
            </div>
          </div>
        )}
        <form className="adm-password-form" onSubmit={handleSubmit} noValidate>
          <label className="field" htmlFor="adm-own-current-password">
            <span className="field-label">
              Current password <span className="sec-required">required</span>
            </span>
            <input
              id="adm-own-current-password"
              className="input"
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(event) => setCurrentPassword(event.target.value)}
              disabled={saving}
            />
          </label>
          <div className="form-grid form-grid--2">
            <label className="field" htmlFor="adm-own-new-password">
              <span className="field-label">
                New password <span className="sec-required">required</span>
              </span>
              <input
                id="adm-own-new-password"
                className="input"
                type="password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
                placeholder="Minimum 12 characters"
                disabled={saving}
              />
            </label>
            <label className="field" htmlFor="adm-own-confirm-password">
              <span className="field-label">
                Confirm new password <span className="sec-required">required</span>
              </span>
              <input
                id="adm-own-confirm-password"
                className="input"
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(event) => setConfirmPassword(event.target.value)}
                disabled={saving}
              />
            </label>
          </div>
          {error && (
            <p className="sec-field-error" role="alert">
              <CircleAlert size={13} aria-hidden="true" /> {error}
            </p>
          )}
          <div className="adm-mfa-actions">
            <Button type="submit" variant="secondary" icon={<Lock size={13} />} loading={saving}>
              Change password
            </Button>
            <span className="adm-sub">
              <Info size={11} aria-hidden="true" /> Self-service reset of your own password. Administrators reset other accounts from
              Admins &amp; Roles.
            </span>
          </div>
        </form>
      </div>
    </section>
  );
}

/* -------------------------------------------------------------------------- */
/*  Page                                                                       */
/* -------------------------------------------------------------------------- */

export default function SsoMfa() {
  const { user, can } = useAuth();
  const { pushToast } = useConsole();
  const [searchParams, setSearchParams] = useSearchParams();
  const [query, setQuery] = useState('');
  const [testResults, setTestResults] = useState<Record<string, SsoDiscoveryResult>>({});
  const [testingId, setTestingId] = useState<string | null>(null);
  const [enablingId, setEnablingId] = useState<string | null>(null);
  const [formState, setFormState] = useState<{ provider: SsoProvider | null } | null>(null);
  const [disableTarget, setDisableTarget] = useState<SsoProvider | null>(null);
  const [disabling, setDisabling] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);

  const tab: SsoTab = searchParams.get('tab') === 'mfa' ? 'mfa' : 'sso';
  function setTab(next: SsoTab) {
    const params = new URLSearchParams(searchParams);
    if (next === 'sso') params.delete('tab');
    else params.set('tab', next);
    setSearchParams(params, { replace: true });
  }

  const origin = typeof window !== 'undefined' ? window.location.origin : '';

  const mfaRes = useApiResource(async () => apiGet<AccountMfaStatus>('/api/account/mfa'));
  const providersRes = useApiResource(async () => {
    const res = await apiGet<SsoProviderListResponse>('/api/sso/providers');
    return res.providers ?? [];
  });
  const publicRes = useApiResource(async () => {
    try {
      const res = await apiGet<PublicSsoProvidersResponse>('/api/auth/oidc/providers', { skipUnauthorizedHandler: true });
      return res.providers ?? [];
    } catch {
      return [];
    }
  });
  const rolesRes = useApiResource(async (): Promise<RoleOption[]> => {
    try {
      const res = await apiGet<RbacRolesResponse>('/api/rbac/roles');
      const list = (res.roles ?? []).filter((role: RbacRole) => role.key !== 'super_admin').map((role) => ({ key: role.key, name: role.name }));
      return list.length > 0 ? list : FALLBACK_ROLE_OPTIONS;
    } catch {
      return FALLBACK_ROLE_OPTIONS;
    }
  });

  const providers = providersRes.data ?? [];
  const roles = rolesRes.data ?? FALLBACK_ROLE_OPTIONS;
  const publicProviders = publicRes.data ?? [];

  const canWriteProviders = can('users.write');
  const canTestProviders = can('users.write') || can('settings.write');

  const enabledProviders = providers.filter((provider) => provider.enabled);
  const query2 = query.trim().toLowerCase();
  const filteredProviders = providers.filter((provider) => {
    if (!query2) return true;
    return [
      provider.id,
      provider.name,
      provider.issuer,
      provider.clientId,
      provider.autoProvisionRole ?? '',
      ...(provider.allowedEmailDomains ?? []),
    ]
      .join(' ')
      .toLowerCase()
      .includes(query2);
  });

  const tabs: TabItem[] = [
    { id: 'sso', label: 'Single sign-on (OIDC)', count: providers.length, icon: <Globe size={13} aria-hidden="true" /> },
    { id: 'mfa', label: 'My MFA & policy', icon: <ShieldCheck size={13} aria-hidden="true" /> },
  ];

  async function reloadAll() {
    await Promise.all([mfaRes.reload(), providersRes.reload(), publicRes.reload(), rolesRes.reload()]);
  }

  async function handleTest(provider: SsoProvider) {
    if (testingId) return;
    setTestingId(provider.id);
    try {
      const result = await apiPost<SsoDiscoveryResult>(`/api/sso/providers/${encodeURIComponent(provider.id)}/test`, {});
      const normalized: SsoDiscoveryResult = result && typeof result === 'object' ? result : {};
      setTestResults((current) => ({ ...current, [provider.id]: normalized }));
      const outcome = ssoTestOutcome(normalized);
      pushToast(outcome.detail, outcome.ok ? 'success' : 'danger', outcome.title);
    } catch (err) {
      const message = errorWithCode(err);
      setTestResults((current) => ({ ...current, [provider.id]: { ok: false, message } }));
      pushToast(message, 'danger', 'Discovery test failed');
    } finally {
      setTestingId(null);
    }
  }

  async function handleEnable(provider: SsoProvider) {
    if (enablingId) return;
    setEnablingId(provider.id);
    try {
      await apiPatch(`/api/sso/providers/${encodeURIComponent(provider.id)}`, { enabled: true });
      await Promise.all([providersRes.reload(), publicRes.reload()]);
      pushToast(`${provider.name} is enabled and will be offered on the sign-in page.`, 'success', 'OIDC provider enabled');
    } catch (err) {
      pushToast(errorWithCode(err), 'danger', 'Provider update failed');
    } finally {
      setEnablingId(null);
    }
  }

  async function handleDisable() {
    if (!disableTarget || disabling) return;
    setDisabling(true);
    try {
      await apiDelete(`/api/sso/providers/${encodeURIComponent(disableTarget.id)}`);
      setDisableTarget(null);
      await Promise.all([providersRes.reload(), publicRes.reload()]);
      pushToast(`${disableTarget.name} is disabled: it is hidden from the sign-in page and cannot start SSO. The configuration is retained and can be re-enabled.`, 'warning', 'OIDC provider disabled');
    } catch (err) {
      setDisableTarget(null);
      pushToast(errorWithCode(err), 'danger', 'Provider update failed');
    } finally {
      setDisabling(false);
    }
  }

  async function handleProviderSaved(saved: SsoProvider, created: boolean) {
    setFormState(null);
    await Promise.all([providersRes.reload(), publicRes.reload()]);
    setTestResults((current) => {
      const next = { ...current };
      delete next[saved.id];
      return next;
    });
    pushToast(
      created
        ? `${saved.name} was created${saved.enabled ? ' and is now offered on the sign-in page' : ' (disabled)'}. Use Test discovery to verify the issuer before relying on it.`
        : `${saved.name} was updated.${saved.enabled ? '' : ' The provider is disabled and hidden from the sign-in page.'}`,
      'success',
      created ? 'OIDC provider created' : 'OIDC provider updated',
    );
  }

  const providersForbidden = isForbiddenError(providersRes.error);

  return (
    <div className="page sec-page adm-page">
      <PageHeader
        eyebrow="Administration · Enterprise authentication"
        title="SSO & MFA"
        description="Configure real OpenID Connect single sign-on providers, review the public SSO entry points offered to unauthenticated operators, enroll your own TOTP authenticator, and set the administrator MFA policy enforced at sign-in."
        demo={false}
        meta={
          <>
            <span className="adm-meta-inline">
              <span className="status-dot status-dot--amber" aria-hidden="true" />
              LIVE LOCAL identity store · OIDC discovery + TOTP MFA · backend-enforced
            </span>
            <span className="adm-meta-sep" aria-hidden="true">·</span>
            <span>
              Signed in as <strong>{user?.displayName}</strong> ({user?.roleName ?? user?.role})
            </span>
          </>
        }
        actions={
          <Link to="/admin/users" className="btn btn--secondary">
            <Users size={14} aria-hidden="true" /> Admins &amp; Roles
          </Link>
        }
      />

      <div className="notice sec-banner" role="note">
        <ShieldCheck size={16} className="notice__icon" aria-hidden="true" />
        <div>
            <span className="notice__title">Backend-enforced identity — real TOTP MFA and OIDC protocol</span>
            Provider configuration, discovery tests, MFA enrollment, recovery codes and policy changes are all handled by the local backend
            and recorded in its audit trail. The console only hides or disables controls based on your <span className="mono">/api/auth/me</span>{' '}
            permissions; the backend enforces every permission and returns 403/409 errors that are displayed verbatim. TOTP secrets and
            recovery codes are kept in page memory only and are never written to browser storage, logs or audit. The local mock IdP is an
            isolated protocol-test fixture, not a production enterprise identity provider.
        </div>
      </div>

      <div className="adm-tabs-row">
        <Tabs items={tabs} active={tab} onChange={(id) => setTab(id as SsoTab)} ariaLabel="SSO and MFA sections" />
        <Button
          variant="ghost"
          size="sm"
          icon={<RefreshCw size={13} className={providersRes.refreshing || mfaRes.refreshing ? 'spin' : undefined} />}
          loading={providersRes.refreshing || mfaRes.refreshing}
          onClick={() => void reloadAll()}
        >
          Refresh
        </Button>
      </div>

      {tab === 'sso' && (
        <>
          <div className="adm-sso-grid">
            <div className="adm-sso-main">
              <section className="panel adm-provider-panel" aria-labelledby="adm-providers-title">
                <div className="panel__header">
                  <div>
                    <h2 className="panel__title" id="adm-providers-title">
                      OIDC providers
                    </h2>
                    <p className="panel__subtitle">
                      Source: <span className="mono">GET /api/sso/providers</span> · client secrets are write-only and never returned
                    </p>
                  </div>
                  <div className="row gap-8">
                    <Badge tone="neutral" size="sm">
                      {enabledProviders.length} enabled / {providers.length}
                    </Badge>
                    <Button
                      variant="primary"
                      size="sm"
                      icon={<Plus size={13} />}
                      onClick={() => setFormState({ provider: null })}
                      disabled={!canWriteProviders}
                      title={!canWriteProviders ? 'Your role does not include users.write.' : 'Add an OIDC provider'}
                    >
                      Add provider
                    </Button>
                  </div>
                </div>
                <div className="panel__body">
                  <div className="notice adm-inline-note" role="note">
                    <Info size={14} className="notice__icon" aria-hidden="true" />
                    <div>
                      <span className="notice__title">Local mock IdP is a test fixture — not an enterprise identity provider</span>
                      The V1.1 verification suite runs a loopback OIDC mock IdP (real discovery, JWKS and RS256 ID tokens) to exercise the
                      full start → callback → session flow. It is not configured here by default and must not be treated as production SSO.
                      Real enterprise IdP integration is verified only when you configure your own issuer and complete a real sign-in.
                      {!canTestProviders && ' Your role can view providers but cannot run discovery tests.'}
                      {canTestProviders && !canWriteProviders && ' Your role can run discovery tests but cannot add or edit providers.'}
                    </div>
                  </div>

                  {providersRes.loading && !providersRes.data ? (
                    <LoadingState label="Loading OIDC providers…" description="Reading provider metadata from the local gateway." />
                  ) : providersRes.error && !providersRes.data ? (
                    <ErrorState
                      title={providersForbidden ? 'OIDC provider configuration is restricted' : 'Unable to load OIDC providers'}
                      description={
                        providersForbidden
                          ? `Your role lacks read access to provider configuration. Backend response: ${errorWithCode(providersRes.error)}`
                          : `The backend did not return OIDC providers. ${errorWithCode(providersRes.error)}`
                      }
                      onRetry={() => void providersRes.reload()}
                    />
                  ) : providers.length === 0 ? (
                    <EmptyState
                      icon={<KeyRound size={22} />}
                      title="No OIDC providers configured"
                      description="Password sign-in remains available. The sign-in page shows a “Sign in with SSO” section only when at least one enabled provider exists."
                      action={
                        <Button
                          variant="primary"
                          icon={<Plus size={14} />}
                          onClick={() => setFormState({ provider: null })}
                          disabled={!canWriteProviders}
                          title={!canWriteProviders ? 'Your role does not include users.write.' : undefined}
                        >
                          Add OIDC provider
                        </Button>
                      }
                    />
                  ) : (
                    <>
                      <div className="adm-toolbar">
                        <SearchInput
                          value={query}
                          onChange={setQuery}
                          placeholder="Search provider name, issuer, client ID, domain…"
                          ariaLabel="Search OIDC providers"
                        />
                        <span className="sec-result-count" aria-live="polite">
                          <strong>{filteredProviders.length}</strong> / {providers.length}
                        </span>
                      </div>
                      {filteredProviders.length === 0 ? (
                        <EmptyState
                          compact
                          icon={<Globe size={20} />}
                          title="No providers match this search"
                          description="Clear the search to see all configured OIDC providers."
                          action={
                            <Button variant="secondary" size="sm" onClick={() => setQuery('')}>
                              Clear search
                            </Button>
                          }
                        />
                      ) : (
                        <div className="adm-provider-list">
                          {filteredProviders.map((provider) => (
                            <article className={cx('adm-provider-card', !provider.enabled && 'is-disabled')} key={provider.id}>
                              <header className="adm-provider-card__head">
                                <div className="adm-provider-card__title">
                                  <span className="adm-provider-card__icon" aria-hidden="true">
                                    <Globe size={17} />
                                  </span>
                                  <div className="adm-provider-card__title-copy">
                                    <h3 className="adm-provider-card__name">{provider.name}</h3>
                                    <span className="adm-provider-card__id">
                                      <span className="mono">{provider.id}</span>
                                      <span className="adm-sep" aria-hidden="true">·</span>
                                      <span className="mono">{provider.clientId}</span>
                                    </span>
                                  </div>
                                  <Badge tone={provider.enabled ? 'success' : 'neutral'} size="sm" dot>
                                    {provider.enabled ? 'Enabled' : 'Disabled'}
                                  </Badge>
                                  {provider.autoProvisionRole && (
                                    <Badge tone="info" size="sm">
                                      JIT · {roleLabel(roles, provider.autoProvisionRole)}
                                    </Badge>
                                  )}
                                </div>
                                <div className="adm-provider-card__actions">
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    icon={<Globe size={13} />}
                                    loading={testingId === provider.id}
                                    disabled={!canTestProviders || (testingId !== null && testingId !== provider.id)}
                                    title={!canTestProviders ? 'Your role cannot run OIDC discovery tests.' : 'Fetch and validate the issuer discovery document'}
                                    onClick={() => void handleTest(provider)}
                                  >
                                    Test discovery
                                  </Button>
                                  <Button
                                    variant="secondary"
                                    size="sm"
                                    icon={<Pencil size={13} />}
                                    disabled={!canWriteProviders}
                                    title={!canWriteProviders ? 'Your role does not include users.write.' : `Edit ${provider.name}`}
                                    onClick={() => setFormState({ provider })}
                                  >
                                    Edit
                                  </Button>
                                  {provider.enabled ? (
                                    <Button
                                      variant="ghost"
                                      size="sm"
                                      icon={<PowerOff size={13} />}
                                      disabled={!canWriteProviders}
                                      title={!canWriteProviders ? 'Your role does not include users.write.' : `Disable ${provider.name}`}
                                      onClick={() => setDisableTarget(provider)}
                                    >
                                      Disable
                                    </Button>
                                  ) : (
                                    <Button
                                      variant="secondary"
                                      size="sm"
                                      icon={<Power size={13} />}
                                      loading={enablingId === provider.id}
                                      disabled={!canWriteProviders}
                                      title={!canWriteProviders ? 'Your role does not include users.write.' : `Enable ${provider.name}`}
                                      onClick={() => void handleEnable(provider)}
                                    >
                                      Enable
                                    </Button>
                                  )}
                                </div>
                              </header>

                              <dl className="adm-provider-meta">
                                <div className="adm-provider-meta__wide">
                                  <dt>Issuer</dt>
                                  <dd className="mono">{provider.issuer}</dd>
                                </div>
                                <div>
                                  <dt>Client secret</dt>
                                  <dd>
                                    <span className={cx('adm-secret-hint', !provider.hasClientSecret && 'is-missing')}>
                                      <Lock size={11} aria-hidden="true" /> {secretHintLabel(provider.hasClientSecret, provider.clientSecretHint)}
                                    </span>
                                  </dd>
                                </div>
                                <div>
                                  <dt>Redirect URI</dt>
                                  <dd className="mono adm-provider-redirect">
                                    {provider.redirectUri ? (
                                      provider.redirectUri
                                    ) : (
                                      <>
                                        {redirectUriFor(origin, provider.id)}{' '}
                                        <Badge tone="neutral" size="sm">
                                          computed default
                                        </Badge>
                                      </>
                                    )}
                                  </dd>
                                </div>
                                <div>
                                  <dt>Scopes</dt>
                                  <dd>
                                    <span className="adm-chip-row">
                                      {(provider.scopes ?? []).map((scope) => (
                                        <span key={scope} className="adm-chip">
                                          {scope}
                                        </span>
                                      ))}
                                    </span>
                                  </dd>
                                </div>
                                <div>
                                  <dt>Allowed email domains</dt>
                                  <dd>
                                    {provider.allowedEmailDomains && provider.allowedEmailDomains.length > 0 ? (
                                      <span className="adm-chip-row">
                                        {provider.allowedEmailDomains.map((domain) => (
                                          <span key={domain} className="adm-chip">
                                            {domain}
                                          </span>
                                        ))}
                                      </span>
                                    ) : provider.autoProvisionRole ? (
                                      <span className="adm-field-warn">
                                        <AlertTriangle size={11} aria-hidden="true" /> No domain restriction — any verified email can be
                                        provisioned as {roleLabel(roles, provider.autoProvisionRole)}
                                      </span>
                                    ) : (
                                      <span className="adm-sub">Not restricted · existing administrators matched by email or username</span>
                                    )}
                                  </dd>
                                </div>
                                <div>
                                  <dt>Auto-provision role</dt>
                                  <dd>{provider.autoProvisionRole ? roleLabel(roles, provider.autoProvisionRole) : <span className="adm-sub">Disabled — existing accounts only</span>}</dd>
                                </div>
                                <div>
                                  <dt>Updated</dt>
                                  <dd title={provider.updatedAt ?? undefined}>{provider.updatedAt ? `${formatDateTime(provider.updatedAt)} · ${formatRelative(provider.updatedAt)}` : '—'}</dd>
                                </div>
                              </dl>

                              {testResults[provider.id] && <SsoTestResultPanel result={testResults[provider.id]} />}
                            </article>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              </section>
            </div>

            <aside className="adm-sso-side" aria-label="Public SSO entry points">
              <section className="panel adm-public-sso" aria-labelledby="adm-public-sso-title">
                <div className="panel__header">
                  <div>
                    <h2 className="panel__title" id="adm-public-sso-title">
                      Public sign-in page
                    </h2>
                    <p className="panel__subtitle">
                      Source: <span className="mono">GET /api/auth/oidc/providers</span> (unauthenticated)
                    </p>
                  </div>
                  <Badge tone={publicProviders.length > 0 ? 'success' : 'neutral'} size="sm" dot>
                    {publicProviders.length > 0 ? `${publicProviders.length} offered` : 'Password only'}
                  </Badge>
                </div>
                <div className="panel__body">
                  {publicProviders.length > 0 ? (
                    <>
                      <p className="adm-sub">An unauthenticated visitor to <span className="mono">/login</span> sees a “Sign in with SSO” section with these buttons:</p>
                      <ul className="adm-public-sso__list">
                        {publicProviders.map((provider) => (
                          <li key={provider.id}>
                            <span className="adm-public-sso__btn">
                              <KeyRound size={13} aria-hidden="true" /> Sign in with {provider.name}
                            </span>
                            <span className="mono adm-sub">/api/auth/oidc/{provider.id}/start</span>
                          </li>
                        ))}
                      </ul>
                    </>
                  ) : (
                    <EmptyState
                      compact
                      icon={<KeyRound size={20} />}
                      title="No SSO buttons on the sign-in page"
                      description="Enable an OIDC provider to offer “Sign in with SSO”. Password sign-in and MFA remain available."
                    />
                  )}
                  <div className="notice adm-inline-note" role="note">
                    <ShieldCheck size={14} className="notice__icon" aria-hidden="true" />
                    <div>
                      <span className="notice__title">How the browser flow works</span>
                      The start URL redirects to the identity provider; the callback validates state, nonce, PKCE and the signed ID token,
                      matches an active administrator by email or username (or JIT-provisions one when a role and allowed domain match), then
                      sets the session cookie and redirects to <span className="mono">/</span>. Failures redirect to
                      <span className="mono"> /login?error=oidc_failed</span>, which the sign-in page explains.
                    </div>
                  </div>
                </div>
              </section>

              <section className="panel adm-sso-roadmap" aria-labelledby="adm-sso-notes-title">
                <div className="panel__header">
                  <div>
                    <h2 className="panel__title" id="adm-sso-notes-title">
                      SSO configuration notes
                    </h2>
                  </div>
                </div>
                <div className="panel__body">
                  <ul className="adm-note-list">
                    <li>
                      <CheckCircle2 size={13} aria-hidden="true" /> Redirect URI used by the backend:{' '}
                      <span className="mono">{origin}/api/auth/oidc/&lt;provider-id&gt;/callback</span> unless you set an explicit override.
                    </li>
                    <li>
                      <CheckCircle2 size={13} aria-hidden="true" /> Client secrets are encrypted at rest via the backend credential key and
                      never returned by list/read APIs; only a hint is shown.
                    </li>
                    <li>
                      <CheckCircle2 size={13} aria-hidden="true" /> JIT provisioning never grants <span className="mono">super_admin</span>;
                      restrict allowed email domains when a JIT role is set.
                    </li>
                    <li>
                      <CheckCircle2 size={13} aria-hidden="true" /> Every provider change and discovery test is audited. Disabling keeps
                      the configuration so it can be re-enabled.
                    </li>
                  </ul>
                </div>
              </section>
            </aside>
          </div>
        </>
      )}

      {tab === 'mfa' && (
        <MfaPanel
          status={mfaRes.data}
          loading={mfaRes.loading}
          error={mfaRes.error}
          onReload={async () => {
            await mfaRes.reload();
          }}
          onRecoveryCodes={(codes) => setRecoveryCodes(codes)}
          pushToast={pushToast}
        />
      )}

      {formState && (
        <SsoProviderModal
          key={formState.provider?.id ?? 'new'}
          provider={formState.provider}
          roles={roles}
          origin={origin}
          onClose={() => setFormState(null)}
          onDone={handleProviderSaved}
        />
      )}

      {disableTarget && (
        <Modal
          open
          onClose={() => {
            if (!disabling) setDisableTarget(null);
          }}
          eyebrow="OIDC provider"
          title={`Disable ${disableTarget.name}?`}
          description="The provider will no longer be offered on the sign-in page and SSO start requests for it will be rejected. The configuration, encrypted client secret and audit history are retained; re-enable it at any time by editing the provider."
          tone="warning"
          size="md"
          footer={
            <>
              <Button variant="ghost" onClick={() => setDisableTarget(null)} disabled={disabling}>
                Cancel
              </Button>
              <Button variant="danger" icon={<PowerOff size={14} />} loading={disabling} onClick={() => void handleDisable()}>
                Disable provider
              </Button>
            </>
          }
        >
          <div className="adm-confirm-body">
            <div className="adm-confirm-target">
              <span className="adm-avatar" aria-hidden="true">
                <Globe size={16} />
              </span>
              <div>
                <span className="adm-confirm-target__name">{disableTarget.name}</span>
                <span className="adm-confirm-target__meta">
                  <span className="mono">{disableTarget.id}</span> · <span className="mono">{disableTarget.clientId}</span>
                </span>
              </div>
            </div>
            <p className="adm-sub">
              <Info size={12} aria-hidden="true" /> The backend records this as an audited provider change (DELETE → disabled). Existing
              sessions created through SSO are not revoked by disabling the provider.
            </p>
          </div>
        </Modal>
      )}

      {recoveryCodes && <RecoveryCodesModal codes={recoveryCodes} onClose={() => setRecoveryCodes(null)} />}
    </div>
  );
}
