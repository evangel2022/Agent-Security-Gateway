import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Database,
  FlaskConical,
  KeyRound,
  Loader2,
  LockKeyhole,
  ShieldCheck,
} from 'lucide-react';
import { BrandMark } from '../components/layout/BrandMark';
import { apiErrorCode, apiGet, ApiError } from '../lib/api';
import { isTotpCode } from '../lib/v11';
import { useAuth } from '../state/AuthContext';
import type { PublicSsoProvidersResponse } from '../types';
import '../styles/login.css';
import '../styles/admin-v11.css';

interface LocationState {
  from?: { pathname?: string; search?: string };
}

interface MfaChallenge {
  challengeToken: string;
  expiresAt?: string | null;
}

/** Map backend OIDC redirect error codes to operator-readable copy. */
function ssoErrorMessage(code: string | null): string | null {
  if (!code) return null;
  switch (code) {
    case 'oidc_failed':
      return 'Single sign-on could not be completed. The identity provider response was rejected, the sign-in request expired, or no active administrator matches the verified email. Sign in with your password or contact a Super Admin.';
    case 'oidc_unavailable':
      return 'Single sign-on is not available for this provider right now. Sign in with your password.';
    case 'oidc_state_invalid':
      return 'The single sign-on request could not be verified (invalid or expired state). Start the sign-in again from this page.';
    default:
      return `Single sign-on did not complete (${code}). Sign in with your password or start single sign-on again.`;
  }
}

function normalizeProviders(payload: PublicSsoProvidersResponse | { providers?: unknown } | null): Array<{ id: string; name: string }> {
  const raw = payload && Array.isArray(payload.providers) ? payload.providers : [];
  return raw
    .filter((item): item is { id: string; name: string } => {
      if (!item || typeof item !== 'object') return false;
      const record = item as Record<string, unknown>;
      return typeof record.id === 'string' && typeof record.name === 'string';
    })
    .map((item) => ({ id: item.id, name: item.name }));
}

export default function Login() {
  const { status, login, completeMfa, user, error, clearError } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const state = (location.state ?? {}) as LocationState;
  const redirectTo = state.from?.pathname ? `${state.from.pathname}${state.from.search ?? ''}` : '/';

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const usernameRef = useRef<HTMLInputElement>(null);
  const mfaInputRef = useRef<HTMLInputElement>(null);

  // V1.1: MFA challenge step, enabled OIDC providers and ?error= redirects.
  const [challenge, setChallenge] = useState<MfaChallenge | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [useRecovery, setUseRecovery] = useState(false);
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [ssoProviders, setSsoProviders] = useState<Array<{ id: string; name: string }>>([]);
  const [ssoError, setSsoError] = useState<string | null>(() => ssoErrorMessage(new URLSearchParams(location.search).get('error')));

  useEffect(() => {
    document.title = 'Sign in · Agent Security Gateway';
    usernameRef.current?.focus();
  }, []);

  useEffect(() => {
    if (status === 'authenticated') {
      navigate(redirectTo, { replace: true });
    }
  }, [status, navigate, redirectTo]);

  // Enabled OIDC providers are public; a V1.0 backend returns 404 and the SSO section simply stays hidden.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const payload = await apiGet<PublicSsoProvidersResponse>('/api/auth/oidc/providers', { skipUnauthorizedHandler: true });
        if (!cancelled) setSsoProviders(normalizeProviders(payload));
      } catch {
        if (!cancelled) setSsoProviders([]);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (challenge && !useRecovery) mfaInputRef.current?.focus();
  }, [challenge, useRecovery]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setLocalError(null);
    setSsoError(null);
    clearError();
    if (!username.trim() || !password) {
      setLocalError('Enter the local operator username and password.');
      return;
    }
    setSubmitting(true);
    try {
      const result = await login(username, password);
      setPassword('');
      if (result.mfaRequired && result.challengeToken) {
        setChallenge({ challengeToken: result.challengeToken, expiresAt: result.expiresAt ?? null });
        setMfaCode('');
        setRecoveryCode('');
        setUseRecovery(false);
        setMfaError(null);
        return;
      }
      navigate(redirectTo, { replace: true });
    } catch {
      setPassword('');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleMfaSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting || !challenge) return;
    setMfaError(null);
    setLocalError(null);
    const code = mfaCode.replace(/\s+/g, '');
    const recovery = recoveryCode.trim();
    if (useRecovery) {
      if (!recovery) {
        setMfaError('Enter one of your one-time recovery codes.');
        return;
      }
    } else if (!isTotpCode(code)) {
      setMfaError('Enter the 6-digit code from your authenticator app.');
      return;
    }
    setSubmitting(true);
    clearError();
    try {
      await completeMfa(useRecovery ? { challengeToken: challenge.challengeToken, recoveryCode: recovery } : { challengeToken: challenge.challengeToken, code });
      setMfaCode('');
      setRecoveryCode('');
      navigate(redirectTo, { replace: true });
    } catch (err) {
      setMfaCode('');
      setRecoveryCode('');
      const code = apiErrorCode(err);
      if (code !== 'MFA_CODE_INVALID' && code !== 'INVALID_MFA_CODE') {
        // Challenge is expired, consumed or attempts were exceeded — start over with the password step.
        setChallenge(null);
        setMfaError(err instanceof ApiError ? err.message : 'The verification challenge is no longer valid. Sign in again.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  function resetToPassword() {
    setChallenge(null);
    setMfaCode('');
    setRecoveryCode('');
    setUseRecovery(false);
    setMfaError(null);
    setLocalError(null);
    clearError();
    window.setTimeout(() => usernameRef.current?.focus(), 0);
  }

  if (status === 'loading') {
    return (
      <div className="login-page login-page--center" role="status" aria-live="polite">
        <Loader2 size={22} className="spin" aria-hidden="true" />
        <span>Checking local operator session…</span>
      </div>
    );
  }

  if (status === 'authenticated' && user) {
    return <Navigate to={redirectTo} replace />;
  }

  const shownError = challenge ? (mfaError ?? error) : (localError ?? ssoError ?? error);
  const mfaRequired = challenge !== null;

  return (
    <div className="login-page">
      <div className="login-shell">
        <section className="login-brief" aria-label="About this console">
          <div className="login-brief__brand">
            <BrandMark size={40} />
            <div>
              <p className="login-brief__product">Agent Security Gateway</p>
          <p className="login-brief__edition">V1.1.0 · Local Security Console</p>
            </div>
          </div>

          <div className="login-brief__copy">
            <p className="eyebrow">Single-node local operator access</p>
            <h1>
              Enforce policy on every
              <br />
              agent request — and prove it.
            </h1>
            <p>
              This console manages the live local gateway: policy decisions, bound human approvals, incidents,
              audit integrity and agent credentials. All runtime records come from real gateway activity on this
              machine; nothing is sent to external AI services.
            </p>
          </div>

          <div className="login-brief__facts">
            <div className="login-fact">
              <span className="login-fact__icon login-fact__icon--live" aria-hidden="true">
                <Activity size={15} />
              </span>
              <div>
                <span className="login-fact__title">LIVE LOCAL runtime</span>
          <span className="login-fact__detail">Requests, decisions, threats, incidents, approvals and audit events are recorded in the gateway database.</span>
              </div>
            </div>
            <div className="login-fact">
              <span className="login-fact__icon login-fact__icon--demo" aria-hidden="true">
                <FlaskConical size={15} />
              </span>
              <div>
                <span className="login-fact__title">DEMO REGISTRY inventory</span>
                <span className="login-fact__detail">Agents, models, tools, data sources and role bindings are synthetic configuration seeded for this RC.</span>
              </div>
            </div>
            <div className="login-fact">
              <span className="login-fact__icon" aria-hidden="true">
                <Database size={15} />
              </span>
              <div>
                <span className="login-fact__title">Metadata-only evidence by default</span>
                <span className="login-fact__detail">Raw prompts, responses, credentials and tool parameters are not persisted. Audit events are hash-chained.</span>
              </div>
            </div>
          </div>

          <div className="login-brief__foot">
            <span className="login-brief__chip">
              <LockKeyhole size={11} aria-hidden="true" /> Loopback only · 127.0.0.1
            </span>
            <span className="login-brief__chip">
              <ShieldCheck size={11} aria-hidden="true" /> Default-deny · fail-closed
            </span>
          </div>
        </section>

        <section className="login-panel" aria-label={mfaRequired ? 'Two-factor verification' : 'Operator sign in'}>
          <div className="login-panel__head">
            <span className="login-panel__lock" aria-hidden="true">
              {mfaRequired ? <KeyRound size={17} /> : <LockKeyhole size={17} />}
            </span>
            <div>
              {mfaRequired ? (
                <>
                  <h2>Two-factor verification</h2>
                  <p>
                    Enter the 6-digit code from your authenticator app for <strong>{username.trim() || 'your account'}</strong>, or use a
                    one-time recovery code.
                  </p>
                </>
              ) : (
                <>
                  <h2>Operator sign in</h2>
                  <p>Use your administrator credentials for this deployment. SSO is offered below when a provider is enabled.</p>
                </>
              )}
            </div>
          </div>

          {shownError && (
            <div className="login-error" role="alert">
              <AlertCircle size={15} aria-hidden="true" />
              <div>
                <strong>Sign-in failed</strong>
                <span>{shownError}</span>
              </div>
            </div>
          )}

          {mfaRequired && challenge ? (
            <form className="login-form" onSubmit={handleMfaSubmit} noValidate>
              {useRecovery ? (
                <label className="login-field">
                  <span className="login-field__label">Recovery code</span>
                  <input
                    ref={mfaInputRef}
                    className="input login-field__input login-field__input--code"
                    type="text"
                    name="recoveryCode"
                    autoComplete="one-time-code"
                    spellCheck={false}
                    autoCapitalize="none"
                    placeholder="Enter a one-time recovery code"
                    value={recoveryCode}
                    onChange={(event) => setRecoveryCode(event.target.value)}
                    disabled={submitting}
                    aria-invalid={shownError ? true : undefined}
                  />
                </label>
              ) : (
                <label className="login-field">
                  <span className="login-field__label">Authentication code</span>
                  <input
                    ref={mfaInputRef}
                    className="input login-field__input login-field__input--code"
                    type="text"
                    name="mfaCode"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    pattern="[0-9]*"
                    maxLength={6}
                    placeholder="000000"
                    value={mfaCode}
                    onChange={(event) => setMfaCode(event.target.value.replace(/[^\d]/g, '').slice(0, 6))}
                    disabled={submitting}
                    aria-invalid={shownError ? true : undefined}
                    autoFocus
                  />
                </label>
              )}

              <button type="submit" className="btn btn--primary btn--lg btn--block login-submit" disabled={submitting}>
                {submitting ? (
                  <>
                    <Loader2 size={15} className="spin" aria-hidden="true" /> Verifying code…
                  </>
                ) : (
                  <>
                    Verify and sign in <ArrowRight size={15} aria-hidden="true" />
                  </>
                )}
              </button>

              <div className="login-mfa-links">
                <button
                  type="button"
                  className="link login-mfa-link"
                  onClick={() => {
                    setUseRecovery((current) => !current);
                    setMfaError(null);
                    clearError();
                    setMfaCode('');
                    setRecoveryCode('');
                    window.setTimeout(() => mfaInputRef.current?.focus(), 0);
                  }}
                  disabled={submitting}
                >
                  {useRecovery ? 'Use authenticator code instead' : 'Use a recovery code instead'}
                </button>
                <button type="button" className="link login-mfa-link" onClick={resetToPassword} disabled={submitting}>
                  <ArrowLeft size={12} aria-hidden="true" /> Back to password sign-in
                </button>
              </div>

              <p className="login-mfa-hint">
                <ShieldCheck size={12} aria-hidden="true" /> The challenge is single-use and short-lived. Recovery codes are consumed when used;
                a new code can be enrolled after signing in.
              </p>
            </form>
          ) : (
            <>
              <form className="login-form" onSubmit={handleSubmit} noValidate>
                <label className="login-field">
                  <span className="login-field__label">Username</span>
                  <input
                    ref={usernameRef}
                    className="input login-field__input"
                    type="text"
                    name="username"
                    autoComplete="username"
                    spellCheck={false}
                    autoCapitalize="none"
                    placeholder="Local operator username"
                    value={username}
                    onChange={(event) => setUsername(event.target.value)}
                    disabled={submitting}
                    aria-invalid={shownError ? true : undefined}
                  />
                </label>

                <label className="login-field">
                  <span className="login-field__label">Password</span>
                  <input
                    className="input login-field__input"
                    type="password"
                    name="password"
                    autoComplete="current-password"
                    placeholder="Enter your operator password"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    disabled={submitting}
                    aria-invalid={shownError ? true : undefined}
                  />
                </label>

                <button type="submit" className="btn btn--primary btn--lg btn--block login-submit" disabled={submitting}>
                  {submitting ? (
                    <>
                      <Loader2 size={15} className="spin" aria-hidden="true" /> Verifying session…
                    </>
                  ) : (
                    <>
                      Sign in to the console <ArrowRight size={15} aria-hidden="true" />
                    </>
                  )}
                </button>
              </form>

              {ssoProviders.length > 0 && (
                <section className="login-sso" aria-label="Sign in with SSO">
                  <div className="login-sso__divider" role="presentation">
                    <span>or continue with single sign-on</span>
                  </div>
                  <div className="login-sso__providers">
                    {ssoProviders.map((provider) => (
                      <a
                        key={provider.id}
                        className="btn btn--secondary btn--block login-sso__btn"
                        href={`/api/auth/oidc/${encodeURIComponent(provider.id)}/start`}
                      >
                        <KeyRound size={14} aria-hidden="true" /> Sign in with {provider.name}
                      </a>
                    ))}
                  </div>
                  <p className="login-sso__note">
                    You will be redirected to the identity provider configured by your administrator. Accounts are matched to active
                    administrators or provisioned according to the provider&rsquo;s role policy.
                  </p>
                </section>
              )}
            </>
          )}

          <div className="login-panel__note">
            <ShieldCheck size={13} aria-hidden="true" />
            <p>
              {mfaRequired
                ? 'A session cookie is issued only after the second factor is verified. MFA challenges, successes and failures are recorded in the audit trail.'
                : 'A session cookie is issued after sign-in. Mutating actions require the per-session CSRF token and are written to the audit trail with your operator identity.'}
            </p>
          </div>

          <div className="login-panel__foot">
          <span>Agent Security Gateway · V1.1.0</span>
          <span className="mono">v1.1.0</span>
          </div>
        </section>
      </div>
    </div>
  );
}
