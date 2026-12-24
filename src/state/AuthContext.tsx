import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  apiErrorMessage,
  apiPost,
  apiRequest,
  setApiCsrfToken,
  setApiUnauthorizedHandler,
} from '../lib/api';
import { isSuperAdmin as isSuperAdminUser, permissionsForUser, userCan } from '../lib/v11';
import type { AuthSession, LoginResponse, LoginSessionResponse, MfaVerifyInput, SessionUser } from '../types';

export type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated';

export interface LoginResult {
  mfaRequired: boolean;
  challengeToken?: string;
  expiresAt?: string | null;
}

export interface AuthContextValue {
  status: AuthStatus;
  user: SessionUser | null;
  csrfToken: string | null;
  expiresAt: string | null;
  error: string | null;
  /** Effective permissions for UI gating; the backend remains authoritative. */
  permissions: string[];
  isSuperAdmin: boolean;
  /** Permission check helper. Hides/disables actions only — never a security boundary. */
  can: (permission: string) => boolean;
  /** Password sign-in. Returns an MFA challenge when the account requires a second factor. */
  login: (username: string, password: string) => Promise<LoginResult>;
  /** Complete an MFA challenge with a 6-digit TOTP code or a one-time recovery code. */
  completeMfa: (input: MfaVerifyInput) => Promise<void>;
  /** Re-read /api/auth/me after MFA enrollment or a role-permission edit. */
  refreshMe: () => Promise<SessionUser | null>;
  logout: () => Promise<void>;
  clearError: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

/** Fill in V1.1 identity fields when an older backend omits them (V1.0 admin = super_admin). */
export function normalizeSessionUser(raw: SessionUser): SessionUser {
  const displayName = raw.displayName || raw.name || raw.username;
  return {
    ...raw,
    displayName,
    name: raw.name || displayName,
    permissions: permissionsForUser(raw),
    roleName: raw.roleName || raw.role?.replace(/_/g, ' ') || 'Operator',
    mfaEnabled: raw.mfaEnabled ?? false,
  };
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [user, setUser] = useState<SessionUser | null>(null);
  const [csrfToken, setCsrfToken] = useState<string | null>(null);
  const [expiresAt, setExpiresAt] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const applyUnauthenticated = useCallback(() => {
    setApiCsrfToken(null);
    setUser(null);
    setCsrfToken(null);
    setExpiresAt(null);
    setStatus('unauthenticated');
  }, []);

  const applySession = useCallback((session: { user: SessionUser; csrfToken: string; expiresAt?: string | null }) => {
    setApiCsrfToken(session.csrfToken);
    setUser(normalizeSessionUser(session.user));
    setCsrfToken(session.csrfToken);
    setExpiresAt(session.expiresAt ?? null);
    setStatus('authenticated');
  }, []);

  useEffect(() => {
    setApiUnauthorizedHandler(() => {
      applyUnauthenticated();
      setError('Your session is no longer valid. Sign in again to continue.');
    });
    return () => setApiUnauthorizedHandler(null);
  }, [applyUnauthenticated]);

  // Restore an existing HttpOnly session on first load.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const session = await apiRequest<AuthSession>('/api/auth/me', { skipUnauthorizedHandler: true });
        if (cancelled) return;
        if (session.authenticated && session.user && session.csrfToken) {
          applySession({ user: session.user, csrfToken: session.csrfToken, expiresAt: session.expiresAt });
        } else {
          applyUnauthenticated();
        }
      } catch {
        if (!cancelled) applyUnauthenticated();
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [applySession, applyUnauthenticated]);

  const login = useCallback(
    async (username: string, password: string): Promise<LoginResult> => {
      setError(null);
      try {
        const payload = await apiRequest<LoginResponse>('/api/auth/login', {
          method: 'POST',
          body: { username: username.trim(), password },
          skipUnauthorizedHandler: true,
        });
        if ('mfaRequired' in payload && payload.mfaRequired === true) {
          if (!payload.challengeToken) {
            throw new Error('The gateway requested MFA but did not return a challenge token.');
          }
          return { mfaRequired: true, challengeToken: payload.challengeToken, expiresAt: payload.expiresAt ?? null };
        }
        const session = payload as LoginSessionResponse;
        if (!session.authenticated || !session.user || !session.csrfToken) {
          throw new Error('The gateway did not return an authenticated session.');
        }
        applySession(session);
        return { mfaRequired: false };
      } catch (err) {
        setError(apiErrorMessage(err));
        setStatus('unauthenticated');
        throw err;
      }
    },
    [applySession],
  );

  const completeMfa = useCallback(
    async (input: MfaVerifyInput): Promise<void> => {
      setError(null);
      try {
        const session = await apiRequest<LoginSessionResponse>('/api/auth/mfa', {
          method: 'POST',
          body: input,
          skipUnauthorizedHandler: true,
        });
        if (!session.authenticated || !session.user || !session.csrfToken) {
          throw new Error('The gateway did not return an authenticated session after MFA verification.');
        }
        applySession(session);
      } catch (err) {
        setError(apiErrorMessage(err));
        throw err;
      }
    },
    [applySession],
  );

  const refreshMe = useCallback(async (): Promise<SessionUser | null> => {
    try {
      const session = await apiRequest<AuthSession>('/api/auth/me', { skipUnauthorizedHandler: true });
      if (session.authenticated && session.user && session.csrfToken) {
        const next = normalizeSessionUser(session.user);
        setApiCsrfToken(session.csrfToken);
        setUser(next);
        setCsrfToken(session.csrfToken);
        setExpiresAt(session.expiresAt ?? null);
        setStatus('authenticated');
        return next;
      }
      return null;
    } catch {
      return null;
    }
  }, []);

  const logout = useCallback(async () => {
    setError(null);
    try {
      await apiPost('/api/auth/logout', {});
    } catch {
      // Even if the session had already expired server-side, clear the local state.
    } finally {
      applyUnauthenticated();
    }
  }, [applyUnauthenticated]);

  const clearError = useCallback(() => setError(null), []);

  const can = useCallback((permission: string) => userCan(user, permission), [user]);
  const permissions = useMemo(() => permissionsForUser(user), [user]);
  const superAdmin = useMemo(() => isSuperAdminUser(user), [user]);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user,
      csrfToken,
      expiresAt,
      error,
      permissions,
      isSuperAdmin: superAdmin,
      can,
      login,
      completeMfa,
      refreshMe,
      logout,
      clearError,
    }),
    [status, user, csrfToken, expiresAt, error, permissions, superAdmin, can, login, completeMfa, refreshMe, logout, clearError],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used inside <AuthProvider>');
  return context;
}
