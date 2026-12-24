import { useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Check,
  CircleAlert,
  Eye,
  EyeOff,
  Info,
  KeyRound,
  Lock,
  LockOpen,
  LogOut,
  Minus,
  Pencil,
  RefreshCw,
  Save,
  Shield,
  ShieldCheck,
  UserCheck,
  UserPlus,
  UserX,
  Users,
} from 'lucide-react';
import {
  Badge,
  Button,
  CopyButton,
  DataTable,
  ErrorState,
  FilterSelect,
  LoadingState,
  Modal,
  PageHeader,
  SearchInput,
  Tabs,
  Toggle,
  type Column,
  type TabItem,
} from '../components/ui';
import { SecurityStatStrip, type SecurityStatItem } from '../features/security/SecurityStat';
import { apiGet, apiPatch, apiPost } from '../lib/api';
import {
  adminUserStatusLabel,
  assignableRoles,
  errorWithCode,
  groupPermissions,
  isForbiddenError,
  isLocked,
  isValidEmail,
  permissionLabel,
  superAdminGuard,
  validateAdminPassword,
  type SuperAdminGuard,
} from '../lib/v11';
import { useAuth } from '../state/AuthContext';
import { useConsole } from '../state/ConsoleContext';
import { useApiResource } from '../state/useApiResource';
import type {
  AdminUser,
  AdminUserMutationResponse,
  AdminUsersResponse,
  RbacRole,
  RbacRolesResponse,
  ResetAdminPasswordResponse,
} from '../types';
import '../styles/security.css';
import '../styles/admin-v11.css';

type AdminTab = 'users' | 'roles';

interface SecretState {
  title: string;
  username: string;
  value: string;
  note: string;
}

/* -------------------------------------------------------------------------- */
/*  Shared form helpers                                                        */
/* -------------------------------------------------------------------------- */

function FormError({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <div className="notice notice--danger adm-form-error" role="alert">
      <CircleAlert size={15} className="notice__icon" aria-hidden="true" />
      <div>
        <span className="notice__title">The backend rejected this change</span>
        {message}
      </div>
    </div>
  );
}

function PasswordModeFields({
  idPrefix,
  mode,
  onMode,
  password,
  onPassword,
  showPassword,
  onToggleShow,
}: {
  idPrefix: string;
  mode: 'generate' | 'set';
  onMode: (mode: 'generate' | 'set') => void;
  password: string;
  onPassword: (value: string) => void;
  showPassword: boolean;
  onToggleShow: () => void;
}) {
  return (
    <div className="adm-password-block">
      <div className="adm-choice-grid" role="radiogroup" aria-label="Password option">
        <label className={`adm-choice${mode === 'generate' ? ' is-active' : ''}`}>
          <input
            type="radio"
            name={`${idPrefix}-password-mode`}
            value="generate"
            checked={mode === 'generate'}
            onChange={() => onMode('generate')}
          />
          <span className="adm-choice__copy">
            <span className="adm-choice__title">Generate temporary password</span>
            <span className="adm-choice__hint">Server-generated and shown once. The administrator must change it at first sign-in.</span>
          </span>
        </label>
        <label className={`adm-choice${mode === 'set' ? ' is-active' : ''}`}>
          <input
            type="radio"
            name={`${idPrefix}-password-mode`}
            value="set"
            checked={mode === 'set'}
            onChange={() => onMode('set')}
          />
          <span className="adm-choice__copy">
            <span className="adm-choice__title">Set a password now</span>
            <span className="adm-choice__hint">At least 12 characters. Share it with the administrator over a secure channel.</span>
          </span>
        </label>
      </div>
      {mode === 'set' && (
        <label className="field" htmlFor={`${idPrefix}-password`}>
          <span className="field-label">Password</span>
          <span className="adm-input-with-action">
            <input
              id={`${idPrefix}-password`}
              className="input"
              type={showPassword ? 'text' : 'password'}
              autoComplete="new-password"
              value={password}
              onChange={(event) => onPassword(event.target.value)}
              placeholder="Minimum 12 characters"
              aria-describedby={`${idPrefix}-password-hint`}
            />
            <button
              type="button"
              className="adm-input-action"
              onClick={onToggleShow}
              aria-label={showPassword ? 'Hide password' : 'Show password'}
              title={showPassword ? 'Hide password' : 'Show password'}
            >
              {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
            </button>
          </span>
          <span className="field-hint" id={`${idPrefix}-password-hint`}>
            The password is sent to the backend and hashed; it is never returned by list or read APIs.
          </span>
        </label>
      )}
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/*  Create administrator modal                                                 */
/* -------------------------------------------------------------------------- */

function CreateUserModal({
  roles,
  onClose,
  onDone,
}: {
  roles: RbacRole[];
  onClose: () => void;
  onDone: (result: AdminUserMutationResponse) => Promise<void> | void;
}) {
  const { user } = useAuth();
  const assignable = assignableRoles(roles, user);
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState(() => assignable.find((item) => item.key === 'read_only')?.key ?? assignable[0]?.key ?? '');
  const [mode, setMode] = useState<'generate' | 'set'>('generate');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const selectedRole = assignable.find((item) => item.key === role);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setFormError(null);
    const cleanUsername = username.trim();
    const cleanName = displayName.trim();
    const cleanEmail = email.trim();
    if (!/^[a-zA-Z0-9._-]{3,40}$/.test(cleanUsername)) {
      setFormError('Username must be 3–40 characters: letters, numbers, dots, underscores or hyphens.');
      return;
    }
    if (cleanName.length < 2 || cleanName.length > 80) {
      setFormError('Display name must be between 2 and 80 characters.');
      return;
    }
    if (cleanEmail && !isValidEmail(cleanEmail)) {
      setFormError('Enter a valid email address, or leave the email blank.');
      return;
    }
    if (!role) {
      setFormError('Select a role for the new administrator.');
      return;
    }
    if (mode === 'set') {
      const passwordError = validateAdminPassword(password);
      if (passwordError) {
        setFormError(passwordError);
        return;
      }
    }
    setSubmitting(true);
    try {
      const result = await apiPost<AdminUserMutationResponse>('/api/admin/users', {
        username: cleanUsername,
        displayName: cleanName,
        ...(cleanEmail ? { email: cleanEmail } : {}),
        role,
        ...(mode === 'generate' ? { generatePassword: true } : { password }),
      });
      await onDone(result);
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
      eyebrow="Enterprise identity · Administrators"
      title="Create administrator"
      description="Creates a real administrator account in the local identity store. Only a Super Admin can grant the Super Admin role; the backend enforces that rule."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button type="submit" form="adm-create-form" variant="primary" icon={<UserPlus size={14} />} loading={submitting}>
            Create administrator
          </Button>
        </>
      }
    >
      <form id="adm-create-form" className="adm-form" onSubmit={handleSubmit} noValidate>
        <FormError message={formError} />
        <div className="form-grid">
          <label className="field" htmlFor="adm-create-username">
            <span className="field-label">
              Username <span className="sec-required">required</span>
            </span>
            <input
              id="adm-create-username"
              className="input"
              type="text"
              autoComplete="off"
              spellCheck={false}
              autoCapitalize="none"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              placeholder="e.g. jordan.lee"
              disabled={submitting}
              data-autofocus
            />
            <span className="field-hint">Used for password sign-in. 3–40 characters: letters, numbers, dots, underscores, hyphens.</span>
          </label>
          <label className="field" htmlFor="adm-create-displayname">
            <span className="field-label">
              Display name <span className="sec-required">required</span>
            </span>
            <input
              id="adm-create-displayname"
              className="input"
              type="text"
              autoComplete="off"
              value={displayName}
              onChange={(event) => setDisplayName(event.target.value)}
              placeholder="e.g. Jordan Lee"
              disabled={submitting}
            />
          </label>
          <label className="field" htmlFor="adm-create-email">
            <span className="field-label">Email (optional)</span>
            <input
              id="adm-create-email"
              className="input"
              type="email"
              autoComplete="off"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="jordan.lee@example.test"
              disabled={submitting}
            />
            <span className="field-hint">Used to match OIDC single sign-on identities by email. Email uniqueness is enforced by the backend.</span>
          </label>
          <label className="field" htmlFor="adm-create-role">
            <span className="field-label">
              Role <span className="sec-required">required</span>
            </span>
            <select
              id="adm-create-role"
              className="input"
              value={role}
              onChange={(event) => setRole(event.target.value)}
              disabled={submitting || assignable.length === 0}
            >
              {assignable.length === 0 && <option value="">No assignable roles</option>}
              {assignable.map((item) => (
                <option key={item.key} value={item.key}>
                  {item.name} ({item.key})
                </option>
              ))}
            </select>
            {selectedRole && <span className="field-hint">{selectedRole.description}</span>}
          </label>
        </div>

        <PasswordModeFields
          idPrefix="adm-create"
          mode={mode}
          onMode={(next) => {
            setMode(next);
            setFormError(null);
          }}
          password={password}
          onPassword={setPassword}
          showPassword={showPassword}
          onToggleShow={() => setShowPassword((current) => !current)}
        />

        <div className="notice adm-inline-note" role="note">
          <Info size={14} className="notice__icon" aria-hidden="true" />
          <div>
            A temporary password is returned by the backend once and shown in a one-time dialog after creation. It is kept only in this
            page&rsquo;s memory; it is never written to browser storage, console logs, the audit trail or the release bundle.
          </div>
        </div>
      </form>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  Edit administrator modal                                                   */
/* -------------------------------------------------------------------------- */

function EditUserModal({
  target,
  users,
  roles,
  onClose,
  onDone,
}: {
  target: AdminUser;
  users: AdminUser[];
  roles: RbacRole[];
  onClose: () => void;
  onDone: (updated: AdminUser, wasSelf: boolean) => Promise<void> | void;
}) {
  const { user } = useAuth();
  const actorIsSuper = user?.role === 'super_admin';
  const guard = superAdminGuard(users, target, user);
  const assignable = assignableRoles(roles, user);
  const roleOptions = assignable.some((item) => item.key === target.role)
    ? assignable
    : [...assignable, ...roles.filter((item) => item.key === target.role)];

  const [displayName, setDisplayName] = useState(target.displayName);
  const [email, setEmail] = useState(target.email ?? '');
  const [role, setRole] = useState(target.role);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const canEditTarget = actorIsSuper || target.role !== 'super_admin';
  const roleLocked = guard.protectedFromDemotion || !canEditTarget;
  const roleLockReason = !canEditTarget
    ? 'Only a Super Admin can modify a Super Admin account.'
    : guard.isSelf
      ? 'You cannot demote your own account.'
      : guard.isLastActiveSuperAdmin
        ? 'This is the last active Super Admin and cannot be demoted.'
        : undefined;

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setFormError(null);
    const cleanName = displayName.trim();
    const cleanEmail = email.trim();
    if (cleanName.length < 2 || cleanName.length > 80) {
      setFormError('Display name must be between 2 and 80 characters.');
      return;
    }
    if (cleanEmail && !isValidEmail(cleanEmail)) {
      setFormError('Enter a valid email address, or leave the email blank.');
      return;
    }
    const payload: Record<string, unknown> = {};
    if (cleanName !== target.displayName) payload.displayName = cleanName;
    if (cleanEmail !== (target.email ?? '')) payload.email = cleanEmail;
    if (!roleLocked && role !== target.role) payload.role = role;
    if (Object.keys(payload).length === 0) {
      setFormError('No changes to save.');
      return;
    }
    setSubmitting(true);
    try {
      const result = await apiPatch<{ user: AdminUser }>(`/api/admin/users/${encodeURIComponent(target.id)}`, payload);
      await onDone(result.user, target.id === user?.id);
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
      eyebrow={`Administrator · ${target.username}`}
      title={`Edit ${target.displayName}`}
      description="Profile, email and role changes are written to the local identity store and audited. Role changes revoke the account's active sessions and cannot remove the last active Super Admin."
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button type="submit" form="adm-edit-form" variant="primary" icon={<Save size={14} />} loading={submitting}>
            Save changes
          </Button>
        </>
      }
    >
      <form id="adm-edit-form" className="adm-form" onSubmit={handleSubmit} noValidate>
        <FormError message={formError} />
        {guard.isSelf && (
          <div className="notice notice--info adm-inline-note" role="note">
            <Info size={14} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">This is your own account</span>
              You can update your display name and email. Your role and status are protected from self-demotion or self-disable.
            </div>
          </div>
        )}
        {guard.isLastActiveSuperAdmin && !guard.isSelf && (
          <div className="notice notice--warning adm-inline-note" role="note">
            <AlertTriangle size={14} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Last active Super Admin</span>
              This account is the last active Super Admin. The backend refuses to demote or disable it (409 LAST_SUPER_ADMIN).
            </div>
          </div>
        )}
        <div className="form-grid">
          <label className="field" htmlFor="adm-edit-displayname">
            <span className="field-label">
              Display name <span className="sec-required">required</span>
            </span>
            <input
              id="adm-edit-displayname"
              className="input"
              type="text"
              value={displayName}
              onChange={(event) => setDisplayName(event.target.value)}
              disabled={submitting}
              data-autofocus
            />
          </label>
          <label className="field" htmlFor="adm-edit-email">
            <span className="field-label">Email</span>
            <input
              id="adm-edit-email"
              className="input"
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="No email on file"
              disabled={submitting}
            />
            <span className="field-hint">Used to match OIDC single sign-on identities by email.</span>
          </label>
          <label className="field" htmlFor="adm-edit-role">
            <span className="field-label">Role</span>
            <select
              id="adm-edit-role"
              className="input"
              value={role}
              onChange={(event) => setRole(event.target.value)}
              disabled={submitting || roleLocked || roleOptions.length === 0}
              title={roleLockReason}
            >
              {!roleOptions.some((item) => item.key === target.role) && (
                <option value={target.role}>{target.roleName ?? target.role} (current)</option>
              )}
              {roleOptions.map((item) => (
                <option key={item.key} value={item.key}>
                  {item.name} ({item.key})
                </option>
              ))}
            </select>
            {roleLockReason ? (
              <span className="field-hint adm-field-warn">
                <Lock size={11} aria-hidden="true" /> {roleLockReason}
              </span>
            ) : (
              <span className="field-hint">
                Changing the role revokes the account&rsquo;s active sessions immediately and takes effect on the next request.
              </span>
            )}
          </label>
          <div className="field">
            <span className="field-label">Current access</span>
            <div className="adm-readonly-value">
              <span className="mono">{target.roleName ?? target.role}</span>
              <span className="adm-sub">· {target.identityId}</span>
            </div>
            <span className="field-hint">Status changes (disable / enable) are separate actions with confirmation.</span>
          </div>
        </div>
      </form>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  Reset password modal                                                       */
/* -------------------------------------------------------------------------- */

function ResetPasswordModal({
  target,
  onClose,
  onDone,
}: {
  target: AdminUser;
  onClose: () => void;
  onDone: (result: ResetAdminPasswordResponse, target: AdminUser) => Promise<void> | void;
}) {
  const [mode, setMode] = useState<'generate' | 'set'>('generate');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [requireChange, setRequireChange] = useState(true);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setFormError(null);
    if (mode === 'set') {
      const passwordError = validateAdminPassword(password);
      if (passwordError) {
        setFormError(passwordError);
        return;
      }
    }
    setSubmitting(true);
    try {
      const result = await apiPost<ResetAdminPasswordResponse>(`/api/admin/users/${encodeURIComponent(target.id)}/reset-password`, {
        ...(mode === 'generate' ? { generatePassword: true } : { password }),
        requireChange: mode === 'generate' ? true : requireChange,
      });
      await onDone(result, target);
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
      eyebrow={`Reset password · ${target.username}`}
      title={`Reset password for ${target.displayName}`}
      description="Resets the account password and revokes all of its active sessions. Every reset is audited; the password itself is never written to audit or logs."
      tone="warning"
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button type="submit" form="adm-reset-form" variant="primary" icon={<KeyRound size={14} />} loading={submitting}>
            Reset password
          </Button>
        </>
      }
    >
      <form id="adm-reset-form" className="adm-form" onSubmit={handleSubmit} noValidate>
        <FormError message={formError} />
        <PasswordModeFields
          idPrefix="adm-reset"
          mode={mode}
          onMode={(next) => {
            setMode(next);
            setFormError(null);
          }}
          password={password}
          onPassword={setPassword}
          showPassword={showPassword}
          onToggleShow={() => setShowPassword((current) => !current)}
        />
        <Toggle
          checked={mode === 'generate' ? true : requireChange}
          onChange={setRequireChange}
          disabled={mode === 'generate' || submitting}
          label="Require a password change at next sign-in"
          description="Sets mustChangePassword on the account. Generated temporary passwords always require a change."
        />
        <div className="notice adm-inline-note" role="note">
          <Info size={14} className="notice__icon" aria-hidden="true" />
          <div>
            All existing sessions for <strong>{target.displayName}</strong> are revoked by the backend. If a temporary password is
            generated it is shown once after the reset and is not stored by this console.
          </div>
        </div>
      </form>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  One-time secret reveal modal                                               */
/* -------------------------------------------------------------------------- */

function SecretRevealModal({ secret, onClose }: { secret: SecretState; onClose: () => void }) {
  return (
    <Modal
      open
      onClose={onClose}
      eyebrow="One-time secret · copy now"
      title={secret.title}
      description="This value is displayed once in this browser and is not stored by the console, its logs or the audit trail."
      tone="warning"
      size="md"
      footer={
        <>
          <Button variant="primary" onClick={onClose} icon={<Check size={14} />}>
            Done — I have copied it
          </Button>
        </>
      }
    >
      <div className="adm-secret-panel">
        <div className="notice notice--warning" role="note">
          <AlertTriangle size={15} className="notice__icon" aria-hidden="true" />
          <div>
            <span className="notice__title">Copy this temporary password now</span>
            Closing this dialog clears it from the page. If it is lost, reset the password again to generate a new one.
          </div>
        </div>
        <div className="adm-secret-row">
          <div className="adm-secret-row__copy">
            <span className="adm-secret-row__label">
              Temporary password for <strong>{secret.username}</strong>
            </span>
            <code className="adm-secret" data-testid="adm-temp-password">
              {secret.value}
            </code>
          </div>
          <CopyButton value={secret.value} label="temporary password" />
        </div>
        <p className="adm-secret-note">{secret.note}</p>
      </div>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  Confirm action modal (disable / revoke sessions)                          */
/* -------------------------------------------------------------------------- */

interface ConfirmState {
  kind: 'disable' | 'revoke';
  target: AdminUser;
}

function ConfirmActionModal({
  state,
  actorId,
  busy,
  onClose,
  onConfirm,
}: {
  state: ConfirmState;
  actorId: string | undefined;
  busy: boolean;
  onClose: () => void;
  onConfirm: () => void;
}) {
  const { kind, target } = state;
  const isSelf = target.id === actorId;
  const isDisable = kind === 'disable';
  return (
    <Modal
      open
      onClose={() => {
        if (!busy) onClose();
      }}
      eyebrow={isDisable ? 'Administrator protection' : 'Session revocation'}
      title={isDisable ? `Disable ${target.displayName}?` : `Revoke sessions for ${target.displayName}?`}
      description={
        isDisable
          ? 'The administrator will no longer be able to sign in. Active sessions are revoked and the change is written to the audit trail.'
          : 'Every active session for this administrator is invalidated immediately. The account itself, its role and MFA enrollment are unchanged.'
      }
      tone="warning"
      size="md"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant="danger" onClick={onConfirm} loading={busy} icon={isDisable ? <UserX size={14} /> : <LogOut size={14} />}>
            {isDisable ? 'Disable administrator' : 'Revoke sessions'}
          </Button>
        </>
      }
    >
      <div className="adm-confirm-body">
        <div className="adm-confirm-target">
          <span className="adm-avatar" aria-hidden="true">
            {target.displayName.slice(0, 1).toUpperCase()}
          </span>
          <div>
            <span className="adm-confirm-target__name">{target.displayName}</span>
            <span className="adm-confirm-target__meta">
              <span className="mono">{target.username}</span> · {target.roleName ?? target.role} · <span className="mono">{target.id}</span>
            </span>
          </div>
        </div>
        {isSelf && (
          <div className="notice notice--warning" role="note">
            <AlertTriangle size={15} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">This is your own account</span>
              {isDisable
                ? 'Self-disable is blocked by the backend (403 SELF_DISABLE_FORBIDDEN) and the button is disabled in the table.'
                : 'Revoking your own sessions signs you out of this console immediately. You will be returned to the sign-in page.'}
            </div>
          </div>
        )}
        {isDisable && target.role === 'super_admin' && (
          <p className="adm-sub">
            <Shield size={12} aria-hidden="true" /> Super Admin accounts can only be disabled by a Super Admin, and the last active Super
            Admin is protected by the backend (409 LAST_SUPER_ADMIN).
          </p>
        )}
      </div>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  Role editor modal                                                          */
/* -------------------------------------------------------------------------- */

function RoleEditorModal({
  role,
  allPermissions,
  onClose,
  onDone,
}: {
  role: RbacRole;
  allPermissions: string[];
  onClose: () => void;
  onDone: (updated: RbacRole) => Promise<void> | void;
}) {
  const [name, setName] = useState(role.name);
  const [description, setDescription] = useState(role.description);
  const [selected, setSelected] = useState<Set<string>>(() => new Set(role.permissions));
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const groups = useMemo(() => {
    const known = groupPermissions(allPermissions);
    const unknown = [...selected].filter((permission) => !allPermissions.includes(permission));
    if (unknown.length > 0) {
      known.push({ key: 'other', label: 'Other / legacy permissions', permissions: unknown });
    }
    return known;
  }, [allPermissions, selected]);

  function toggle(permission: string) {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(permission)) next.delete(permission);
      else next.add(permission);
      return next;
    });
  }

  function toggleGroup(permissions: string[]) {
    setSelected((current) => {
      const next = new Set(current);
      const allSelected = permissions.every((permission) => next.has(permission));
      for (const permission of permissions) {
        if (allSelected) next.delete(permission);
        else next.add(permission);
      }
      return next;
    });
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setFormError(null);
    if (name.trim().length < 2) {
      setFormError('Role name must be at least 2 characters.');
      return;
    }
    const ordered = [...allPermissions.filter((permission) => selected.has(permission)), ...[...selected].filter((permission) => !allPermissions.includes(permission))];
    setSubmitting(true);
    try {
      const result = await apiPatch<{ role?: RbacRole }>(`/api/rbac/roles/${encodeURIComponent(role.key)}`, {
        name: name.trim(),
        description: description.trim(),
        permissions: ordered,
      });
      const updated: RbacRole = result.role ?? { ...role, name: name.trim(), description: description.trim(), permissions: ordered };
      await onDone(updated);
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
      eyebrow={`Role permissions · ${role.key}`}
      title={`Edit ${role.name}`}
      description="Permissions are enforced by backend middleware on every admin route. Changes take effect immediately for accounts holding this role and are recorded in the audit trail."
      size="lg"
      footer={
        <>
          <span className="adm-modal-count">
            <strong>{selected.size}</strong> of {allPermissions.length} permissions selected
          </span>
          <Button variant="ghost" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button type="submit" form="adm-role-form" variant="primary" icon={<Save size={14} />} loading={submitting}>
            Save role
          </Button>
        </>
      }
    >
      <form id="adm-role-form" className="adm-form" onSubmit={handleSubmit} noValidate>
        <FormError message={formError} />
        <div className="form-grid form-grid--2">
          <label className="field" htmlFor="adm-role-name">
            <span className="field-label">
              Role name <span className="sec-required">required</span>
            </span>
            <input id="adm-role-name" className="input" type="text" value={name} onChange={(event) => setName(event.target.value)} disabled={submitting} data-autofocus />
          </label>
          <label className="field" htmlFor="adm-role-key">
            <span className="field-label">Role key (immutable)</span>
            <input id="adm-role-key" className="input mono" type="text" value={role.key} disabled readOnly />
          </label>
          <label className="field form-grid__full" htmlFor="adm-role-description">
            <span className="field-label">Description</span>
            <textarea
              id="adm-role-description"
              className="input"
              rows={2}
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              disabled={submitting}
            />
          </label>
        </div>

        <div className="adm-perm-editor" role="group" aria-label="Permissions">
          {groups.map((group) => {
            const allSelected = group.permissions.every((permission) => selected.has(permission));
            return (
              <section className="adm-perm-group" key={group.key}>
                <div className="adm-perm-group__head">
                  <div>
                    <h4 className="adm-perm-group__title">{group.label}</h4>
                    <span className="adm-sub">
                      {group.permissions.filter((permission) => selected.has(permission)).length} / {group.permissions.length} granted
                    </span>
                  </div>
                  <button type="button" className="link adm-perm-group__toggle" onClick={() => toggleGroup(group.permissions)} disabled={submitting}>
                    {allSelected ? 'Clear group' : 'Select group'}
                  </button>
                </div>
                <div className="adm-perm-group__list">
                  {group.permissions.map((permission) => (
                    <label key={permission} className={`adm-perm-check${selected.has(permission) ? ' is-checked' : ''}`}>
                      <input
                        type="checkbox"
                        checked={selected.has(permission)}
                        onChange={() => toggle(permission)}
                        disabled={submitting}
                      />
                      <span className="adm-perm-check__copy">
                        <span className="adm-perm-check__key mono">{permission}</span>
                        <span className="adm-perm-check__label">{permissionLabel(permission)}</span>
                      </span>
                    </label>
                  ))}
                </div>
              </section>
            );
          })}
        </div>
        <p className="adm-sub adm-perm-foot">
          <Info size={12} aria-hidden="true" /> The super_admin wildcard is immutable and cannot be edited here. Removing permissions
          from a role immediately restricts every account that holds it on their next request.
        </p>
      </form>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/*  Role permission matrix                                                     */
/* -------------------------------------------------------------------------- */

function RolePermissionMatrix({
  roles,
  permissions,
  canEdit,
  onEdit,
}: {
  roles: RbacRole[];
  permissions: string[];
  canEdit: boolean;
  onEdit: (role: RbacRole) => void;
}) {
  const groups = useMemo(() => groupPermissions(permissions), [permissions]);
  return (
    <div className="adm-matrix-wrap">
      <table className="adm-matrix" aria-label="Role permission matrix">
        <thead>
          <tr>
            <th scope="col" className="adm-matrix__perm-head">
              Permission
              <span className="adm-sub">{permissions.length} keys · backend-enforced</span>
            </th>
            {roles.map((role) => (
              <th scope="col" key={role.key} className="adm-matrix__role-head">
                <span className="adm-matrix__role-name">{role.name}</span>
                <span className="adm-matrix__role-key mono">{role.key}</span>
                <span className="adm-matrix__role-meta">
                  {role.key === 'super_admin' ? 'Wildcard · all permissions' : `${role.permissions.length} granted`}
                </span>
                {canEdit && role.key !== 'super_admin' && (
                  <button
                    type="button"
                    className="adm-matrix__edit"
                    onClick={() => onEdit(role)}
                    aria-label={`Edit ${role.name} permissions`}
                    title={`Edit ${role.name} permissions`}
                  >
                    <Pencil size={11} aria-hidden="true" /> Edit
                  </button>
                )}
              </th>
            ))}
          </tr>
        </thead>
        {groups.map((group) => (
          <tbody key={group.key}>
            <tr className="adm-matrix__group-row">
              <th scope="colgroup" colSpan={roles.length + 1}>
                {group.label}
              </th>
            </tr>
            {group.permissions.map((permission) => (
              <tr key={permission}>
                <th scope="row" className="adm-matrix__perm">
                  <code className="adm-matrix__perm-key">{permission}</code>
                  <span className="adm-matrix__perm-label">{permissionLabel(permission)}</span>
                </th>
                {roles.map((role) => {
                  const allowed =
                    role.key === 'super_admin' ||
                    role.permissions.includes('*') ||
                    role.permissions.includes(permission);
                  return (
                    <td key={role.key} className={`adm-matrix__cell${allowed ? ' is-granted' : ''}`}>
                      {allowed ? <Check size={13} aria-hidden="true" /> : <Minus size={12} aria-hidden="true" />}
                      <span className="sr-only">{`${role.name}: ${allowed ? 'granted' : 'not granted'}`}</span>
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </div>
  );
}

/* -------------------------------------------------------------------------- */
/*  Page                                                                       */
/* -------------------------------------------------------------------------- */

export default function AdminUsers() {
  const { user, can, isSuperAdmin: actorIsSuperAdmin, refreshMe } = useAuth();
  const { pushToast } = useConsole();
  const [searchParams, setSearchParams] = useSearchParams();

  const tab: AdminTab = searchParams.get('tab') === 'roles' ? 'roles' : 'users';
  function setTab(next: AdminTab) {
    const params = new URLSearchParams(searchParams);
    if (next === 'users') params.delete('tab');
    else params.set('tab', next);
    setSearchParams(params, { replace: true });
  }

  const usersRes = useApiResource(async () => {
    const res = await apiGet<AdminUsersResponse>('/api/admin/users');
    return res.users ?? [];
  });
  const rolesRes = useApiResource(async () => {
    const res = await apiGet<RbacRolesResponse>('/api/rbac/roles');
    return { roles: res.roles ?? [], permissions: res.permissions ?? [] };
  });

  const users = useMemo(() => usersRes.data ?? [], [usersRes.data]);
  const roles = useMemo(() => rolesRes.data?.roles ?? [], [rolesRes.data]);
  const permissions = useMemo(() => rolesRes.data?.permissions ?? [], [rolesRes.data]);

  const canWriteUsers = can('users.write');
  const canEditRoles = can('roles.write');
  const canRevokeSessions = can('sessions.revoke');

  const [query, setQuery] = useState('');
  const [roleFilter, setRoleFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [mfaFilter, setMfaFilter] = useState('all');

  const [createOpen, setCreateOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<AdminUser | null>(null);
  const [resetTarget, setResetTarget] = useState<AdminUser | null>(null);
  const [confirmState, setConfirmState] = useState<ConfirmState | null>(null);
  const [secret, setSecret] = useState<SecretState | null>(null);
  const [roleEditor, setRoleEditor] = useState<RbacRole | null>(null);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const activeSuperAdmins = users.filter((item) => item.role === 'super_admin' && item.status === 'active');
  const lockedCount = users.filter((item) => isLocked(item)).length;
  const mfaCount = users.filter((item) => item.mfaEnabled).length;

  const roleOptions = useMemo(() => {
    if (roles.length > 0) return [{ value: 'all', label: 'All roles' }, ...roles.map((role) => ({ value: role.key, label: role.name }))];
    const keys = [...new Set(users.map((item) => item.role))];
    return [{ value: 'all', label: 'All roles' }, ...keys.map((key) => ({ value: key, label: key.replace(/_/g, ' ') }))];
  }, [roles, users]);

  const filteredUsers = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return users.filter((item) => {
      if (needle) {
        const haystack = [item.id, item.username, item.displayName, item.email ?? '', item.role, item.roleName ?? '', item.identityId]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      if (roleFilter !== 'all' && item.role !== roleFilter) return false;
      if (statusFilter !== 'all' && item.status !== statusFilter) return false;
      if (mfaFilter === 'enabled' && !item.mfaEnabled) return false;
      if (mfaFilter === 'not_enrolled' && item.mfaEnabled) return false;
      return true;
    });
  }, [users, query, roleFilter, statusFilter, mfaFilter]);

  const hasFilters = query.trim().length > 0 || roleFilter !== 'all' || statusFilter !== 'all' || mfaFilter !== 'all';
  function clearFilters() {
    setQuery('');
    setRoleFilter('all');
    setStatusFilter('all');
    setMfaFilter('all');
  }

  function openEdit(target: AdminUser) {
    const guard = superAdminGuard(users, target, user);
    const canTouchSuper = actorIsSuperAdmin || target.role !== 'super_admin';
    if (!canWriteUsers || !canTouchSuper) return;
    void guard;
    setEditTarget(target);
  }

  async function runUserAction(kind: 'disable' | 'enable' | 'unlock' | 'revoke', target: AdminUser) {
    const key = `${kind}:${target.id}`;
    if (busyKey) return;
    if (kind === 'disable') {
      setConfirmState({ kind: 'disable', target });
      return;
    }
    if (kind === 'revoke') {
      setConfirmState({ kind: 'revoke', target });
      return;
    }
    setBusyKey(key);
    try {
      await apiPost(`/api/admin/users/${encodeURIComponent(target.id)}/${kind}`, {});
      await usersRes.reload();
      pushToast(
        kind === 'enable'
          ? `${target.displayName} is now enabled and can sign in again.`
          : `Lockout cleared for ${target.displayName}. The failed-login counter was reset.`,
        'success',
        kind === 'enable' ? 'Administrator enabled' : 'Account unlocked',
      );
    } catch (err) {
      pushToast(errorWithCode(err), 'danger', 'Action failed');
    } finally {
      setBusyKey(null);
    }
  }

  async function confirmAction() {
    if (!confirmState) return;
    const { kind, target } = confirmState;
    const key = `${kind}:${target.id}`;
    if (busyKey) return;
    setBusyKey(key);
    try {
      const path = kind === 'disable' ? 'disable' : 'revoke-sessions';
      await apiPost(`/api/admin/users/${encodeURIComponent(target.id)}/${path}`, {});
      setConfirmState(null);
      pushToast(
        kind === 'disable'
          ? `${target.displayName} is now disabled. Active sessions were revoked and the change is in the audit trail.`
          : `Active sessions were revoked for ${target.displayName}.`,
        kind === 'disable' ? 'warning' : 'success',
        kind === 'disable' ? 'Administrator disabled' : 'Sessions revoked',
      );
      await usersRes.reload();
    } catch (err) {
      setConfirmState(null);
      pushToast(errorWithCode(err), 'danger', 'Action failed');
    } finally {
      setBusyKey(null);
    }
  }

  async function handleCreated(result: AdminUserMutationResponse) {
    setCreateOpen(false);
    await usersRes.reload();
    if (result.temporaryPassword) {
      setSecret({
        title: 'Administrator created',
        username: result.user.username,
        value: result.temporaryPassword,
        note: `Share this temporary password with ${result.user.displayName} over a secure channel. The generated password must be changed at first sign-in; it is shown once and never stored by this console.`,
      });
    } else {
      pushToast(
        `${result.user.displayName} was created with the ${result.user.roleName ?? result.user.role} role. The password was set by you and is not shown again.`,
        'success',
        'Administrator created',
      );
    }
  }

  async function handleEdited(updated: AdminUser, wasSelf: boolean) {
    setEditTarget(null);
    await usersRes.reload();
    if (wasSelf) await refreshMe();
    pushToast(
      wasSelf
        ? 'Your profile was updated. The console refreshed your session details.'
        : `${updated.displayName}'s profile was updated. Any role change revoked their active sessions.`,
      'success',
      'Administrator updated',
    );
  }

  async function handleResetDone(result: ResetAdminPasswordResponse, target: AdminUser) {
    setResetTarget(null);
    await usersRes.reload();
    if (result.temporaryPassword) {
      setSecret({
        title: 'Password reset',
        username: target.username,
        value: result.temporaryPassword,
        note: `Share this temporary password with ${target.displayName} over a secure channel. Active sessions were revoked; the generated password must be changed at next sign-in.`,
      });
    } else {
      pushToast(
        `Password reset for ${target.displayName}. Active sessions were revoked; the new password was not displayed or stored.`,
        'success',
        'Password reset',
      );
    }
  }

  async function handleRoleSaved(updated: RbacRole) {
    setRoleEditor(null);
    await rolesRes.reload();
    if (user?.role === updated.key) await refreshMe();
    pushToast(
      `Permissions for ${updated.name} were updated. Accounts holding this role are restricted or allowed on their next request.`,
      'success',
      'Role permissions saved',
    );
  }

  const stats: SecurityStatItem[] = [
    {
      key: 'admins',
      label: 'Administrator accounts',
      value: users.length,
      hint: `${users.filter((item) => item.status === 'active').length} active · ${users.filter((item) => item.status === 'disabled').length} disabled`,
      icon: <Users size={15} aria-hidden="true" />,
      tone: 'default',
    },
    {
      key: 'mfa',
      label: 'MFA enrolled',
      value: (
        <>
          {mfaCount}
          <span className="sec-stat__denom">/{users.length}</span>
        </>
      ),
      hint: mfaCount === users.length && users.length > 0 ? 'Every administrator has TOTP MFA enrolled' : `${users.length - mfaCount} account(s) not enrolled`,
      icon: <ShieldCheck size={15} aria-hidden="true" />,
      tone: mfaCount === users.length && users.length > 0 ? 'success' : 'warning',
    },
    {
      key: 'locked',
      label: 'Locked accounts',
      value: lockedCount,
      hint: lockedCount > 0 ? 'Temporarily locked after repeated failed sign-ins' : 'No accounts currently locked out',
      icon: <Lock size={15} aria-hidden="true" />,
      tone: lockedCount > 0 ? 'danger' : 'success',
    },
    {
      key: 'superadmins',
      label: 'Active Super Admins',
      value: activeSuperAdmins.length,
      hint: activeSuperAdmins.length <= 1 ? 'Last-Super-Admin protection is active' : 'Protected against removing the final active Super Admin',
      icon: <Shield size={15} aria-hidden="true" />,
      tone: activeSuperAdmins.length <= 1 ? 'warning' : 'info',
    },
    {
      key: 'roles',
      label: 'Roles defined',
      value: roles.length,
      hint: `${permissions.length} permission keys in the RBAC catalog`,
      icon: <KeyRound size={15} aria-hidden="true" />,
      tone: 'violet',
    },
  ];

  const tabs: TabItem[] = [
    { id: 'users', label: 'Administrators', count: users.length, icon: <Users size={13} aria-hidden="true" /> },
    { id: 'roles', label: 'Roles & permissions', count: roles.length, icon: <ShieldCheck size={13} aria-hidden="true" /> },
  ];

  function actionTitle(kind: 'edit' | 'reset' | 'disable' | 'enable' | 'unlock' | 'revoke', target: AdminUser, guard: SuperAdminGuard): string {
    const canTouchSuper = actorIsSuperAdmin || target.role !== 'super_admin';
    if (kind === 'revoke') {
      if (!canRevokeSessions) return 'Missing permission sessions.revoke';
      if (!canTouchSuper) return 'Only a Super Admin can revoke sessions for a Super Admin account.';
      return target.id === user?.id ? 'Revoke my sessions (signs me out of this console)' : `Revoke active sessions for ${target.displayName}`;
    }
    if (!canWriteUsers) return 'Missing permission users.write';
    if (!canTouchSuper) return 'Only a Super Admin can modify a Super Admin account.';
    if (kind === 'edit') return `Edit ${target.displayName}`;
    if (kind === 'reset') {
      if (target.id === user?.id) return 'Reset your own password from SSO & MFA → Change password.';
      return `Reset password for ${target.displayName}`;
    }
    if (kind === 'unlock') return `Unlock ${target.displayName}`;
    if (kind === 'disable') {
      if (guard.isSelf) return 'You cannot disable your own account (SELF_DISABLE_FORBIDDEN).';
      if (guard.isLastActiveSuperAdmin) return 'The last active Super Admin cannot be disabled (LAST_SUPER_ADMIN).';
      return `Disable ${target.displayName}`;
    }
    return `Enable ${target.displayName}`;
  }

  const columns: Column<AdminUser>[] = [
    {
      key: 'admin',
      header: 'Administrator',
      sortable: true,
      sortValue: (item) => item.displayName.toLowerCase(),
      render: (item) => {
        const guard = superAdminGuard(users, item, user);
        return (
          <div className="adm-user-cell">
            <span className={`adm-avatar${item.status === 'disabled' ? ' is-disabled' : ''}`} aria-hidden="true">
              {item.displayName.slice(0, 2).toUpperCase()}
            </span>
            <div className="adm-user-cell__copy">
              <span className="adm-user-cell__name">
                {item.displayName}
                {guard.isSelf && (
                  <Badge tone="accent" size="sm">
                    You
                  </Badge>
                )}
                {guard.isLastActiveSuperAdmin && (
                  <Badge tone="warning" size="sm" icon={<Shield size={10} aria-hidden="true" />}>
                    Last Super Admin
                  </Badge>
                )}
              </span>
              <span className="adm-user-cell__meta">
                <span className="mono">{item.username}</span>
                {item.email ? (
                  <>
                    <span className="adm-sep" aria-hidden="true">·</span>
                    <span>{item.email}</span>
                  </>
                ) : (
                  <>
                    <span className="adm-sep" aria-hidden="true">·</span>
                    <span className="adm-sub">no email</span>
                  </>
                )}
              </span>
              <span className="adm-user-cell__ids">
                <span className="id-text">{item.id}</span>
                <span className="adm-sep" aria-hidden="true">·</span>
                <span className="id-text">{item.identityId}</span>
              </span>
            </div>
          </div>
        );
      },
    },
    {
      key: 'role',
      header: 'Role',
      width: '152px',
      sortable: true,
      sortValue: (item) => item.roleName ?? item.role,
      render: (item) => (
        <div className="adm-role-cell">
          <Badge tone={item.role === 'super_admin' ? 'violet' : item.role === 'security_admin' ? 'accent' : 'neutral'} size="sm">
            {item.roleName ?? item.role.replace(/_/g, ' ')}
          </Badge>
          <span className="adm-role-cell__key mono">{item.role}</span>
        </div>
      ),
    },
    {
      key: 'mfa',
      header: 'MFA',
      width: '112px',
      sortable: true,
      sortValue: (item) => (item.mfaEnabled ? 1 : 0),
      render: (item) =>
        item.mfaEnabled ? (
          <Badge tone="success" size="sm" dot>
            Enrolled
          </Badge>
        ) : (
          <Badge tone="neutral" size="sm" dot>
            Not enrolled
          </Badge>
        ),
    },
    {
      key: 'status',
      header: 'Status',
      width: '150px',
      sortable: true,
      sortValue: (item) => item.status,
      render: (item) => {
        const locked = isLocked(item);
        return (
          <div className="adm-status-cell">
            <Badge tone={item.status === 'active' ? 'success' : 'neutral'} size="sm" dot>
              {adminUserStatusLabel(item.status)}
            </Badge>
            {locked && (
              <Badge tone="danger" size="sm" icon={<Lock size={10} aria-hidden="true" />}>
                Locked
              </Badge>
            )}
            {item.mustChangePassword && (
              <Badge tone="warning" size="sm">
                Password change due
              </Badge>
            )}
            {locked && item.lockedUntil && (
              <span className="adm-status-note" title={`Locked until ${item.lockedUntil}`}>
                until {item.lockedUntil.slice(11, 16)} UTC
              </span>
            )}
          </div>
        );
      },
    },
    {
      key: 'lastLogin',
      header: 'Last sign-in',
      width: '118px',
      sortable: true,
      sortValue: (item) => (item.lastLoginAt ? new Date(item.lastLoginAt).getTime() : 0),
      render: (item) =>
        item.lastLoginAt ? (
          <span className="adm-lastlogin" title={item.lastLoginAt}>
            {item.lastLoginAt.slice(0, 10)}
            <span className="adm-sub">{item.lastLoginAt.slice(11, 16)} UTC</span>
          </span>
        ) : (
          <span className="adm-sub">Never</span>
        ),
    },
    {
      key: 'actions',
      header: 'Actions',
      width: '182px',
      align: 'right',
      render: (item) => {
        const guard = superAdminGuard(users, item, user);
        const canTouchSuper = actorIsSuperAdmin || item.role !== 'super_admin';
        const locked = isLocked(item);
        const busy = busyKey !== null;
        if (!canWriteUsers && !canRevokeSessions) {
          return <span className="adm-sub">Read-only</span>;
        }
        return (
          <div className="adm-row-actions" onClick={(event) => event.stopPropagation()}>
            {canWriteUsers && (
              <>
                <button
                  type="button"
                  className="adm-icon-btn"
                  aria-label={`Edit ${item.displayName}`}
                  title={actionTitle('edit', item, guard)}
                  onClick={() => openEdit(item)}
                  disabled={busy || !canTouchSuper}
                >
                  <Pencil size={14} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className="adm-icon-btn"
                  aria-label={`Reset password for ${item.displayName}`}
                  title={actionTitle('reset', item, guard)}
                  onClick={() => setResetTarget(item)}
                  disabled={busy || !canTouchSuper || item.id === user?.id}
                >
                  <KeyRound size={14} aria-hidden="true" />
                </button>
                {item.status === 'active' ? (
                  <button
                    type="button"
                    className="adm-icon-btn adm-icon-btn--danger"
                    aria-label={`Disable ${item.displayName}`}
                    title={actionTitle('disable', item, guard)}
                    onClick={() => void runUserAction('disable', item)}
                    disabled={busy || !canTouchSuper || guard.protectedFromDisable}
                  >
                    <UserX size={14} aria-hidden="true" />
                  </button>
                ) : (
                  <button
                    type="button"
                    className="adm-icon-btn adm-icon-btn--success"
                    aria-label={`Enable ${item.displayName}`}
                    title={actionTitle('enable', item, guard)}
                    onClick={() => void runUserAction('enable', item)}
                    disabled={busy || !canTouchSuper}
                  >
                    <UserCheck size={14} aria-hidden="true" />
                  </button>
                )}
                {locked && (
                  <button
                    type="button"
                    className="adm-icon-btn"
                    aria-label={`Unlock ${item.displayName}`}
                    title={actionTitle('unlock', item, guard)}
                    onClick={() => void runUserAction('unlock', item)}
                    disabled={busy || !canTouchSuper}
                  >
                    <LockOpen size={14} aria-hidden="true" />
                  </button>
                )}
              </>
            )}
            {canRevokeSessions && (
              <button
                type="button"
                className="adm-icon-btn"
                aria-label={`Revoke sessions for ${item.displayName}`}
                title={actionTitle('revoke', item, guard)}
                onClick={() => void runUserAction('revoke', item)}
                disabled={busy || !canTouchSuper}
              >
                <LogOut size={14} aria-hidden="true" />
              </button>
            )}
          </div>
        );
      },
    },
  ];

  const usersForbidden = isForbiddenError(usersRes.error);
  const rolesForbidden = isForbiddenError(rolesRes.error);

  return (
    <div className="page sec-page adm-page">
      <PageHeader
        eyebrow="Administration · Enterprise identity"
        title="Admins & Roles"
        description="Manage real administrator accounts, role assignment, lockouts and MFA enrollment in the local identity store, and review the role-permission matrix that the backend enforces on every admin request."
        demo={false}
        meta={
          <>
            <span className="adm-meta-inline">
              <span className="status-dot status-dot--amber" aria-hidden="true" />
          LIVE LOCAL identity store · backend-enforced RBAC
            </span>
            <span className="adm-meta-sep" aria-hidden="true">·</span>
            <span>
              Signed in as <strong>{user?.displayName}</strong> ({user?.roleName ?? user?.role}) · permissions from{' '}
              <span className="mono">/api/auth/me</span>
            </span>
          </>
        }
        actions={
          <>
            <Link to="/admin/sso" className="btn btn--secondary">
              <KeyRound size={14} aria-hidden="true" /> SSO &amp; MFA
            </Link>
            <Button
              variant="primary"
              icon={<UserPlus size={14} />}
              onClick={() => setCreateOpen(true)}
              disabled={!canWriteUsers || !rolesRes.data || rolesRes.data.roles.length === 0}
              title={
                !canWriteUsers
                  ? 'Your role does not include users.write.'
                  : !rolesRes.data || rolesRes.data.roles.length === 0
                    ? 'Roles are not loaded yet.'
                    : 'Create a new administrator account'
              }
            >
              New administrator
            </Button>
          </>
        }
      />

      <div className="notice sec-banner" role="note">
        <ShieldCheck size={16} className="notice__icon" aria-hidden="true" />
        <div>
          <span className="notice__title">Real administrator accounts — every action is enforced by the backend</span>
          The console hides or disables actions based on your <span className="mono">/api/auth/me</span> permissions, but the backend is
          authoritative: every mutation requires a session, the per-session CSRF token and a real permission, and returns 403/409 errors
          which are shown here verbatim. Self-disable, self-demotion and removing the last active Super Admin are blocked server-side;
          the controls below mirror those protections. Temporary passwords are shown once and never persisted by this console.
        </div>
      </div>

      {usersRes.data && <SecurityStatStrip items={stats} ariaLabel="Administrator and role posture" />}

      <div className="adm-tabs-row">
        <Tabs items={tabs} active={tab} onChange={(id) => setTab(id as AdminTab)} ariaLabel="Admins and roles sections" />
        <Button
          variant="ghost"
          size="sm"
          icon={<RefreshCw size={13} className={usersRes.refreshing || rolesRes.refreshing ? 'spin' : undefined} />}
          onClick={() => void Promise.all([usersRes.reload(), rolesRes.reload()])}
          loading={usersRes.refreshing || rolesRes.refreshing}
        >
          Refresh
        </Button>
      </div>

      {tab === 'users' && (
        <>
          {!canWriteUsers && (
            <div className="notice notice--info adm-inline-notice" role="note">
              <Info size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">Read-only view</span>
                Your role does not include <span className="mono">users.write</span>. You can review administrator accounts and their
                MFA status, but creating, editing, disabling or resetting accounts is unavailable.
              </div>
            </div>
          )}
          {canWriteUsers && !actorIsSuperAdmin && (
            <div className="notice notice--info adm-inline-notice" role="note">
              <Info size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">Scoped administration</span>
                Only a Super Admin can create or modify Super Admin accounts or grant the Super Admin role. Other roles can be assigned
                within your permission scope; the backend rejects anything else with 403.
              </div>
            </div>
          )}
          {canWriteUsers && (
            <div className="notice adm-inline-notice" role="note">
              <Lock size={15} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">Self-protection &amp; last-Super-Admin protection</span>
                {user?.displayName} (you){activeSuperAdmins.length <= 1 ? ' is the last active Super Admin' : ' is a Super Admin'}.
                Self-disable, self-demotion and disabling the last active Super Admin are blocked by the backend and disabled in the table.
                A Super Admin who is not the last active one can only be disabled or demoted by another Super Admin.
              </div>
            </div>
          )}

          <section className="panel sec-table-panel" aria-labelledby="adm-users-title">
            <div className="panel__header">
              <div>
                <h2 className="panel__title" id="adm-users-title">
                  Administrator accounts
                </h2>
                <p className="panel__subtitle">
                  Source: <span className="mono">GET /api/admin/users</span> · never includes password hashes or secrets · row actions
                  are audited server-side.
                </p>
              </div>
              <span className="sec-result-count" aria-live="polite">
                <strong>{filteredUsers.length}</strong> / {users.length}
              </span>
            </div>

            <div className="sec-toolbar" role="search" aria-label="Filter administrators">
              <SearchInput
                value={query}
                onChange={setQuery}
                placeholder="Search name, username, email, role, ID…"
                ariaLabel="Search administrators"
                className="sec-toolbar__search"
              />
              <FilterSelect value={roleFilter} onChange={setRoleFilter} options={roleOptions} ariaLabel="Filter by role" />
              <FilterSelect
                value={statusFilter}
                onChange={setStatusFilter}
                options={[
                  { value: 'all', label: 'All statuses' },
                  { value: 'active', label: 'Active' },
                  { value: 'disabled', label: 'Disabled' },
                ]}
                ariaLabel="Filter by account status"
              />
              <FilterSelect
                value={mfaFilter}
                onChange={setMfaFilter}
                options={[
                  { value: 'all', label: 'All MFA states' },
                  { value: 'enabled', label: 'MFA enrolled' },
                  { value: 'not_enrolled', label: 'MFA not enrolled' },
                ]}
                ariaLabel="Filter by MFA enrollment"
              />
              {hasFilters && (
                <button type="button" className="link sec-toolbar__clear" onClick={clearFilters}>
                  Clear filters
                </button>
              )}
            </div>

            <div className="sec-result-meta">
              <span>
                Showing <strong className="tabular">{filteredUsers.length}</strong> of <strong className="tabular">{users.length}</strong>{' '}
                administrator accounts{hasFilters ? ' · filters active' : ''}
              </span>
              <span className="sec-result-meta__hint">
                <Info size={11} aria-hidden="true" /> Use the row icons to edit, reset password, disable/enable, unlock or revoke sessions.
              </span>
            </div>

            {usersRes.loading && !usersRes.data ? (
              <LoadingState label="Loading administrator accounts…" description="Reading the live identity store and RBAC role catalog." />
            ) : usersRes.error && !usersRes.data ? (
              <ErrorState
                title={usersForbidden ? 'Administrator accounts are restricted' : 'Unable to load administrator accounts'}
                description={
                  usersForbidden
                    ? `Your role does not include the users.read permission. Ask a Super Admin to grant it. Backend response: ${errorWithCode(usersRes.error)}`
                    : `The backend did not return administrator accounts. ${errorWithCode(usersRes.error)}`
                }
                onRetry={() => void usersRes.reload()}
              />
            ) : (
              <DataTable
                columns={columns}
                rows={filteredUsers}
                rowKey={(item) => item.id}
                initialSort={{ key: 'admin', direction: 'asc' }}
                pageSize={25}
                ariaLabel="Administrator accounts"
                caption="Administrator accounts from the local identity store"
                emptyTitle={users.length === 0 ? 'No administrator accounts returned' : 'No administrators match these filters'}
                emptyDescription={
                  users.length === 0
                    ? 'The identity store returned an empty administrator list.'
                    : 'Adjust your search, role, status or MFA filter to see more accounts.'
                }
                emptyAction={
                  hasFilters ? (
                    <Button variant="secondary" size="sm" onClick={clearFilters}>
                      Clear filters
                    </Button>
                  ) : undefined
                }
              />
            )}
          </section>
        </>
      )}

      {tab === 'roles' && (
        <>
          <div className="notice sec-banner" role="note">
            <Shield size={16} className="notice__icon" aria-hidden="true" />
            <div>
              <span className="notice__title">Role permission matrix — loaded from GET /api/rbac/roles</span>
              Each column is a role; each row is a backend permission key. A check means the role is granted that permission. The
              <span className="mono"> super_admin</span> wildcard is immutable. Only a Super Admin can edit non-super roles; the backend
              validates every permission key and records role changes in the audit trail.
              {!canEditRoles && ' Your role can view this matrix but cannot edit it.'}
            </div>
          </div>

          {rolesRes.loading && !rolesRes.data ? (
            <LoadingState label="Loading roles and permissions…" description="Reading the RBAC catalog from the local gateway." />
          ) : rolesRes.error && !rolesRes.data ? (
            <ErrorState
              title={rolesForbidden ? 'The role catalog is restricted' : 'Unable to load roles and permissions'}
              description={
                rolesForbidden
                  ? `Your role does not include the roles.read permission. Ask a Super Admin to grant it. Backend response: ${errorWithCode(rolesRes.error)}`
                  : `The backend did not return the RBAC catalog. ${errorWithCode(rolesRes.error)}`
              }
              onRetry={() => void rolesRes.reload()}
            />
          ) : (
            <>
              <div className="adm-role-cards">
                {roles.map((role) => (
                  <article className="adm-role-card" key={role.key}>
                    <div className="adm-role-card__head">
                      <div>
                        <h3 className="adm-role-card__name">
                          {role.name}
                          {role.system && (
                            <Badge tone="neutral" size="sm">
                              System role
                            </Badge>
                          )}
                        </h3>
                        <span className="adm-role-card__key mono">{role.key}</span>
                      </div>
                      <Badge tone={role.key === 'super_admin' ? 'violet' : 'accent'} size="sm">
                        {role.key === 'super_admin' ? 'All permissions' : `${role.permissions.length} permissions`}
                      </Badge>
                    </div>
                    <p className="adm-role-card__desc">{role.description}</p>
                    <div className="adm-role-card__foot">
                      <span className="adm-sub">
                        {role.updatedAt ? `Updated ${role.updatedAt.slice(0, 16).replace('T', ' ')} UTC` : 'Seeded system role'}
                      </span>
                      {canEditRoles && role.key !== 'super_admin' ? (
                        <Button variant="secondary" size="sm" icon={<Pencil size={12} />} onClick={() => setRoleEditor(role)}>
                          Edit permissions
                        </Button>
                      ) : (
                        <span className="adm-sub">
                          {role.key === 'super_admin' ? 'Wildcard permissions are immutable' : 'View only — Super Admin required'}
                        </span>
                      )}
                    </div>
                  </article>
                ))}
              </div>

              <section className="panel adm-matrix-panel" aria-labelledby="adm-matrix-title">
                <div className="panel__header">
                  <div>
                    <h2 className="panel__title" id="adm-matrix-title">
                      Role permission matrix
                    </h2>
                    <p className="panel__subtitle">
                      {roles.length} roles × {permissions.length} permission keys · grouped by domain · sticky permission column on
                      narrow screens.
                    </p>
                  </div>
                  <Badge tone="neutral" size="sm" mono>
                    GET /api/rbac/roles
                  </Badge>
                </div>
                <RolePermissionMatrix roles={roles} permissions={permissions} canEdit={canEditRoles} onEdit={setRoleEditor} />
              </section>
            </>
          )}
        </>
      )}

      {createOpen && (
        <CreateUserModal
          roles={roles}
          onClose={() => setCreateOpen(false)}
          onDone={handleCreated}
        />
      )}
      {editTarget && (
        <EditUserModal
          key={editTarget.id}
          target={editTarget}
          users={users}
          roles={roles}
          onClose={() => setEditTarget(null)}
          onDone={handleEdited}
        />
      )}
      {resetTarget && (
        <ResetPasswordModal
          key={resetTarget.id}
          target={resetTarget}
          onClose={() => setResetTarget(null)}
          onDone={handleResetDone}
        />
      )}
      {secret && <SecretRevealModal secret={secret} onClose={() => setSecret(null)} />}
      {confirmState && (
        <ConfirmActionModal
          state={confirmState}
          actorId={user?.id}
          busy={busyKey !== null}
          onClose={() => setConfirmState(null)}
          onConfirm={() => void confirmAction()}
        />
      )}
      {roleEditor && (
        <RoleEditorModal
          key={roleEditor.key}
          role={roleEditor}
          allPermissions={permissions}
          onClose={() => setRoleEditor(null)}
          onDone={handleRoleSaved}
        />
      )}
    </div>
  );
}
