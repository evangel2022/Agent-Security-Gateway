-- V1.1 identity: multi-admin lifecycle, TOTP MFA, OIDC SSO, policy maker-checker.
-- Additive only: V1.0 admin/identity tables keep their existing columns and semantics.

ALTER TABLE admin_users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admin_users ADD COLUMN mfa_secret_enc TEXT;
ALTER TABLE admin_users ADD COLUMN mfa_pending_secret_enc TEXT;
ALTER TABLE admin_users ADD COLUMN mfa_pending_expires_at TEXT;
ALTER TABLE admin_users ADD COLUMN mfa_enabled_at TEXT;
ALTER TABLE admin_users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admin_users ADD COLUMN failed_login_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admin_users ADD COLUMN locked_until TEXT;
ALTER TABLE admin_users ADD COLUMN last_failed_login_at TEXT;
ALTER TABLE admin_users ADD COLUMN sso_provider_id TEXT;
ALTER TABLE admin_users ADD COLUMN sso_subject TEXT;
ALTER TABLE admin_users ADD COLUMN password_changed_at TEXT;

CREATE INDEX IF NOT EXISTS idx_admin_users_email ON admin_users(email);
CREATE INDEX IF NOT EXISTS idx_admin_users_sso ON admin_users(sso_provider_id, sso_subject);

-- One-time short-lived MFA login challenges. Only a hash of the challenge token is stored.
CREATE TABLE IF NOT EXISTS admin_mfa_challenges (
  token_hash TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  ip TEXT,
  user_agent TEXT
);

CREATE INDEX IF NOT EXISTS idx_admin_mfa_challenges_admin ON admin_mfa_challenges(admin_id);

-- One-time TOTP recovery codes. Only salted hashes are stored; plaintext is returned once.
CREATE TABLE IF NOT EXISTS admin_recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  admin_id TEXT NOT NULL REFERENCES admin_users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_admin_recovery_codes_admin ON admin_recovery_codes(admin_id, used_at);

CREATE TABLE IF NOT EXISTS sso_providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  issuer TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret_enc TEXT,
  client_secret_hint TEXT,
  redirect_uri TEXT,
  scopes TEXT NOT NULL DEFAULT 'openid email profile',
  enabled INTEGER NOT NULL DEFAULT 1,
  auto_provision_role TEXT,
  allowed_email_domains_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  created_by TEXT
);

-- OIDC authorization requests: state is stored hashed and is single-use; PKCE verifier encrypted.
CREATE TABLE IF NOT EXISTS oidc_auth_requests (
  state_hash TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  code_verifier_enc TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  ip TEXT,
  user_agent TEXT
);

CREATE INDEX IF NOT EXISTS idx_oidc_auth_requests_provider ON oidc_auth_requests(provider_id, expires_at);

CREATE TABLE IF NOT EXISTS policy_change_requests (
  id TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL,
  base_version TEXT NOT NULL,
  proposed_json TEXT NOT NULL DEFAULT '{}',
  change_note TEXT NOT NULL,
  requested_by_admin_id TEXT NOT NULL,
  requested_by_identity_id TEXT,
  requested_by_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'cancelled')),
  approver_admin_id TEXT,
  approver_identity_id TEXT,
  approver_name TEXT,
  decision_note TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  decided_at TEXT,
  applied_version TEXT,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_policy_change_requests_status ON policy_change_requests(status, created_at);
CREATE INDEX IF NOT EXISTS idx_policy_change_requests_policy ON policy_change_requests(policy_id, created_at);
