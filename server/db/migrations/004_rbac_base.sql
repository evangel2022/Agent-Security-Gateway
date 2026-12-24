-- V1.1 RBAC base: role catalog, admin profile/session-relevant columns.
CREATE TABLE IF NOT EXISTS roles (
  key TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  permissions_json TEXT NOT NULL,
  system INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

ALTER TABLE admin_users ADD COLUMN email TEXT;
ALTER TABLE admin_users ADD COLUMN updated_at TEXT;
ALTER TABLE admin_users ADD COLUMN created_by TEXT;
