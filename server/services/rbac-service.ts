import type { AppDatabase } from '../db/database';
import { PERMISSIONS, ROLE_DEFINITIONS, hasPermission, type Permission, type RoleDefinition } from '../security/rbac';
import { badRequest, forbidden, notFound } from '../http/errors';

export interface RoleRow {
  key: string;
  name: string;
  description: string;
  permissions_json: string;
  system: number;
  created_at: string;
  updated_at: string;
}

export class RbacService {
  constructor(private readonly db: AppDatabase) {}

  /** Seed/refresh system role definitions without clobbering custom role overrides. */
  ensureSeeded(): void {
    const now = new Date().toISOString();
    this.db.tx(() => {
      for (const role of ROLE_DEFINITIONS) {
        const existing = this.db.get<RoleRow>('SELECT * FROM roles WHERE key = ?', role.key);
        if (!existing) {
          this.db.run(
            'INSERT INTO roles (key, name, description, permissions_json, system, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
            role.key,
            role.name,
            role.description,
            JSON.stringify(role.permissions),
            role.system ? 1 : 0,
            now,
            now,
          );
        }
      }
    });
  }

  listRoles(): Array<RoleDefinition & { updatedAt: string }> {
    return this.db.all<RoleRow>('SELECT * FROM roles ORDER BY system DESC, key ASC').map((row) => ({
      key: row.key,
      name: row.name,
      description: row.description,
      permissions: JSON.parse(row.permissions_json) as Permission[],
      system: Boolean(row.system),
      updatedAt: row.updated_at,
    }));
  }

  getRole(roleKey: string): (RoleDefinition & { updatedAt: string }) | undefined {
    return this.listRoles().find((role) => role.key === roleKey);
  }

  permissionsFor(role: string): Permission[] {
    if (role === 'super_admin') return [...PERMISSIONS];
    const row = this.db.get<RoleRow>('SELECT permissions_json FROM roles WHERE key = ?', role);
    if (!row) return [];
    try {
      return JSON.parse(row.permissions_json) as Permission[];
    } catch {
      return [];
    }
  }

  hasPermission(role: string, permission: string): boolean {
    if (role === 'super_admin') return true;
    const row = this.db.get<RoleRow>('SELECT permissions_json FROM roles WHERE key = ?', role);
    if (!row) return false;
    try {
      const overrides = { [role]: JSON.parse(row.permissions_json) as Permission[] };
      return hasPermission(role, permission, overrides);
    } catch {
      return false;
    }
  }

  /**
   * Update a non-super_admin role's permission set / name / description.
   * The super_admin wildcard is immutable; unknown permission keys are rejected.
   */
  updateRole(key: string, input: { permissions?: unknown; name?: unknown; description?: unknown }): RoleDefinition & { updatedAt: string } {
    const existing = this.getRole(key);
    if (!existing) throw notFound('ROLE_NOT_FOUND', `Role "${key.slice(0, 40)}" was not found.`);
    if (key === 'super_admin') throw forbidden('ROLE_IMMUTABLE', 'The super_admin role is immutable and always has the full permission wildcard.');
    const nextName = input.name !== undefined ? String(input.name).trim() : existing.name;
    if (nextName.length < 2 || nextName.length > 80) throw badRequest('INVALID_ROLE_NAME', 'Role name must be 2–80 characters.');
    const nextDescription = input.description !== undefined ? String(input.description).trim() : existing.description;
    if (nextDescription.length > 500) throw badRequest('INVALID_ROLE_DESCRIPTION', 'Role description must be at most 500 characters.');
    let nextPermissions: Permission[] = existing.permissions;
    if (input.permissions !== undefined) {
      if (!Array.isArray(input.permissions)) throw badRequest('INVALID_PERMISSION', 'permissions must be an array of permission keys.');
      const keys = [...new Set(input.permissions.map((value) => String(value)))];
      const unknown = keys.filter((value) => !(PERMISSIONS as readonly string[]).includes(value));
      if (unknown.length > 0) throw badRequest('INVALID_PERMISSION', `Unknown permission key(s): ${unknown.slice(0, 10).join(', ')}`, { unknown });
      nextPermissions = keys as Permission[];
    }
    const now = new Date().toISOString();
    this.db.run(
      'UPDATE roles SET name = ?, description = ?, permissions_json = ?, updated_at = ? WHERE key = ?',
      nextName,
      nextDescription,
      JSON.stringify(nextPermissions),
      now,
      key,
    );
    return this.getRole(key) as RoleDefinition & { updatedAt: string };
  }
}

export { PERMISSIONS };
