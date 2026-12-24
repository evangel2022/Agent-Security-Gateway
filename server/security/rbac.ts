/**
 * V1.1 RBAC catalog. Permissions are enforced by backend middleware/services;
 * the console only hides/disables actions as a convenience.
 */

export const PERMISSIONS = [
  'dashboard.read',
  'assets.read',
  'users.read',
  'users.write',
  'roles.read',
  'roles.write',
  'sessions.revoke',
  'policies.read',
  'policies.write',
  'policies.approve',
  'approvals.read',
  'approvals.decide',
  'approvals.assign',
  'incidents.read',
  'incidents.write',
  'incidents.export',
  'audit.read',
  'audit.verify',
  'audit.export',
  'audit.archive',
  'audit.retention',
  'keys.read',
  'keys.write',
  'providers.read',
  'providers.write',
  'providers.test',
  'mcp.read',
  'mcp.write',
  'mcp.test',
  'detection.read',
  'detection.write',
  'detection.test',
  'settings.read',
  'settings.write',
  'ops.read',
  'ops.backup',
  'ops.maintenance',
] as const;

export type Permission = (typeof PERMISSIONS)[number];

export interface RoleDefinition {
  key: string;
  name: string;
  description: string;
  permissions: Permission[];
  system: boolean;
}

const READ_ONLY: Permission[] = [
  'dashboard.read',
  'assets.read',
  'users.read',
  'roles.read',
  'policies.read',
  'approvals.read',
  'incidents.read',
  'audit.read',
  'keys.read',
  'providers.read',
  'mcp.read',
  'detection.read',
  'settings.read',
  'ops.read',
];

export const ROLE_DEFINITIONS: RoleDefinition[] = [
  {
    key: 'super_admin',
    name: 'Super Admin',
    description: 'Full platform administration, user/role management, emergency policy publish and all security operations.',
    permissions: [...PERMISSIONS],
    system: true,
  },
  {
    key: 'security_admin',
    name: 'Security Admin',
    description: 'Operates policies, approvals, incidents, keys, providers, MCP servers, detection and audit; manages non-super-admin users.',
    permissions: [
      'dashboard.read', 'assets.read', 'users.read', 'users.write', 'roles.read', 'sessions.revoke',
      'policies.read', 'policies.write', 'policies.approve',
      'approvals.read', 'approvals.decide', 'approvals.assign',
      'incidents.read', 'incidents.write', 'incidents.export',
      'audit.read', 'audit.verify', 'audit.export', 'audit.archive',
      'keys.read', 'keys.write',
      'providers.read', 'providers.write', 'providers.test',
      'mcp.read', 'mcp.write', 'mcp.test',
      'detection.read', 'detection.write', 'detection.test',
      'settings.read', 'settings.write', 'ops.read', 'ops.backup',
    ],
    system: true,
  },
  {
    key: 'policy_admin',
    name: 'Policy Admin',
    description: 'Authors and operates policies; cannot decide approvals or manage identities.',
    permissions: ['dashboard.read', 'assets.read', 'policies.read', 'policies.write', 'approvals.read', 'incidents.read', 'audit.read', 'keys.read', 'providers.read', 'mcp.read', 'detection.read', 'settings.read', 'ops.read'],
    system: true,
  },
  {
    key: 'approver',
    name: 'Approver',
    description: 'Reviews and decides bound tool approvals and policy change requests; cannot author policies or manage identities.',
    permissions: ['dashboard.read', 'assets.read', 'policies.read', 'policies.approve', 'approvals.read', 'approvals.decide', 'incidents.read', 'audit.read', 'keys.read', 'settings.read', 'ops.read'],
    system: true,
  },
  {
    key: 'security_analyst',
    name: 'Security Analyst',
    description: 'Triages threats and incidents, records handling notes and exports evidence.',
    permissions: ['dashboard.read', 'assets.read', 'policies.read', 'approvals.read', 'incidents.read', 'incidents.write', 'incidents.export', 'audit.read', 'keys.read', 'detection.read', 'settings.read', 'ops.read'],
    system: true,
  },
  {
    key: 'auditor',
    name: 'Auditor',
    description: 'Reads and verifies audit evidence, exports/archives evidence and reviews all security records; no operational writes.',
    permissions: ['dashboard.read', 'assets.read', 'policies.read', 'approvals.read', 'incidents.read', 'incidents.export', 'audit.read', 'audit.verify', 'audit.export', 'audit.archive', 'keys.read', 'providers.read', 'mcp.read', 'detection.read', 'settings.read', 'ops.read'],
    system: true,
  },
  {
    key: 'read_only',
    name: 'Read Only',
    description: 'Read-only access to the console and security records; cannot mutate anything.',
    permissions: READ_ONLY,
    system: true,
  },
];

export const ROLE_KEYS = ROLE_DEFINITIONS.map((role) => role.key);

export function isKnownRole(role: string): boolean {
  return ROLE_KEYS.includes(role);
}

export function rolePermissions(role: string): Permission[] {
  const definition = ROLE_DEFINITIONS.find((item) => item.key === role);
  return definition ? [...definition.permissions] : [];
}

export function hasPermission(role: string, permission: string, roleOverrides?: Record<string, Permission[]>): boolean {
  if (role === 'super_admin') return true;
  const override = roleOverrides?.[role];
  if (override) return override.includes(permission as Permission);
  return rolePermissions(role).includes(permission as Permission);
}
