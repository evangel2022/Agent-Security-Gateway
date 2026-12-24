import type { LucideIcon } from 'lucide-react';
import {
  Bot,
  ClipboardCheck,
  Cpu,
  Database,
  GitPullRequest,
  KeyRound,
  LayoutDashboard,
  Route,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Users,
  Wrench,
} from 'lucide-react';
import { ENTERPRISE_NAV_ITEMS } from './enterpriseNav';

export interface NavItem {
  path: string;
  label: string;
  shortLabel?: string;
  icon: LucideIcon;
  end?: boolean;
  badgeKey?: 'approvals';
  description: string;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

const BASE_NAV_GROUPS: NavGroup[] = [
  {
    label: 'Security Operations',
    items: [
      {
        path: '/',
        label: 'Command Center',
        icon: LayoutDashboard,
        end: true,
        description: 'Security posture, traffic signals and operational priorities',
      },
      {
        path: '/threats',
        label: 'Threat Detection',
        icon: ShieldAlert,
        description: 'AI-agent threat signals, evidence and enforcement outcomes',
      },
      {
        path: '/incidents',
        label: 'Incidents',
        icon: Siren,
        description: 'Investigate security incidents and linked request traces',
      },
      {
        path: '/audit',
        label: 'Activity & Audit Logs',
        icon: ScrollText,
        description: 'Unified request timeline and audit trail',
      },
    ],
  },
  {
    label: 'Asset Management',
    items: [
      {
        path: '/agents',
        label: 'Agent Inventory',
        icon: Bot,
        description: 'Managed AI agents, ownership, risk and dependencies',
      },
      {
        path: '/models',
        label: 'Models & Providers',
        icon: Cpu,
        description: 'Registered models, provider posture and approved bindings',
      },
      {
        path: '/tools',
        label: 'Tools & MCP Servers',
        icon: Wrench,
        description: 'Connected tools, MCP servers and agent access',
      },
      {
        path: '/data-sources',
        label: 'Data Sources',
        icon: Database,
        description: 'Classified knowledge stores, connectors and access',
      },
    ],
  },
  {
    label: 'Security Control',
    items: [
      {
        path: '/policies',
        label: 'Security Policies',
        icon: ShieldCheck,
        description: 'Rule priority, simulation, publish approval and rollback',
      },
      {
        path: '/policy-changes',
        label: 'Policy Changes',
        icon: GitPullRequest,
        description: 'Maker-checker change requests for policy publishing',
      },
      {
        path: '/gateway-routes',
        label: 'Gateway & Routes',
        icon: Route,
        description: 'Request routes, policy chains and upstream mappings',
      },
      {
        path: '/identity',
        label: 'Identity & Access',
        icon: KeyRound,
        description: 'Agent identities, scopes and role bindings',
      },
      {
        path: '/approvals',
        label: 'Approvals',
        icon: ClipboardCheck,
        badgeKey: 'approvals',
        description: 'Bound human approvals for privileged actions and publishing',
      },
    ],
  },
  {
    label: 'Administration',
    items: [
      {
        path: '/gateway-nodes',
        label: 'Gateway Nodes',
        icon: Server,
        description: 'Node fleet health, capacity and heartbeat status',
      },
      {
        path: '/admin/users',
        label: 'Admins & Roles',
        icon: Users,
        description: 'Administrator accounts, role assignment and the RBAC permission matrix',
      },
      {
        path: '/admin/sso',
        label: 'SSO & MFA',
        icon: KeyRound,
        description: 'OIDC single sign-on providers, MFA policy and your own TOTP enrollment',
      },
      {
        path: '/settings',
        label: 'System Settings',
        icon: Settings,
        description: 'Privacy, logging, retention, audit access and runtime boundary',
      },
    ],
  },
];

/** The Enterprise group only appears once the operations workstream registers routes. */
export const NAV_GROUPS: NavGroup[] =
  ENTERPRISE_NAV_ITEMS.length > 0 ? [...BASE_NAV_GROUPS, { label: 'Enterprise', items: ENTERPRISE_NAV_ITEMS }] : BASE_NAV_GROUPS;

export const ALL_NAV_ITEMS: NavItem[] = NAV_GROUPS.flatMap((group) => group.items);

export function findNavItem(pathname: string): { item: NavItem; group: NavGroup } | undefined {
  let best: { item: NavItem; group: NavGroup } | undefined;
  for (const group of NAV_GROUPS) {
    for (const item of group.items) {
      const matches = item.path === '/' ? pathname === '/' : pathname === item.path || pathname.startsWith(`${item.path}/`);
      if (matches && (!best || item.path.length > best.item.path.length)) best = { item, group };
    }
  }
  return best;
}
