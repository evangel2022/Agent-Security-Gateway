import { Activity, Archive, Cpu, Plug, Sparkles } from 'lucide-react';
import type { NavItem } from './navigation';

/** V1.1 Enterprise sidebar entries (routes live in src/routes/enterprise.tsx). */
export const ENTERPRISE_NAV_ITEMS: NavItem[] = [
  {
    path: '/providers',
    label: 'Model Providers',
    icon: Cpu,
    description: 'Encrypted provider connections, health checks and explicit model-to-provider routing',
  },
  {
    path: '/mcp-servers',
    label: 'MCP Registry',
    icon: Plug,
    description: 'Real external MCP server registry, handshake discovery and gateway-mediated remote tools',
  },
  {
    path: '/detection',
    label: 'Detection Engine',
    icon: Sparkles,
    description: 'Layered detectors, optional model-assisted classifier and curated corpus evaluation',
  },
  {
    path: '/audit-archive',
    label: 'Audit Archive',
    icon: Archive,
    description: 'Sealed audit archives, extended chain verification, export and guarded retention cleanup',
  },
  {
    path: '/operations',
    label: 'Operations & Health',
    icon: Activity,
    description: 'Runtime/resources, configuration check, backups and maintenance diagnostics',
  },
];
