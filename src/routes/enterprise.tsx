import type { ReactElement } from 'react';
import Providers from '../pages/Providers';
import McpServers from '../pages/McpServers';
import AuditArchive from '../pages/AuditArchive';
import Operations from '../pages/Operations';
import DetectionEngine from '../pages/DetectionEngine';

export interface EnterpriseRouteDefinition {
  path: string;
  element: ReactElement;
}

/** V1.1 Enterprise operations routes, mounted inside the authenticated AppShell. */
export const ENTERPRISE_ROUTES: EnterpriseRouteDefinition[] = [
  { path: 'providers', element: <Providers /> },
  { path: 'mcp-servers', element: <McpServers /> },
  { path: 'audit-archive', element: <AuditArchive /> },
  { path: 'operations', element: <Operations /> },
  { path: 'detection', element: <DetectionEngine /> },
];
