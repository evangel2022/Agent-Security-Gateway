import type { Express } from 'express';
import type { AppServices } from '../app';
import { registerIdentityV11Routes } from './identity-v11-routes';
import { registerProviderRoutes } from './provider-routes';
import { registerMcpServerRoutes } from './mcp-server-routes';
import { registerAuditOpsRoutes } from './audit-ops-routes';
import { registerDetectionRoutes } from './detection-routes';
import { registerOpsRoutes } from './ops-routes';

/** Single V1.1 route mounting point; each module owns its own file and permission checks. */
export function registerV11Routes(app: Express, services: AppServices): void {
  registerIdentityV11Routes(app, services);
  registerProviderRoutes(app, services);
  registerMcpServerRoutes(app, services);
  registerAuditOpsRoutes(app, services);
  registerDetectionRoutes(app, services);
  registerOpsRoutes(app, services);
}
