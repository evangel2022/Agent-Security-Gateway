import type { ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { AppShell } from './components/layout/AppShell';
import { AuthProvider, useAuth } from './state/AuthContext';
import { DataProvider } from './state/DataContext';
import { ConsoleProvider } from './state/ConsoleContext';
import Login from './pages/Login';
import CommandCenter from './pages/CommandCenter';
import ThreatDetection from './pages/ThreatDetection';
import Incidents from './pages/Incidents';
import IncidentDetail from './pages/IncidentDetail';
import AuditLogs from './pages/AuditLogs';
import AgentInventory from './pages/AgentInventory';
import AgentDetail from './pages/AgentDetail';
import ModelsProviders from './pages/ModelsProviders';
import ToolsMcp from './pages/ToolsMcp';
import DataSources from './pages/DataSources';
import SecurityPolicies from './pages/SecurityPolicies';
import GatewayRoutes from './pages/GatewayRoutes';
import IdentityAccess from './pages/IdentityAccess';
import Approvals from './pages/Approvals';
import GatewayNodes from './pages/GatewayNodes';
import SystemSettings from './pages/SystemSettings';
import AdminUsers from './pages/AdminUsers';
import SsoMfa from './pages/SsoMfa';
import PolicyChanges from './pages/PolicyChanges';
import NotFound from './pages/NotFound';
import { ENTERPRISE_ROUTES } from './routes/enterprise';

/** Gate every console route behind a valid local admin session. */
function RequireAuth({ children }: { children: ReactNode }) {
  const { status } = useAuth();
  const location = useLocation();

  if (status === 'loading') {
    return (
      <div className="auth-splash" role="status" aria-live="polite">
        <span className="auth-splash__spinner" aria-hidden="true" />
        <p className="auth-splash__title">Agent Security Gateway</p>
        <p className="auth-splash__detail">Checking local operator session…</p>
      </div>
    );
  }

  if (status === 'unauthenticated') {
    return <Navigate to="/login" replace state={{ from: { pathname: location.pathname, search: location.search } }} />;
  }

  return (
    <>
      <DataProvider>
        <ConsoleProvider>{children}</ConsoleProvider>
      </DataProvider>
    </>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route
            element={
              <RequireAuth>
                <AppShell />
              </RequireAuth>
            }
          >
            <Route index element={<CommandCenter />} />
            <Route path="threats" element={<ThreatDetection />} />
            <Route path="incidents" element={<Incidents />} />
            <Route path="incidents/:incidentId" element={<IncidentDetail />} />
            <Route path="audit" element={<AuditLogs />} />
            <Route path="agents" element={<AgentInventory />} />
            <Route path="agents/:agentId" element={<AgentDetail />} />
            <Route path="models" element={<ModelsProviders />} />
            <Route path="tools" element={<ToolsMcp />} />
            <Route path="data-sources" element={<DataSources />} />
            <Route path="policies" element={<SecurityPolicies />} />
            <Route path="policy-changes" element={<PolicyChanges />} />
            <Route path="gateway-routes" element={<GatewayRoutes />} />
            <Route path="identity" element={<IdentityAccess />} />
            <Route path="approvals" element={<Approvals />} />
            <Route path="gateway-nodes" element={<GatewayNodes />} />
            <Route path="admin/users" element={<AdminUsers />} />
            <Route path="admin/sso" element={<SsoMfa />} />
            <Route path="settings" element={<SystemSettings />} />
            {ENTERPRISE_ROUTES.map((route) => (
              <Route key={route.path} path={route.path} element={route.element} />
            ))}
            <Route path="*" element={<NotFound />} />
          </Route>
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
