import { useEffect, useState } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { AlertTriangle, LogOut, RefreshCw } from 'lucide-react';
import { findNavItem } from '../../config/navigation';
import { agents, incidents, meta } from '../../data';
import { useAuth } from '../../state/AuthContext';
import { useData } from '../../state/DataContext';
import { ErrorBoundary } from '../ErrorBoundary';
import { Button } from '../ui/Button';
import { DemoRibbon } from '../ui/DemoRibbon';
import { CommandPalette } from './CommandPalette';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

export function AppShell() {
  const location = useLocation();
  const { logout, user } = useAuth();
  const { data, loading, error, refresh, refreshing, clearError } = useData();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);

  useEffect(() => {
    const matched = findNavItem(location.pathname);
    let pageLabel = matched?.item.label ?? 'Security Console';
    if (location.pathname.startsWith('/agents/')) {
      const agent = agents.find((item) => item.id === location.pathname.split('/')[2]);
      if (agent) pageLabel = agent.name;
    } else if (location.pathname.startsWith('/incidents/')) {
      const incident = incidents.find((item) => item.id === location.pathname.split('/')[2]);
      if (incident) pageLabel = `${incident.id.toUpperCase()} · ${incident.title}`;
    }
    document.title = `${pageLabel} · Agent Security Gateway`;
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, [location.pathname]);

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setSearchOpen(true);
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  if (!data && loading) {
    return (
      <div className="auth-splash" role="status" aria-live="polite">
        <span className="auth-splash__spinner" aria-hidden="true" />
        <p className="auth-splash__title">Loading the live console</p>
        <p className="auth-splash__detail">Fetching bootstrap data from the local gateway at 127.0.0.1:8787…</p>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="auth-splash auth-splash--error" role="alert">
        <span className="auth-splash__icon" aria-hidden="true">
          <AlertTriangle size={22} />
        </span>
        <p className="auth-splash__title">The live console data could not be loaded</p>
        <p className="auth-splash__detail">{error ?? 'The local gateway did not return bootstrap data.'}</p>
        <div className="auth-splash__actions">
          <Button variant="primary" onClick={() => void refresh()} loading={refreshing} icon={<RefreshCw size={14} />}>
            Retry
          </Button>
          <button type="button" className="btn btn--ghost" onClick={() => void logout()}>
            <LogOut size={14} aria-hidden="true" /> Sign out
          </button>
        </div>
      </div>
    );
  }

  const runtimeLabel = meta?.labels.liveRuntime ?? 'LIVE LOCAL';

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <div className="app-main">
        <Topbar onOpenSearch={() => setSearchOpen(true)} onOpenSidebar={() => setSidebarOpen(true)} />
        <main id="main-content" className="app-content" tabIndex={-1}>
          <DemoRibbon />
          {error && (
            <div className="notice notice--warning" role="alert" style={{ marginBottom: 14 }}>
              <AlertTriangle size={16} className="notice__icon" aria-hidden="true" />
              <div>
                <span className="notice__title">Some live data may be out of date</span>
                {error}{' '}
                <button type="button" className="link" onClick={() => void refresh()}>
                  Retry refresh
                </button>{' '}
                <button type="button" className="link" onClick={clearError}>
                  Dismiss
                </button>
              </div>
            </div>
          )}
          {refreshing && (
            <div className="cc-refresh-banner" role="status" aria-live="polite">
              <RefreshCw size={12} className="spin" aria-hidden="true" /> Syncing live gateway records…
            </div>
          )}
          <div className="page-container">
            <ErrorBoundary key={location.pathname}>
              <Outlet />
            </ErrorBoundary>
          </div>
          <footer className="app-footer">
              <span>Agent Security Gateway · V1.1.0 Security Console{user ? ` · signed in as ${user.displayName}` : ''}</span>
            <span className="app-footer__right">
              <span className="status-dot status-dot--green" aria-hidden="true" />
              {runtimeLabel} runtime · metadata-only evidence · local loopback only
            </span>
          </footer>
        </main>
      </div>
      {searchOpen && <CommandPalette onClose={() => setSearchOpen(false)} />}
    </div>
  );
}
