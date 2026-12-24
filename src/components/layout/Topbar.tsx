import { useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bell,
  ChevronRight,
  LogOut,
  Menu,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import { findNavItem } from '../../config/navigation';
import { agents, incidents, meta, notifications as liveNotifications } from '../../data';
import { cx, formatRelative, initials } from '../../lib/format';
import { useAuth } from '../../state/AuthContext';

const ROLE_LABELS: Record<string, string> = {
  super_admin: 'Super Admin',
  security_admin: 'Security Administrator',
  policy_admin: 'Policy Administrator',
  approver: 'Approver',
  security_analyst: 'Security Analyst',
  read_only: 'Read Only',
  admin: 'Administrator',
  auditor: 'Auditor',
};

export function Topbar({
  onOpenSearch,
  onOpenSidebar,
}: {
  onOpenSearch: () => void;
  onOpenSidebar: () => void;
}) {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout } = useAuth();
  const matched = findNavItem(location.pathname);
  let detailCrumb: string | null = null;
  if (location.pathname.startsWith('/agents/')) {
    detailCrumb = agents.find((agent) => agent.id === location.pathname.split('/')[2])?.name ?? null;
  } else if (location.pathname.startsWith('/incidents/')) {
    detailCrumb = incidents.find((incident) => incident.id === location.pathname.split('/')[2])?.id.toUpperCase() ?? null;
  }
  const notifications = liveNotifications;
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [readIds, setReadIds] = useState<Set<string>>(
    () => new Set(notifications.filter((item) => item.read).map((item) => item.id)),
  );
  const [signingOut, setSigningOut] = useState(false);
  const notifRef = useRef<HTMLDivElement>(null);

  // `readIds` is initialised from the live notification feed when the bar mounts; new notifications
  // that arrive after a refresh are simply treated as unread until the operator opens them.
  const unreadCount = useMemo(
    () => notifications.filter((item) => !readIds.has(item.id)).length,
    [notifications, readIds],
  );

  useEffect(() => {
    if (!notificationsOpen) return;
    function handlePointerDown(event: PointerEvent) {
      if (notifRef.current && !notifRef.current.contains(event.target as Node)) {
        setNotificationsOpen(false);
      }
    }
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') setNotificationsOpen(false);
    }
    document.addEventListener('pointerdown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [notificationsOpen]);

  function openNotification(id: string, href: string) {
    setReadIds((current) => new Set(current).add(id));
    setNotificationsOpen(false);
    navigate(href);
  }

  async function handleSignOut() {
    if (signingOut) return;
    setSigningOut(true);
    try {
      await logout();
      navigate('/login', { replace: true });
    } finally {
      setSigningOut(false);
    }
  }

  const displayName = user?.displayName ?? user?.name ?? 'Operator';
  const roleLabel = user?.roleName ?? ROLE_LABELS[user?.role ?? ''] ?? (user?.role ? user.role.replace(/_/g, ' ') : 'Operator');

  return (
    <header className="topbar">
      <div className="topbar__inner">
        <button type="button" className="icon-btn topbar__menu" aria-label="Open navigation" onClick={onOpenSidebar}>
          <Menu size={18} />
        </button>
        <div className="topbar__crumbs" aria-label="Breadcrumb">
          {matched ? (
            <>
              <span className="topbar__group">{matched.group.label}</span>
              <ChevronRight size={11} className="topbar__crumb-sep" aria-hidden="true" />
              <span className="topbar__current">{matched.item.label}</span>
              {detailCrumb && (
                <>
                  <ChevronRight size={11} className="topbar__crumb-sep topbar__crumb-sep--detail" aria-hidden="true" />
                  <span className="topbar__detail">{detailCrumb}</span>
                </>
              )}
            </>
          ) : (
            <span className="topbar__current">Security Console</span>
          )}
        </div>

        <div className="topbar__right">
          <button
            type="button"
            className="topbar__search"
            onClick={onOpenSearch}
            aria-label="Open global search (Ctrl+K)"
          >
            <Search size={14} aria-hidden="true" />
            <span className="topbar__search-text">Search agents, threats, policies…</span>
            <span className="kbd topbar__search-kbd">Ctrl K</span>
          </button>

          <span
            className="topbar__demo topbar__demo--live"
            title={meta?.provenance.runtimeNote ?? 'Live local gateway runtime — real activity on this node'}
          >
            <Activity size={12} aria-hidden="true" />
            <span>{meta?.labels.liveRuntime ?? 'LIVE LOCAL'}</span>
          </span>

          <Link
            to="/gateway-nodes"
            className="topbar__status"
            title="Live local gateway node status (single-node)"
          >
            <span className="status-dot status-dot--green" aria-hidden="true" />
            <span className="topbar__status-text">Gateway live</span>
            <span className="topbar__status-meta">local node</span>
          </Link>

          <div className="notif" ref={notifRef}>
            <button
              type="button"
              className={cx('icon-btn notif__trigger', notificationsOpen && 'is-active')}
              aria-label={`Notifications, ${unreadCount} unread`}
              aria-expanded={notificationsOpen}
              aria-haspopup="true"
              onClick={() => setNotificationsOpen((open) => !open)}
            >
              <Bell size={16} />
              {unreadCount > 0 && (
                <span className="notif__badge" aria-hidden="true">
                  {unreadCount}
                </span>
              )}
            </button>
            {notificationsOpen && (
              <div className="notif-popover" role="dialog" aria-label="Notifications">
                <div className="notif-popover__head">
                  <div>
                    <p className="notif-popover__title">Notifications</p>
                    <p className="notif-popover__sub">
                      <span className="demo-tag">Live local</span> {unreadCount} unread
                    </p>
                  </div>
                  <div className="row gap-4">
                    <button
                      type="button"
                      className="btn btn--ghost btn--sm"
                      onClick={() => setReadIds(new Set(notifications.map((item) => item.id)))}
                      disabled={unreadCount === 0}
                    >
                      Mark all read
                    </button>
                    <button type="button" className="icon-btn" aria-label="Close notifications" onClick={() => setNotificationsOpen(false)}>
                      <X size={14} />
                    </button>
                  </div>
                </div>
                {notifications.length === 0 ? (
                  <div className="notif-empty">No live notifications yet. Gateway activity will appear here.</div>
                ) : (
                  <ul className="notif-list">
                    {notifications.map((item) => {
                      const unread = !readIds.has(item.id);
                      return (
                        <li key={item.id}>
                          <button
                            type="button"
                            className={cx('notif-item', unread && 'is-unread')}
                            onClick={() => openNotification(item.id, item.href)}
                          >
                            <span className={cx('notif-item__dot', `notif-item__dot--${item.severity}`)} aria-hidden="true" />
                            <span className="notif-item__body">
                              <span className="notif-item__title">{item.title}</span>
                              <span className="notif-item__detail">{item.detail}</span>
                              <span className="notif-item__time">{formatRelative(item.timestamp)}</span>
                            </span>
                            {unread && <span className="notif-item__new" aria-label="Unread" />}
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )}
                <div className="notif-popover__foot">
                  <span>
                    <ShieldCheck size={12} aria-hidden="true" /> Derived from live audit, incident and approval records
                  </span>
                  <button type="button" className="link" onClick={() => { setNotificationsOpen(false); navigate('/threats'); }}>
                    View threat queue
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="topbar__user" title={`Signed in as ${displayName} (${roleLabel}) — local operator session`}>
            <span className="avatar avatar--sm" aria-hidden="true">
              {initials(displayName)}
            </span>
            <span className="topbar__user-copy">
              <span className="topbar__user-name">{displayName}</span>
              <span className="topbar__user-role">{roleLabel}</span>
            </span>
          </div>
          <button
            type="button"
            className="icon-btn topbar__signout"
            aria-label="Sign out"
            title="Sign out of the local console"
            onClick={() => void handleSignOut()}
            disabled={signingOut}
          >
            <LogOut size={15} />
          </button>
        </div>
      </div>
    </header>
  );
}
