import { Link, NavLink } from 'react-router-dom';
import { ArrowUpRight, LockKeyhole, X } from 'lucide-react';
import { NAV_GROUPS } from '../../config/navigation';
import { useConsole } from '../../state/ConsoleContext';
import { meta } from '../../data';
import { cx } from '../../lib/format';
import { BrandMark } from './BrandMark';

export function Sidebar({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { pendingApprovalCount } = useConsole();
  const runtimeLabel = meta?.labels.liveRuntime ?? 'LIVE LOCAL';
  const registryLabel = meta?.labels.registry ?? 'DEMO REGISTRY';

  return (
    <>
      <div className={cx('sidebar-scrim', open && 'is-open')} onClick={onClose} aria-hidden="true" />
      <aside className={cx('sidebar', open && 'is-open')} aria-label="Primary navigation">
        <div className="sidebar__brand-row">
          <Link to="/" className="sidebar__brand" onClick={onClose} aria-label="Agent Security Gateway — Command Center">
            <BrandMark />
            <span className="sidebar__brand-copy">
              <span className="sidebar__brand-name">Agent Security</span>
              <span className="sidebar__brand-sub">
                Gateway <span className="sidebar__brand-edition">V1.1 RC</span>
              </span>
            </span>
          </Link>
          <button type="button" className="icon-btn sidebar__close" aria-label="Close navigation" onClick={onClose}>
            <X size={17} />
          </button>
        </div>

        <div className="sidebar__workspace">
          <div className="sidebar__workspace-main">
            <div className="sidebar__workspace-mark" aria-hidden="true">
              EW
            </div>
            <div className="sidebar__workspace-copy">
              <span className="sidebar__workspace-name">Enterprise Workspace</span>
              <span className="sidebar__workspace-env">
                <span className="status-dot status-dot--green" aria-hidden="true" />
                Single-node <span className="sidebar__workspace-sep">·</span> Local loopback
              </span>
            </div>
          </div>
          <span className="sidebar__workspace-badge" title={meta?.provenance.runtimeNote ?? 'Live local gateway runtime'}>
            LIVE
          </span>
        </div>

        <nav className="sidebar__nav" aria-label="Console sections">
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <p className="nav-group__label">{group.label}</p>
              <ul className="nav-group__list">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const badge = item.badgeKey === 'approvals' ? pendingApprovalCount : undefined;
                  return (
                    <li key={item.path}>
                      <NavLink
                        to={item.path}
                        end={item.end}
                        className={({ isActive }) => cx('nav-item', isActive && 'is-active')}
                        onClick={onClose}
                        title={item.description}
                      >
                        <Icon size={15} strokeWidth={1.8} className="nav-item__icon" aria-hidden="true" />
                        <span className="nav-item__label">{item.label}</span>
                        {typeof badge === 'number' && badge > 0 && (
                          <span className="nav-item__badge" aria-label={`${badge} pending approvals`}>
                            {badge}
                          </span>
                        )}
                      </NavLink>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="sidebar__footer">
          <div className="sidebar__boundary">
            <div className="sidebar__boundary-head">
              <span className="sidebar__boundary-label">
                <LockKeyhole size={11} aria-hidden="true" />
                V1.1.0 SECURITY BOUNDARY
              </span>
              <span className="sidebar__boundary-arrow" aria-hidden="true">
                <ArrowUpRight size={12} />
              </span>
            </div>
            <p>
              Single-node gateway on loopback. Real local policy enforcement, bound approvals, tool execution, audit
              chain and enterprise identity (RBAC, TOTP MFA, OIDC SSO, maker-checker policy changes). No external AI
              services; evidence is metadata-only.
            </p>
            <div className="sidebar__boundary-meta">
              <span>
                <span className="status-dot status-dot--green" aria-hidden="true" /> {runtimeLabel} · {registryLabel}
              </span>
              <span className="mono">v1.1.0-rc.1</span>
            </div>
          </div>
          <p className="sidebar__legal">Agent Security Gateway · Security Management Console</p>
        </div>
      </aside>
    </>
  );
}
