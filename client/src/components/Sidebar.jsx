import {
  LayoutDashboard,
  ShieldAlert,
  SlidersHorizontal,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
  Database,
  Radio,
  Cpu,
  Network,
  LogOut,
  UserCheck,
} from 'lucide-react';
import { BastionMark } from '../login/BastionMark';

const NAV_ITEMS = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    icon: LayoutDashboard,
  },
  {
    id: 'acl',
    label: 'ACL Rules',
    icon: ShieldAlert,
  },
  {
    id: 'configurations',
    label: 'Configurations',
    icon: SlidersHorizontal,
  },
  {
    id: 'settings',
    label: 'Settings',
    icon: Settings,
  },
];

export default function Sidebar({
  activeTab,
  onSelectTab,
  collapsed,
  onToggleCollapse,
  health,
  nicStatus,
  isLive,
  packetCount,
  user,
  onSignOut,
}) {
  const dbOnline = health?.database?.status === 'connected';

  return (
    <aside className={`bx-sidebar ${collapsed ? 'collapsed' : ''}`}>
      <div className="bx-brand-row">
        <div className="bx-brand" title="BastionX Host-Based WAF">
          <div className="bx-logo-mark" aria-hidden="true">
            <BastionMark size={26} />
          </div>
          {!collapsed && (
            <div className="bx-brand-text">
              <div className="bx-brand-name">
                Bastion<span>X</span>
              </div>
              <div className="bx-brand-sub">HOST WAF &middot; PACKET ENGINE</div>
            </div>
          )}
        </div>
        <button
          type="button"
          className="bx-icon-btn bx-collapse-btn"
          onClick={onToggleCollapse}
          title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
        </button>
      </div>

      <nav className="bx-nav" aria-label="Primary Navigation">
        {!collapsed && <div className="bx-nav-section-label">SECURITY CONSOLE</div>}
        <ul className="bx-nav-list">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <li key={item.id}>
                <button
                  type="button"
                  className={`bx-nav-item ${isActive ? 'active' : ''}`}
                  onClick={() => onSelectTab(item.id)}
                  title={collapsed ? item.label : undefined}
                >
                  <span className="bx-nav-indicator" />
                  <Icon size={18} className="bx-nav-icon" />
                  {!collapsed && (
                    <>
                      <span className="bx-nav-label">{item.label}</span>
                      {item.id === 'dashboard' && (
                        <span className={`bx-nav-badge ${isLive ? 'live' : ''}`}>
                          {packetCount}
                        </span>
                      )}
                    </>
                  )}
                </button>
              </li>
            );
          })}
        </ul>
      </nav>

      <div className="bx-sidebar-footer">
        {collapsed ? (
          <div className="bx-footer-compact-col">
            <span
              className={`bx-status-dot ${dbOnline ? 'online' : 'offline'}`}
              title={`MongoDB waf_db: ${dbOnline ? 'Connected' : 'Offline'}`}
            />
            {onSignOut && (
              <button
                type="button"
                className="bx-icon-btn"
                onClick={onSignOut}
                title="Sign out"
                aria-label="Sign out"
              >
                <LogOut size={16} />
              </button>
            )}
          </div>
        ) : (
          <div className="bx-footer-stack">
            <div className="bx-engine-card">
              <div className="bx-engine-header">
                <span className="bx-engine-title">
                  <Radio size={13} className="bx-accent-icon" />
                  ENGINE STATUS
                </span>
                <span className={`bx-mini-pill ${isLive ? 'online' : 'paused'}`}>
                  {isLive ? 'INLINE' : 'PAUSED'}
                </span>
              </div>

              <div className="bx-engine-rows">
                <div className="bx-engine-row">
                  <span className="bx-engine-key">
                    <Network size={12} /> Active NIC
                  </span>
                  <span
                    className="bx-engine-val mono"
                    title={
                      nicStatus?.activeInterface
                        ? `${nicStatus.activeInterface.friendlyName} (${nicStatus.activeInterface.ipv4 || 'no IPv4'})`
                        : 'Not attached'
                    }
                  >
                    {nicStatus?.activeInterface?.friendlyName || 'Detached'}
                  </span>
                </div>
                <div className="bx-engine-row">
                  <span className="bx-engine-key">
                    <Database size={12} /> MongoDB
                  </span>
                  <span className="bx-engine-val mono">
                    <span className={`bx-status-dot ${dbOnline ? 'online' : 'offline'}`} />
                    {health?.database?.name || 'waf_db'}
                  </span>
                </div>
                <div className="bx-engine-row">
                  <span className="bx-engine-key">
                    <Cpu size={12} /> Host Node
                  </span>
                  <span className="bx-engine-val mono">
                    {health?.host?.hostname || 'localhost'}
                  </span>
                </div>
              </div>
            </div>

            {user && (
              <div className="bx-operator-bar">
                <div className="bx-operator-info">
                  <UserCheck size={14} className="bx-accent-icon" />
                  <span className="mono">{user.username}</span>
                </div>
                {onSignOut && (
                  <button
                    type="button"
                    className="bx-signout-btn"
                    onClick={onSignOut}
                    title="Sign out of BastionX"
                  >
                    <LogOut size={13} />
                    Sign out
                  </button>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
