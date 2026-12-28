import { ShieldAlert, SlidersHorizontal, Settings, ArrowLeft } from 'lucide-react';

const VIEW_META = {
  acl: {
    icon: ShieldAlert,
    title: 'ACL Rules Engine',
    badge: 'MODULE READY',
    description:
      'Define stateful L3/L4/L7 access control lists, IP allow/deny lists, port restrictions, rate-limit thresholds, and payload signature rules stored in waf_db.',
  },
  configurations: {
    icon: SlidersHorizontal,
    title: 'WAF Configurations',
    badge: 'MODULE READY',
    description:
      'Configure network capture interfaces, inline inspection modes, TLS termination settings, threat scoring sensitivity, and log retention policies.',
  },
  settings: {
    icon: Settings,
    title: 'System Settings',
    badge: 'MODULE READY',
    description:
      'Manage BastionX host identity, MongoDB waf_db storage diagnostics, alert webhooks, export schemas, and operator preferences.',
  },
};

export default function PlaceholderView({ tab, onReturnDashboard }) {
  const meta = VIEW_META[tab] || VIEW_META.acl;
  const Icon = meta.icon;

  return (
    <div className="bx-placeholder-wrap">
      <div className="bx-placeholder-card">
        <div className="bx-placeholder-icon">
          <Icon size={28} />
        </div>
        <span className="bx-placeholder-badge mono">{meta.badge}</span>
        <h2>{meta.title}</h2>
        <p>{meta.description}</p>
        <button type="button" className="bx-btn bx-btn-primary" onClick={onReturnDashboard}>
          <ArrowLeft size={15} />
          Back to Live Packet Dashboard
        </button>
      </div>
    </div>
  );
}
