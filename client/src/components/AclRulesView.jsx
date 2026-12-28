import { useEffect, useMemo, useState } from 'react';
import {
  Plus,
  Search,
  RefreshCw,
  ShieldCheck,
  ShieldX,
  ShieldAlert,
  Activity,
  Network,
  ArrowUp,
  ArrowDown,
  Pencil,
  Copy,
  Trash2,
  Sparkles,
  Globe,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import {
  fetchRules,
  createRule,
  updateRule,
  deleteRule,
} from '../services/api';
import AclRuleModal from './AclRuleModal';

const QUICK_TEMPLATES = [
  {
    label: 'Allow HTTPS (Port 443)',
    rule: {
      name: 'Allow HTTPS Inbound',
      description: 'Permit encrypted HTTPS web traffic on port 443',
      direction: 'INBOUND',
      action: 'ALLOW',
      protocol: 'HTTPS',
      sourceIp: '*',
      sourcePort: '*',
      destinationIp: '*',
      destinationPort: '443',
      priority: 10,
      enabled: true,
    },
  },
  {
    label: 'Allow HTTP (Port 80)',
    rule: {
      name: 'Allow HTTP Inbound',
      description: 'Permit standard HTTP traffic on port 80',
      direction: 'INBOUND',
      action: 'ALLOW',
      protocol: 'HTTP',
      sourceIp: '*',
      sourcePort: '*',
      destinationIp: '*',
      destinationPort: '80',
      priority: 15,
      enabled: true,
    },
  },
  {
    label: 'Allow DNS (Port 53)',
    rule: {
      name: 'Allow DNS Resolution',
      description: 'Permit UDP/DNS domain lookups on port 53',
      direction: 'ANY',
      action: 'ALLOW',
      protocol: 'DNS',
      sourceIp: '*',
      sourcePort: '*',
      destinationIp: '*',
      destinationPort: '53',
      priority: 20,
      enabled: true,
    },
  },
  {
    label: 'Block SSH (Port 22)',
    rule: {
      name: 'Block External SSH',
      description: 'Drop unauthorized inbound SSH attempts on TCP port 22',
      direction: 'INBOUND',
      action: 'BLOCK',
      protocol: 'TCP',
      sourceIp: '*',
      sourcePort: '*',
      destinationIp: '*',
      destinationPort: '22',
      priority: 25,
      enabled: true,
    },
  },
  {
    label: 'Block Telnet & RDP (23, 3389)',
    rule: {
      name: 'Block Legacy Remote Admin',
      description: 'Drop inbound Telnet (23) and RDP (3389) connections',
      direction: 'INBOUND',
      action: 'BLOCK',
      protocol: 'TCP',
      sourceIp: '*',
      sourcePort: '*',
      destinationIp: '*',
      destinationPort: '23,3389',
      priority: 30,
      enabled: true,
    },
  },
  {
    label: 'Block SQL Injection (L7)',
    rule: {
      name: 'Block SQL Injection Patterns',
      description: 'Drop HTTP requests containing UNION SELECT or SQL tautologies',
      direction: 'INBOUND',
      action: 'BLOCK',
      protocol: 'HTTP',
      sourceIp: '*',
      sourcePort: '*',
      destinationIp: '*',
      destinationPort: '*',
      payloadPattern: '(union\\s+select|or\\s+1=1|drop\\s+table)',
      priority: 5,
      enabled: true,
    },
  },
];

export default function AclRulesView({ interfaces = [], nicStatus }) {
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedInterface, setSelectedInterface] = useState('ALL_VIEW'); // ALL_VIEW | ALL | <friendlyName>
  const [includeGlobal, setIncludeGlobal] = useState(true);

  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('ALL');
  const [protoFilter, setProtoFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');

  const [modalOpen, setModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState(null);
  const [templatesOpen, setTemplatesOpen] = useState(false);
  const [toast, setToast] = useState(null);

  const showToast = (type, message) => {
    setToast({ type, message });
    setTimeout(() => setToast(null), 4000);
  };

  async function loadRules() {
    try {
      setLoading(true);
      const data = await fetchRules();
      setRules(Array.isArray(data) ? data : []);
    } catch (err) {
      showToast('error', err.response?.data?.error || 'Failed to load ACL rules from waf_db');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadRules();
  }, []);

  // Count rules per interface for the per-NIC tab strip
  const countsByInterface = useMemo(() => {
    const map = { ALL_VIEW: rules.length, ALL: 0 };
    for (const r of rules) {
      const key = r.interfaceName || 'ALL';
      map[key] = (map[key] || 0) + 1;
    }
    return map;
  }, [rules]);

  const visibleRules = useMemo(() => {
    const q = search.trim().toLowerCase();

    return rules.filter((r) => {
      const ruleIface = r.interfaceName || 'ALL';

      if (selectedInterface === 'ALL') {
        if (ruleIface !== 'ALL') return false;
      } else if (selectedInterface !== 'ALL_VIEW') {
        const matchesThisNic = ruleIface === selectedInterface;
        const matchesGlobal = includeGlobal && ruleIface === 'ALL';
        if (!matchesThisNic && !matchesGlobal) return false;
      }

      if (actionFilter !== 'ALL' && r.action !== actionFilter) return false;
      if (protoFilter !== 'ALL' && r.protocol !== protoFilter) return false;
      if (statusFilter === 'ENABLED' && !r.enabled) return false;
      if (statusFilter === 'DISABLED' && r.enabled) return false;

      if (q) {
        const blob = [
          r.name,
          r.description,
          r.interfaceName,
          r.action,
          r.protocol,
          r.sourceIp,
          r.sourcePort,
          r.destinationIp,
          r.destinationPort,
          r.payloadPattern,
        ]
          .join(' ')
          .toLowerCase();
        if (!blob.includes(q)) return false;
      }

      return true;
    });
  }, [rules, selectedInterface, includeGlobal, search, actionFilter, protoFilter, statusFilter]);

  const summary = useMemo(() => {
    let enabled = 0;
    let allow = 0;
    let block = 0;
    let hits = 0;
    for (const r of visibleRules) {
      if (r.enabled) enabled += 1;
      if (r.action === 'ALLOW') allow += 1;
      if (r.action === 'BLOCK') block += 1;
      hits += r.hitCount || 0;
    }
    return { total: visibleRules.length, enabled, allow, block, hits };
  }, [visibleRules]);

  const defaultModalInterface =
    selectedInterface === 'ALL_VIEW' || selectedInterface === 'ALL' ? 'ALL' : selectedInterface;

  async function handleSaveRule(payload, ruleId) {
    const saved = ruleId ? await updateRule(ruleId, payload) : await createRule(payload);
    await loadRules();

    if (saved.osSync && !saved.osSync.ok && !saved.osSync.skipped) {
      showToast(
        'warn',
        `Rule saved in waf_db & live NIC engine, but Windows Firewall sync requires Administrator (${saved.osSync.message})`
      );
    } else {
      showToast('ok', ruleId ? `Updated ACL rule "${payload.name}"` : `Added ACL rule "${payload.name}"`);
    }
  }

  async function handleQuickTemplate(template) {
    setTemplatesOpen(false);
    const targetIface = defaultModalInterface;
    try {
      await handleSaveRule({
        ...template.rule,
        interfaceName: targetIface,
      });
    } catch (err) {
      showToast('error', err.response?.data?.error || 'Failed to apply template');
    }
  }

  async function handleToggleEnabled(rule) {
    try {
      await updateRule(rule._id, { enabled: !rule.enabled });
      await loadRules();
    } catch {
      showToast('error', 'Failed to toggle rule status');
    }
  }

  async function handleDelete(rule) {
    try {
      await deleteRule(rule._id);
      await loadRules();
      showToast('ok', `Deleted ACL rule "${rule.name}"`);
    } catch {
      showToast('error', 'Failed to delete ACL rule');
    }
  }

  async function handleDuplicate(rule) {
    try {
      const { _id, createdAt, updatedAt, __v, hitCount, lastHitAt, ...copy } = rule;
      await createRule({
        ...copy,
        name: `${rule.name} (Copy)`,
        priority: (rule.priority || 100) + 1,
      });
      await loadRules();
      showToast('ok', `Duplicated "${rule.name}"`);
    } catch {
      showToast('error', 'Failed to duplicate rule');
    }
  }

  async function handleMovePriority(rule, delta) {
    const nextPriority = Math.max(1, (rule.priority || 100) + delta);
    try {
      await updateRule(rule._id, { priority: nextPriority });
      await loadRules();
    } catch {
      showToast('error', 'Failed to update rule priority');
    }
  }

  return (
    <div className="bx-dashboard">
      {/* Top Header */}
      <header className="bx-topbar">
        <div className="bx-topbar-left">
          <div className="bx-breadcrumb mono">
            BASTIONX / <span>ACL POLICY ENGINE</span>
          </div>
          <div className="bx-title-row">
            <h1>Access Control List (ACL) Rules</h1>
            <span className="bx-capture-pill live">
              <span className="bx-pulse-dot" />
              TOP-DOWN FIRST-MATCH
            </span>
          </div>
        </div>

        <div className="bx-topbar-controls">
          <div className="bx-dropdown-wrap">
            <button
              type="button"
              className="bx-btn bx-btn-secondary"
              onClick={() => setTemplatesOpen((v) => !v)}
            >
              <Sparkles size={14} className="bx-accent-icon" />
              Quick Templates
            </button>
            {templatesOpen && (
              <div className="bx-dropdown-menu">
                <div className="bx-dropdown-head mono">
                  ADD TO: {defaultModalInterface === 'ALL' ? 'ALL INTERFACES' : defaultModalInterface}
                </div>
                {QUICK_TEMPLATES.map((tpl) => (
                  <button
                    key={tpl.label}
                    type="button"
                    className="bx-dropdown-item"
                    onClick={() => handleQuickTemplate(tpl)}
                  >
                    <span
                      className={`bx-verdict-badge ${
                        tpl.rule.action === 'ALLOW' ? 'allowed' : 'blocked'
                      }`}
                    >
                      {tpl.rule.action}
                    </span>
                    <span>{tpl.label}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <button type="button" className="bx-btn bx-btn-secondary" onClick={loadRules}>
            <RefreshCw size={14} />
            Refresh
          </button>

          <button
            type="button"
            className="bx-btn bx-btn-primary"
            onClick={() => {
              setEditingRule(null);
              setModalOpen(true);
            }}
          >
            <Plus size={15} />
            Add ACL Rule
          </button>
        </div>
      </header>

      <div className="bx-dashboard-scroll">
        {/* Toast feedback */}
        {toast && (
          <div className={`bx-toast ${toast.type}`} role="status">
            {toast.type === 'ok' ? (
              <CheckCircle2 size={15} className="txt-allow" />
            ) : (
              <AlertTriangle size={15} className={toast.type === 'error' ? 'txt-block' : 'txt-warn'} />
            )}
            <span>{toast.message}</span>
          </div>
        )}

        {/* Per-Network Interface Selector Tabs */}
        <section className="bx-panel bx-iface-bar">
          <div className="bx-iface-bar-head">
            <div className="bx-panel-title-group">
              <Network size={16} className="bx-accent-icon" />
              <div>
                <h3>Per-Interface Policy Scope</h3>
                <p className="bx-panel-sub">
                  Select a specific host Network Interface Card to manage its individual ACL rules
                </p>
              </div>
            </div>

            {selectedInterface !== 'ALL_VIEW' && selectedInterface !== 'ALL' && (
              <label className="bx-checkbox">
                <input
                  type="checkbox"
                  checked={includeGlobal}
                  onChange={(e) => setIncludeGlobal(e.target.checked)}
                />
                <span>Show inherited Global (ALL) rules</span>
              </label>
            )}
          </div>

          <div className="bx-iface-tabs" role="tablist" aria-label="Network Interfaces">
            <button
              type="button"
              role="tab"
              aria-selected={selectedInterface === 'ALL_VIEW'}
              className={`bx-iface-tab ${selectedInterface === 'ALL_VIEW' ? 'active' : ''}`}
              onClick={() => setSelectedInterface('ALL_VIEW')}
            >
              <Globe size={14} />
              <span>All Rules</span>
              <span className="bx-iface-count mono">{countsByInterface.ALL_VIEW || 0}</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={selectedInterface === 'ALL'}
              className={`bx-iface-tab ${selectedInterface === 'ALL' ? 'active' : ''}`}
              onClick={() => setSelectedInterface('ALL')}
            >
              <ShieldAlert size={14} />
              <span>Global (All NICs)</span>
              <span className="bx-iface-count mono">{countsByInterface.ALL || 0}</span>
            </button>

            {interfaces.map((iface) => {
              const isSelected = selectedInterface === iface.friendlyName;
              const isCapturing =
                nicStatus?.capturing &&
                nicStatus?.activeInterface?.friendlyName === iface.friendlyName;
              return (
                <button
                  key={iface.deviceName}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  className={`bx-iface-tab ${isSelected ? 'active' : ''}`}
                  onClick={() => setSelectedInterface(iface.friendlyName)}
                >
                  <span className={`bx-status-dot ${isCapturing ? 'online' : 'idle'}`} />
                  <span className="bx-iface-name">{iface.friendlyName}</span>
                  {iface.ipv4 && <span className="bx-iface-ip mono">{iface.ipv4}</span>}
                  <span className="bx-iface-count mono">
                    {countsByInterface[iface.friendlyName] || 0}
                  </span>
                </button>
              );
            })}
          </div>
        </section>

        {/* Policy Summary KPIs */}
        <section className="bx-acl-kpi-grid">
          <div className="bx-kpi-card">
            <div className="bx-kpi-head">
              <span>Scoped Rules</span>
              <ShieldAlert size={16} className="bx-accent-icon" />
            </div>
            <div className="bx-kpi-value mono">{summary.total}</div>
            <div className="bx-kpi-foot">
              <span className="bx-kpi-highlight mono">{summary.enabled} enabled</span>
              <span>{summary.total - summary.enabled} disabled</span>
            </div>
          </div>

          <div className="bx-kpi-card kpi-allow">
            <div className="bx-kpi-head">
              <span>Allow Rules</span>
              <ShieldCheck size={16} className="txt-allow" />
            </div>
            <div className="bx-kpi-value mono">{summary.allow}</div>
            <div className="bx-kpi-foot">Explicit permit policies</div>
          </div>

          <div className="bx-kpi-card kpi-block">
            <div className="bx-kpi-head">
              <span>Block / Drop Rules</span>
              <ShieldX size={16} className="txt-block" />
            </div>
            <div className="bx-kpi-value mono">{summary.block}</div>
            <div className="bx-kpi-foot">Explicit deny policies</div>
          </div>

          <div className="bx-kpi-card">
            <div className="bx-kpi-head">
              <span>Live Rule Hits</span>
              <Activity size={16} className="bx-accent-icon" />
            </div>
            <div className="bx-kpi-value mono">{summary.hits.toLocaleString()}</div>
            <div className="bx-kpi-foot">Matched against host NIC packets</div>
          </div>
        </section>

        {/* Filter Row */}
        <section className="bx-panel bx-acl-filter-bar">
          <div className="bx-input-wrap bx-search-wrap">
            <Search size={15} className="bx-input-icon" />
            <input
              type="text"
              placeholder="Filter ACL rules by name, IP, port (e.g. 443), NIC, or payload regex..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <div className="bx-select-group">
            <label className="bx-inline-select">
              <span>Action</span>
              <select value={actionFilter} onChange={(e) => setActionFilter(e.target.value)}>
                <option value="ALL">ALL</option>
                <option value="ALLOW">ALLOW</option>
                <option value="BLOCK">BLOCK</option>
                <option value="LOG">LOG</option>
                <option value="RATE_LIMIT">RATE LIMIT</option>
              </select>
            </label>

            <label className="bx-inline-select">
              <span>Protocol</span>
              <select value={protoFilter} onChange={(e) => setProtoFilter(e.target.value)}>
                <option value="ALL">ALL</option>
                <option value="ANY">ANY</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="HTTPS">HTTPS</option>
                <option value="HTTP">HTTP</option>
                <option value="DNS">DNS</option>
                <option value="TLS">TLS</option>
                <option value="ICMP">ICMP</option>
              </select>
            </label>

            <label className="bx-inline-select">
              <span>Status</span>
              <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                <option value="ALL">ALL</option>
                <option value="ENABLED">ENABLED</option>
                <option value="DISABLED">DISABLED</option>
              </select>
            </label>
          </div>
        </section>

        {/* Enterprise ACL Rules Table */}
        <section className="bx-panel bx-table-panel">
          <div className="bx-table-head-bar">
            <div>
              <h3>
                Active Policy Chain &mdash;{' '}
                <span className="bx-accent-text">
                  {selectedInterface === 'ALL_VIEW'
                    ? 'All Interfaces'
                    : selectedInterface === 'ALL'
                      ? 'Global (ALL)'
                      : selectedInterface}
                </span>
              </h3>
              <p className="bx-panel-sub">
                Rules are evaluated top-down by Priority (lowest number first) on every live NIC packet
              </p>
            </div>
            <span className="bx-table-hint mono">
              {visibleRules.length} RULES &middot; STORED IN WAF_DB
            </span>
          </div>

          <div className="bx-table-scroll bx-acl-table-scroll">
            <table className="bx-packet-table">
              <thead>
                <tr>
                  <th>Priority</th>
                  <th>State</th>
                  <th>Rule Name &amp; Scope</th>
                  <th>Action</th>
                  <th>Proto</th>
                  <th>Source (IP : Port)</th>
                  <th>Destination (IP : Port)</th>
                  <th>L7 Pattern</th>
                  <th>Hits</th>
                  <th style={{ textAlign: 'right' }}>Manage</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={10} className="bx-empty-cell">
                      Loading ACL policies from waf_db...
                    </td>
                  </tr>
                ) : visibleRules.length === 0 ? (
                  <tr>
                    <td colSpan={10} className="bx-empty-cell">
                      No ACL rules configured for this scope yet. Click{' '}
                      <strong>+ Add ACL Rule</strong> or pick a preset from{' '}
                      <strong>Quick Templates</strong> (e.g. Allow HTTPS Port 443).
                    </td>
                  </tr>
                ) : (
                  visibleRules.map((rule) => {
                    const actionBadgeClass =
                      rule.action === 'ALLOW'
                        ? 'allowed'
                        : rule.action === 'BLOCK'
                          ? 'blocked'
                          : rule.action === 'RATE_LIMIT'
                            ? 'rate_limited'
                            : 'logged';

                    return (
                      <tr
                        key={rule._id}
                        className={`${!rule.enabled ? 'bx-rule-disabled' : ''} row-${actionBadgeClass}`}
                      >
                        <td className="mono">
                          <div className="bx-prio-cell">
                            <span className="bx-prio-num">#{rule.priority}</span>
                            <div className="bx-prio-arrows">
                              <button
                                type="button"
                                className="bx-tiny-btn"
                                title="Increase priority (evaluate earlier)"
                                onClick={() => handleMovePriority(rule, -5)}
                              >
                                <ArrowUp size={11} />
                              </button>
                              <button
                                type="button"
                                className="bx-tiny-btn"
                                title="Decrease priority (evaluate later)"
                                onClick={() => handleMovePriority(rule, 5)}
                              >
                                <ArrowDown size={11} />
                              </button>
                            </div>
                          </div>
                        </td>

                        <td>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={rule.enabled}
                            className={`bx-switch ${rule.enabled ? 'on' : ''}`}
                            onClick={() => handleToggleEnabled(rule)}
                            title={rule.enabled ? 'Disable rule' : 'Enable rule'}
                          >
                            <span className="bx-switch-thumb" />
                          </button>
                        </td>

                        <td className="bx-rule-name-cell">
                          <div className="bx-rule-title">{rule.name}</div>
                          <div className="bx-rule-badges">
                            <span className="bx-scope-pill mono">
                              {rule.interfaceName === 'ALL' || !rule.interfaceName
                                ? 'ALL NICs'
                                : rule.interfaceName}
                            </span>
                            <span className="bx-dir-pill mono">{rule.direction || 'INBOUND'}</span>
                            {rule.enforceOs && (
                              <span className="bx-os-pill mono" title="Synced to Windows Firewall">
                                OS FW
                              </span>
                            )}
                          </div>
                        </td>

                        <td>
                          <span className={`bx-verdict-badge ${actionBadgeClass}`}>
                            {rule.action.replace('_', ' ')}
                          </span>
                        </td>

                        <td>
                          <span
                            className={`bx-proto-pill proto-${(rule.protocol || 'any').toLowerCase()} mono`}
                          >
                            {rule.protocol || 'ANY'}
                          </span>
                        </td>

                        <td className="mono bx-endpoint-cell">
                          <span className="bx-ip">{rule.sourceIp || '*'}</span>
                          <span className="bx-port">:{rule.sourcePort || '*'}</span>
                        </td>

                        <td className="mono bx-endpoint-cell">
                          <span className="bx-ip">{rule.destinationIp || '*'}</span>
                          <span className="bx-port">:{rule.destinationPort || '*'}</span>
                        </td>

                        <td className="mono bx-pattern-cell" title={rule.payloadPattern || ''}>
                          {rule.payloadPattern ? (
                            <code className="bx-regex-pill">/{rule.payloadPattern}/i</code>
                          ) : (
                            <span className="bx-muted-dash">&mdash;</span>
                          )}
                        </td>

                        <td className="mono bx-hits-cell">
                          <strong>{(rule.hitCount || 0).toLocaleString()}</strong>
                        </td>

                        <td>
                          <div className="bx-row-actions">
                            <button
                              type="button"
                              className="bx-tiny-btn"
                              title="Edit rule"
                              onClick={() => {
                                setEditingRule(rule);
                                setModalOpen(true);
                              }}
                            >
                              <Pencil size={12} />
                            </button>
                            <button
                              type="button"
                              className="bx-tiny-btn"
                              title="Duplicate rule"
                              onClick={() => handleDuplicate(rule)}
                            >
                              <Copy size={12} />
                            </button>
                            <button
                              type="button"
                              className="bx-tiny-btn danger"
                              title="Delete rule"
                              onClick={() => handleDelete(rule)}
                            >
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Create / Edit Modal */}
      {modalOpen && (
        <AclRuleModal
          initialRule={editingRule}
          defaultInterface={defaultModalInterface}
          interfaces={interfaces}
          onClose={() => {
            setModalOpen(false);
            setEditingRule(null);
          }}
          onSave={handleSaveRule}
        />
      )}
    </div>
  );
}
