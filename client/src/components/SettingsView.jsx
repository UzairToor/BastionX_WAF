import { useEffect, useState } from 'react';
import {
  Save,
  RefreshCw,
  Server,
  Database,
  Bell,
  Lock,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  LogOut,
} from 'lucide-react';
import {
  fetchConfig,
  updateConfig,
  purgeTrafficLogs,
  fetchAuthEvents,
} from '../services/api';

function formatUptime(sec = 0) {
  const hrs = Math.floor(sec / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  const rem = sec % 60;
  return `${hrs}h ${mins}m ${rem}s`;
}

export default function SettingsView({ user, onSignOut, onLogsCleared }) {
  const [config, setConfig] = useState(null);
  const [diagnostics, setDiagnostics] = useState(null);
  const [authEvents, setAuthEvents] = useState([]);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [confirmClearAll, setConfirmClearAll] = useState(false);
  const [toast, setToast] = useState(null);

  const showToast = (type, message) => {
    setToast({ type, message });
    setTimeout(() => setToast(null), 4000);
  };

  async function loadAll() {
    try {
      const [cfgRes, events] = await Promise.all([fetchConfig(), fetchAuthEvents(20)]);
      setConfig(cfgRes.config);
      setDiagnostics(cfgRes.diagnostics);
      setAuthEvents(Array.isArray(events) ? events : []);
      setDirty(false);
    } catch (err) {
      showToast('error', err.response?.data?.error || 'Failed to load system settings');
    }
  }

  useEffect(() => {
    loadAll();
  }, []);

  const setField = (key, value) => {
    setConfig((prev) => ({ ...prev, [key]: value }));
    setDirty(true);
  };

  async function handleSave() {
    if (!config) return;
    setSaving(true);
    try {
      const res = await updateConfig({
        consoleName: config.consoleName,
        retentionDays: Number(config.retentionDays) || 30,
        alertWebhookUrl: config.alertWebhookUrl,
        notifyOnBlock: config.notifyOnBlock,
        autoRefreshIntervalMs: Number(config.autoRefreshIntervalMs) || 5000,
      });
      setConfig(res.config);
      setDirty(false);
      showToast('ok', 'System settings saved to waf_db.');
    } catch (err) {
      showToast('error', err.response?.data?.details || 'Failed to save settings');
    } finally {
      setSaving(false);
    }
  }

  async function handlePurge(mode) {
    try {
      const res = await purgeTrafficLogs(mode);
      setConfirmClearAll(false);
      if (mode === 'all' && onLogsCleared) {
        onLogsCleared();
      }
      await loadAll();
      showToast(
        'ok',
        `Purged ${res.deletedCount} traffic log document${res.deletedCount === 1 ? '' : 's'} from waf_db.`
      );
    } catch {
      showToast('error', 'Failed to purge traffic logs');
    }
  }

  if (!config) {
    return (
      <div className="bx-dashboard">
        <header className="bx-topbar">
          <div className="bx-topbar-left">
            <div className="bx-breadcrumb mono">
              BASTIONX / <span>SYSTEM SETTINGS</span>
            </div>
            <h1>System Settings &amp; Diagnostics</h1>
          </div>
        </header>
        <div className="bx-dashboard-scroll">
          <div className="bx-panel bx-empty-cell">Loading host diagnostics &amp; settings...</div>
        </div>
      </div>
    );
  }

  return (
    <div className="bx-dashboard">
      <header className="bx-topbar">
        <div className="bx-topbar-left">
          <div className="bx-breadcrumb mono">
            BASTIONX / <span>SYSTEM SETTINGS</span>
          </div>
          <div className="bx-title-row">
            <h1>System Settings &amp; Diagnostics</h1>
            <span className={`bx-capture-pill ${diagnostics?.dbConnected ? 'live' : 'paused'}`}>
              <span className="bx-pulse-dot" />
              {diagnostics?.dbConnected ? `WAF_DB CONNECTED` : 'WAF_DB OFFLINE'}
            </span>
          </div>
        </div>

        <div className="bx-topbar-controls">
          <button type="button" className="bx-btn bx-btn-secondary" onClick={loadAll}>
            <RefreshCw size={14} />
            Refresh Diagnostics
          </button>

          <button
            type="button"
            className="bx-btn bx-btn-primary"
            onClick={handleSave}
            disabled={saving || !dirty}
          >
            <Save size={14} />
            {saving ? 'Saving...' : dirty ? 'Save Settings' : 'Saved'}
          </button>
        </div>
      </header>

      <div className="bx-dashboard-scroll">
        {toast && (
          <div className={`bx-toast ${toast.type}`} role="status">
            {toast.type === 'ok' ? (
              <CheckCircle2 size={15} className="txt-allow" />
            ) : (
              <AlertTriangle size={15} className="txt-block" />
            )}
            <span>{toast.message}</span>
          </div>
        )}

        <div className="bx-config-grid">
          {/* 1. Host Diagnostics & Identity */}
          <section className="bx-panel bx-config-card">
            <div className="bx-config-card-head">
              <Server size={17} className="bx-accent-icon" />
              <div>
                <h3>Host Node &amp; Console Identity</h3>
                <p className="bx-panel-sub">Live runtime telemetry for this BastionX appliance</p>
              </div>
            </div>

            <div className="bx-config-body">
              <div className="bx-field">
                <label>Console Display Name</label>
                <input
                  type="text"
                  value={config.consoleName || ''}
                  onChange={(e) => setField('consoleName', e.target.value)}
                />
              </div>

              <div className="bx-diag-grid">
                <div className="bx-meta-cell">
                  <span>Host Name</span>
                  <code className="mono">{diagnostics?.hostname || 'localhost'}</code>
                </div>
                <div className="bx-meta-cell">
                  <span>OS / Architecture</span>
                  <code className="mono">{diagnostics?.platform || 'Windows'}</code>
                </div>
                <div className="bx-meta-cell">
                  <span>Node.js Runtime</span>
                  <code className="mono">{diagnostics?.nodeVersion || 'v24'}</code>
                </div>
                <div className="bx-meta-cell">
                  <span>Server Uptime</span>
                  <code className="mono">{formatUptime(diagnostics?.uptimeSeconds)}</code>
                </div>
                <div className="bx-meta-cell">
                  <span>Memory (RSS / Heap)</span>
                  <code className="mono">
                    {diagnostics?.memoryRssMb || 0} MB / {diagnostics?.heapUsedMb || 0} MB
                  </code>
                </div>
                <div className="bx-meta-cell">
                  <span>Capture Driver</span>
                  <code className="mono">
                    {diagnostics?.nic?.npcapVersion || 'Npcap wpcap.dll'}
                  </code>
                </div>
              </div>
            </div>
          </section>

          {/* 2. MongoDB waf_db Storage & Retention */}
          <section className="bx-panel bx-config-card">
            <div className="bx-config-card-head">
              <Database size={17} className="bx-accent-icon" />
              <div>
                <h3>MongoDB Storage &amp; Log Retention</h3>
                <p className="bx-panel-sub">
                  Connected database: <strong className="mono">{diagnostics?.dbName || 'waf_db'}</strong>
                </p>
              </div>
            </div>

            <div className="bx-config-body">
              <div className="bx-diag-grid">
                <div className="bx-meta-cell">
                  <span>Traffic Logs</span>
                  <code className="mono">
                    {(diagnostics?.collections?.trafficLogs || 0).toLocaleString()} docs
                  </code>
                </div>
                <div className="bx-meta-cell">
                  <span>ACL Rules</span>
                  <code className="mono">
                    {(diagnostics?.collections?.firewallRules || 0).toLocaleString()} rules
                  </code>
                </div>
                <div className="bx-meta-cell">
                  <span>Auth Audit Events</span>
                  <code className="mono">
                    {(diagnostics?.collections?.authEvents || 0).toLocaleString()} events
                  </code>
                </div>
                <div className="bx-meta-cell">
                  <span>Operator Accounts</span>
                  <code className="mono">
                    {(diagnostics?.collections?.users || 0).toLocaleString()} users
                  </code>
                </div>
              </div>

              <div className="bx-form-grid-2">
                <div className="bx-field">
                  <label>Log Retention Period (Days)</label>
                  <input
                    type="number"
                    min="1"
                    max="365"
                    className="mono"
                    value={config.retentionDays ?? 30}
                    onChange={(e) => setField('retentionDays', Number(e.target.value))}
                  />
                </div>
                <div className="bx-field">
                  <label>Telemetry Refresh (ms)</label>
                  <select
                    className="bx-select-input mono"
                    value={config.autoRefreshIntervalMs ?? 5000}
                    onChange={(e) => setField('autoRefreshIntervalMs', Number(e.target.value))}
                  >
                    <option value={2000}>2,000 ms</option>
                    <option value={5000}>5,000 ms (Default)</option>
                    <option value={10000}>10,000 ms</option>
                    <option value={30000}>30,000 ms</option>
                  </select>
                </div>
              </div>

              <div className="bx-danger-zone">
                <button
                  type="button"
                  className="bx-btn bx-btn-secondary bx-btn-sm"
                  onClick={() => handlePurge('expired')}
                >
                  <Trash2 size={13} />
                  Purge Logs Older Than {config.retentionDays}d
                </button>

                {!confirmClearAll ? (
                  <button
                    type="button"
                    className="bx-btn bx-btn-danger bx-btn-sm"
                    onClick={() => setConfirmClearAll(true)}
                  >
                    <Trash2 size={13} />
                    Clear All Traffic Logs
                  </button>
                ) : (
                  <div className="bx-confirm-inline">
                    <span>Confirm delete all?</span>
                    <button
                      type="button"
                      className="bx-btn bx-btn-danger bx-btn-sm"
                      onClick={() => handlePurge('all')}
                    >
                      Yes, Purge
                    </button>
                    <button
                      type="button"
                      className="bx-btn bx-btn-ghost bx-btn-sm"
                      onClick={() => setConfirmClearAll(false)}
                    >
                      Cancel
                    </button>
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* 3. Alerting & Notifications */}
          <section className="bx-panel bx-config-card span-2">
            <div className="bx-config-card-head">
              <Bell size={17} className="bx-accent-icon" />
              <div>
                <h3>Alerting &amp; SIEM Webhook Integration</h3>
                <p className="bx-panel-sub">
                  Forward critical blocked packet events to an external webhook or SIEM receiver
                </p>
              </div>
            </div>

            <div className="bx-config-body">
              <div className="bx-form-grid-2">
                <div className="bx-field">
                  <label>Alert Webhook Endpoint URL (Optional)</label>
                  <input
                    type="url"
                    className="mono"
                    placeholder="https://siem.company.local/hooks/bastionx"
                    value={config.alertWebhookUrl || ''}
                    onChange={(e) => setField('alertWebhookUrl', e.target.value)}
                  />
                </div>

                <div className="bx-toggle-row compact">
                  <div>
                    <div className="bx-toggle-title">Alert on Blocked Threats</div>
                    <div className="bx-toggle-desc">Trigger notification on critical block events.</div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={config.notifyOnBlock}
                    className={`bx-switch ${config.notifyOnBlock ? 'on' : ''}`}
                    onClick={() => setField('notifyOnBlock', !config.notifyOnBlock)}
                  >
                    <span className="bx-switch-thumb" />
                  </button>
                </div>
              </div>
            </div>
          </section>

          {/* 4. Operator Security & Authentication Audit Log */}
          <section className="bx-panel bx-config-card span-2">
            <div className="bx-config-card-head-between">
              <div className="bx-config-card-head">
                <Lock size={17} className="bx-accent-icon" />
                <div>
                  <h3>Operator Access &amp; Authentication Audit Log</h3>
                  <p className="bx-panel-sub">
                    Signed in as <strong className="mono">{user?.username || 'admin'}</strong>{' '}
                    &middot; Recent sign-in &amp; throttle events recorded in waf_db
                  </p>
                </div>
              </div>

              {onSignOut && (
                <button type="button" className="bx-btn bx-btn-danger bx-btn-sm" onClick={onSignOut}>
                  <LogOut size={13} />
                  End Current Session
                </button>
              )}
            </div>

            <div className="bx-table-scroll bx-audit-scroll">
              <table className="bx-packet-table">
                <thead>
                  <tr>
                    <th>Event Type</th>
                    <th>Operator</th>
                    <th>Source IP</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {authEvents.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="bx-empty-cell">
                        No authentication events logged in waf_db yet.
                      </td>
                    </tr>
                  ) : (
                    authEvents.map((ev) => {
                      const cls =
                        ev.type === 'LOGIN_SUCCESS'
                          ? 'allowed'
                          : ev.type === 'LOGIN_FAILED' || ev.type === 'LOGIN_THROTTLED'
                            ? 'blocked'
                            : 'logged';
                      return (
                        <tr key={ev._id}>
                          <td>
                            <span className={`bx-verdict-badge ${cls}`}>
                              {ev.type.replace(/_/g, ' ')}
                            </span>
                          </td>
                          <td className="mono">{ev.user?.username || '—'}</td>
                          <td className="mono">{ev.sourceIp || '—'}</td>
                          <td className="mono bx-ts-cell">
                            {new Date(ev.createdAt).toLocaleString()}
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
      </div>
    </div>
  );
}
