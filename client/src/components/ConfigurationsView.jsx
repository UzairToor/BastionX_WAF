import { useEffect, useState } from 'react';
import {
  Save,
  RotateCcw,
  Download,
  Shield,
  ShieldAlert,
  Network,
  Gauge,
  Database,
  CheckCircle2,
  AlertTriangle,
  Radio,
  Sparkles,
} from 'lucide-react';
import {
  fetchConfig,
  updateConfig,
  resetConfig,
  exportConfigBackup,
} from '../services/api';

const SIGNATURE_ITEMS = [
  {
    key: 'sqli',
    code: 'CRS-942100',
    title: 'SQL Injection Detection',
    desc: 'Inspects HTTP URIs, query strings, and bodies for UNION SELECT, tautologies, and DROP statements.',
    severity: 'CRITICAL',
  },
  {
    key: 'xss',
    code: 'CRS-941110',
    title: 'Cross-Site Scripting (XSS)',
    desc: 'Detects inline <script> tags, javascript: URIs, and DOM event handler injection payloads.',
    severity: 'HIGH',
  },
  {
    key: 'pathTraversal',
    code: 'CRS-930100',
    title: 'Path Traversal / LFI',
    desc: 'Blocks directory traversal sequences (../, ..\\) targeting sensitive OS files like /etc/passwd or win.ini.',
    severity: 'CRITICAL',
  },
  {
    key: 'scannerUa',
    code: 'CRS-913100',
    title: 'Automated Scanner User-Agents',
    desc: 'Flags and blocks known offensive tools (sqlmap, nikto, nmap, masscan, acunetix, dirbuster).',
    severity: 'MEDIUM',
  },
  {
    key: 'synPortScan',
    code: 'NET-SYN-PROBE',
    title: 'Inbound Sensitive Port SYN Scan',
    desc: 'Audits unsolicited inbound TCP SYN probes targeting administrative ports (22, 23, 445, 3389, 1433, 3306).',
    severity: 'HIGH',
  },
];

export default function ConfigurationsView({ interfaces = [], onNicStatusUpdate, onAiStatusUpdate }) {
  const [config, setConfig] = useState(null);
  const [aiDiag, setAiDiag] = useState(null);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState(null);

  const showToast = (type, message) => {
    setToast({ type, message });
    setTimeout(() => setToast(null), 4000);
  };

  async function loadConfig() {
    try {
      const data = await fetchConfig();
      setConfig(data.config);
      setAiDiag(data.diagnostics?.ai || null);
      setDirty(false);
    } catch (err) {
      showToast('error', err.response?.data?.error || 'Failed to load WAF configurations');
    }
  }

  useEffect(() => {
    loadConfig();
  }, []);

  const setField = (key, value) => {
    setConfig((prev) => ({ ...prev, [key]: value }));
    setDirty(true);
  };

  const setNested = (group, key, value) => {
    setConfig((prev) => ({
      ...prev,
      [group]: { ...(prev?.[group] || {}), [key]: value },
    }));
    setDirty(true);
  };

  async function handleSave() {
    if (!config) return;
    setSaving(true);
    try {
      const res = await updateConfig({
        inspectionMode: config.inspectionMode,
        defaultAction: config.defaultAction,
        autoAttachNic: config.autoAttachNic,
        promiscuousMode: config.promiscuousMode,
        enforceOsFirewall: config.enforceOsFirewall,
        signatures: config.signatures,
        rateLimiting: {
          enabled: config.rateLimiting.enabled,
          maxPacketsPerSecond: Number(config.rateLimiting.maxPacketsPerSecond) || 120,
          windowSeconds: Number(config.rateLimiting.windowSeconds) || 10,
        },
        logSamplingRate: Number(config.logSamplingRate) || 15,
        maxBufferSize: Number(config.maxBufferSize) || 300,
        aiEngine: {
          enabled: Boolean(config.aiEngine?.enabled),
          mode: config.aiEngine?.mode || 'IPS',
          model: config.aiEngine?.model || 'gemini-helium',
          confidenceThreshold: Number(config.aiEngine?.confidenceThreshold) || 85,
          autoCreateAclRule: config.aiEngine?.autoCreateAclRule ?? true,
          autoOsBlock: config.aiEngine?.autoOsBlock ?? false,
          maxAnalysesPerMinute: Number(config.aiEngine?.maxAnalysesPerMinute) || 12,
        },
      });
      setConfig(res.config);
      setDirty(false);
      if (res.nic && onNicStatusUpdate) onNicStatusUpdate(res.nic);
      if (res.ai) {
        setAiDiag(res.ai);
        if (onAiStatusUpdate) onAiStatusUpdate(res.ai);
      }
      showToast('ok', 'Engine configuration saved to waf_db and applied live to NIC & AI engines.');
    } catch (err) {
      showToast('error', err.response?.data?.details || 'Failed to save configuration');
    } finally {
      setSaving(false);
    }
  }

  async function handleReset() {
    setSaving(true);
    try {
      const res = await resetConfig();
      setConfig(res.config);
      setDirty(false);
      if (res.nic && onNicStatusUpdate) onNicStatusUpdate(res.nic);
      showToast('ok', 'Configuration reset to BastionX industry defaults.');
    } catch {
      showToast('error', 'Failed to reset configuration');
    } finally {
      setSaving(false);
    }
  }

  async function handleExportBackup() {
    try {
      const bundle = await exportConfigBackup();
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `bastionx-policy-backup-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('ok', 'Exported BastionX configuration & ACL policy backup.');
    } catch {
      showToast('error', 'Failed to export policy backup');
    }
  }

  if (!config) {
    return (
      <div className="bx-dashboard">
        <header className="bx-topbar">
          <div className="bx-topbar-left">
            <div className="bx-breadcrumb mono">
              BASTIONX / <span>ENGINE CONFIGURATIONS</span>
            </div>
            <h1>WAF Engine Configurations</h1>
          </div>
        </header>
        <div className="bx-dashboard-scroll">
          <div className="bx-panel bx-empty-cell">Loading BastionX configuration from waf_db...</div>
        </div>
      </div>
    );
  }

  return (
    <div className="bx-dashboard">
      <header className="bx-topbar">
        <div className="bx-topbar-left">
          <div className="bx-breadcrumb mono">
            BASTIONX / <span>ENGINE CONFIGURATIONS</span>
          </div>
          <div className="bx-title-row">
            <h1>WAF Engine Configurations</h1>
            <span
              className={`bx-capture-pill ${
                config.inspectionMode === 'INLINE_ENFORCE' ? 'live' : 'paused'
              }`}
            >
              <span className="bx-pulse-dot" />
              {config.inspectionMode === 'INLINE_ENFORCE' ? 'INLINE PREVENTION' : 'MONITOR ONLY'}
            </span>
          </div>
        </div>

        <div className="bx-topbar-controls">
          <button type="button" className="bx-btn bx-btn-secondary" onClick={handleExportBackup}>
            <Download size={14} />
            Export Policy JSON
          </button>

          <button
            type="button"
            className="bx-btn bx-btn-ghost"
            onClick={handleReset}
            disabled={saving}
          >
            <RotateCcw size={14} />
            Reset Defaults
          </button>

          <button
            type="button"
            className="bx-btn bx-btn-primary"
            onClick={handleSave}
            disabled={saving || !dirty}
          >
            <Save size={14} />
            {saving ? 'Applying...' : dirty ? 'Save & Apply Live' : 'Saved'}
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
          {/* 1. Inspection & Default Policy Profile */}
          <section className="bx-panel bx-config-card">
            <div className="bx-config-card-head">
              <Shield size={17} className="bx-accent-icon" />
              <div>
                <h3>Inspection &amp; Enforcement Profile</h3>
                <p className="bx-panel-sub">
                  Control how BastionX responds to threats and unmatched host traffic
                </p>
              </div>
            </div>

            <div className="bx-config-body">
              <div className="bx-field">
                <label>Inspection Mode</label>
                <div className="bx-mode-cards">
                  <button
                    type="button"
                    className={`bx-mode-card ${
                      config.inspectionMode === 'INLINE_ENFORCE' ? 'active' : ''
                    }`}
                    onClick={() => setField('inspectionMode', 'INLINE_ENFORCE')}
                  >
                    <strong>Inline Prevention</strong>
                    <span>Actively blocks threats &amp; enforces ACL DENY rules.</span>
                  </button>
                  <button
                    type="button"
                    className={`bx-mode-card ${config.inspectionMode === 'MONITOR' ? 'active' : ''}`}
                    onClick={() => setField('inspectionMode', 'MONITOR')}
                  >
                    <strong>Monitor / IDS Only</strong>
                    <span>Logs detections without dropping unmatched traffic.</span>
                  </button>
                </div>
              </div>

              <div className="bx-field">
                <label>Default Fallback Policy (when no ACL rule matches)</label>
                <div className="bx-mode-cards">
                  <button
                    type="button"
                    className={`bx-mode-card ${config.defaultAction === 'ALLOW' ? 'active' : ''}`}
                    onClick={() => setField('defaultAction', 'ALLOW')}
                  >
                    <strong className="txt-allow">Default Allow</strong>
                    <span>Permit clean packets unless blocked by an ACL or signature.</span>
                  </button>
                  <button
                    type="button"
                    className={`bx-mode-card danger ${
                      config.defaultAction === 'BLOCK' ? 'active' : ''
                    }`}
                    onClick={() => setField('defaultAction', 'BLOCK')}
                  >
                    <strong className="txt-block">Zero-Trust Default Deny</strong>
                    <span>Block all traffic unless explicitly allowed by an ACL rule.</span>
                  </button>
                </div>
              </div>

              <div className="bx-toggle-row">
                <div>
                  <div className="bx-toggle-title">Windows Firewall OS-Level Blocking</div>
                  <div className="bx-toggle-desc">
                    Automatically add <code className="mono">netsh advfirewall</code> inbound drop
                    rules for blocked external IPs (requires Administrator).
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={config.enforceOsFirewall}
                  className={`bx-switch ${config.enforceOsFirewall ? 'on' : ''}`}
                  onClick={() => setField('enforceOsFirewall', !config.enforceOsFirewall)}
                >
                  <span className="bx-switch-thumb" />
                </button>
              </div>
            </div>
          </section>

          {/* 2. NIC Capture Profile */}
          <section className="bx-panel bx-config-card">
            <div className="bx-config-card-head">
              <Network size={17} className="bx-accent-icon" />
              <div>
                <h3>NIC Capture &amp; Buffer Profile</h3>
                <p className="bx-panel-sub">
                  Configure Npcap boot attachment, promiscuous capture, and telemetry sampling
                </p>
              </div>
            </div>

            <div className="bx-config-body">
              <div className="bx-field">
                <label>Default Boot Network Interface</label>
                <select
                  className="bx-select-input"
                  value={config.autoAttachNic || 'AUTO'}
                  onChange={(e) => setField('autoAttachNic', e.target.value)}
                >
                  <option value="AUTO">Auto-Detect Primary Active NIC (Recommended)</option>
                  {interfaces.map((iface) => (
                    <option key={iface.deviceName} value={iface.friendlyName}>
                      {iface.friendlyName}
                      {iface.ipv4 ? ` (${iface.ipv4})` : ''}
                    </option>
                  ))}
                </select>
              </div>

              <div className="bx-toggle-row">
                <div>
                  <div className="bx-toggle-title">Promiscuous NIC Capture Mode</div>
                  <div className="bx-toggle-desc">
                    Inspect all Ethernet frames visible to the adapter (takes effect on next NIC
                    attach).
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={config.promiscuousMode}
                  className={`bx-switch ${config.promiscuousMode ? 'on' : ''}`}
                  onClick={() => setField('promiscuousMode', !config.promiscuousMode)}
                >
                  <span className="bx-switch-thumb" />
                </button>
              </div>

              <div className="bx-form-grid-2">
                <div className="bx-field">
                  <label>
                    <Database size={11} /> Allowed Log Sampling (1 in N)
                  </label>
                  <input
                    type="number"
                    min="1"
                    max="500"
                    className="mono"
                    value={config.logSamplingRate}
                    onChange={(e) => setField('logSamplingRate', Number(e.target.value))}
                  />
                  <span className="bx-field-hint">
                    100% of blocked/flagged packets are always persisted to waf_db.
                  </span>
                </div>

                <div className="bx-field">
                  <label>
                    <Radio size={11} /> Live Ring Buffer Cap
                  </label>
                  <select
                    className="bx-select-input mono"
                    value={config.maxBufferSize}
                    onChange={(e) => setField('maxBufferSize', Number(e.target.value))}
                  >
                    <option value={100}>100 packets</option>
                    <option value={300}>300 packets (Default)</option>
                    <option value={500}>500 packets</option>
                    <option value={1000}>1,000 packets</option>
                  </select>
                  <span className="bx-field-hint">In-memory live packet table window.</span>
                </div>
              </div>
            </div>
          </section>

          {/* 3. Built-In OWASP / L4 Threat Signature Engine */}
          <section className="bx-panel bx-config-card span-2">
            <div className="bx-config-card-head">
              <ShieldAlert size={17} className="bx-accent-icon" />
              <div>
                <h3>Built-In Threat Signature Engine (OWASP CRS &amp; L4)</h3>
                <p className="bx-panel-sub">
                  Real-time deep packet inspection signatures evaluated alongside your custom ACL
                  rules
                </p>
              </div>
            </div>

            <div className="bx-sig-list">
              {SIGNATURE_ITEMS.map((sig) => {
                const enabled = config.signatures?.[sig.key] !== false;
                return (
                  <div key={sig.key} className="bx-sig-row">
                    <div className="bx-sig-meta">
                      <div className="bx-sig-title-row">
                        <span className="bx-rule-tag mono">{sig.code}</span>
                        <strong>{sig.title}</strong>
                        <span
                          className={`bx-sev-pill mono sev-${sig.severity.toLowerCase()}`}
                        >
                          {sig.severity}
                        </span>
                      </div>
                      <p>{sig.desc}</p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={enabled}
                      className={`bx-switch ${enabled ? 'on' : ''}`}
                      onClick={() => setNested('signatures', sig.key, !enabled)}
                    >
                      <span className="bx-switch-thumb" />
                    </button>
                  </div>
                );
              })}
            </div>
          </section>

          {/* 4. Rate Limiting & DoS Protection */}
          <section className="bx-panel bx-config-card span-2">
            <div className="bx-config-card-head">
              <Gauge size={17} className="bx-accent-icon" />
              <div>
                <h3>Per-IP Burst Rate Limiting &amp; DoS Protection</h3>
                <p className="bx-panel-sub">
                  Automatically rate-limit external source IPs exceeding packet velocity thresholds
                </p>
              </div>
            </div>

            <div className="bx-config-body">
              <div className="bx-toggle-row">
                <div>
                  <div className="bx-toggle-title">Enable Per-Source-IP Rate Limiter</div>
                  <div className="bx-toggle-desc">
                    Tracks inbound packet rates per remote IP over a sliding time window.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={config.rateLimiting?.enabled}
                  className={`bx-switch ${config.rateLimiting?.enabled ? 'on' : ''}`}
                  onClick={() =>
                    setNested('rateLimiting', 'enabled', !config.rateLimiting?.enabled)
                  }
                >
                  <span className="bx-switch-thumb" />
                </button>
              </div>

              <div className="bx-form-grid-2">
                <div className="bx-field">
                  <label>Max Packets / Second (per Source IP)</label>
                  <input
                    type="number"
                    min="5"
                    max="10000"
                    className="mono"
                    disabled={!config.rateLimiting?.enabled}
                    value={config.rateLimiting?.maxPacketsPerSecond ?? 120}
                    onChange={(e) =>
                      setNested('rateLimiting', 'maxPacketsPerSecond', Number(e.target.value))
                    }
                  />
                </div>

                <div className="bx-field">
                  <label>Sliding Evaluation Window (Seconds)</label>
                  <input
                    type="number"
                    min="1"
                    max="300"
                    className="mono"
                    disabled={!config.rateLimiting?.enabled}
                    value={config.rateLimiting?.windowSeconds ?? 10}
                    onChange={(e) =>
                      setNested('rateLimiting', 'windowSeconds', Number(e.target.value))
                    }
                  />
                </div>
              </div>
            </div>
          </section>
          {/* 5. Gemini AI DPI — Autonomous IDS & IPS Engine */}
          <section className="bx-panel bx-config-card span-2">
            <div className="bx-config-card-head-between">
              <div className="bx-config-card-head">
                <Sparkles size={17} className="bx-accent-icon" />
                <div>
                  <h3>Gemini AI Deep Packet Inspection (Autonomous IDS / IPS)</h3>
                  <p className="bx-panel-sub">
                    Uses Google Gemini API to inspect suspicious payloads, detect obfuscated attacks,
                    and autonomously enforce BLOCK rules
                  </p>
                </div>
              </div>

              <span className={`bx-capture-pill ${aiDiag?.configured ? 'live' : 'paused'}`}>
                <span className="bx-pulse-dot" />
                {aiDiag?.configured ? 'GEMINI API KEY READY' : 'SET GEMINI_API_KEY IN server/.env'}
              </span>
            </div>

            <div className="bx-config-body">
              <div className="bx-toggle-row">
                <div>
                  <div className="bx-toggle-title">Enable Autonomous Gemini AI DPI</div>
                  <div className="bx-toggle-desc">
                    Automatically inspects high-interest HTTP, DNS, and flagged packets in the
                    background without blocking NIC throughput.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={Boolean(config.aiEngine?.enabled)}
                  className={`bx-switch ${config.aiEngine?.enabled ? 'on' : ''}`}
                  onClick={() =>
                    setNested('aiEngine', 'enabled', !config.aiEngine?.enabled)
                  }
                >
                  <span className="bx-switch-thumb" />
                </button>
              </div>

              <div className="bx-field">
                <label>AI Defense Mode</label>
                <div className="bx-mode-cards">
                  <button
                    type="button"
                    className={`bx-mode-card ${
                      (config.aiEngine?.mode || 'IPS') === 'IPS' ? 'active' : ''
                    }`}
                    onClick={() => setNested('aiEngine', 'mode', 'IPS')}
                  >
                    <strong>Autonomous IPS (Detect &amp; Auto-Block)</strong>
                    <span>
                      Creates live BLOCK ACL rules (and optional OS firewall rules) when confidence
                      exceeds threshold.
                    </span>
                  </button>
                  <button
                    type="button"
                    className={`bx-mode-card ${config.aiEngine?.mode === 'IDS' ? 'active' : ''}`}
                    onClick={() => setNested('aiEngine', 'mode', 'IDS')}
                  >
                    <strong>IDS Only (Detect &amp; Alert)</strong>
                    <span>
                      Logs AI threat verdicts and SOC explanations in waf_db without auto-blocking.
                    </span>
                  </button>
                </div>
              </div>

              <div className="bx-form-grid-3">
                <div className="bx-field">
                  <label>Gemini Model</label>
                  <select
                    className="bx-select-input mono"
                    value={config.aiEngine?.model || 'gemini-helium'}
                    onChange={(e) => setNested('aiEngine', 'model', e.target.value)}
                  >
                    <option value="gemini-helium">gemini-helium (Fast Default)</option>
                    <option value="gemini-3.5-flash-lite">
                      gemini-3.5-flash-lite (Ultra-Fast / Low Cost)
                    </option>
                    <option value="gemini-4-neon">gemini-4-neon (Frontier Deep DPI)</option>
                  </select>
                </div>

                <div className="bx-field">
                  <label>IPS Auto-Block Threshold (%)</label>
                  <input
                    type="number"
                    min="50"
                    max="99"
                    className="mono"
                    value={config.aiEngine?.confidenceThreshold ?? 85}
                    onChange={(e) =>
                      setNested('aiEngine', 'confidenceThreshold', Number(e.target.value))
                    }
                  />
                </div>

                <div className="bx-field">
                  <label>Max AI Calls / Minute</label>
                  <input
                    type="number"
                    min="1"
                    max="60"
                    className="mono"
                    value={config.aiEngine?.maxAnalysesPerMinute ?? 12}
                    onChange={(e) =>
                      setNested('aiEngine', 'maxAnalysesPerMinute', Number(e.target.value))
                    }
                  />
                </div>
              </div>

              <div className="bx-checkbox-row">
                <label className="bx-checkbox">
                  <input
                    type="checkbox"
                    checked={config.aiEngine?.autoCreateAclRule !== false}
                    onChange={(e) =>
                      setNested('aiEngine', 'autoCreateAclRule', e.target.checked)
                    }
                  />
                  <span>Auto-create BLOCK ACL rule in waf_db</span>
                </label>

                <label className="bx-checkbox">
                  <input
                    type="checkbox"
                    checked={Boolean(config.aiEngine?.autoOsBlock)}
                    onChange={(e) => setNested('aiEngine', 'autoOsBlock', e.target.checked)}
                  />
                  <span>Also enforce Windows Firewall OS block (requires Administrator)</span>
                </label>
              </div>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
