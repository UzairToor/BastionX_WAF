import { useEffect, useState } from 'react';
import {
  X,
  Copy,
  Check,
  Filter,
  ShieldCheck,
  ShieldX,
  AlertTriangle,
  Gauge,
  FileCode2,
  Binary,
  Terminal,
  Sparkles,
  Loader2,
  ShieldAlert,
} from 'lucide-react';
import { formatBytes, toHexDump } from '../utils/packetStream';
import { analyzePacketWithAi, enforceAiInsight } from '../services/api';

export default function PacketInspectorDrawer({
  packet,
  aiEnabled = false,
  existingInsight,
  onClose,
  onQuickFilter,
  onInsightCreated,
}) {
  const [payloadView, setPayloadView] = useState('ascii'); // ascii | hex
  const [copiedField, setCopiedField] = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState('');
  const [aiResult, setAiResult] = useState(existingInsight || null);
  const [enforcing, setEnforcing] = useState(false);

  useEffect(() => {
    setAiResult(existingInsight || null);
    setAiError('');
    setAiLoading(false);
  }, [packet?.id, existingInsight]);

  if (!packet) return null;

  async function handleAnalyzeWithGemini() {
    setAiLoading(true);
    setAiError('');
    try {
      const res = await analyzePacketWithAi(packet);
      setAiResult(res);
      if (onInsightCreated) onInsightCreated(res);
    } catch (err) {
      setAiError(err.response?.data?.error || err.message || 'Gemini AI analysis failed');
    } finally {
      setAiLoading(false);
    }
  }

  async function handleEnforceIps() {
    if (!aiResult?._id) return;
    setEnforcing(true);
    setAiError('');
    try {
      const res = await enforceAiInsight(aiResult._id);
      setAiResult(res.insight);
      if (onInsightCreated) onInsightCreated(res.insight);
    } catch (err) {
      setAiError(err.response?.data?.error || 'Failed to enforce IPS block');
    } finally {
      setEnforcing(false);
    }
  }

  const headerEntries = Object.entries(packet.headers || {});
  const verdictClass = packet.actionTaken.toLowerCase();

  const copyText = (text, label) => {
    navigator.clipboard?.writeText(text);
    setCopiedField(label);
    setTimeout(() => setCopiedField(''), 1400);
  };

  const VerdictIcon =
    packet.actionTaken === 'BLOCKED'
      ? ShieldX
      : packet.actionTaken === 'ALLOWED'
        ? ShieldCheck
        : AlertTriangle;

  return (
    <div className="bx-drawer-backdrop" onClick={onClose}>
      <aside
        className="bx-drawer"
        onClick={(e) => e.stopPropagation()}
        aria-label="Packet Deep Inspector"
      >
        {/* Drawer Header */}
        <div className="bx-drawer-head">
          <div>
            <div className="bx-drawer-eyebrow mono">
              PACKET DEEP INSPECTOR &middot; {packet.id}
            </div>
            <h3>
              <span className={`bx-verdict-badge ${verdictClass}`}>
                <VerdictIcon size={13} />
                {packet.actionTaken.replace('_', ' ')}
              </span>
              <span className={`bx-proto-pill proto-${packet.protocol.toLowerCase()} mono`}>
                {packet.protocol}
              </span>
            </h3>
          </div>

          <div className="bx-drawer-head-actions">
            <button
              type="button"
              className="bx-btn bx-btn-primary bx-btn-sm"
              onClick={handleAnalyzeWithGemini}
              disabled={aiLoading || !aiEnabled}
              title={
                aiEnabled
                  ? 'Run Gemini AI Deep Packet Inspection on this packet'
                  : 'Enable AI on the Dashboard topbar first to call the Gemini API'
              }
            >
              {aiLoading ? <Loader2 size={13} className="bx-spin" /> : <Sparkles size={13} />}
              {aiLoading ? 'Analyzing...' : aiEnabled ? 'Gemini AI DPI' : 'AI Disabled'}
            </button>
            <button
              type="button"
              className="bx-btn bx-btn-ghost bx-btn-sm"
              onClick={() => copyText(JSON.stringify(packet, null, 2), 'json')}
              title="Copy full packet JSON"
            >
              {copiedField === 'json' ? <Check size={13} /> : <Copy size={13} />}
              {copiedField === 'json' ? 'Copied' : 'JSON'}
            </button>
            <button
              type="button"
              className="bx-icon-btn"
              onClick={onClose}
              aria-label="Close inspector"
            >
              <X size={18} />
            </button>
          </div>
        </div>

        <div className="bx-drawer-body">
          {/* Gemini AI DPI Result Card */}
          {(aiError || aiResult) && (
            <div className="bx-ai-drawer-card">
              <div className="bx-section-head-inline">
                <span className="bx-section-label">
                  <Sparkles size={13} className="bx-accent-icon" /> GEMINI AI DPI VERDICT
                </span>
                {aiResult && (
                  <span className="bx-hint-mini mono">
                    {aiResult.model} &middot; {aiResult.latencyMs}ms
                  </span>
                )}
              </div>

              {aiError && <div className="bx-modal-error">{aiError}</div>}

              {aiResult && (
                <>
                  <div className="bx-ai-verdict-row">
                    <span
                      className={`bx-verdict-badge ${
                        aiResult.verdict === 'MALICIOUS'
                          ? 'blocked'
                          : aiResult.verdict === 'SUSPICIOUS'
                            ? 'logged'
                            : 'allowed'
                      }`}
                    >
                      {aiResult.verdict}
                    </span>
                    <strong className="mono">{aiResult.confidence}% confidence</strong>
                    <span className="bx-rule-tag mono">{aiResult.threatType}</span>
                  </div>

                  <p className="bx-ai-summary">{aiResult.summary}</p>

                  <div className="bx-ai-action-row">
                    {aiResult.ipsActionTaken && aiResult.ipsActionTaken !== 'NONE' ? (
                      <span className="bx-verdict-badge blocked">
                        <ShieldAlert size={12} />
                        {aiResult.ipsActionTaken === 'ACL_AND_OS_BLOCKED'
                          ? 'IPS BLOCKED (ACL + OS FW)'
                          : 'IPS BLOCK ACL CREATED'}
                      </span>
                    ) : aiResult.verdict !== 'BENIGN' ? (
                      <button
                        type="button"
                        className="bx-btn bx-btn-danger bx-btn-sm"
                        onClick={handleEnforceIps}
                        disabled={enforcing}
                      >
                        <ShieldX size={13} />
                        {enforcing ? 'Enforcing...' : 'Enforce IPS Block Rule'}
                      </button>
                    ) : (
                      <span className="bx-hint-mini">Recommended: {aiResult.recommendedAction}</span>
                    )}
                  </div>
                </>
              )}
            </div>
          )}
          {/* Threat Score & Matched Rule Summary */}
          <div className="bx-inspector-section">
            <div className="bx-threat-row">
              <div className="bx-threat-meta">
                <span className="bx-micro-label">
                  <Gauge size={12} /> THREAT SCORE
                </span>
                <strong
                  className={`mono ${
                    packet.threatScore >= 70
                      ? 'txt-block'
                      : packet.threatScore >= 30
                        ? 'txt-warn'
                        : 'txt-allow'
                  }`}
                >
                  {packet.threatScore} / 100
                </strong>
              </div>
              <div className="bx-score-bar">
                <div
                  className={`bx-score-fill ${
                    packet.threatScore >= 70
                      ? 'high'
                      : packet.threatScore >= 30
                        ? 'med'
                        : 'low'
                  }`}
                  style={{ width: `${packet.threatScore}%` }}
                />
              </div>
            </div>

            <div className="bx-reason-box">
              <div className="bx-reason-top">
                <span className="mono bx-rule-tag">{packet.ruleName || 'UNMATCHED'}</span>
                {packet.threatCategory && (
                  <span className="bx-threat-tag">{packet.threatCategory}</span>
                )}
              </div>
              <p>{packet.reason}</p>
            </div>
          </div>

          {/* L3 / L4 Network Tuple */}
          <div className="bx-inspector-section">
            <div className="bx-section-label">NETWORK &amp; TRANSPORT METADATA</div>
            <div className="bx-meta-grid">
              <div className="bx-meta-cell">
                <span>Source Endpoint</span>
                <div className="bx-meta-val-row">
                  <code className="mono">
                    {packet.sourceIp}
                    {packet.sourcePort ? `:${packet.sourcePort}` : ''}
                  </code>
                  <button
                    type="button"
                    className="bx-tiny-btn"
                    title="Filter by this Source IP"
                    onClick={() => onQuickFilter('sourceIp', packet.sourceIp)}
                  >
                    <Filter size={11} />
                  </button>
                </div>
              </div>

              <div className="bx-meta-cell">
                <span>Destination Endpoint</span>
                <div className="bx-meta-val-row">
                  <code className="mono">
                    {packet.destinationIp}
                    {packet.destinationPort ? `:${packet.destinationPort}` : ''}
                  </code>
                  {packet.destinationPort ? (
                    <button
                      type="button"
                      className="bx-tiny-btn"
                      title="Filter by this Dest Port"
                      onClick={() =>
                        onQuickFilter('destinationPort', String(packet.destinationPort))
                      }
                    >
                      <Filter size={11} />
                    </button>
                  ) : null}
                </div>
              </div>

              <div className="bx-meta-cell">
                <span>Timestamp (Local)</span>
                <code className="mono">{new Date(packet.timestamp).toLocaleString()}</code>
              </div>

              <div className="bx-meta-cell">
                <span>Interface / Direction</span>
                <code className="mono">
                  {packet.interfaceName} &middot; {packet.direction}
                </code>
              </div>

              <div className="bx-meta-cell">
                <span>Packet Size / TTL</span>
                <code className="mono">
                  {formatBytes(packet.packetSize)} &middot; TTL {packet.ttl}
                </code>
              </div>

              <div className="bx-meta-cell">
                <span>Inspection Latency</span>
                <code className="mono">{packet.latencyMs} ms</code>
              </div>

              {packet.flags?.length > 0 && (
                <div className="bx-meta-cell span-2">
                  <span>Flags / Method</span>
                  <div className="bx-flag-list">
                    {packet.method && <span className="bx-flag-pill mono">{packet.method}</span>}
                    {packet.flags.map((f) => (
                      <span key={f} className="bx-flag-pill mono">
                        {f}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Packet / HTTP Headers */}
          <div className="bx-inspector-section">
            <div className="bx-section-head-inline">
              <span className="bx-section-label">
                <FileCode2 size={13} /> PACKET &amp; REQUEST HEADERS ({headerEntries.length})
              </span>
              <span className="bx-hint-mini">Click filter icon to match header</span>
            </div>

            {headerEntries.length === 0 ? (
              <div className="bx-empty-box">No parsed headers captured for this packet.</div>
            ) : (
              <div className="bx-headers-table">
                {headerEntries.map(([key, val]) => (
                  <div key={key} className="bx-header-row">
                    <span className="bx-header-key mono">{key}</span>
                    <span className="bx-header-val mono">{String(val)}</span>
                    <div className="bx-header-actions">
                      <button
                        type="button"
                        className="bx-tiny-btn"
                        title={`Filter packets with header ${key}`}
                        onClick={() => {
                          onQuickFilter('headerKey', key);
                          onQuickFilter('headerValue', String(val).slice(0, 24));
                        }}
                      >
                        <Filter size={11} />
                      </button>
                      <button
                        type="button"
                        className="bx-tiny-btn"
                        title="Copy header value"
                        onClick={() => copyText(`${key}: ${val}`, key)}
                      >
                        {copiedField === key ? <Check size={11} /> : <Copy size={11} />}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Raw Payload / Hex Dump */}
          <div className="bx-inspector-section">
            <div className="bx-section-head-inline">
              <span className="bx-section-label">PAYLOAD INSPECTION</span>
              <div className="bx-toggle-pills">
                <button
                  type="button"
                  className={payloadView === 'ascii' ? 'active' : ''}
                  onClick={() => setPayloadView('ascii')}
                >
                  <Terminal size={12} /> ASCII
                </button>
                <button
                  type="button"
                  className={payloadView === 'hex' ? 'active' : ''}
                  onClick={() => setPayloadView('hex')}
                >
                  <Binary size={12} /> Hex Dump
                </button>
              </div>
            </div>

            <pre className="bx-payload-box mono">
              {payloadView === 'ascii'
                ? packet.payloadPreview || '(empty payload)'
                : toHexDump(packet.payloadPreview)}
            </pre>
          </div>
        </div>
      </aside>
    </div>
  );
}
