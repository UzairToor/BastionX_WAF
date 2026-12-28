import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Play,
  Pause,
  Download,
  Trash2,
  ShieldCheck,
  ShieldX,
  AlertTriangle,
  Activity,
  Wifi,
  ChevronRight,
  Database,
  Radio,
  Network,
  RefreshCw,
  Shield,
  Lock,
  Unlock,
  ArrowUp,
  ArrowDown,
  ArrowUpDown,
} from 'lucide-react';
import TrafficChart from './TrafficChart';
import ProtocolBreakdown from './ProtocolBreakdown';
import PacketFilterBar from './PacketFilterBar';
import PacketInspectorDrawer from './PacketInspectorDrawer';
import {
  INITIAL_FILTERS,
  filterPackets,
  formatTimeMs,
  formatBytes,
  exportPacketsAsCSV,
} from '../utils/packetStream';

function compareIp(a = '', b = '') {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  if (pa.length === 4 && pb.length === 4 && !pa.some(Number.isNaN) && !pb.some(Number.isNaN)) {
    for (let i = 0; i < 4; i += 1) {
      if (pa[i] !== pb[i]) return pa[i] - pb[i];
    }
    return 0;
  }
  return a.localeCompare(b);
}

const SORT_COLUMNS = [
  { key: 'actionTaken', label: 'Verdict' },
  { key: 'timestamp', label: 'Timestamp' },
  { key: 'source', label: 'Source IP : Port' },
  { key: 'destination', label: 'Dest IP : Port' },
  { key: 'protocol', label: 'Protocol' },
  { key: 'info', label: 'Request / Packet Info' },
  { key: 'headers', label: 'Headers' },
  { key: 'packetSize', label: 'Size' },
];

export default function DashboardView({
  packets,
  trafficSeries,
  isLive,
  onToggleLive,
  feedMode,
  onChangeFeedMode,
  onClearPackets,
  health,
  interfaces,
  nicStatus,
  nicError,
  onSelectInterface,
  onRetryCapture,
  onToggleOsEnforcement,
}) {
  const [filters, setFilters] = useState(INITIAL_FILTERS);
  const [selectedPacket, setSelectedPacket] = useState(null);
  const [sortConfig, setSortConfig] = useState({ key: 'timestamp', direction: 'desc' });

  // Auto-freeze table view when user scrolls down so incoming packets never shift scroll position
  const tableScrollRef = useRef(null);
  const [isViewFrozen, setIsViewFrozen] = useState(false);
  const [frozenSnapshot, setFrozenSnapshot] = useState(null);
  const [queuedCount, setQueuedCount] = useState(0);
  const lastSeenHeadIdRef = useRef(null);

  // Track how many new packets arrived while the table view is frozen
  useEffect(() => {
    const headId = packets[0]?.id || null;
    if (!isViewFrozen) {
      lastSeenHeadIdRef.current = headId;
      setQueuedCount(0);
      return;
    }

    if (headId && headId !== lastSeenHeadIdRef.current) {
      const prevIdx = lastSeenHeadIdRef.current
        ? packets.findIndex((p) => p.id === lastSeenHeadIdRef.current)
        : -1;
      const added = prevIdx > 0 ? prevIdx : 1;
      setQueuedCount((c) => c + added);
      lastSeenHeadIdRef.current = headId;
    }
  }, [packets, isViewFrozen]);

  // Reset freeze state if buffer is explicitly cleared or feed mode changes
  useEffect(() => {
    if (packets.length === 0) {
      setIsViewFrozen(false);
      setFrozenSnapshot(null);
      setQueuedCount(0);
    }
  }, [packets.length, feedMode]);

  const freezeTableView = () => {
    if (!isViewFrozen) {
      setFrozenSnapshot(packets.map((p) => ({ ...p, isNew: false })));
      lastSeenHeadIdRef.current = packets[0]?.id || null;
      setQueuedCount(0);
      setIsViewFrozen(true);
    }
  };

  const unfreezeTableView = (scrollToTop = false) => {
    setIsViewFrozen(false);
    setFrozenSnapshot(null);
    setQueuedCount(0);
    lastSeenHeadIdRef.current = packets[0]?.id || null;
    if (scrollToTop && tableScrollRef.current) {
      tableScrollRef.current.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const handleTableScroll = (e) => {
    const scrollTop = e.currentTarget.scrollTop;
    if (scrollTop > 12 && !isViewFrozen) {
      freezeTableView();
    } else if (scrollTop <= 4 && isViewFrozen) {
      unfreezeTableView(false);
    }
  };

  const handleFilterChange = (key, value) => {
    setFilters((prev) => ({ ...prev, [key]: value }));
  };

  const handleResetFilters = () => {
    setFilters(INITIAL_FILTERS);
  };

  const activeTableSource = isViewFrozen && frozenSnapshot ? frozenSnapshot : packets;

  const filteredPackets = useMemo(
    () => filterPackets(activeTableSource, filters),
    [activeTableSource, filters]
  );

  const handleSort = (colKey) => {
    setSortConfig((prev) => {
      if (prev.key === colKey) {
        return { key: colKey, direction: prev.direction === 'asc' ? 'desc' : 'asc' };
      }
      const defaultDir = colKey === 'timestamp' || colKey === 'packetSize' ? 'desc' : 'asc';
      return { key: colKey, direction: defaultDir };
    });
  };

  const sortedPackets = useMemo(() => {
    const list = [...filteredPackets];
    const dir = sortConfig.direction === 'asc' ? 1 : -1;

    list.sort((a, b) => {
      let cmp = 0;
      switch (sortConfig.key) {
        case 'actionTaken':
          cmp = (a.actionTaken || '').localeCompare(b.actionTaken || '');
          break;
        case 'timestamp':
          cmp = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
          break;
        case 'source':
          cmp = compareIp(a.sourceIp, b.sourceIp) || (a.sourcePort || 0) - (b.sourcePort || 0);
          break;
        case 'destination':
          cmp =
            compareIp(a.destinationIp, b.destinationIp) ||
            (a.destinationPort || 0) - (b.destinationPort || 0);
          break;
        case 'protocol':
          cmp = (a.protocol || '').localeCompare(b.protocol || '');
          break;
        case 'info':
          cmp = (a.path || a.reason || '').localeCompare(b.path || b.reason || '');
          break;
        case 'headers':
          cmp = Object.keys(a.headers || {}).length - Object.keys(b.headers || {}).length;
          break;
        case 'packetSize':
          cmp = (a.packetSize || 0) - (b.packetSize || 0);
          break;
        default:
          cmp = 0;
      }
      return cmp * dir;
    });

    return list;
  }, [filteredPackets, sortConfig]);

  const kpis = useMemo(() => {
    let allowed = 0;
    let blocked = 0;
    let flagged = 0;
    let totalBytes = 0;
    let latencySum = 0;
    const uniqueIps = new Set();

    for (const p of packets) {
      if (p.actionTaken === 'ALLOWED') allowed += 1;
      else if (p.actionTaken === 'BLOCKED') blocked += 1;
      else flagged += 1;
      totalBytes += p.packetSize || 0;
      latencySum += p.latencyMs || 0;
      uniqueIps.add(p.sourceIp);
    }

    const total = packets.length;
    const blockRate = total ? ((blocked / total) * 100).toFixed(1) : '0.0';
    const allowRate = total ? ((allowed / total) * 100).toFixed(1) : '0.0';
    const avgLatency = total ? (latencySum / total).toFixed(2) : '0.00';

    const recentIntervals = trafficSeries.slice(-5);
    const pktPerSec = recentIntervals.length
      ? (
          recentIntervals.reduce((acc, s) => acc + s.allowed + s.blocked + s.flagged, 0) /
          recentIntervals.length
        ).toFixed(1)
      : '0.0';

    return {
      total,
      allowed,
      blocked,
      flagged,
      blockRate,
      allowRate,
      totalBytes,
      avgLatency,
      uniqueIps: uniqueIps.size,
      pktPerSec,
    };
  }, [packets, trafficSeries]);

  const dbOnline = health?.database?.status === 'connected';
  const activeDeviceName = nicStatus?.activeInterface?.deviceName || '';

  return (
    <div className="bx-dashboard">
      {/* Top Enterprise Header Bar */}
      <header className="bx-topbar">
        <div className="bx-topbar-left">
          <div className="bx-breadcrumb mono">
            BASTIONX / <span>LIVE NIC PACKET MONITOR</span>
          </div>
          <div className="bx-title-row">
            <h1>Host Packet Telemetry</h1>
            <span className={`bx-capture-pill ${isLive ? 'live' : 'paused'}`}>
              <span className="bx-pulse-dot" />
              {isLive
                ? `NIC LIVE · ${nicStatus?.activeInterface?.friendlyName || 'ACTIVE'}`
                : 'NIC CAPTURE PAUSED'}
            </span>
          </div>
        </div>

        <div className="bx-topbar-controls">
          {/* Real Host NIC Selector */}
          <label className="bx-nic-select" title="Select host Network Interface Card (Npcap)">
            <Network size={14} className="bx-accent-icon" />
            <select
              value={activeDeviceName}
              onChange={(e) => onSelectInterface(e.target.value)}
              aria-label="Host Network Interface Card"
            >
              {interfaces.length === 0 ? (
                <option value="">Detecting NICs...</option>
              ) : (
                interfaces.map((iface) => (
                  <option key={iface.deviceName} value={iface.deviceName}>
                    {iface.friendlyName}
                    {iface.ipv4 ? ` (${iface.ipv4})` : ''}
                  </option>
                ))
              )}
            </select>
          </label>

          {/* Feed Source Switcher */}
          <div className="bx-segmented" role="group" aria-label="Telemetry source">
            <button
              type="button"
              className={feedMode === 'nic' ? 'active' : ''}
              onClick={() => onChangeFeedMode('nic')}
              title="Real-time live packets directly from your host NIC"
            >
              <Radio size={13} /> Live NIC
            </button>
            <button
              type="button"
              className={feedMode === 'db' ? 'active' : ''}
              onClick={() => onChangeFeedMode('db')}
              title="Persisted packet history stored in MongoDB waf_db"
            >
              <Database size={13} /> waf_db Logs
            </button>
          </div>

          <button
            type="button"
            className={`bx-btn ${nicStatus?.enforceOsBlock ? 'bx-btn-primary' : 'bx-btn-secondary'}`}
            onClick={onToggleOsEnforcement}
            title="Actively block matched source IPs via Windows Firewall (requires Administrator)"
          >
            <Shield size={14} />
            {nicStatus?.enforceOsBlock ? 'OS Block: ON' : 'OS Block: OFF'}
          </button>

          <button
            type="button"
            className={`bx-btn ${isLive ? 'bx-btn-warn' : 'bx-btn-primary'}`}
            onClick={onToggleLive}
          >
            {isLive ? <Pause size={14} /> : <Play size={14} />}
            {isLive ? 'Stop NIC' : 'Start NIC'}
          </button>

          <button
            type="button"
            className="bx-btn bx-btn-secondary"
            onClick={() => exportPacketsAsCSV(sortedPackets)}
            disabled={sortedPackets.length === 0}
            title="Export currently filtered packets to CSV"
          >
            <Download size={14} />
            Export CSV
          </button>

          <button
            type="button"
            className="bx-btn bx-btn-ghost"
            onClick={onClearPackets}
            title="Clear display buffer"
          >
            <Trash2 size={14} />
          </button>
        </div>
      </header>

      {/* Main Scrollable Content Area */}
      <div className="bx-dashboard-scroll">
        {/* Real NIC Permission / Driver Alert Banner */}
        {nicError && (
          <div className="bx-nic-alert" role="alert">
            <div className="bx-nic-alert-body">
              <AlertTriangle size={16} className="txt-warn" />
              <div>
                <strong>NIC Capture Notice:</strong> {nicError}
                {nicError.toLowerCase().includes('permission') ||
                nicError.toLowerCase().includes('admin') ? (
                  <span className="bx-nic-alert-tip">
                    {' '}
                    Run your terminal as <strong>Administrator</strong> and start{' '}
                    <code className="mono">npm run dev</code> so Npcap can attach directly to your
                    host NIC.
                  </span>
                ) : null}
              </div>
            </div>
            <button type="button" className="bx-btn bx-btn-secondary bx-btn-sm" onClick={onRetryCapture}>
              <RefreshCw size={13} /> Retry NIC
            </button>
          </div>
        )}

        {/* KPI Metric Strip */}
        <section className="bx-kpi-grid" aria-label="Key Security Metrics">
          <div className="bx-kpi-card">
            <div className="bx-kpi-head">
              <span>Packets Captured</span>
              <Activity size={16} className="bx-accent-icon" />
            </div>
            <div className="bx-kpi-value mono">{kpis.total.toLocaleString()}</div>
            <div className="bx-kpi-foot">
              <span className="bx-kpi-highlight mono">{kpis.pktPerSec} pkt/s</span>
              <span>{kpis.uniqueIps} unique source IPs</span>
            </div>
          </div>

          <div className="bx-kpi-card kpi-allow">
            <div className="bx-kpi-head">
              <span>Allowed Traffic</span>
              <ShieldCheck size={16} className="txt-allow" />
            </div>
            <div className="bx-kpi-value mono">{kpis.allowed.toLocaleString()}</div>
            <div className="bx-kpi-foot">
              <span className="txt-allow mono">{kpis.allowRate}%</span>
              <span>Passed inspection rules</span>
            </div>
          </div>

          <div className="bx-kpi-card kpi-block">
            <div className="bx-kpi-head">
              <span>Blocked Threats</span>
              <ShieldX size={16} className="txt-block" />
            </div>
            <div className="bx-kpi-value mono">{kpis.blocked.toLocaleString()}</div>
            <div className="bx-kpi-foot">
              <span className="txt-block mono">{kpis.blockRate}%</span>
              <span>
                {nicStatus?.stats?.osBlocksApplied
                  ? `${nicStatus.stats.osBlocksApplied} OS firewall blocks`
                  : 'Flagged by BastionX'}
              </span>
            </div>
          </div>

          <div className="bx-kpi-card kpi-warn">
            <div className="bx-kpi-head">
              <span>Flagged / Rate-Limited</span>
              <AlertTriangle size={16} className="txt-warn" />
            </div>
            <div className="bx-kpi-value mono">{kpis.flagged.toLocaleString()}</div>
            <div className="bx-kpi-foot">
              <span className="mono">{kpis.avgLatency} ms</span>
              <span>Avg inspection latency</span>
            </div>
          </div>

          <div className="bx-kpi-card">
            <div className="bx-kpi-head">
              <span>Inspected Volume</span>
              <Wifi size={16} className="bx-accent-icon" />
            </div>
            <div className="bx-kpi-value mono">{formatBytes(kpis.totalBytes)}</div>
            <div className="bx-kpi-foot">
              <span className={`bx-db-inline ${dbOnline ? 'online' : 'offline'}`}>
                {dbOnline ? 'waf_db synced' : 'waf_db offline'}
              </span>
            </div>
          </div>
        </section>

        {/* Real-Time Telemetry & Protocol Breakdown Row */}
        <section className="bx-analytics-row">
          <TrafficChart series={trafficSeries} isLive={isLive} />
          <ProtocolBreakdown
            packets={packets}
            activeProtocol={filters.protocol}
            activeDestPort={filters.destinationPort}
            onSelectProtocol={(proto) => handleFilterChange('protocol', proto)}
            onSelectDestPort={(port) => handleFilterChange('destinationPort', port)}
          />
        </section>

        {/* Multi-Dimensional Packet Filter Bar */}
        <PacketFilterBar
          filters={filters}
          onChangeFilter={handleFilterChange}
          onReset={handleResetFilters}
          totalCount={packets.length}
          filteredCount={filteredPackets.length}
        />

        {/* Live Packet Stream Table */}
        <section className="bx-panel bx-table-panel">
          <div className="bx-table-head-bar">
            <div>
              <h3>Live NIC Packet Stream</h3>
              <p className="bx-panel-sub">
                Real-time L3/L4/L7 packets from{' '}
                <strong className="mono">
                  {nicStatus?.activeInterface?.friendlyName || 'Host NIC'}
                </strong>{' '}
                &middot; Scroll down to auto-freeze view while packets keep arriving
              </p>
            </div>

            <div className="bx-table-head-actions">
              {isViewFrozen ? (
                <button
                  type="button"
                  className="bx-jump-live-btn mono"
                  onClick={() => unfreezeTableView(true)}
                  title="Return to top and resume live scrolling"
                >
                  <Lock size={12} />
                  <span>
                    VIEW FROZEN{queuedCount > 0 ? ` · +${queuedCount} new` : ''}
                  </span>
                  <ArrowUp size={13} />
                  <span>Jump to Live</span>
                </button>
              ) : (
                <button
                  type="button"
                  className="bx-btn bx-btn-ghost bx-btn-sm"
                  onClick={freezeTableView}
                  disabled={packets.length === 0}
                  title="Freeze table rows while new packets continue arriving in background"
                >
                  <Unlock size={12} />
                  Freeze View
                </button>
              )}

              <span className="bx-table-hint mono">
                {nicStatus?.npcapVersion || 'NPCAP LIVE'} &middot; CAP: 300
              </span>
            </div>
          </div>

          <div
            ref={tableScrollRef}
            className={`bx-table-scroll ${isViewFrozen ? 'frozen' : ''}`}
            onScroll={handleTableScroll}
          >
            <table className="bx-packet-table">
              <thead>
                <tr>
                  {SORT_COLUMNS.map((col) => {
                    const isActive = sortConfig.key === col.key;
                    return (
                      <th key={col.key} aria-sort={isActive ? (sortConfig.direction === 'asc' ? 'ascending' : 'descending') : 'none'}>
                        <button
                          type="button"
                          className={`bx-sort-th ${isActive ? 'active' : ''}`}
                          onClick={() => handleSort(col.key)}
                          title={`Sort by ${col.label}`}
                        >
                          <span>{col.label}</span>
                          {isActive ? (
                            sortConfig.direction === 'asc' ? (
                              <ArrowUp size={12} />
                            ) : (
                              <ArrowDown size={12} />
                            )
                          ) : (
                            <ArrowUpDown size={11} className="bx-sort-idle" />
                          )}
                        </button>
                      </th>
                    );
                  })}
                  <th aria-label="Inspect" />
                </tr>
              </thead>
              <tbody>
                {sortedPackets.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="bx-empty-cell">
                      {packets.length === 0
                        ? nicError
                          ? 'Waiting for Npcap NIC capture permission. Launch the server from an Administrator terminal and click Retry NIC.'
                          : feedMode === 'db'
                            ? 'No packets persisted in MongoDB waf_db yet.'
                            : 'Listening on host NIC... waiting for live network packets.'
                        : 'No packets match your current filter criteria. Try relaxing port, IP, timestamp, or header filters.'}
                    </td>
                  </tr>
                ) : (
                  sortedPackets.map((pkt) => {
                    const headerKeys = Object.keys(pkt.headers || {});
                    const primaryHeader =
                      pkt.headers?.host ||
                      pkt.headers?.sni ||
                      pkt.headers?.['dns-qname'] ||
                      pkt.headers?.['user-agent'] ||
                      (headerKeys[0] ? `${headerKeys[0]}: ${pkt.headers[headerKeys[0]]}` : '—');
                    const isSelected = selectedPacket?.id === pkt.id;

                    return (
                      <tr
                        key={pkt.id}
                        className={`${pkt.isNew ? 'bx-row-fresh' : ''} ${
                          isSelected ? 'selected' : ''
                        } row-${pkt.actionTaken.toLowerCase()}`}
                        onClick={() => setSelectedPacket(pkt)}
                      >
                        <td>
                          <span className={`bx-verdict-badge ${pkt.actionTaken.toLowerCase()}`}>
                            {pkt.actionTaken === 'RATE_LIMITED' ? 'RATE LIM' : pkt.actionTaken}
                          </span>
                        </td>

                        <td
                          className="mono bx-ts-cell"
                          title={new Date(pkt.timestamp).toLocaleString()}
                        >
                          {formatTimeMs(pkt.timestamp)}
                        </td>

                        <td className="mono bx-endpoint-cell">
                          <span className="bx-ip">{pkt.sourceIp}</span>
                          {pkt.sourcePort ? (
                            <span className="bx-port">:{pkt.sourcePort}</span>
                          ) : null}
                        </td>

                        <td className="mono bx-endpoint-cell">
                          <span className="bx-ip">{pkt.destinationIp}</span>
                          {pkt.destinationPort ? (
                            <span className="bx-port">:{pkt.destinationPort}</span>
                          ) : null}
                        </td>

                        <td>
                          <span className={`bx-proto-pill proto-${pkt.protocol.toLowerCase()} mono`}>
                            {pkt.protocol}
                          </span>
                        </td>

                        <td className="bx-info-cell">
                          <div className="bx-info-main">
                            {pkt.method && <span className="bx-method mono">{pkt.method}</span>}
                            <span className="bx-path mono" title={pkt.path || pkt.reason}>
                              {pkt.path || pkt.reason}
                            </span>
                          </div>
                          {pkt.threatCategory && (
                            <span className="bx-threat-inline">{pkt.threatCategory}</span>
                          )}
                        </td>

                        <td className="bx-headers-cell">
                          <div className="bx-header-preview mono" title={primaryHeader}>
                            <span className="bx-hdr-count">{headerKeys.length}</span>
                            <span className="bx-hdr-text">{primaryHeader}</span>
                          </div>
                        </td>

                        <td className="mono bx-size-cell">{formatBytes(pkt.packetSize)}</td>

                        <td className="bx-chevron-cell">
                          <ChevronRight size={15} />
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

      {/* Slide-Over Deep Packet Inspector */}
      <PacketInspectorDrawer
        packet={selectedPacket}
        onClose={() => setSelectedPacket(null)}
        onQuickFilter={(key, val) => {
          handleFilterChange(key, val);
          setSelectedPacket(null);
        }}
      />
    </div>
  );
}
