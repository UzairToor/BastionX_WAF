import { useEffect, useRef, useState } from 'react';
import Sidebar from './components/Sidebar';
import DashboardView from './components/DashboardView';
import AclRulesView from './components/AclRulesView';
import ConfigurationsView from './components/ConfigurationsView';
import SettingsView from './components/SettingsView';
import {
  fetchHealth,
  fetchLogs,
  fetchNicInterfaces,
  startNicCapture,
  stopNicCapture,
  setOsEnforcement,
  fetchAiStatus,
  toggleAiEngine,
  fetchAiInsights,
} from './services/api';
import { normalizeBackendLog } from './utils/packetStream';
import './App.css';

const MAX_BUFFER = 300;
const SERIES_LENGTH = 30;

function formatClockLabel(date = new Date()) {
  const hh = String(date.getHours()).padStart(2, '0');
  const mm = String(date.getMinutes()).padStart(2, '0');
  const ss = String(date.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

function buildEmptySeries() {
  const now = Date.now();
  const points = [];
  for (let i = SERIES_LENGTH - 1; i >= 0; i -= 1) {
    points.push({
      label: formatClockLabel(new Date(now - i * 1000)),
      allowed: 0,
      blocked: 0,
      flagged: 0,
    });
  }
  return points;
}

export default function App({ user, onSignOut }) {
  const [activeTab, setActiveTab] = useState('dashboard');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [health, setHealth] = useState(null);
  const [isLive, setIsLive] = useState(true);
  const [feedMode, setFeedMode] = useState('nic'); // 'nic' | 'db'

  const [interfaces, setInterfaces] = useState([]);
  const [nicStatus, setNicStatus] = useState(null);
  const [nicError, setNicError] = useState('');
  const [aiStatus, setAiStatus] = useState(null);
  const [aiInsights, setAiInsights] = useState([]);

  const [packets, setPackets] = useState([]);
  const [liveTotals, setLiveTotals] = useState({
    captured: 0,
    allowed: 0,
    blocked: 0,
    flagged: 0,
    totalBytes: 0,
    latencySum: 0,
    uniqueIps: 0,
  });
  const [trafficSeries, setTrafficSeries] = useState(() => buildEmptySeries());

  const pendingCountsRef = useRef({ allowed: 0, blocked: 0, flagged: 0 });
  const uniqueIpsRef = useRef(new Set());
  const isLiveRef = useRef(isLive);
  const feedModeRef = useRef(feedMode);

  useEffect(() => {
    isLiveRef.current = isLive;
  }, [isLive]);

  useEffect(() => {
    feedModeRef.current = feedMode;
  }, [feedMode]);

  const resetDashboardTelemetry = () => {
    setPackets([]);
    uniqueIpsRef.current.clear();
    pendingCountsRef.current = { allowed: 0, blocked: 0, flagged: 0 };
    setLiveTotals({
      captured: 0,
      allowed: 0,
      blocked: 0,
      flagged: 0,
      totalBytes: 0,
      latencySum: 0,
      uniqueIps: 0,
    });
    setTrafficSeries(buildEmptySeries());
  };

  // Load real host NIC interfaces + status
  async function loadNicInterfaces() {
    try {
      const data = await fetchNicInterfaces();
      setInterfaces(data.interfaces || []);
      setNicStatus(data.status || null);
      setNicError(data.status?.lastError || '');
    } catch (err) {
      setNicError(err.response?.data?.details || err.response?.data?.error || 'Could not query host NICs');
    }
  }

  useEffect(() => {
    loadNicInterfaces();
    fetchAiStatus().then(setAiStatus).catch(() => {});
    fetchAiInsights(20).then(setAiInsights).catch(() => {});
  }, []);

  // Poll backend health
  useEffect(() => {
    let active = true;

    async function checkHealth() {
      try {
        const data = await fetchHealth();
        if (active) {
          setHealth(data);
          if (data.nic) {
            setNicStatus(data.nic);
            setNicError(data.nic.lastError || '');
          }
        }
      } catch {
        if (active) setHealth(null);
      }
    }

    checkHealth();
    const timer = setInterval(checkHealth, 6000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  // Real-time Server-Sent Events (SSE) stream directly from the host NIC (Npcap)
  useEffect(() => {
    const es = new EventSource('/api/nic/stream', { withCredentials: true });

    es.addEventListener('init', (event) => {
      try {
        const payload = JSON.parse(event.data);
        if (payload.status) {
          setNicStatus(payload.status);
          setNicError(payload.status.lastError || '');
          if (payload.status.stats) {
            setLiveTotals({
              captured: payload.status.stats.captured || 0,
              allowed: payload.status.stats.allowed || 0,
              blocked: payload.status.stats.blocked || 0,
              flagged: payload.status.stats.flagged || 0,
              totalBytes: payload.status.stats.totalBytes || 0,
              latencySum: payload.status.stats.latencySum || 0,
              uniqueIps: payload.status.stats.uniqueIps || 0,
            });
          }
        }
        if (feedModeRef.current === 'nic' && Array.isArray(payload.packets)) {
          payload.packets.forEach((p) => {
            if (p.sourceIp) uniqueIpsRef.current.add(p.sourceIp);
          });
          setPackets(payload.packets.map((p) => ({ ...p, isNew: false })));
        }
      } catch {
        // Ignore malformed init frames
      }
    });

    es.addEventListener('packet', (event) => {
      try {
        const pkt = JSON.parse(event.data);
        if (pkt.actionTaken === 'ALLOWED') pendingCountsRef.current.allowed += 1;
        else if (pkt.actionTaken === 'BLOCKED') pendingCountsRef.current.blocked += 1;
        else pendingCountsRef.current.flagged += 1;

        if (pkt.sourceIp) uniqueIpsRef.current.add(pkt.sourceIp);
        setLiveTotals((prev) => ({
          captured: prev.captured + 1,
          allowed: prev.allowed + (pkt.actionTaken === 'ALLOWED' ? 1 : 0),
          blocked: prev.blocked + (pkt.actionTaken === 'BLOCKED' ? 1 : 0),
          flagged:
            prev.flagged +
            (pkt.actionTaken !== 'ALLOWED' && pkt.actionTaken !== 'BLOCKED' ? 1 : 0),
          totalBytes: prev.totalBytes + (pkt.packetSize || 0),
          latencySum: prev.latencySum + (pkt.latencyMs || 0),
          uniqueIps: Math.max(prev.uniqueIps, uniqueIpsRef.current.size),
        }));

        if (!isLiveRef.current || feedModeRef.current !== 'nic') return;

        setPackets((prev) => {
          const aged = prev.map((p) => (p.isNew ? { ...p, isNew: false } : p));
          return [{ ...pkt, isNew: true }, ...aged].slice(0, MAX_BUFFER);
        });
      } catch {
        // Ignore malformed packet frames
      }
    });

    es.addEventListener('cleared', (event) => {
      try {
        const st = JSON.parse(event.data);
        setNicStatus(st);
      } catch {
        // Ignore parse error
      }
      resetDashboardTelemetry();
    });

    es.addEventListener('ai_insight', (event) => {
      try {
        const insight = JSON.parse(event.data);
        setAiInsights((prev) => [
          insight,
          ...prev.filter((item) => item._id !== insight._id),
        ].slice(0, 30));
        fetchAiStatus().then(setAiStatus).catch(() => {});
      } catch {
        // Ignore parse error
      }
    });

    es.addEventListener('ping', (event) => {
      try {
        const st = JSON.parse(event.data);
        setNicStatus(st);
        setNicError(st.lastError || '');
        if (st.stats) {
          setLiveTotals({
            captured: st.stats.captured || 0,
            allowed: st.stats.allowed || 0,
            blocked: st.stats.blocked || 0,
            flagged: st.stats.flagged || 0,
            totalBytes: st.stats.totalBytes || 0,
            latencySum: st.stats.latencySum || 0,
            uniqueIps: st.stats.uniqueIps || 0,
          });
        }
      } catch {
        // Ignore heartbeat parse error
      }
    });

    return () => {
      es.close();
    };
  }, []);

  // Rolling 1-second real packet throughput chart ticker
  useEffect(() => {
    const chartTimer = setInterval(() => {
      const snapshot = { ...pendingCountsRef.current };
      pendingCountsRef.current = { allowed: 0, blocked: 0, flagged: 0 };

      setTrafficSeries((prev) => [
        ...prev.slice(1),
        {
          label: formatClockLabel(new Date()),
          allowed: snapshot.allowed,
          blocked: snapshot.blocked,
          flagged: snapshot.flagged,
        },
      ]);
    }, 1000);

    return () => clearInterval(chartTimer);
  }, []);

  // Poll MongoDB waf_db history when user switches to 'db' mode
  useEffect(() => {
    if (feedMode !== 'db') return undefined;
    let active = true;

    async function loadDbLogs() {
      try {
        const docs = await fetchLogs({ limit: 150 });
        if (active && Array.isArray(docs)) {
          setPackets(docs.map(normalizeBackendLog));
        }
      } catch {
        // Ignore transient fetch failure
      }
    }

    loadDbLogs();
    const timer = setInterval(loadDbLogs, 3500);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [feedMode]);

  const handleSelectInterface = async (deviceName) => {
    try {
      setNicError('');
      const st = await startNicCapture(deviceName);
      setNicStatus(st);
      setNicError(st.lastError || '');
      setPackets([]);
      setIsLive(true);
    } catch (err) {
      setNicError(err.response?.data?.error || 'Failed to attach to selected NIC');
    }
  };

  const handleToggleLive = async () => {
    const next = !isLive;
    setIsLive(next);
    if (next && !nicStatus?.capturing) {
      await handleSelectInterface(nicStatus?.activeInterface?.deviceName || null);
    } else if (!next && nicStatus?.capturing) {
      try {
        const st = await stopNicCapture();
        setNicStatus(st);
      } catch {
        // Keep UI paused even if stop call fails
      }
    }
  };

  const handleToggleOsEnforcement = async () => {
    try {
      const st = await setOsEnforcement(!nicStatus?.enforceOsBlock);
      setNicStatus(st);
      setNicError(st.lastError || '');
    } catch (err) {
      setNicError(err.response?.data?.error || 'Failed to toggle OS Firewall enforcement');
    }
  };

  const handleToggleAi = async () => {
    try {
      const nextEnabled = !aiStatus?.enabled;
      const st = await toggleAiEngine(nextEnabled);
      setAiStatus(st);
    } catch (err) {
      setNicError(err.response?.data?.error || 'Failed to toggle Gemini AI engine');
    }
  };

  const handleChangeFeedMode = (mode) => {
    setFeedMode(mode);
    if (mode === 'nic') {
      loadNicInterfaces();
    }
  };

  return (
    <div className="bx-shell">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        health={health}
        nicStatus={nicStatus}
        isLive={Boolean(isLive && nicStatus?.capturing)}
        packetCount={feedMode === 'nic' ? liveTotals.captured : packets.length}
        user={user}
        onSignOut={onSignOut}
      />

      <main className="bx-main">
        {activeTab === 'dashboard' ? (
          <DashboardView
            packets={packets}
            liveTotals={liveTotals}
            trafficSeries={trafficSeries}
            isLive={Boolean(isLive && nicStatus?.capturing)}
            onToggleLive={handleToggleLive}
            feedMode={feedMode}
            onChangeFeedMode={handleChangeFeedMode}
            onClearPackets={() => setPackets([])}
            health={health}
            interfaces={interfaces}
            nicStatus={nicStatus}
            nicError={nicError}
            aiStatus={aiStatus}
            aiInsights={aiInsights}
            onAiInsightCreated={(insight) => {
              setAiInsights((prev) => [
                insight,
                ...prev.filter((item) => item._id !== insight._id),
              ].slice(0, 30));
              fetchAiStatus().then(setAiStatus).catch(() => {});
            }}
            onSelectInterface={handleSelectInterface}
            onRetryCapture={() =>
              handleSelectInterface(nicStatus?.activeInterface?.deviceName || null)
            }
            onToggleOsEnforcement={handleToggleOsEnforcement}
            onToggleAi={handleToggleAi}
          />
        ) : activeTab === 'acl' ? (
          <AclRulesView interfaces={interfaces} nicStatus={nicStatus} />
        ) : activeTab === 'configurations' ? (
          <ConfigurationsView
            interfaces={interfaces}
            onNicStatusUpdate={(st) => setNicStatus(st)}
            onAiStatusUpdate={(st) => setAiStatus(st)}
          />
        ) : (
          <SettingsView
            user={user}
            onSignOut={onSignOut}
            onLogsCleared={resetDashboardTelemetry}
          />
        )}
      </main>
    </div>
  );
}
