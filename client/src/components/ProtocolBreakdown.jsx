import { Network, Crosshair } from 'lucide-react';

const PROTO_COLORS = {
  HTTPS: '#2bb3a3',
  HTTP: '#56b4d3',
  TCP: '#7c93d9',
  UDP: '#9d7be8',
  DNS: '#e5a93b',
  TLS: '#3bcab9',
  ICMP: '#e07a9a',
  OTHER: '#8a9ba8',
};

export default function ProtocolBreakdown({
  packets,
  activeProtocol,
  activeDestPort,
  onSelectProtocol,
  onSelectDestPort,
}) {
  const total = packets.length || 1;

  const protoCounts = packets.reduce((acc, p) => {
    acc[p.protocol] = (acc[p.protocol] || 0) + 1;
    return acc;
  }, {});

  const sortedProtos = Object.entries(protoCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);

  const portCounts = packets.reduce((acc, p) => {
    if (p.destinationPort) {
      acc[p.destinationPort] = (acc[p.destinationPort] || 0) + 1;
    }
    return acc;
  }, {});

  const topPorts = Object.entries(portCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);

  return (
    <section className="bx-panel bx-breakdown-panel">
      <div className="bx-panel-head">
        <div className="bx-panel-title-group">
          <Network size={16} className="bx-accent-icon" />
          <div>
            <h3>Protocol Mix &amp; Target Ports</h3>
            <p className="bx-panel-sub">Click any item to quick-filter stream</p>
          </div>
        </div>
      </div>

      <div className="bx-stacked-bar" aria-label="Protocol distribution">
        {sortedProtos.map(([proto, count]) => (
          <div
            key={proto}
            className="bx-stacked-seg"
            style={{
              width: `${(count / total) * 100}%`,
              backgroundColor: PROTO_COLORS[proto] || PROTO_COLORS.OTHER,
            }}
            title={`${proto}: ${count} packets (${Math.round((count / total) * 100)}%)`}
          />
        ))}
      </div>

      <div className="bx-breakdown-grid">
        <div className="bx-breakdown-col">
          <div className="bx-micro-label">PROTOCOLS</div>
          <div className="bx-proto-list">
            {sortedProtos.map(([proto, count]) => {
              const pct = Math.round((count / total) * 100);
              const selected = activeProtocol === proto;
              return (
                <button
                  key={proto}
                  type="button"
                  className={`bx-proto-row ${selected ? 'selected' : ''}`}
                  onClick={() => onSelectProtocol(selected ? 'ALL' : proto)}
                >
                  <span className="bx-proto-name mono">
                    <i
                      className="bx-proto-dot"
                      style={{ backgroundColor: PROTO_COLORS[proto] || PROTO_COLORS.OTHER }}
                    />
                    {proto}
                  </span>
                  <span className="bx-proto-stats mono">
                    {count} <small>({pct}%)</small>
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="bx-breakdown-col">
          <div className="bx-micro-label">
            <Crosshair size={11} /> TOP DEST PORTS
          </div>
          <div className="bx-port-chips">
            {topPorts.map(([port, count]) => {
              const selected = activeDestPort === String(port);
              return (
                <button
                  key={port}
                  type="button"
                  className={`bx-port-chip mono ${selected ? 'selected' : ''}`}
                  onClick={() => onSelectDestPort(selected ? '' : String(port))}
                >
                  <span>:{port}</span>
                  <small>{count}</small>
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
