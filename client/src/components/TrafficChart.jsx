import { useState } from 'react';
import { Activity } from 'lucide-react';

export default function TrafficChart({ series, isLive }) {
  const [hoveredIdx, setHoveredIdx] = useState(null);

  const width = 620;
  const height = 164;
  const padLeft = 34;
  const padRight = 10;
  const padTop = 12;
  const padBottom = 24;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const maxTotal = Math.max(
    6,
    ...series.map((pt) => pt.allowed + pt.blocked + pt.flagged)
  );
  const yMax = Math.ceil(maxTotal / 2) * 2;

  const stepX = series.length > 1 ? plotW / (series.length - 1) : plotW;

  const getX = (i) => padLeft + i * stepX;
  const getY = (val) => padTop + plotH - (val / yMax) * plotH;

  const buildAreaPath = (values) => {
    if (!values.length) return '';
    const linePts = values.map((v, i) => `${getX(i).toFixed(1)},${getY(v).toFixed(1)}`);
    const lastX = getX(values.length - 1).toFixed(1);
    const firstX = getX(0).toFixed(1);
    const baseY = (padTop + plotH).toFixed(1);
    return `M ${firstX},${baseY} L ${linePts.join(' L ')} L ${lastX},${baseY} Z`;
  };

  const buildLinePath = (values) => {
    if (!values.length) return '';
    return values
      .map((v, i) => `${i === 0 ? 'M' : 'L'} ${getX(i).toFixed(1)},${getY(v).toFixed(1)}`)
      .join(' ');
  };

  const totalSeries = series.map((s) => s.allowed + s.blocked + s.flagged);
  const blockedSeries = series.map((s) => s.blocked);
  const yTicks = [0, Math.round(yMax / 2), yMax];

  const latest = series[series.length - 1] || { allowed: 0, blocked: 0, flagged: 0, label: '--:--' };
  const activePoint = hoveredIdx !== null ? series[hoveredIdx] : latest;

  return (
    <section className="bx-panel bx-chart-panel">
      <div className="bx-panel-head">
        <div className="bx-panel-title-group">
          <Activity size={16} className="bx-accent-icon" />
          <div>
            <h3>Real-Time Packet Inspection Throughput</h3>
            <p className="bx-panel-sub">Rolling 30-second inbound packet telemetry (total vs. blocked)</p>
          </div>
        </div>
        <div className="bx-chart-legend">
          <span className="bx-legend-item">
            <i className="bx-swatch teal" /> Total / Allowed
          </span>
          <span className="bx-legend-item">
            <i className="bx-swatch red" /> Blocked
          </span>
          <span className="bx-chart-readout mono">
            {activePoint.label} &middot;{' '}
            <strong>{activePoint.allowed + activePoint.blocked + activePoint.flagged} pkt</strong>
            {activePoint.blocked > 0 && (
              <span className="bx-readout-block"> ({activePoint.blocked} blk)</span>
            )}
          </span>
        </div>
      </div>

      <div className="bx-chart-canvas">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          preserveAspectRatio="none"
          className="bx-svg-chart"
          onMouseLeave={() => setHoveredIdx(null)}
        >
          <defs>
            <linearGradient id="bxTotalGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#2bb3a3" stopOpacity="0.32" />
              <stop offset="100%" stopColor="#2bb3a3" stopOpacity="0.01" />
            </linearGradient>
            <linearGradient id="bxBlockGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#e5484d" stopOpacity="0.34" />
              <stop offset="100%" stopColor="#e5484d" stopOpacity="0.02" />
            </linearGradient>
          </defs>

          {yTicks.map((tick) => {
            const y = getY(tick);
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke="rgba(138, 155, 168, 0.14)"
                  strokeDasharray={tick === 0 ? undefined : '3 3'}
                />
                <text
                  x={padLeft - 8}
                  y={y + 3.5}
                  textAnchor="end"
                  fill="#647684"
                  fontSize="10"
                  fontFamily="var(--font-mono)"
                >
                  {tick}
                </text>
              </g>
            );
          })}

          <path d={buildAreaPath(totalSeries)} fill="url(#bxTotalGrad)" />
          <path
            d={buildLinePath(totalSeries)}
            fill="none"
            stroke="#2bb3a3"
            strokeWidth="2"
            strokeLinejoin="round"
          />

          <path d={buildAreaPath(blockedSeries)} fill="url(#bxBlockGrad)" />
          <path
            d={buildLinePath(blockedSeries)}
            fill="none"
            stroke="#e5484d"
            strokeWidth="1.8"
            strokeLinejoin="round"
          />

          {series.map((pt, i) => {
            const x = getX(i);
            const totalY = getY(totalSeries[i]);
            const blockedY = getY(blockedSeries[i]);
            const isHovered = hoveredIdx === i;

            return (
              <g key={`${pt.label}-${i}`}>
                {isHovered && (
                  <>
                    <line
                      x1={x}
                      y1={padTop}
                      x2={x}
                      y2={padTop + plotH}
                      stroke="rgba(43, 179, 163, 0.45)"
                      strokeWidth="1"
                    />
                    <circle cx={x} cy={totalY} r="3.8" fill="#2bb3a3" stroke="#0f161b" strokeWidth="1.5" />
                    <circle cx={x} cy={blockedY} r="3.2" fill="#e5484d" stroke="#0f161b" strokeWidth="1.5" />
                  </>
                )}
                <rect
                  x={x - stepX / 2}
                  y={padTop}
                  width={Math.max(stepX, 12)}
                  height={plotH}
                  fill="transparent"
                  onMouseEnter={() => setHoveredIdx(i)}
                />
              </g>
            );
          })}

          {[0, Math.floor(series.length / 2), series.length - 1].map((idx) => {
            const pt = series[idx];
            if (!pt) return null;
            return (
              <text
                key={idx}
                x={getX(idx)}
                y={height - 6}
                textAnchor={idx === 0 ? 'start' : idx === series.length - 1 ? 'end' : 'middle'}
                fill="#647684"
                fontSize="10"
                fontFamily="var(--font-mono)"
              >
                {pt.label}
              </text>
            );
          })}
        </svg>

        {!isLive && <div className="bx-chart-paused-tag mono">STREAM PAUSED</div>}
      </div>
    </section>
  );
}
