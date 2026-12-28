import { useState } from 'react';
import {
  Search,
  Filter,
  RotateCcw,
  Clock,
  Sliders,
  X,
  FileCode2,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { INITIAL_FILTERS } from '../utils/packetStream';

const PROTOCOLS = ['ALL', 'HTTPS', 'HTTP', 'TCP', 'UDP', 'DNS', 'TLS', 'ICMP'];
const VERDICTS = ['ALL', 'ALLOWED', 'BLOCKED', 'LOGGED', 'RATE_LIMITED'];
const TIME_PRESETS = [
  { id: 'ALL', label: 'All Time' },
  { id: '1m', label: '1m' },
  { id: '5m', label: '5m' },
  { id: '15m', label: '15m' },
  { id: '1h', label: '1h' },
  { id: 'CUSTOM', label: 'Custom' },
];

export default function PacketFilterBar({
  filters,
  onChangeFilter,
  onReset,
  totalCount,
  filteredCount,
}) {
  const [expanded, setExpanded] = useState(true);

  const activeChips = [];

  if (filters.search) activeChips.push({ key: 'search', label: `Query: "${filters.search}"` });
  if (filters.sourceIp) activeChips.push({ key: 'sourceIp', label: `Src IP: ${filters.sourceIp}` });
  if (filters.sourcePort)
    activeChips.push({ key: 'sourcePort', label: `Src Port: ${filters.sourcePort}` });
  if (filters.destinationIp)
    activeChips.push({ key: 'destinationIp', label: `Dst IP: ${filters.destinationIp}` });
  if (filters.destinationPort)
    activeChips.push({ key: 'destinationPort', label: `Dst Port: ${filters.destinationPort}` });
  if (filters.protocol !== 'ALL')
    activeChips.push({ key: 'protocol', label: `Proto: ${filters.protocol}` });
  if (filters.actionTaken !== 'ALL')
    activeChips.push({ key: 'actionTaken', label: `Action: ${filters.actionTaken}` });
  if (filters.timePreset !== 'ALL') {
    activeChips.push({
      key: 'timePreset',
      label:
        filters.timePreset === 'CUSTOM'
          ? 'Time: Custom Range'
          : `Window: Last ${filters.timePreset}`,
    });
  }
  if (filters.headerKey || filters.headerValue) {
    activeChips.push({
      key: 'headers',
      label: `Header: ${filters.headerKey || '*'} = ${filters.headerValue || '*'}`,
    });
  }

  const advancedActiveCount = [
    filters.sourceIp,
    filters.sourcePort,
    filters.destinationIp,
    filters.destinationPort,
    filters.headerKey || filters.headerValue,
  ].filter(Boolean).length;

  const removeChip = (chipKey) => {
    if (chipKey === 'headers') {
      onChangeFilter('headerKey', '');
      onChangeFilter('headerValue', '');
    } else if (chipKey === 'timePreset') {
      onChangeFilter('timePreset', 'ALL');
      onChangeFilter('fromTime', '');
      onChangeFilter('toTime', '');
    } else {
      onChangeFilter(chipKey, INITIAL_FILTERS[chipKey]);
    }
  };

  return (
    <section className={`bx-panel bx-filter-panel ${expanded ? '' : 'compact'}`}>
      {/* Row 1: Primary Search, Protocol, Action, Time Window, Expand/Compact & Reset */}
      <div className="bx-filter-primary-row">
        <div className="bx-input-wrap bx-search-wrap">
          <Search size={15} className="bx-input-icon" />
          <input
            type="text"
            placeholder="Global packet search (IP, port, URI, header, rule, payload)..."
            value={filters.search}
            onChange={(e) => onChangeFilter('search', e.target.value)}
          />
          {filters.search && (
            <button
              type="button"
              className="bx-clear-inline"
              onClick={() => onChangeFilter('search', '')}
              aria-label="Clear search"
            >
              <X size={13} />
            </button>
          )}
        </div>

        <div className="bx-select-group">
          <label className="bx-inline-select">
            <span>Protocol</span>
            <select
              value={filters.protocol}
              onChange={(e) => onChangeFilter('protocol', e.target.value)}
            >
              {PROTOCOLS.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
          </label>

          <label className="bx-inline-select">
            <span>Verdict</span>
            <select
              value={filters.actionTaken}
              onChange={(e) => onChangeFilter('actionTaken', e.target.value)}
            >
              {VERDICTS.map((v) => (
                <option key={v} value={v}>
                  {v.replace('_', ' ')}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className="bx-time-presets" role="group" aria-label="Timestamp window">
          <Clock size={14} className="bx-time-icon" />
          {TIME_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              className={`bx-preset-btn ${filters.timePreset === preset.id ? 'active' : ''}`}
              onClick={() => {
                onChangeFilter('timePreset', preset.id);
                if (preset.id === 'CUSTOM') setExpanded(true);
              }}
            >
              {preset.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          className={`bx-btn bx-btn-secondary bx-expand-btn ${expanded ? 'expanded' : ''}`}
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
          title={expanded ? 'Switch filters to compact view' : 'Expand IP, Port & Header filters'}
        >
          {expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
          <span>{expanded ? 'Compact' : 'Expand'}</span>
          {!expanded && advancedActiveCount > 0 && (
            <span className="bx-filter-dot-count mono">{advancedActiveCount}</span>
          )}
        </button>

        <button
          type="button"
          className="bx-btn bx-btn-ghost"
          onClick={onReset}
          disabled={activeChips.length === 0}
          title="Reset all active packet filters"
        >
          <RotateCcw size={14} />
          Reset
        </button>
      </div>

      {/* Row 2 (Collapsible): Granular L3/L4/L7 Packet Filters */}
      {expanded && (
        <div className="bx-filter-grid">
          <div className="bx-field">
            <label>Source IP</label>
            <input
              type="text"
              className="mono"
              placeholder="e.g. 192.168.1."
              value={filters.sourceIp}
              onChange={(e) => onChangeFilter('sourceIp', e.target.value)}
            />
          </div>

          <div className="bx-field">
            <label>Source Port</label>
            <input
              type="text"
              className="mono"
              placeholder="443 or 40000-60000"
              value={filters.sourcePort}
              onChange={(e) => onChangeFilter('sourcePort', e.target.value)}
            />
          </div>

          <div className="bx-field">
            <label>Destination IP</label>
            <input
              type="text"
              className="mono"
              placeholder="e.g. 127.0.0.1"
              value={filters.destinationIp}
              onChange={(e) => onChangeFilter('destinationIp', e.target.value)}
            />
          </div>

          <div className="bx-field">
            <label>Destination Port</label>
            <input
              type="text"
              className="mono"
              placeholder="80,443 or 1-1024"
              value={filters.destinationPort}
              onChange={(e) => onChangeFilter('destinationPort', e.target.value)}
            />
          </div>

          <div className="bx-field">
            <label>
              <FileCode2 size={11} /> Header Name
            </label>
            <input
              type="text"
              className="mono"
              placeholder="e.g. user-agent, host"
              value={filters.headerKey}
              onChange={(e) => onChangeFilter('headerKey', e.target.value)}
            />
          </div>

          <div className="bx-field">
            <label>Header Value</label>
            <input
              type="text"
              className="mono"
              placeholder="e.g. sqlmap, Mozilla"
              value={filters.headerValue}
              onChange={(e) => onChangeFilter('headerValue', e.target.value)}
            />
          </div>
        </div>
      )}

      {/* Optional Row 3: Custom Timestamp Range Inputs */}
      {expanded && filters.timePreset === 'CUSTOM' && (
        <div className="bx-custom-time-row">
          <div className="bx-field">
            <label>From Timestamp</label>
            <input
              type="datetime-local"
              step="1"
              className="mono"
              value={filters.fromTime}
              onChange={(e) => onChangeFilter('fromTime', e.target.value)}
            />
          </div>
          <div className="bx-field">
            <label>To Timestamp</label>
            <input
              type="datetime-local"
              step="1"
              className="mono"
              value={filters.toTime}
              onChange={(e) => onChangeFilter('toTime', e.target.value)}
            />
          </div>
          <div className="bx-time-hint">
            <Sliders size={13} /> Filtering packets strictly within the selected local timestamp interval.
          </div>
        </div>
      )}

      {/* Active Filter Chips & Match Counter */}
      <div className="bx-filter-footer">
        <div className="bx-chip-list">
          <span className="bx-match-count mono">
            <Filter size={12} className="bx-accent-icon" />
            Showing <strong>{filteredCount}</strong> of <strong>{totalCount}</strong> packets
          </span>

          {activeChips.map((chip) => (
            <span key={chip.key} className="bx-filter-chip mono">
              {chip.label}
              <button
                type="button"
                onClick={() => removeChip(chip.key)}
                aria-label={`Remove ${chip.label}`}
              >
                <X size={11} />
              </button>
            </span>
          ))}
        </div>
      </div>
    </section>
  );
}
