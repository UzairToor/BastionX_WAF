import { useState } from 'react';
import {
  X,
  ShieldCheck,
  ShieldX,
  AlertTriangle,
  Gauge,
  Network,
  Save,
} from 'lucide-react';

const ACTIONS = [
  { id: 'ALLOW', label: 'ALLOW', icon: ShieldCheck, cls: 'allow' },
  { id: 'BLOCK', label: 'BLOCK', icon: ShieldX, cls: 'block' },
  { id: 'LOG', label: 'LOG', icon: AlertTriangle, cls: 'log' },
  { id: 'RATE_LIMIT', label: 'RATE LIMIT', icon: Gauge, cls: 'limit' },
];

const PROTOCOLS = ['ANY', 'TCP', 'UDP', 'HTTPS', 'HTTP', 'DNS', 'TLS', 'ICMP'];
const DIRECTIONS = ['INBOUND', 'OUTBOUND', 'ANY'];

export default function AclRuleModal({
  initialRule,
  defaultInterface = 'ALL',
  interfaces = [],
  onClose,
  onSave,
}) {
  const isEditing = Boolean(initialRule?._id);

  const [form, setForm] = useState({
    name: initialRule?.name || '',
    description: initialRule?.description || '',
    interfaceName: initialRule?.interfaceName || defaultInterface || 'ALL',
    direction: initialRule?.direction || 'INBOUND',
    action: initialRule?.action || 'ALLOW',
    protocol: initialRule?.protocol || 'TCP',
    sourceIp: initialRule?.sourceIp || '*',
    sourcePort: initialRule?.sourcePort || '*',
    destinationIp: initialRule?.destinationIp || '*',
    destinationPort: initialRule?.destinationPort || '*',
    payloadPattern: initialRule?.payloadPattern || '',
    priority: initialRule?.priority ?? 50,
    enabled: initialRule?.enabled ?? true,
    enforceOs: initialRule?.enforceOs ?? false,
  });

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const setField = (key, val) => setForm((prev) => ({ ...prev, [key]: val }));

  async function handleSubmit(e) {
    e.preventDefault();
    if (!form.name.trim()) {
      setError('Rule name is required.');
      return;
    }

    setSaving(true);
    setError('');
    try {
      await onSave(
        {
          ...form,
          name: form.name.trim(),
          description: form.description.trim(),
          priority: Number(form.priority) || 100,
        },
        initialRule?._id
      );
      onClose();
    } catch (err) {
      setError(err.response?.data?.details || err.response?.data?.error || 'Failed to save ACL rule');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="bx-modal-backdrop" onClick={onClose}>
      <div
        className="bx-modal"
        role="dialog"
        aria-modal="true"
        aria-label={isEditing ? 'Edit ACL Rule' : 'Create ACL Rule'}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="bx-modal-head">
          <div>
            <div className="bx-drawer-eyebrow mono">
              BASTIONX POLICY EDITOR &middot; {isEditing ? 'MODIFY RULE' : 'NEW ACL RULE'}
            </div>
            <h2>{isEditing ? `Edit "${initialRule.name}"` : 'Add Firewall ACL Rule'}</h2>
          </div>
          <button type="button" className="bx-icon-btn" onClick={onClose} aria-label="Close modal">
            <X size={18} />
          </button>
        </div>

        <form className="bx-modal-form" onSubmit={handleSubmit}>
          {error && <div className="bx-modal-error">{error}</div>}

          {/* Action Selector */}
          <div className="bx-form-section">
            <label className="bx-form-label">Firewall Action</label>
            <div className="bx-action-picker">
              {ACTIONS.map((act) => {
                const Icon = act.icon;
                const selected = form.action === act.id;
                return (
                  <button
                    key={act.id}
                    type="button"
                    className={`bx-action-opt ${act.cls} ${selected ? 'selected' : ''}`}
                    onClick={() => setField('action', act.id)}
                  >
                    <Icon size={15} />
                    <span>{act.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Name & Description */}
          <div className="bx-form-grid-2">
            <div className="bx-field">
              <label>Rule Name *</label>
              <input
                type="text"
                placeholder="e.g. Allow HTTPS Port 443"
                value={form.name}
                onChange={(e) => setField('name', e.target.value)}
                autoFocus
                required
              />
            </div>

            <div className="bx-field">
              <label>Priority (Lower = First)</label>
              <input
                type="number"
                min="1"
                max="9999"
                className="mono"
                value={form.priority}
                onChange={(e) => setField('priority', e.target.value)}
              />
            </div>
          </div>

          <div className="bx-field">
            <label>Description</label>
            <input
              type="text"
              placeholder="Optional security note or policy justification"
              value={form.description}
              onChange={(e) => setField('description', e.target.value)}
            />
          </div>

          {/* Interface, Direction, Protocol */}
          <div className="bx-form-grid-3">
            <div className="bx-field">
              <label>
                <Network size={11} /> Target Network Interface
              </label>
              <select
                className="bx-select-input"
                value={form.interfaceName}
                onChange={(e) => setField('interfaceName', e.target.value)}
              >
                <option value="ALL">ALL Interfaces (Global)</option>
                {interfaces.map((iface) => (
                  <option key={iface.deviceName} value={iface.friendlyName}>
                    {iface.friendlyName}
                    {iface.ipv4 ? ` (${iface.ipv4})` : ''}
                  </option>
                ))}
              </select>
            </div>

            <div className="bx-field">
              <label>Traffic Direction</label>
              <select
                className="bx-select-input"
                value={form.direction}
                onChange={(e) => setField('direction', e.target.value)}
              >
                {DIRECTIONS.map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </select>
            </div>

            <div className="bx-field">
              <label>Protocol</label>
              <select
                className="bx-select-input"
                value={form.protocol}
                onChange={(e) => setField('protocol', e.target.value)}
              >
                {PROTOCOLS.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Source & Destination Endpoints */}
          <div className="bx-form-grid-2">
            <div className="bx-field">
              <label>Source IP / CIDR (* for any)</label>
              <input
                type="text"
                className="mono"
                placeholder="* or 192.168.18.0/24"
                value={form.sourceIp}
                onChange={(e) => setField('sourceIp', e.target.value)}
              />
            </div>

            <div className="bx-field">
              <label>Source Port (*, 443, 1024-65535)</label>
              <input
                type="text"
                className="mono"
                placeholder="*"
                value={form.sourcePort}
                onChange={(e) => setField('sourcePort', e.target.value)}
              />
            </div>

            <div className="bx-field">
              <label>Destination IP / CIDR (* for any)</label>
              <input
                type="text"
                className="mono"
                placeholder="* or 192.168.18.152"
                value={form.destinationIp}
                onChange={(e) => setField('destinationIp', e.target.value)}
              />
            </div>

            <div className="bx-field">
              <label>Destination Port (*, 443, 80,443)</label>
              <input
                type="text"
                className="mono"
                placeholder="e.g. 443"
                value={form.destinationPort}
                onChange={(e) => setField('destinationPort', e.target.value)}
              />
            </div>
          </div>

          {/* L7 Pattern */}
          <div className="bx-field">
            <label>L7 Payload / Header Regex (Optional)</label>
            <input
              type="text"
              className="mono"
              placeholder="e.g. (union\\s+select|<script|sqlmap)"
              value={form.payloadPattern}
              onChange={(e) => setField('payloadPattern', e.target.value)}
            />
          </div>

          {/* Options */}
          <div className="bx-checkbox-row">
            <label className="bx-checkbox">
              <input
                type="checkbox"
                checked={form.enabled}
                onChange={(e) => setField('enabled', e.target.checked)}
              />
              <span>Rule Enabled immediately</span>
            </label>

            <label
              className="bx-checkbox"
              title="Also add/update a matching Windows Defender Firewall rule via netsh (requires Administrator)"
            >
              <input
                type="checkbox"
                checked={form.enforceOs}
                onChange={(e) => setField('enforceOs', e.target.checked)}
              />
              <span>Sync with Windows Firewall (OS-level enforcement)</span>
            </label>
          </div>

          {/* Live Rule Summary Preview */}
          <div className="bx-rule-preview mono">
            <span>POLICY PREVIEW:</span> On{' '}
            <strong>{form.interfaceName === 'ALL' ? 'ALL NICs' : form.interfaceName}</strong>,{' '}
            <strong className={`txt-${form.action === 'ALLOW' ? 'allow' : form.action === 'BLOCK' ? 'block' : 'warn'}`}>
              {form.action}
            </strong>{' '}
            {form.direction} {form.protocol} from {form.sourceIp || '*'}:{form.sourcePort || '*'} &rarr;{' '}
            {form.destinationIp || '*'}:{form.destinationPort || '*'}
            {form.payloadPattern ? ` matching /${form.payloadPattern}/i` : ''} (Priority #{form.priority || 100})
          </div>

          <div className="bx-modal-foot">
            <button type="button" className="bx-btn bx-btn-ghost" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="bx-btn bx-btn-primary" disabled={saving}>
              <Save size={14} />
              {saving ? 'Saving...' : isEditing ? 'Update ACL Rule' : 'Create ACL Rule'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
