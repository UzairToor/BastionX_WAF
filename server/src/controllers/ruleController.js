import { FirewallRule } from '../models/FirewallRule.js';
import { nicCapture } from '../services/nicCapture.js';
import { syncOsFirewallRule, removeOsFirewallRule } from '../services/osFirewall.js';

function sanitizeRulePayload(body = {}) {
  const payload = { ...body };

  // Normalize port fields so empty/null becomes '*'
  if ('sourcePort' in payload) {
    const val = payload.sourcePort;
    payload.sourcePort =
      val === null || val === undefined || String(val).trim() === '' ? '*' : String(val).trim();
  }
  if ('destinationPort' in payload) {
    const val = payload.destinationPort;
    payload.destinationPort =
      val === null || val === undefined || String(val).trim() === '' ? '*' : String(val).trim();
  }
  if ('sourceIp' in payload) {
    const val = payload.sourceIp;
    payload.sourceIp =
      val === null || val === undefined || String(val).trim() === '' ? '*' : String(val).trim();
  }
  if ('destinationIp' in payload) {
    const val = payload.destinationIp;
    payload.destinationIp =
      val === null || val === undefined || String(val).trim() === '' ? '*' : String(val).trim();
  }
  if ('interfaceName' in payload) {
    const val = payload.interfaceName;
    payload.interfaceName =
      val === null || val === undefined || String(val).trim() === '' ? 'ALL' : String(val).trim();
  }

  return payload;
}

export async function getRules(req, res) {
  try {
    const filter = {};
    if (req.query.interfaceName && req.query.interfaceName !== 'ALL_VIEW') {
      filter.interfaceName = req.query.interfaceName;
    }

    const rules = await FirewallRule.find(filter).sort({ priority: 1, createdAt: 1 }).lean();
    res.json(rules);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch ACL rules', details: error.message });
  }
}

export async function createRule(req, res) {
  try {
    const payload = sanitizeRulePayload(req.body);
    const rule = await FirewallRule.create(payload);
    nicCapture.invalidateRulesCache();

    let osSync = null;
    if (rule.enforceOs) {
      osSync = await syncOsFirewallRule(rule);
    }

    res.status(201).json({ ...rule.toObject(), osSync });
  } catch (error) {
    res.status(400).json({ error: 'Failed to create ACL rule', details: error.message });
  }
}

export async function updateRule(req, res) {
  try {
    const payload = sanitizeRulePayload(req.body);
    const rule = await FirewallRule.findByIdAndUpdate(req.params.id, payload, {
      new: true,
      runValidators: true,
    });
    if (!rule) {
      return res.status(404).json({ error: 'ACL rule not found' });
    }

    nicCapture.invalidateRulesCache();
    const osSync = await syncOsFirewallRule(rule);

    res.json({ ...rule.toObject(), osSync });
  } catch (error) {
    res.status(400).json({ error: 'Failed to update ACL rule', details: error.message });
  }
}

export async function deleteRule(req, res) {
  try {
    const rule = await FirewallRule.findByIdAndDelete(req.params.id);
    if (!rule) {
      return res.status(404).json({ error: 'ACL rule not found' });
    }

    nicCapture.invalidateRulesCache();
    if (rule.enforceOs) {
      await removeOsFirewallRule(rule._id);
    }

    res.json({ message: 'ACL rule deleted', id: rule._id });
  } catch (error) {
    res.status(500).json({ error: 'Failed to delete ACL rule', details: error.message });
  }
}
