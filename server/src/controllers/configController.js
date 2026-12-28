import os from 'os';
import mongoose from 'mongoose';
import { WafConfig } from '../models/WafConfig.js';
import { FirewallRule } from '../models/FirewallRule.js';
import { TrafficLog } from '../models/TrafficLog.js';
import { AuthEvent } from '../models/AuthEvent.js';
import { User } from '../models/User.js';
import { nicCapture } from '../services/nicCapture.js';
import { geminiDpi } from '../services/geminiDpi.js';

export async function ensureDefaultConfig() {
  let doc = await WafConfig.findOne({ key: 'default' });
  if (!doc) {
    doc = await WafConfig.create({ key: 'default' });
  }
  return doc;
}

export async function getConfig(req, res) {
  try {
    const config = await ensureDefaultConfig();
    const [trafficLogCount, ruleCount, authEventCount, userCount] = await Promise.all([
      TrafficLog.countDocuments(),
      FirewallRule.countDocuments(),
      AuthEvent.countDocuments(),
      User.countDocuments(),
    ]);

    const mem = process.memoryUsage();
    res.json({
      config: config.toObject(),
      diagnostics: {
        hostname: os.hostname(),
        platform: `${os.type()} ${os.release()} (${os.arch()})`,
        nodeVersion: process.version,
        cpuCount: os.cpus().length,
        uptimeSeconds: Math.floor(process.uptime()),
        memoryRssMb: Math.round(mem.rss / (1024 * 1024)),
        heapUsedMb: Math.round(mem.heapUsed / (1024 * 1024)),
        dbName: mongoose.connection.name || 'waf_db',
        dbConnected: mongoose.connection.readyState === 1,
        collections: {
          trafficLogs: trafficLogCount,
          firewallRules: ruleCount,
          authEvents: authEventCount,
          users: userCount,
        },
        nic: nicCapture.getStatus(),
        ai: geminiDpi.getStatus(),
      },
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to load configuration', details: error.message });
  }
}

export async function updateConfig(req, res) {
  try {
    const allowedTopLevel = [
      'inspectionMode',
      'defaultAction',
      'autoAttachNic',
      'promiscuousMode',
      'enforceOsFirewall',
      'signatures',
      'rateLimiting',
      'logSamplingRate',
      'maxBufferSize',
      'aiEngine',
      'consoleName',
      'retentionDays',
      'alertWebhookUrl',
      'notifyOnBlock',
      'autoRefreshIntervalMs',
    ];

    const patch = {};
    for (const key of allowedTopLevel) {
      if (key in (req.body || {})) {
        patch[key] = req.body[key];
      }
    }

    const updated = await WafConfig.findOneAndUpdate(
      { key: 'default' },
      { $set: patch },
      { new: true, upsert: true, runValidators: true }
    );

    const updatedObj = updated.toObject();
    nicCapture.applyConfig(updatedObj);
    if (updatedObj.aiEngine) {
      geminiDpi.applyConfig(updatedObj.aiEngine);
    }
    res.json({ config: updatedObj, nic: nicCapture.getStatus(), ai: geminiDpi.getStatus() });
  } catch (error) {
    res.status(400).json({ error: 'Failed to update configuration', details: error.message });
  }
}

export async function resetConfig(req, res) {
  try {
    await WafConfig.deleteOne({ key: 'default' });
    const fresh = await WafConfig.create({ key: 'default' });
    const freshObj = fresh.toObject();
    nicCapture.applyConfig(freshObj);
    geminiDpi.applyConfig(freshObj.aiEngine);
    res.json({ config: freshObj, nic: nicCapture.getStatus(), ai: geminiDpi.getStatus() });
  } catch (error) {
    res.status(500).json({ error: 'Failed to reset configuration', details: error.message });
  }
}

export async function purgeTrafficLogs(req, res) {
  try {
    const mode = req.query.mode || 'expired';
    let filter = {};

    if (mode !== 'all') {
      const config = await ensureDefaultConfig();
      const cutoff = new Date(Date.now() - (config.retentionDays || 30) * 24 * 60 * 60 * 1000);
      filter = { createdAt: { $lt: cutoff } };
    }

    const result = await TrafficLog.deleteMany(filter);

    if (mode === 'all') {
      nicCapture.resetCaptureData();
    }

    res.json({
      deletedCount: result.deletedCount || 0,
      mode,
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to purge traffic logs', details: error.message });
  }
}

export async function exportBackup(req, res) {
  try {
    const [config, rules] = await Promise.all([
      ensureDefaultConfig(),
      FirewallRule.find().sort({ priority: 1, createdAt: 1 }).lean(),
    ]);

    res.json({
      exportedAt: new Date().toISOString(),
      product: 'BastionX Host-Based WAF',
      config: config.toObject(),
      aclRules: rules,
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to export backup', details: error.message });
  }
}

export async function getAuthEvents(req, res) {
  try {
    const limit = Math.min(parseInt(req.query.limit, 10) || 25, 100);
    const events = await AuthEvent.find()
      .populate('user', 'username')
      .sort({ createdAt: -1 })
      .limit(limit)
      .lean();
    res.json(events);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch authentication audit log', details: error.message });
  }
}
