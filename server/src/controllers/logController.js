import { TrafficLog } from '../models/TrafficLog.js';

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export async function getLogs(req, res) {
  try {
    const limit = Math.min(parseInt(req.query.limit, 10) || 150, 500);
    const {
      sourceIp,
      destinationIp,
      sourcePort,
      destinationPort,
      protocol,
      actionTaken,
      from,
      to,
      headerKey,
      headerValue,
      search,
    } = req.query;

    const filter = {};

    if (sourceIp) {
      filter.sourceIp = { $regex: escapeRegex(sourceIp.trim()), $options: 'i' };
    }
    if (destinationIp) {
      filter.destinationIp = { $regex: escapeRegex(destinationIp.trim()), $options: 'i' };
    }
    if (sourcePort && !Number.isNaN(Number(sourcePort))) {
      filter.sourcePort = Number(sourcePort);
    }
    if (destinationPort && !Number.isNaN(Number(destinationPort))) {
      filter.destinationPort = Number(destinationPort);
    }
    if (protocol && protocol !== 'ALL') {
      filter.protocol = protocol.toUpperCase();
    }
    if (actionTaken && actionTaken !== 'ALL') {
      filter.actionTaken = actionTaken.toUpperCase();
    }

    if (from || to) {
      filter.createdAt = {};
      if (from) filter.createdAt.$gte = new Date(from);
      if (to) filter.createdAt.$lte = new Date(to);
    }

    if (headerKey) {
      const cleanKey = headerKey.trim().toLowerCase();
      if (headerValue) {
        filter[`headers.${cleanKey}`] = {
          $regex: escapeRegex(headerValue.trim()),
          $options: 'i',
        };
      } else {
        filter[`headers.${cleanKey}`] = { $exists: true };
      }
    }

    if (search) {
      const rx = { $regex: escapeRegex(search.trim()), $options: 'i' };
      filter.$or = [
        { sourceIp: rx },
        { destinationIp: rx },
        { path: rx },
        { reason: rx },
        { threatCategory: rx },
        { payloadPreview: rx },
      ];
    }

    const logs = await TrafficLog.find(filter)
      .populate('matchedRule', 'name action protocol')
      .sort({ createdAt: -1 })
      .limit(limit)
      .lean();

    res.json(logs);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch traffic logs', details: error.message });
  }
}

export async function createLog(req, res) {
  try {
    const log = await TrafficLog.create(req.body);
    res.status(201).json(log);
  } catch (error) {
    res.status(400).json({ error: 'Failed to record traffic log', details: error.message });
  }
}

export async function getLogStats(req, res) {
  try {
    const [total, blocked, allowed, logged, rateLimited] = await Promise.all([
      TrafficLog.countDocuments(),
      TrafficLog.countDocuments({ actionTaken: 'BLOCKED' }),
      TrafficLog.countDocuments({ actionTaken: 'ALLOWED' }),
      TrafficLog.countDocuments({ actionTaken: 'LOGGED' }),
      TrafficLog.countDocuments({ actionTaken: 'RATE_LIMITED' }),
    ]);

    res.json({ total, blocked, allowed, logged, rateLimited });
  } catch (error) {
    res.status(500).json({ error: 'Failed to compute log stats', details: error.message });
  }
}
