import { FirewallRule } from '../models/FirewallRule.js';
import { TrafficLog } from '../models/TrafficLog.js';

/**
 * BastionX WAF Inspection Middleware.
 * Evaluates incoming HTTP requests against enabled FirewallRule entries in waf_db
 * and records packet metadata including ports, IPs, and headers.
 */
export async function wafFilter(req, res, next) {
  if (
    req.path.startsWith('/api/health') ||
    req.path.startsWith('/api/nic') ||
    req.path.startsWith('/api/config') ||
    req.path.startsWith('/api/ai') ||
    req.path.startsWith('/api/rules') ||
    req.path.startsWith('/api/logs')
  ) {
    return next();
  }

  const startedAt = process.hrtime.bigint();

  try {
    const sourceIp = (req.ip || req.socket?.remoteAddress || 'unknown').replace('::ffff:', '');
    const sourcePort = req.socket?.remotePort || null;
    const destinationIp = (req.socket?.localAddress || '127.0.0.1').replace('::ffff:', '');
    const destinationPort = req.socket?.localPort || Number(process.env.PORT) || 5000;

    const normalizedHeaders = {};
    for (const [key, val] of Object.entries(req.headers || {})) {
      normalizedHeaders[key.toLowerCase()] = Array.isArray(val) ? val.join(', ') : String(val);
    }

    const serializedPayload = JSON.stringify({
      url: req.originalUrl,
      query: req.query,
      body: req.body,
    });
    const packetSize = Buffer.byteLength(serializedPayload + JSON.stringify(normalizedHeaders), 'utf8');

    const rules = await FirewallRule.find({ enabled: true }).sort({ priority: 1, createdAt: 1 });

    for (const rule of rules) {
      const ipMatches = rule.sourceIp === '*' || rule.sourceIp === sourceIp;
      const protocolMatches =
        rule.protocol === 'ANY' ||
        rule.protocol === req.protocol?.toUpperCase() ||
        rule.protocol === 'HTTP';

      let patternMatches = true;
      if (rule.payloadPattern) {
        try {
          const regex = new RegExp(rule.payloadPattern, 'i');
          patternMatches = regex.test(serializedPayload);
        } catch {
          patternMatches = serializedPayload
            .toLowerCase()
            .includes(rule.payloadPattern.toLowerCase());
        }
      }

      if (ipMatches && protocolMatches && patternMatches) {
        const actionTaken =
          rule.action === 'BLOCK' ? 'BLOCKED' : rule.action === 'LOG' ? 'LOGGED' : 'ALLOWED';
        const latencyMs = Number(process.hrtime.bigint() - startedAt) / 1e6;

        await TrafficLog.create({
          sourceIp,
          sourcePort,
          destinationIp,
          destinationPort,
          protocol: req.protocol?.toUpperCase() === 'HTTPS' ? 'HTTPS' : 'HTTP',
          direction: 'INBOUND',
          method: req.method,
          path: req.originalUrl,
          headers: normalizedHeaders,
          packetSize,
          latencyMs: Number(latencyMs.toFixed(2)),
          threatScore: rule.action === 'BLOCK' ? 92 : rule.action === 'LOG' ? 45 : 5,
          actionTaken,
          matchedRule: rule._id,
          ruleName: rule.name,
          reason: `Matched rule: ${rule.name}`,
          payloadPreview: serializedPayload.slice(0, 300),
        });

        if (rule.action === 'BLOCK') {
          return res.status(403).json({
            error: 'Request blocked by BastionX Host-Based WAF',
            rule: rule.name,
          });
        }

        return next();
      }
    }

    return next();
  } catch (error) {
    console.error('BastionX WAF middleware error:', error.message);
    return next();
  }
}
