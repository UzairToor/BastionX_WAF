import { EventEmitter } from 'events';
import os from 'os';
import { GoogleGenAI } from '@google/genai';
import { AiInsight } from '../models/AiInsight.js';
import { FirewallRule } from '../models/FirewallRule.js';
import { syncOsFirewallRule } from './osFirewall.js';

const SYSTEM_INSTRUCTION = `You are BastionX AI, an enterprise Host-Based WAF, Deep Packet Inspection (DPI), Intrusion Detection (IDS), and Intrusion Prevention (IPS) engine.
Analyze the provided network packet metadata, headers, and payload preview with precision.
Detect obfuscated SQL injection, XSS, command injection, SSRF, path traversal, credential stuffing, vulnerability scanner probes, DNS tunneling/exfiltration, suspicious C2 beacons, and port scanning.
Be conservative with false positives: normal HTTPS/TLS/DNS/web traffic from standard browsers or CDNs must be marked BENIGN.
Only mark MALICIOUS with confidence >= 85 when there is clear attack intent or exploitation payload evidence.
Return ONLY valid JSON matching the requested schema.`;

const DPI_RESPONSE_SCHEMA = {
  type: 'object',
  properties: {
    verdict: {
      type: 'string',
      enum: ['BENIGN', 'SUSPICIOUS', 'MALICIOUS'],
      description: 'Overall security classification of the packet.',
    },
    confidence: {
      type: 'integer',
      description: 'Confidence score from 0 to 100.',
    },
    threatType: {
      type: 'string',
      description: 'Concise attack category (e.g. Obfuscated SQLi, DNS Tunneling, Port Scan, Clean Traffic).',
    },
    summary: {
      type: 'string',
      description: 'Concise 1-2 sentence SOC analyst explanation of why this verdict was chosen.',
    },
    recommendedAction: {
      type: 'string',
      enum: ['ALLOW', 'LOG', 'RATE_LIMIT', 'BLOCK'],
      description: 'Recommended firewall action.',
    },
    suggestedRule: {
      type: 'object',
      properties: {
        name: { type: 'string' },
        action: { type: 'string', enum: ['ALLOW', 'BLOCK', 'LOG', 'RATE_LIMIT'] },
        protocol: { type: 'string', enum: ['ANY', 'TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'TLS'] },
        sourceIp: { type: 'string' },
        destinationPort: { type: 'string' },
        payloadPattern: { type: 'string' },
      },
      required: ['name', 'action', 'protocol', 'sourceIp', 'destinationPort', 'payloadPattern'],
    },
  },
  required: ['verdict', 'confidence', 'threatType', 'summary', 'recommendedAction', 'suggestedRule'],
};

const VALID_MODELS = new Set(['gemini-helium', 'gemini-3.5-flash-lite', 'gemini-4-neon']);

function getLocalIps() {
  const ips = new Set(['127.0.0.1', '::1', 'localhost']);
  const ifaces = os.networkInterfaces();
  for (const entries of Object.values(ifaces)) {
    for (const e of entries || []) {
      if (e.address) ips.add(e.address);
    }
  }
  return ips;
}

class GeminiDpiEngine extends EventEmitter {
  constructor() {
    super();
    this.client = null;
    this.cachedKey = '';
    this.inFlight = 0;
    this.maxConcurrent = 2;
    this.recentFingerprints = new Map();
    this.minuteCallTimestamps = [];
    this.onRulesChanged = null;
    this.config = {
      enabled: false,
      mode: 'IPS', // 'IDS' | 'IPS'
      model: 'gemini-helium',
      confidenceThreshold: 85,
      autoCreateAclRule: true,
      autoOsBlock: false,
      maxAnalysesPerMinute: 12,
    };
    this.stats = {
      analyzed: 0,
      malicious: 0,
      suspicious: 0,
      benign: 0,
      autoBlocked: 0,
      errors: 0,
      lastError: '',
    };
  }

  getApiKey() {
    return (process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || '').trim();
  }

  isConfigured() {
    return Boolean(this.getApiKey());
  }

  getClient() {
    const key = this.getApiKey();
    if (!key) {
      throw new Error('GEMINI_API_KEY is not configured in server/.env');
    }
    if (!this.client || this.cachedKey !== key) {
      this.client = new GoogleGenAI({ apiKey: key });
      this.cachedKey = key;
    }
    return this.client;
  }

  applyConfig(aiCfg = {}) {
    if (!aiCfg) return;
    this.config = {
      ...this.config,
      ...aiCfg,
      model: VALID_MODELS.has(aiCfg.model) ? aiCfg.model : this.config.model,
    };
  }

  setRulesChangedCallback(fn) {
    this.onRulesChanged = fn;
  }

  canMakeAutoCall() {
    const now = Date.now();
    this.minuteCallTimestamps = this.minuteCallTimestamps.filter((ts) => now - ts < 60_000);
    const maxPerMin = Math.max(1, Number(this.config.maxAnalysesPerMinute) || 12);
    if (this.minuteCallTimestamps.length >= maxPerMin) return false;
    if (this.inFlight >= this.maxConcurrent) return false;
    return true;
  }

  /**
   * Selects high-interest packets for autonomous background Gemini DPI so we don't waste quota
   * on routine benign TLS/ACK traffic.
   */
  shouldAutoInspect(pkt) {
    if (!this.config.enabled || !this.isConfigured()) return false;
    if (!pkt || !pkt.sourceIp) return false;

    const localIps = getLocalIps();
    // Skip pure loopback noise
    if (localIps.has(pkt.sourceIp) && localIps.has(pkt.destinationIp)) return false;

    // 1. Always inspect packets already flagged/blocked/rate-limited by Tier 1 heuristics
    if (pkt.actionTaken && pkt.actionTaken !== 'ALLOWED') return true;

    // 2. Inspect HTTP traffic with query strings, non-GET methods, or substantial payloads
    if (pkt.protocol === 'HTTP') {
      if (
        (pkt.path && pkt.path.includes('?')) ||
        (pkt.method && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(pkt.method.toUpperCase())) ||
        (pkt.payloadPreview && pkt.payloadPreview.length > 40)
      ) {
        return true;
      }
    }

    // 3. Inspect unusually long DNS queries (potential DNS tunneling / exfiltration)
    if (pkt.protocol === 'DNS' && pkt.path && pkt.path.length > 48) {
      return true;
    }

    // 4. Inspect inbound unsolicited SYN to non-web ports
    if (
      pkt.direction === 'INBOUND' &&
      pkt.protocol === 'TCP' &&
      Array.isArray(pkt.flags) &&
      pkt.flags.includes('SYN') &&
      !pkt.flags.includes('ACK') &&
      pkt.destinationPort &&
      pkt.destinationPort !== 443 &&
      pkt.destinationPort !== 80
    ) {
      return true;
    }

    return false;
  }

  inspectInBackground(pkt) {
    if (!this.shouldAutoInspect(pkt)) return;
    if (!this.canMakeAutoCall()) return;

    const now = Date.now();
    const fp = `${pkt.sourceIp}|${pkt.destinationPort}|${pkt.protocol}|${(pkt.path || '').slice(0, 60)}`;
    const lastSeen = this.recentFingerprints.get(fp);
    if (lastSeen && now - lastSeen < 60_000) return;

    this.recentFingerprints.set(fp, now);
    if (this.recentFingerprints.size > 400) {
      for (const [k, ts] of this.recentFingerprints.entries()) {
        if (now - ts > 60_000) this.recentFingerprints.delete(k);
      }
    }

    const runMode = this.config.mode === 'IPS' ? 'AUTO_IPS' : 'AUTO_IDS';
    this.analyzePacket(pkt, { mode: runMode }).catch((err) => {
      this.stats.errors += 1;
      this.stats.lastError = err.message;
    });
  }

  async enforceIpsForInsight(insightDoc) {
    const localIps = getLocalIps();
    const srcIp = insightDoc.sourceIp;
    const isSafeToBlockIp = Boolean(srcIp && !localIps.has(srcIp) && srcIp !== '*');

    const suggested = insightDoc.suggestedRule || {};
    const targetIp = isSafeToBlockIp ? srcIp : suggested.sourceIp || '*';
    const targetPort =
      suggested.destinationPort && suggested.destinationPort !== '*'
        ? String(suggested.destinationPort)
        : insightDoc.destinationPort
          ? String(insightDoc.destinationPort)
          : '*';

    // Avoid creating duplicate active AI IPS block rules for the same IP + port + interface
    const existing = await FirewallRule.findOne({
      action: 'BLOCK',
      sourceIp: targetIp,
      destinationPort: targetPort,
      interfaceName: insightDoc.interfaceName || 'ALL',
      enabled: true,
    });

    let rule = existing;
    if (!rule) {
      rule = await FirewallRule.create({
        name: (suggested.name || `AI-IPS Block ${insightDoc.threatType || srcIp}`).slice(0, 80),
        description: `[Autonomous Gemini IPS · ${insightDoc.confidence}% confidence] ${insightDoc.summary}`,
        interfaceName: insightDoc.interfaceName || 'ALL',
        direction: 'INBOUND',
        action: 'BLOCK',
        protocol: suggested.protocol || insightDoc.protocol || 'ANY',
        sourceIp: targetIp,
        sourcePort: '*',
        destinationIp: '*',
        destinationPort: targetPort,
        payloadPattern: suggested.payloadPattern || '',
        priority: 15,
        enabled: true,
        enforceOs: Boolean(this.config.autoOsBlock && isSafeToBlockIp),
      });
    }

    let osBlocked = false;
    if (this.config.autoOsBlock && isSafeToBlockIp) {
      const syncRes = await syncOsFirewallRule({ ...rule.toObject(), enforceOs: true });
      osBlocked = Boolean(syncRes.ok && !syncRes.skipped);
    }

    if (typeof this.onRulesChanged === 'function') {
      this.onRulesChanged();
    }

    const ipsActionTaken = osBlocked ? 'ACL_AND_OS_BLOCKED' : 'ACL_RULE_CREATED';
    await AiInsight.findByIdAndUpdate(insightDoc._id, {
      ipsActionTaken,
      createdRuleId: rule._id,
      osBlocked,
    });

    this.stats.autoBlocked += 1;
    return { rule: rule.toObject(), ipsActionTaken, osBlocked };
  }

  async analyzePacket(pkt, { mode = 'ON_DEMAND' } = {}) {
    if (!this.config.enabled) {
      throw new Error('Gemini AI DPI is disabled. Enable AI on the Dashboard to call the API.');
    }
    const ai = this.getClient();
    const model = VALID_MODELS.has(this.config.model) ? this.config.model : 'gemini-helium';
    const startedAt = Date.now();

    this.inFlight += 1;
    this.minuteCallTimestamps.push(startedAt);

    try {
      const promptInput = JSON.stringify(
        {
          interface: pkt.interfaceName || 'eth0',
          direction: pkt.direction || 'INBOUND',
          protocol: pkt.protocol || 'HTTP',
          source: `${pkt.sourceIp}:${pkt.sourcePort || 0}`,
          destination: `${pkt.destinationIp}:${pkt.destinationPort || 0}`,
          method: pkt.method || '',
          path: pkt.path || '',
          flags: pkt.flags || [],
          headers: pkt.headers || {},
          packetSize: pkt.packetSize || 0,
          tier1Verdict: pkt.actionTaken || 'ALLOWED',
          tier1Rule: pkt.ruleName || '',
          payloadPreview: (pkt.payloadPreview || '').slice(0, 600),
        },
        null,
        2
      );

      const response = await ai.interactions.create({
        model,
        system_instruction: SYSTEM_INSTRUCTION,
        input: `Inspect this host network packet for intrusions, exploits, or anomalies:\n${promptInput}`,
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: DPI_RESPONSE_SCHEMA,
        },
      });

      const rawText = response.output_text || '{}';
      const parsed = JSON.parse(rawText);
      const latencyMs = Date.now() - startedAt;

      const verdict = ['BENIGN', 'SUSPICIOUS', 'MALICIOUS'].includes(parsed.verdict)
        ? parsed.verdict
        : 'SUSPICIOUS';
      const confidence = Math.max(0, Math.min(100, Number(parsed.confidence) || 0));

      const insight = await AiInsight.create({
        packetId: pkt.id || '',
        sourceIp: pkt.sourceIp || '0.0.0.0',
        sourcePort: pkt.sourcePort || 0,
        destinationIp: pkt.destinationIp || '',
        destinationPort: pkt.destinationPort || 0,
        protocol: pkt.protocol || 'HTTP',
        interfaceName: pkt.interfaceName || 'ALL',
        method: pkt.method || '',
        path: (pkt.path || '').slice(0, 260),
        mode,
        model,
        verdict,
        confidence,
        threatType: parsed.threatType || (verdict === 'BENIGN' ? 'Clean Traffic' : 'Anomalous Activity'),
        summary: parsed.summary || 'Analysis completed.',
        recommendedAction: parsed.recommendedAction || 'LOG',
        suggestedRule: parsed.suggestedRule || {},
        latencyMs,
      });

      this.stats.analyzed += 1;
      if (verdict === 'MALICIOUS') this.stats.malicious += 1;
      else if (verdict === 'SUSPICIOUS') this.stats.suspicious += 1;
      else this.stats.benign += 1;
      this.stats.lastError = '';

      let finalObj = insight.toObject();

      // Autonomous IPS: Auto-create BLOCK ACL rule (+ optional OS block) when MALICIOUS >= threshold
      const threshold = Number(this.config.confidenceThreshold) || 85;
      if (
        mode === 'AUTO_IPS' &&
        this.config.autoCreateAclRule &&
        verdict === 'MALICIOUS' &&
        confidence >= threshold
      ) {
        const enforcement = await this.enforceIpsForInsight(insight);
        finalObj = {
          ...finalObj,
          ipsActionTaken: enforcement.ipsActionTaken,
          createdRuleId: enforcement.rule._id,
          osBlocked: enforcement.osBlocked,
        };
      }

      this.emit('insight', finalObj);
      return finalObj;
    } catch (err) {
      this.stats.errors += 1;
      this.stats.lastError = err.message;
      throw err;
    } finally {
      this.inFlight = Math.max(0, this.inFlight - 1);
    }
  }

  getStatus() {
    const now = Date.now();
    const recentCalls = this.minuteCallTimestamps.filter((ts) => now - ts < 60_000).length;
    return {
      configured: this.isConfigured(),
      enabled: Boolean(this.config.enabled),
      mode: this.config.mode,
      model: this.config.model,
      confidenceThreshold: this.config.confidenceThreshold,
      autoCreateAclRule: this.config.autoCreateAclRule,
      autoOsBlock: this.config.autoOsBlock,
      maxAnalysesPerMinute: this.config.maxAnalysesPerMinute,
      callsLastMinute: recentCalls,
      inFlight: this.inFlight,
      stats: { ...this.stats },
    };
  }
}

export const geminiDpi = new GeminiDpiEngine();
