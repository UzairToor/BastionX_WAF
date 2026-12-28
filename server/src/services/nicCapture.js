import { EventEmitter } from 'events';
import { execFile } from 'child_process';
import os from 'os';
import koffi from 'koffi';
import { dissectPacket } from './packetDissector.js';
import { FirewallRule } from '../models/FirewallRule.js';
import { TrafficLog } from '../models/TrafficLog.js';
import { geminiDpi } from './geminiDpi.js';

const NPCAP_DLL_PATH = 'C:\\Windows\\System32\\Npcap\\wpcap.dll';
const MAX_RING_BUFFER = 300;
const RULES_CACHE_TTL_MS = 5000;
const MAX_PACKETS_PER_TICK = 40;
const POLL_INTERVAL_MS = 30;

// Built-in BastionX L4/L7 threat inspection signatures
const BUILTIN_SIGNATURES = [
  {
    key: 'sqli',
    name: 'CRS-942100-SQLI',
    category: 'SQL Injection',
    score: 95,
    action: 'BLOCKED',
    regex: /(\bunion\b.*\bselect\b|\bor\b\s+1\s*=\s*1|\bdrop\b\s+\btable\b|'\s*or\s*'|--\s*$)/i,
  },
  {
    key: 'xss',
    name: 'CRS-941110-XSS',
    category: 'XSS Attempt',
    score: 90,
    action: 'BLOCKED',
    regex: /(<script\b|javascript:|onerror\s*=|onload\s*=)/i,
  },
  {
    key: 'pathTraversal',
    name: 'CRS-930100-LFI',
    category: 'Path Traversal',
    score: 92,
    action: 'BLOCKED',
    regex: /(\.\.\/|\.\.\\|\/etc\/passwd|win\.ini|boot\.ini)/i,
  },
  {
    key: 'scannerUa',
    name: 'CRS-913100-SCANNER',
    category: 'Scanner User-Agent',
    score: 82,
    action: 'BLOCKED',
    regex: /(sqlmap|nikto|nmap|masscan|acunetix|dirbuster)/i,
  },
];

// Sensitive inbound administrative ports flagged on unsolicited SYN
const SENSITIVE_PORTS = new Set([22, 23, 445, 3389, 1433, 3306]);

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function matchesIpRule(packetIp, ruleIp) {
  if (!ruleIp || ruleIp === '*') return true;
  if (!packetIp) return false;
  const target = ruleIp.trim();
  if (target === packetIp) return true;

  // CIDR match e.g. 192.168.18.0/24
  if (target.includes('/')) {
    const [net, bitsStr] = target.split('/');
    const bits = Number(bitsStr);
    const pktInt = ipv4ToInt(packetIp);
    const netInt = ipv4ToInt(net);
    if (pktInt !== null && netInt !== null && bits >= 0 && bits <= 32) {
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      return (pktInt & mask) === (netInt & mask);
    }
    return false;
  }

  return packetIp.startsWith(target);
}

function matchesPortRule(packetPort, rulePort) {
  if (rulePort === null || rulePort === undefined || rulePort === '' || rulePort === '*') {
    return true;
  }
  const numPort = Number(packetPort);
  if (Number.isNaN(numPort)) return false;

  const tokens = String(rulePort)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  return tokens.some((token) => {
    if (token === '*') return true;
    if (token.includes('-')) {
      const [s, e] = token.split('-').map(Number);
      if (!Number.isNaN(s) && !Number.isNaN(e)) {
        return numPort >= Math.min(s, e) && numPort <= Math.max(s, e);
      }
      return false;
    }
    return numPort === Number(token);
  });
}

function matchesProtocolRule(packetProto, ruleProto) {
  if (!ruleProto || ruleProto === 'ANY') return true;
  const p = (packetProto || '').toUpperCase();
  const r = ruleProto.toUpperCase();
  if (p === r) return true;
  // TCP rule also applies to L7 protocols running over TCP (HTTP, HTTPS, TLS)
  if (r === 'TCP' && (p === 'HTTP' || p === 'HTTPS' || p === 'TLS')) return true;
  // UDP rule also applies to DNS over UDP
  if (r === 'UDP' && p === 'DNS') return true;
  return false;
}

let pcapLib = null;
let pcapFns = null;

function initPcapBindings() {
  if (pcapFns) return pcapFns;

  pcapLib = koffi.load(NPCAP_DLL_PATH);

  const PcapPkthdr = koffi.struct('pcap_pkthdr', {
    tv_sec: 'long',
    tv_usec: 'long',
    caplen: 'uint32',
    len: 'uint32',
  });

  const SockaddrIn = koffi.struct('sockaddr_in', {
    sin_family: 'uint16',
    sin_port: 'uint16',
    sin_addr: koffi.array('uint8', 4),
    sin_zero: koffi.array('uint8', 8),
  });

  const PcapAddr = koffi.struct('pcap_addr', {
    next: 'pcap_addr*',
    addr: 'void*',
    netmask: 'void*',
    broadaddr: 'void*',
    dstaddr: 'void*',
  });

  const PcapIf = koffi.struct('pcap_if', {
    next: 'pcap_if*',
    name: 'const char*',
    description: 'const char*',
    addresses: 'pcap_addr*',
    flags: 'uint32',
  });

  pcapFns = {
    PcapPkthdr,
    SockaddrIn,
    PcapAddr,
    PcapIf,
    pcap_lib_version: pcapLib.func('const char* pcap_lib_version()'),
    pcap_findalldevs: pcapLib.func('int pcap_findalldevs(_Out_ pcap_if** alldevsp, _Out_ char* errbuf)'),
    pcap_freealldevs: pcapLib.func('void pcap_freealldevs(pcap_if* alldevs)'),
    pcap_open_live: pcapLib.func(
      'void* pcap_open_live(const char* device, int snaplen, int promisc, int to_ms, _Out_ char* errbuf)'
    ),
    pcap_datalink: pcapLib.func('int pcap_datalink(void* p)'),
    pcap_next_ex: pcapLib.func(
      'int pcap_next_ex(void* p, _Out_ pcap_pkthdr** pkt_header, _Out_ void** pkt_data)'
    ),
    pcap_close: pcapLib.func('void pcap_close(void* p)'),
    pcap_geterr: pcapLib.func('const char* pcap_geterr(void* p)'),
  };

  return pcapFns;
}

function getHostIpMap() {
  const byIp = new Map();
  const allIps = new Set(['127.0.0.1', '::1']);
  const osIfaces = os.networkInterfaces();

  for (const [friendlyName, entries] of Object.entries(osIfaces)) {
    for (const entry of entries || []) {
      if (entry.address) {
        allIps.add(entry.address);
        if (entry.family === 'IPv4') {
          byIp.set(entry.address, {
            friendlyName,
            mac: entry.mac,
            internal: entry.internal,
          });
        }
      }
    }
  }

  return { byIp, allIps };
}

class NicCaptureEngine extends EventEmitter {
  constructor() {
    super();
    this.handle = null;
    this.datalink = 1;
    this.activeDevice = null;
    this.pollTimer = null;
    this.ringBuffer = [];
    this.packetSeq = 1;
    this.lastError = null;
    this.npcapVersion = null;
    this.rulesCache = [];
    this.rulesFetchedAt = 0;
    this.enforceOsBlock = false;
    this.enforcedBlockedIps = new Set();
    this.hostIps = getHostIpMap().allIps;
    this.ipRateWindow = new Map();
    this.runtimeConfig = {
      inspectionMode: 'INLINE_ENFORCE',
      defaultAction: 'ALLOW',
      autoAttachNic: 'AUTO',
      promiscuousMode: true,
      enforceOsFirewall: false,
      signatures: {
        sqli: true,
        xss: true,
        pathTraversal: true,
        scannerUa: true,
        synPortScan: true,
      },
      rateLimiting: {
        enabled: true,
        maxPacketsPerSecond: 120,
        windowSeconds: 10,
      },
      logSamplingRate: 15,
      maxBufferSize: MAX_RING_BUFFER,
    };
    this.uniqueSourceIps = new Set();
    this.stats = {
      captured: 0,
      allowed: 0,
      blocked: 0,
      flagged: 0,
      totalBytes: 0,
      latencySum: 0,
      persisted: 0,
      osBlocksApplied: 0,
    };
  }

  listInterfaces() {
    const fns = initPcapBindings();
    this.npcapVersion = fns.pcap_lib_version();

    const { byIp } = getHostIpMap();
    const alldevsOut = [null];
    const errbuf = Buffer.alloc(256);

    const rc = fns.pcap_findalldevs(alldevsOut, errbuf);
    if (rc !== 0) {
      throw new Error(errbuf.toString('utf8').replace(/\0.*$/, '') || 'pcap_findalldevs failed');
    }

    const interfaces = [];
    let devPtr = alldevsOut[0];

    try {
      while (devPtr) {
        const dev = koffi.decode(devPtr, fns.PcapIf);
        const ipv4Addresses = [];

        let addrPtr = dev.addresses;
        while (addrPtr) {
          const addrObj = koffi.decode(addrPtr, fns.PcapAddr);
          if (addrObj.addr) {
            const sa = koffi.decode(addrObj.addr, fns.SockaddrIn);
            // AF_INET = 2 on Windows
            if (sa.sin_family === 2) {
              const ip = `${sa.sin_addr[0]}.${sa.sin_addr[1]}.${sa.sin_addr[2]}.${sa.sin_addr[3]}`;
              ipv4Addresses.push(ip);
            }
          }
          addrPtr = addrObj.next;
        }

        const matchedOs = ipv4Addresses.map((ip) => byIp.get(ip)).find(Boolean);
        const isLoopback =
          Boolean(dev.flags & 0x1) ||
          dev.name.toLowerCase().includes('loopback') ||
          ipv4Addresses.includes('127.0.0.1');

        const friendlyName =
          matchedOs?.friendlyName ||
          (isLoopback ? 'Loopback' : dev.description || dev.name);

        interfaces.push({
          deviceName: dev.name,
          description: dev.description || friendlyName,
          friendlyName,
          ipv4: ipv4Addresses[0] || '',
          ipv4List: ipv4Addresses,
          mac: matchedOs?.mac || '',
          isLoopback,
          hasIp: ipv4Addresses.length > 0,
        });

        devPtr = dev.next;
      }
    } finally {
      if (alldevsOut[0]) {
        fns.pcap_freealldevs(alldevsOut[0]);
      }
    }

    // Sort: active Wi-Fi/Ethernet with non-link-local IPv4 first, then others, then loopback
    interfaces.sort((a, b) => {
      const score = (iface) => {
        if (iface.isLoopback) return 1;
        if (!iface.ipv4) return 0;
        if (iface.ipv4.startsWith('169.254.')) return 2;
        if (iface.friendlyName.toLowerCase().includes('wi-fi')) return 10;
        if (iface.friendlyName.toLowerCase().includes('ethernet') && !iface.friendlyName.toLowerCase().includes('vmware')) return 8;
        return 5;
      };
      return score(b) - score(a);
    });

    return interfaces;
  }

  applyConfig(cfg = {}) {
    this.runtimeConfig = {
      ...this.runtimeConfig,
      ...cfg,
      signatures: {
        ...this.runtimeConfig.signatures,
        ...(cfg.signatures || {}),
      },
      rateLimiting: {
        ...this.runtimeConfig.rateLimiting,
        ...(cfg.rateLimiting || {}),
      },
    };
    if (typeof cfg.enforceOsFirewall === 'boolean') {
      this.enforceOsBlock = cfg.enforceOsFirewall;
    }
    const cap = this.runtimeConfig.maxBufferSize || MAX_RING_BUFFER;
    if (this.ringBuffer.length > cap) {
      this.ringBuffer.length = cap;
    }
  }

  invalidateRulesCache() {
    this.rulesFetchedAt = 0;
    this.refreshRulesIfNeeded();
  }

  async refreshRulesIfNeeded() {
    const now = Date.now();
    if (now - this.rulesFetchedAt < RULES_CACHE_TTL_MS) return;
    this.rulesFetchedAt = now;
    try {
      this.rulesCache = await FirewallRule.find({ enabled: true })
        .sort({ priority: 1, createdAt: 1 })
        .lean();
    } catch {
      // Keep previous cache if DB is temporarily unavailable
    }
  }

  applyWindowsFirewallBlock(ip) {
    if (!this.enforceOsBlock) return;
    if (!ip || ip === '127.0.0.1' || ip === '::1' || this.hostIps.has(ip)) return;
    if (this.enforcedBlockedIps.has(ip)) return;

    this.enforcedBlockedIps.add(ip);
    const ruleName = `BastionX-Block-${ip.replace(/[^0-9a-fA-F.:]/g, '_')}`;
    execFile(
      'netsh',
      [
        'advfirewall',
        'firewall',
        'add',
        'rule',
        `name=${ruleName}`,
        'dir=in',
        'action=block',
        `remoteip=${ip}`,
      ],
      (err) => {
        if (err) {
          this.enforcedBlockedIps.delete(ip);
          this.lastError = `Windows Firewall enforcement requires Administrator privileges (${err.message})`;
        } else {
          this.stats.osBlocksApplied += 1;
        }
      }
    );
  }

  evaluatePacket(pkt) {
    const startedAt = process.hrtime.bigint();
    const inspectBlob = [
      pkt.path,
      pkt.payloadPreview,
      ...Object.entries(pkt.headers || {}).map(([k, v]) => `${k}:${v}`),
    ].join(' ');

    // 1. Evaluate user-defined ACL / FirewallRule entries from MongoDB waf_db (top-down first-match)
    for (const rule of this.rulesCache) {
      const ifaceMatches =
        !rule.interfaceName ||
        rule.interfaceName === 'ALL' ||
        rule.interfaceName === pkt.interfaceName;
      if (!ifaceMatches) continue;

      const dirMatches =
        !rule.direction || rule.direction === 'ANY' || rule.direction === pkt.direction;
      if (!dirMatches) continue;

      if (!matchesProtocolRule(pkt.protocol, rule.protocol)) continue;
      if (!matchesIpRule(pkt.sourceIp, rule.sourceIp)) continue;
      if (!matchesPortRule(pkt.sourcePort, rule.sourcePort)) continue;
      if (!matchesIpRule(pkt.destinationIp, rule.destinationIp)) continue;
      if (!matchesPortRule(pkt.destinationPort, rule.destinationPort)) continue;

      let patternMatches = true;
      if (rule.payloadPattern) {
        try {
          patternMatches = new RegExp(rule.payloadPattern, 'i').test(inspectBlob);
        } catch {
          patternMatches = inspectBlob.toLowerCase().includes(rule.payloadPattern.toLowerCase());
        }
      }

      if (patternMatches) {
        const actionTaken =
          rule.action === 'BLOCK'
            ? 'BLOCKED'
            : rule.action === 'LOG'
              ? 'LOGGED'
              : rule.action === 'RATE_LIMIT'
                ? 'RATE_LIMITED'
                : 'ALLOWED';
        const latencyMs = Number((Number(process.hrtime.bigint() - startedAt) / 1e6).toFixed(2));

        // Update hit counter asynchronously in waf_db
        FirewallRule.updateOne(
          { _id: rule._id },
          { $inc: { hitCount: 1 }, $set: { lastHitAt: new Date() } }
        ).catch(() => {});

        return {
          actionTaken,
          threatScore:
            actionTaken === 'BLOCKED'
              ? 94
              : actionTaken === 'RATE_LIMITED'
                ? 70
                : actionTaken === 'LOGGED'
                  ? 48
                  : 4,
          threatCategory: actionTaken === 'BLOCKED' ? 'ACL Rule Block' : '',
          matchedRule: rule._id,
          ruleName: rule.name,
          reason: `Matched ACL rule "${rule.name}" (${rule.interfaceName || 'ALL'})`,
          latencyMs,
        };
      }
    }

    const cfg = this.runtimeConfig;
    const isMonitorOnly = cfg.inspectionMode === 'MONITOR';

    // 2. Evaluate enabled built-in L7/L4 threat signatures
    for (const sig of BUILTIN_SIGNATURES) {
      if (cfg.signatures && cfg.signatures[sig.key] === false) continue;
      if (sig.regex.test(inspectBlob)) {
        const latencyMs = Number((Number(process.hrtime.bigint() - startedAt) / 1e6).toFixed(2));
        return {
          actionTaken: isMonitorOnly ? 'LOGGED' : sig.action,
          threatScore: sig.score,
          threatCategory: sig.category,
          matchedRule: null,
          ruleName: sig.name,
          reason: `${isMonitorOnly ? '[Monitor] ' : ''}Detected ${sig.category} signature on ${pkt.interfaceName}`,
          latencyMs,
        };
      }
    }

    // 3. Flag inbound unsolicited SYN scans on sensitive administrative ports
    if (
      cfg.signatures?.synPortScan !== false &&
      pkt.direction === 'INBOUND' &&
      pkt.protocol === 'TCP' &&
      pkt.flags.includes('SYN') &&
      !pkt.flags.includes('ACK') &&
      SENSITIVE_PORTS.has(pkt.destinationPort)
    ) {
      const latencyMs = Number((Number(process.hrtime.bigint() - startedAt) / 1e6).toFixed(2));
      return {
        actionTaken: 'LOGGED',
        threatScore: 68,
        threatCategory: 'Sensitive Port Probe',
        matchedRule: null,
        ruleName: 'NET-SYN-PROBE-AUDIT',
        reason: `Inbound SYN probe detected on port ${pkt.destinationPort}`,
        latencyMs,
      };
    }

    // 4. Per-source-IP burst rate limiting
    if (
      cfg.rateLimiting?.enabled &&
      pkt.direction === 'INBOUND' &&
      pkt.sourceIp &&
      !this.hostIps.has(pkt.sourceIp)
    ) {
      const now = Date.now();
      const windowMs = (cfg.rateLimiting.windowSeconds || 10) * 1000;
      const limit = (cfg.rateLimiting.maxPacketsPerSecond || 120) * (cfg.rateLimiting.windowSeconds || 10);
      const entry = this.ipRateWindow.get(pkt.sourceIp);
      if (!entry || now - entry.start > windowMs) {
        this.ipRateWindow.set(pkt.sourceIp, { start: now, count: 1 });
      } else {
        entry.count += 1;
        if (entry.count > limit) {
          const latencyMs = Number((Number(process.hrtime.bigint() - startedAt) / 1e6).toFixed(2));
          return {
            actionTaken: isMonitorOnly ? 'LOGGED' : 'RATE_LIMITED',
            threatScore: 76,
            threatCategory: 'Burst Rate Limit',
            matchedRule: null,
            ruleName: 'RL-PER-IP-BURST',
            reason: `Source IP exceeded ${cfg.rateLimiting.maxPacketsPerSecond} pkt/s rate limit`,
            latencyMs,
          };
        }
      }
    }

    // 5. Fallback Default Policy (ALLOW or Zero-Trust BLOCK)
    const latencyMs = Number((Number(process.hrtime.bigint() - startedAt) / 1e6).toFixed(2));
    const defaultBlocked = cfg.defaultAction === 'BLOCK' && !isMonitorOnly;
    return {
      actionTaken: defaultBlocked ? 'BLOCKED' : 'ALLOWED',
      threatScore: defaultBlocked ? 75 : 3,
      threatCategory: defaultBlocked ? 'Default Deny Policy' : '',
      matchedRule: null,
      ruleName: defaultBlocked ? 'DEFAULT-NIC-DENY' : 'DEFAULT-NIC-ALLOW',
      reason: defaultBlocked
        ? `Blocked by Zero-Trust default deny policy on ${pkt.interfaceName}`
        : `Passed BastionX inspection on ${pkt.interfaceName}`,
      latencyMs,
    };
  }

  start(deviceName = null) {
    this.stop();
    this.lastError = null;
    this.hostIps = getHostIpMap().allIps;

    try {
      const fns = initPcapBindings();
      const interfaces = this.listInterfaces();

      const autoChoice =
        !deviceName &&
        this.runtimeConfig.autoAttachNic &&
        this.runtimeConfig.autoAttachNic !== 'AUTO'
          ? interfaces.find((i) => i.friendlyName === this.runtimeConfig.autoAttachNic)
          : null;

      const target =
        (deviceName && interfaces.find((i) => i.deviceName === deviceName)) ||
        autoChoice ||
        interfaces[0];

      if (!target) {
        this.lastError = 'No Npcap network interfaces found on this host.';
        return this.getStatus();
      }

      const errbuf = Buffer.alloc(256);
      const promisc = this.runtimeConfig.promiscuousMode ? 1 : 0;
      const handle = fns.pcap_open_live(target.deviceName, 65535, promisc, 10, errbuf);
      if (!handle) {
        this.lastError =
          errbuf.toString('utf8').replace(/\0.*$/, '') ||
          `Failed to open NIC ${target.friendlyName}. Ensure Npcap is running and permitted.`;
        return this.getStatus();
      }

      this.handle = handle;
      this.datalink = fns.pcap_datalink(handle);
      this.activeDevice = target;
      this.refreshRulesIfNeeded();

      const hdrPtrOut = [null];
      const dataPtrOut = [null];

      this.pollTimer = setInterval(() => {
        if (!this.handle) return;
        this.refreshRulesIfNeeded();

        let processed = 0;
        while (processed < MAX_PACKETS_PER_TICK && this.handle) {
          const res = fns.pcap_next_ex(this.handle, hdrPtrOut, dataPtrOut);
          if (res <= 0) break; // 0 = timeout (no packet waiting), -1/-2 = error/EOF
          processed += 1;

          const hdr = koffi.decode(hdrPtrOut[0], fns.PcapPkthdr);
          const caplen = Math.min(hdr.caplen, 65535);
          if (caplen <= 0 || !dataPtrOut[0]) continue;

          const rawArr = koffi.decode(dataPtrOut[0], koffi.array('uint8', caplen));
          const rawBuf = Buffer.from(rawArr);

          const dissected = dissectPacket(
            rawBuf,
            this.datalink,
            this.activeDevice.friendlyName,
            this.hostIps
          );
          if (!dissected) continue;

          // Ignore BastionX's own SSE/API loopback traffic on port 5000/5173 if desired?
          // Keep it visible unless it's the /api/nic/stream SSE response itself (prevent feedback loop)
          if (
            dissected.path.includes('/api/nic/stream') ||
            dissected.path.includes('/api/health')
          ) {
            continue;
          }

          const verdict = this.evaluatePacket(dissected);
          this.packetSeq += 1;

          const fullPacket = {
            id: `NIC-${this.packetSeq}`,
            ...dissected,
            ...verdict,
            source: 'NIC_LIVE',
          };

          this.stats.captured += 1;
          this.stats.totalBytes += fullPacket.packetSize || 0;
          this.stats.latencySum += fullPacket.latencyMs || 0;
          if (fullPacket.sourceIp) this.uniqueSourceIps.add(fullPacket.sourceIp);
          if (fullPacket.actionTaken === 'ALLOWED') this.stats.allowed += 1;
          else if (fullPacket.actionTaken === 'BLOCKED') {
            this.stats.blocked += 1;
            this.applyWindowsFirewallBlock(fullPacket.sourceIp);
          } else {
            this.stats.flagged += 1;
          }

          this.ringBuffer.unshift(fullPacket);
          const bufferCap = this.runtimeConfig.maxBufferSize || MAX_RING_BUFFER;
          if (this.ringBuffer.length > bufferCap) {
            this.ringBuffer.length = bufferCap;
          }

          // Persist all BLOCKED/LOGGED packets and 1-in-N ALLOWED packets into waf_db
          const sampleEvery = Math.max(1, Number(this.runtimeConfig.logSamplingRate) || 15);
          if (fullPacket.actionTaken !== 'ALLOWED' || this.stats.captured % sampleEvery === 0) {
            TrafficLog.create({
              sourceIp: fullPacket.sourceIp,
              sourcePort: fullPacket.sourcePort,
              destinationIp: fullPacket.destinationIp,
              destinationPort: fullPacket.destinationPort,
              protocol: fullPacket.protocol,
              direction: fullPacket.direction,
              interfaceName: fullPacket.interfaceName,
              method: fullPacket.method,
              path: fullPacket.path,
              flags: fullPacket.flags,
              headers: fullPacket.headers,
              packetSize: fullPacket.packetSize,
              ttl: fullPacket.ttl,
              latencyMs: fullPacket.latencyMs,
              threatScore: fullPacket.threatScore,
              threatCategory: fullPacket.threatCategory,
              actionTaken: fullPacket.actionTaken,
              matchedRule: fullPacket.matchedRule,
              ruleName: fullPacket.ruleName,
              reason: fullPacket.reason,
              payloadPreview: fullPacket.payloadPreview.slice(0, 400),
            })
              .then(() => {
                this.stats.persisted += 1;
              })
              .catch(() => {});
          }

          this.emit('packet', fullPacket);

          // Queue high-interest packets asynchronously for Gemini AI Autonomous IDS/IPS DPI
          geminiDpi.inspectInBackground(fullPacket);
        }
      }, POLL_INTERVAL_MS);

      console.log(
        `BastionX NIC Capture active on "${target.friendlyName}" (${target.ipv4 || 'no IPv4'}) [datalink=${this.datalink}]`
      );
    } catch (err) {
      this.lastError = err.message;
      console.error('BastionX NIC Capture error:', err.message);
    }

    return this.getStatus();
  }

  stop() {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    if (this.handle && pcapFns) {
      try {
        pcapFns.pcap_close(this.handle);
      } catch {
        // Ignore close errors
      }
      this.handle = null;
    }
    this.activeDevice = null;
  }

  setOsEnforcement(enabled) {
    this.enforceOsBlock = Boolean(enabled);
    return this.getStatus();
  }

  resetCaptureData() {
    this.ringBuffer = [];
    this.uniqueSourceIps.clear();
    this.ipRateWindow.clear();
    this.stats = {
      captured: 0,
      allowed: 0,
      blocked: 0,
      flagged: 0,
      totalBytes: 0,
      latencySum: 0,
      persisted: 0,
      osBlocksApplied: 0,
    };
    this.emit('cleared', this.getStatus());
    return this.getStatus();
  }

  getRecentPackets() {
    return this.ringBuffer;
  }

  getStatus() {
    return {
      capturing: Boolean(this.handle),
      npcapVersion: this.npcapVersion,
      activeInterface: this.activeDevice,
      enforceOsBlock: this.enforceOsBlock,
      stats: {
        ...this.stats,
        uniqueIps: this.uniqueSourceIps.size,
      },
      lastError: this.lastError,
    };
  }
}

export const nicCapture = new NicCaptureEngine();
