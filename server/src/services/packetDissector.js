/**
 * BastionX L2 / L3 / L4 / L7 Binary Packet Dissector
 * Parses raw Ethernet II and Loopback frames captured directly from the host NIC via Npcap.
 */

const HTTP_METHODS = ['GET ', 'POST ', 'PUT ', 'DELETE ', 'PATCH ', 'HEAD ', 'OPTIONS ', 'HTTP/'];

function formatIPv4(buf, offset) {
  return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
}

function formatIPv6(buf, offset) {
  const parts = [];
  for (let i = 0; i < 16; i += 2) {
    parts.push(buf.readUInt16BE(offset + i).toString(16));
  }
  return parts.join(':').replace(/(^|:)0(:0)*(:|$)/, '::');
}

function parseDnsName(buf, startOffset) {
  const labels = [];
  let offset = startOffset;
  let jumps = 0;

  while (offset < buf.length && jumps < 10) {
    const len = buf[offset];
    if (len === 0) break;
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= buf.length) break;
      const ptr = ((len & 0x3f) << 8) | buf[offset + 1];
      offset = ptr;
      jumps += 1;
      continue;
    }
    offset += 1;
    if (offset + len > buf.length) break;
    labels.push(buf.toString('ascii', offset, offset + len));
    offset += len;
  }

  return labels.join('.');
}

function parseTlsClientHello(payload) {
  // TLS Record Header: [ContentType(1)=0x16][Version(2)][Length(2)]
  // Handshake Header: [HandshakeType(1)=0x01][Length(3)][ClientVersion(2)][Random(32)]
  if (payload.length < 44) return null;
  if (payload[0] !== 0x16) return null; // Handshake record

  const recVerMajor = payload[1];
  const recVerMinor = payload[2];
  const handshakeType = payload[5];
  const versionMap = {
    '3.1': 'TLSv1.0',
    '3.2': 'TLSv1.1',
    '3.3': 'TLSv1.2/1.3',
  };
  const tlsVersion = versionMap[`${recVerMajor}.${recVerMinor}`] || `TLS ${recVerMajor}.${recVerMinor}`;

  if (handshakeType !== 0x01) {
    return { tlsVersion, recordType: 'Handshake', sni: '' };
  }

  let offset = 43; // Past record header (5) + handshake header (4) + version (2) + random (32)
  if (offset >= payload.length) return { tlsVersion, recordType: 'ClientHello', sni: '' };

  const sessionIdLen = payload[offset];
  offset += 1 + sessionIdLen;
  if (offset + 2 > payload.length) return { tlsVersion, recordType: 'ClientHello', sni: '' };

  const cipherSuitesLen = payload.readUInt16BE(offset);
  offset += 2 + cipherSuitesLen;
  if (offset + 1 > payload.length) return { tlsVersion, recordType: 'ClientHello', sni: '' };

  const compMethodsLen = payload[offset];
  offset += 1 + compMethodsLen;
  if (offset + 2 > payload.length) return { tlsVersion, recordType: 'ClientHello', sni: '' };

  const extensionsLen = payload.readUInt16BE(offset);
  offset += 2;
  const extensionsEnd = Math.min(payload.length, offset + extensionsLen);

  let sni = '';
  while (offset + 4 <= extensionsEnd) {
    const extType = payload.readUInt16BE(offset);
    const extLen = payload.readUInt16BE(offset + 2);
    offset += 4;
    if (offset + extLen > extensionsEnd) break;

    // server_name extension = 0x0000
    if (extType === 0x0000 && extLen >= 5) {
      const nameType = payload[offset + 2];
      const nameLen = payload.readUInt16BE(offset + 3);
      if (nameType === 0 && offset + 5 + nameLen <= extensionsEnd) {
        sni = payload.toString('ascii', offset + 5, offset + 5 + nameLen);
      }
      break;
    }
    offset += extLen;
  }

  return { tlsVersion, recordType: 'ClientHello', sni };
}

function parseHttpPayload(payload) {
  const sample = payload.toString('utf8', 0, Math.min(payload.length, 2048));
  const startsWithHttp = HTTP_METHODS.some((m) => sample.startsWith(m));
  if (!startsWithHttp) return null;

  const headerEnd = sample.indexOf('\r\n\r\n');
  const headSection = headerEnd !== -1 ? sample.slice(0, headerEnd) : sample;
  const lines = headSection.split('\r\n');
  const firstLine = lines[0] || '';
  const parts = firstLine.split(' ');

  const headers = {};
  for (let i = 1; i < lines.length; i += 1) {
    const colon = lines[i].indexOf(':');
    if (colon > 0) {
      const k = lines[i].slice(0, colon).trim().toLowerCase();
      const v = lines[i].slice(colon + 1).trim();
      if (k) headers[k] = v;
    }
  }

  const isResponse = firstLine.startsWith('HTTP/');
  return {
    method: isResponse ? parts[0] : parts[0] || 'HTTP',
    path: isResponse ? parts.slice(1).join(' ') : parts[1] || '/',
    headers,
    preview: sample.slice(0, 500),
  };
}

function extractTcpFlags(flagByte) {
  const flags = [];
  if (flagByte & 0x02) flags.push('SYN');
  if (flagByte & 0x10) flags.push('ACK');
  if (flagByte & 0x08) flags.push('PSH');
  if (flagByte & 0x01) flags.push('FIN');
  if (flagByte & 0x04) flags.push('RST');
  if (flagByte & 0x20) flags.push('URG');
  return flags;
}

/**
 * Dissects a raw packet Buffer into a normalized BastionX packet object.
 * @param {Buffer} rawBuf
 * @param {number} datalink - 1 = DLT_EN10MB (Ethernet), 0 = DLT_NULL (Loopback)
 * @param {string} interfaceName
 * @param {Set<string>} hostIps
 */
export function dissectPacket(rawBuf, datalink, interfaceName, hostIps) {
  if (!rawBuf || rawBuf.length < 16) return null;

  let ipOffset = 0;
  let etherType = 0;

  if (datalink === 0) {
    // BSD/Npcap Loopback: 4-byte address family (2 = IPv4, 23/24/30 = IPv6)
    const family = rawBuf.readUInt32LE(0);
    ipOffset = 4;
    etherType = family === 2 ? 0x0800 : 0x86dd;
  } else {
    // Ethernet II: 14-byte header
    if (rawBuf.length < 14) return null;
    etherType = rawBuf.readUInt16BE(12);
    ipOffset = 14;
    // Handle 802.1Q VLAN tag
    if (etherType === 0x8100 && rawBuf.length >= 18) {
      etherType = rawBuf.readUInt16BE(16);
      ipOffset = 18;
    }
  }

  let sourceIp = '';
  let destinationIp = '';
  let ipProto = 0;
  let ttl = 64;
  let l4Offset = 0;
  let ipHeaders = {};

  if (etherType === 0x0800) {
    // IPv4
    if (rawBuf.length < ipOffset + 20) return null;
    const version = rawBuf[ipOffset] >> 4;
    if (version !== 4) return null;
    const ihl = (rawBuf[ipOffset] & 0x0f) * 4;
    if (ihl < 20 || rawBuf.length < ipOffset + ihl) return null;

    const tos = rawBuf[ipOffset + 1];
    ttl = rawBuf[ipOffset + 8];
    ipProto = rawBuf[ipOffset + 9];
    sourceIp = formatIPv4(rawBuf, ipOffset + 12);
    destinationIp = formatIPv4(rawBuf, ipOffset + 16);
    l4Offset = ipOffset + ihl;
    ipHeaders = {
      'ip-version': 'IPv4',
      'ip-ttl': String(ttl),
      'ip-tos': `0x${tos.toString(16).padStart(2, '0')}`,
    };
  } else if (etherType === 0x86dd) {
    // IPv6
    if (rawBuf.length < ipOffset + 40) return null;
    const version = rawBuf[ipOffset] >> 4;
    if (version !== 6) return null;
    ipProto = rawBuf[ipOffset + 6];
    ttl = rawBuf[ipOffset + 7];
    sourceIp = formatIPv6(rawBuf, ipOffset + 8);
    destinationIp = formatIPv6(rawBuf, ipOffset + 24);
    l4Offset = ipOffset + 40;
    ipHeaders = {
      'ip-version': 'IPv6',
      'ip-hop-limit': String(ttl),
    };
  } else {
    // Ignore non-IP L2 frames (e.g. ARP/LLDP) to keep WAF monitor focused on IP traffic
    return null;
  }

  let protocol = 'OTHER';
  let sourcePort = 0;
  let destinationPort = 0;
  let flags = [];
  let method = '';
  let path = '';
  let headers = { ...ipHeaders };
  let payloadPreview = '';
  let payloadBuf = Buffer.alloc(0);

  if (ipProto === 6 && rawBuf.length >= l4Offset + 20) {
    // TCP
    protocol = 'TCP';
    sourcePort = rawBuf.readUInt16BE(l4Offset);
    destinationPort = rawBuf.readUInt16BE(l4Offset + 2);
    const dataOffset = (rawBuf[l4Offset + 12] >> 4) * 4;
    const flagByte = rawBuf[l4Offset + 13];
    const windowSize = rawBuf.readUInt16BE(l4Offset + 14);
    flags = extractTcpFlags(flagByte);

    headers['tcp-window'] = String(windowSize);
    if (flags.length) headers['tcp-flags'] = flags.join(',');

    const payloadStart = l4Offset + Math.max(20, dataOffset);
    if (payloadStart < rawBuf.length) {
      payloadBuf = rawBuf.subarray(payloadStart);
    }

    // L7 Detection: HTTP
    if (payloadBuf.length > 0) {
      const http = parseHttpPayload(payloadBuf);
      if (http) {
        protocol = 'HTTP';
        method = http.method;
        path = http.path;
        headers = { ...http.headers, ...headers };
        payloadPreview = http.preview;
      } else if (
        destinationPort === 443 ||
        sourcePort === 443 ||
        (payloadBuf.length >= 5 &&
          (payloadBuf[0] === 0x16 || payloadBuf[0] === 0x17) &&
          payloadBuf[1] === 0x03)
      ) {
        protocol = destinationPort === 443 || sourcePort === 443 ? 'HTTPS' : 'TLS';
        const tlsInfo = parseTlsClientHello(payloadBuf);
        if (tlsInfo) {
          headers['tls-version'] = tlsInfo.tlsVersion;
          headers['tls-record'] = tlsInfo.recordType;
          if (tlsInfo.sni) {
            headers.sni = tlsInfo.sni;
            headers.host = tlsInfo.sni;
            method = 'TLS';
            path = tlsInfo.sni;
          } else {
            method = 'TLS';
            path = tlsInfo.recordType;
          }
        } else {
          method = 'TLS';
          path = 'Encrypted Application Data';
        }
        payloadPreview = payloadBuf.toString('latin1', 0, Math.min(payloadBuf.length, 256));
      } else {
        payloadPreview = payloadBuf
          .toString('utf8', 0, Math.min(payloadBuf.length, 256))
          .replace(/[^\x20-\x7e\r\n\t]/g, '.');
      }
    }

    if (!path) {
      path = flags.length ? `TCP [${flags.join(', ')}] Len=${payloadBuf.length}` : `TCP Len=${payloadBuf.length}`;
    }
  } else if (ipProto === 17 && rawBuf.length >= l4Offset + 8) {
    // UDP
    protocol = 'UDP';
    sourcePort = rawBuf.readUInt16BE(l4Offset);
    destinationPort = rawBuf.readUInt16BE(l4Offset + 2);
    const udpLen = rawBuf.readUInt16BE(l4Offset + 4);
    headers['udp-length'] = String(udpLen);

    const payloadStart = l4Offset + 8;
    if (payloadStart < rawBuf.length) {
      payloadBuf = rawBuf.subarray(payloadStart);
    }

    // L7 Detection: DNS (port 53 / 5353)
    if ((destinationPort === 53 || sourcePort === 53 || destinationPort === 5353) && payloadBuf.length >= 12) {
      protocol = 'DNS';
      const txId = payloadBuf.readUInt16BE(0);
      const dnsFlags = payloadBuf.readUInt16BE(2);
      const isResponse = Boolean(dnsFlags & 0x8000);
      const qname = parseDnsName(payloadBuf, 12);
      method = isResponse ? 'RESP' : 'QUERY';
      path = qname || 'DNS Packet';
      headers['dns-id'] = `0x${txId.toString(16).padStart(4, '0')}`;
      headers['dns-type'] = isResponse ? 'Response' : 'Query';
      if (qname) headers['dns-qname'] = qname;
      payloadPreview = `DNS ${method} ${path} (id=${headers['dns-id']})`;
    } else if (destinationPort === 443 || sourcePort === 443) {
      // QUIC / HTTP3
      protocol = 'UDP';
      method = 'QUIC';
      path = `HTTP/3 UDP Len=${payloadBuf.length}`;
      headers.alpn = 'h3/quic';
      payloadPreview = `QUIC Datagram ${sourceIp}:${sourcePort} -> ${destinationIp}:${destinationPort} (${payloadBuf.length}B)`;
    } else {
      path = `UDP Len=${payloadBuf.length}`;
      payloadPreview = payloadBuf
        .toString('utf8', 0, Math.min(payloadBuf.length, 256))
        .replace(/[^\x20-\x7e\r\n\t]/g, '.');
    }
  } else if (ipProto === 1 || ipProto === 58) {
    // ICMP / ICMPv6
    protocol = 'ICMP';
    const icmpType = rawBuf.length > l4Offset ? rawBuf[l4Offset] : 0;
    const icmpCode = rawBuf.length > l4Offset + 1 ? rawBuf[l4Offset + 1] : 0;
    method = icmpType === 8 ? 'ECHO-REQ' : icmpType === 0 ? 'ECHO-REP' : `TYPE-${icmpType}`;
    path = `ICMP Type ${icmpType} Code ${icmpCode}`;
    headers['icmp-type'] = String(icmpType);
    headers['icmp-code'] = String(icmpCode);
    payloadPreview = `ICMP Type=${icmpType} Code=${icmpCode} Bytes=${rawBuf.length}`;
  } else {
    protocol = 'OTHER';
    path = `IP Proto ${ipProto}`;
  }

  const isInbound = hostIps.has(destinationIp) && !hostIps.has(sourceIp);
  const isOutbound = hostIps.has(sourceIp) && !hostIps.has(destinationIp);
  const direction = isInbound ? 'INBOUND' : isOutbound ? 'OUTBOUND' : 'INBOUND';

  return {
    timestamp: new Date().toISOString(),
    sourceIp,
    sourcePort,
    destinationIp,
    destinationPort,
    protocol,
    direction,
    interfaceName,
    method,
    path,
    flags,
    headers,
    packetSize: rawBuf.length,
    ttl,
    payloadPreview: payloadPreview || rawBuf.toString('hex', 0, Math.min(rawBuf.length, 64)),
  };
}
