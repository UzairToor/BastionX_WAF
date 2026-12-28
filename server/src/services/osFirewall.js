import { execFile } from 'child_process';

function runNetsh(args) {
  return new Promise((resolve) => {
    execFile('netsh', args, (err, stdout, stderr) => {
      if (err) {
        resolve({
          ok: false,
          message: (stderr || stdout || err.message || '').trim(),
        });
      } else {
        resolve({ ok: true, message: (stdout || 'OK').trim() });
      }
    });
  });
}

function getNetshRuleName(ruleId) {
  return `BastionX-ACL-${String(ruleId).replace(/[^a-zA-Z0-9_-]/g, '')}`;
}

function mapProtocolForNetsh(proto) {
  const p = (proto || 'ANY').toUpperCase();
  if (p === 'TCP' || p === 'HTTP' || p === 'HTTPS' || p === 'TLS') return 'TCP';
  if (p === 'UDP' || p === 'DNS') return 'UDP';
  if (p === 'ICMP') return 'ICMPv4';
  return 'any';
}

export async function removeOsFirewallRule(ruleId) {
  const name = getNetshRuleName(ruleId);
  return runNetsh(['advfirewall', 'firewall', 'delete', 'rule', `name=${name}`]);
}

export async function syncOsFirewallRule(rule) {
  const id = rule._id || rule.id;
  if (!id) return { ok: false, message: 'Missing rule ID' };

  // Always clear previous rule with same ID before re-adding
  await removeOsFirewallRule(id);

  if (!rule.enforceOs || !rule.enabled) {
    return { ok: true, skipped: true };
  }

  if (rule.action !== 'ALLOW' && rule.action !== 'BLOCK') {
    return { ok: true, skipped: true };
  }

  const name = getNetshRuleName(id);
  const dir = rule.direction === 'OUTBOUND' ? 'out' : 'in';
  const action = rule.action === 'ALLOW' ? 'allow' : 'block';
  const proto = mapProtocolForNetsh(rule.protocol);

  const args = [
    'advfirewall',
    'firewall',
    'add',
    'rule',
    `name=${name}`,
    `dir=${dir}`,
    `action=${action}`,
    `protocol=${proto}`,
  ];

  // Ports are only valid in netsh when protocol is TCP or UDP
  if (proto === 'TCP' || proto === 'UDP') {
    if (rule.destinationPort && rule.destinationPort !== '*') {
      args.push(`localport=${rule.destinationPort.replace(/\s+/g, '')}`);
    }
    if (rule.sourcePort && rule.sourcePort !== '*') {
      args.push(`remoteport=${rule.sourcePort.replace(/\s+/g, '')}`);
    }
  }

  if (rule.sourceIp && rule.sourceIp !== '*' && rule.sourceIp !== '127.0.0.1') {
    args.push(`remoteip=${rule.sourceIp.replace(/\s+/g, '')}`);
  }

  return runNetsh(args);
}
