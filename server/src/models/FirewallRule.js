import mongoose from 'mongoose';

const firewallRuleSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: true,
      trim: true,
    },
    description: {
      type: String,
      default: '',
      trim: true,
    },
    interfaceName: {
      type: String,
      default: 'ALL',
      trim: true,
      index: true,
    },
    direction: {
      type: String,
      enum: ['ANY', 'INBOUND', 'OUTBOUND'],
      default: 'INBOUND',
    },
    action: {
      type: String,
      enum: ['ALLOW', 'BLOCK', 'LOG', 'RATE_LIMIT'],
      default: 'BLOCK',
      required: true,
    },
    protocol: {
      type: String,
      enum: ['ANY', 'TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'TLS'],
      default: 'ANY',
    },
    sourceIp: {
      type: String,
      default: '*',
      trim: true,
    },
    sourcePort: {
      type: String,
      default: '*',
      trim: true,
    },
    destinationIp: {
      type: String,
      default: '*',
      trim: true,
    },
    destinationPort: {
      type: String,
      default: '*',
      trim: true,
    },
    payloadPattern: {
      type: String,
      default: '',
      trim: true,
    },
    priority: {
      type: Number,
      default: 100,
    },
    enabled: {
      type: Boolean,
      default: true,
    },
    enforceOs: {
      type: Boolean,
      default: false,
    },
    hitCount: {
      type: Number,
      default: 0,
    },
    lastHitAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
  }
);

export const FirewallRule = mongoose.model('FirewallRule', firewallRuleSchema);
