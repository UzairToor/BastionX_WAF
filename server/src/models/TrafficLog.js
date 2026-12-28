import mongoose from 'mongoose';

const trafficLogSchema = new mongoose.Schema(
  {
    sourceIp: {
      type: String,
      required: true,
      index: true,
    },
    sourcePort: {
      type: Number,
      default: null,
      index: true,
    },
    destinationIp: {
      type: String,
      default: '127.0.0.1',
      index: true,
    },
    destinationPort: {
      type: Number,
      default: null,
      index: true,
    },
    protocol: {
      type: String,
      enum: ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS', 'TLS', 'OTHER'],
      default: 'HTTP',
      index: true,
    },
    direction: {
      type: String,
      enum: ['INBOUND', 'OUTBOUND'],
      default: 'INBOUND',
    },
    interfaceName: {
      type: String,
      default: 'eth0',
    },
    method: {
      type: String,
      default: '',
    },
    path: {
      type: String,
      default: '',
    },
    flags: {
      type: [String],
      default: [],
    },
    headers: {
      type: Map,
      of: String,
      default: () => ({}),
    },
    packetSize: {
      type: Number,
      default: 0,
    },
    ttl: {
      type: Number,
      default: 64,
    },
    latencyMs: {
      type: Number,
      default: 0.4,
    },
    threatScore: {
      type: Number,
      min: 0,
      max: 100,
      default: 0,
    },
    threatCategory: {
      type: String,
      default: '',
    },
    actionTaken: {
      type: String,
      enum: ['ALLOWED', 'BLOCKED', 'LOGGED', 'RATE_LIMITED'],
      required: true,
      index: true,
    },
    matchedRule: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'FirewallRule',
      default: null,
    },
    ruleName: {
      type: String,
      default: '',
    },
    reason: {
      type: String,
      default: '',
    },
    payloadPreview: {
      type: String,
      default: '',
    },
  },
  {
    timestamps: true,
  }
);

export const TrafficLog = mongoose.model('TrafficLog', trafficLogSchema);
