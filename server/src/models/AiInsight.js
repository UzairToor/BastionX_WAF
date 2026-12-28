import mongoose from 'mongoose';

const aiInsightSchema = new mongoose.Schema(
  {
    packetId: {
      type: String,
      default: '',
      index: true,
    },
    sourceIp: {
      type: String,
      required: true,
      index: true,
    },
    sourcePort: {
      type: Number,
      default: 0,
    },
    destinationIp: {
      type: String,
      default: '',
    },
    destinationPort: {
      type: Number,
      default: 0,
    },
    protocol: {
      type: String,
      default: 'HTTP',
    },
    interfaceName: {
      type: String,
      default: 'ALL',
    },
    method: {
      type: String,
      default: '',
    },
    path: {
      type: String,
      default: '',
    },
    mode: {
      type: String,
      enum: ['ON_DEMAND', 'AUTO_IDS', 'AUTO_IPS'],
      default: 'ON_DEMAND',
    },
    model: {
      type: String,
      default: 'gemini-helium',
    },
    verdict: {
      type: String,
      enum: ['BENIGN', 'SUSPICIOUS', 'MALICIOUS'],
      required: true,
      index: true,
    },
    confidence: {
      type: Number,
      min: 0,
      max: 100,
      default: 0,
    },
    threatType: {
      type: String,
      default: 'Clean Traffic',
    },
    summary: {
      type: String,
      default: '',
    },
    recommendedAction: {
      type: String,
      enum: ['ALLOW', 'LOG', 'RATE_LIMIT', 'BLOCK'],
      default: 'ALLOW',
    },
    ipsActionTaken: {
      type: String,
      enum: ['NONE', 'ACL_RULE_CREATED', 'ACL_AND_OS_BLOCKED'],
      default: 'NONE',
    },
    createdRuleId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'FirewallRule',
      default: null,
    },
    osBlocked: {
      type: Boolean,
      default: false,
    },
    suggestedRule: {
      name: { type: String, default: '' },
      action: { type: String, default: 'BLOCK' },
      protocol: { type: String, default: 'ANY' },
      sourceIp: { type: String, default: '*' },
      destinationPort: { type: String, default: '*' },
      payloadPattern: { type: String, default: '' },
    },
    latencyMs: {
      type: Number,
      default: 0,
    },
  },
  {
    timestamps: true,
  }
);

export const AiInsight = mongoose.model('AiInsight', aiInsightSchema);
