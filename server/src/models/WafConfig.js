import mongoose from 'mongoose';

const wafConfigSchema = new mongoose.Schema(
  {
    key: {
      type: String,
      default: 'default',
      unique: true,
    },
    // Configurations Tab — Engine & Filtering Profile
    inspectionMode: {
      type: String,
      enum: ['INLINE_ENFORCE', 'MONITOR'],
      default: 'INLINE_ENFORCE',
    },
    defaultAction: {
      type: String,
      enum: ['ALLOW', 'BLOCK'],
      default: 'ALLOW',
    },
    autoAttachNic: {
      type: String,
      default: 'AUTO',
      trim: true,
    },
    promiscuousMode: {
      type: Boolean,
      default: true,
    },
    enforceOsFirewall: {
      type: Boolean,
      default: false,
    },
    signatures: {
      sqli: { type: Boolean, default: true },
      xss: { type: Boolean, default: true },
      pathTraversal: { type: Boolean, default: true },
      scannerUa: { type: Boolean, default: true },
      synPortScan: { type: Boolean, default: true },
    },
    rateLimiting: {
      enabled: { type: Boolean, default: true },
      maxPacketsPerSecond: { type: Number, default: 120, min: 5, max: 10000 },
      windowSeconds: { type: Number, default: 10, min: 1, max: 300 },
    },
    logSamplingRate: {
      type: Number,
      default: 15,
      min: 1,
      max: 500,
    },
    maxBufferSize: {
      type: Number,
      default: 300,
      min: 50,
      max: 1000,
    },

    // Gemini AI DPI — Autonomous IDS / IPS Engine (disabled by default until toggled ON)
    aiEngine: {
      enabled: { type: Boolean, default: false },
      mode: { type: String, enum: ['IDS', 'IPS'], default: 'IPS' },
      model: {
        type: String,
        enum: ['gemini-helium', 'gemini-3.5-flash-lite', 'gemini-4-neon'],
        default: 'gemini-helium',
      },
      confidenceThreshold: { type: Number, default: 85, min: 50, max: 99 },
      autoCreateAclRule: { type: Boolean, default: true },
      autoOsBlock: { type: Boolean, default: false },
      maxAnalysesPerMinute: { type: Number, default: 12, min: 1, max: 60 },
    },

    // Settings Tab — Host, Retention & Alerting
    consoleName: {
      type: String,
      default: 'BastionX Host WAF',
      trim: true,
    },
    retentionDays: {
      type: Number,
      default: 30,
      min: 1,
      max: 365,
    },
    alertWebhookUrl: {
      type: String,
      default: '',
      trim: true,
    },
    notifyOnBlock: {
      type: Boolean,
      default: true,
    },
    autoRefreshIntervalMs: {
      type: Number,
      default: 5000,
      min: 1000,
      max: 60000,
    },
  },
  {
    timestamps: true,
  }
);

export const WafConfig = mongoose.model('WafConfig', wafConfigSchema);
