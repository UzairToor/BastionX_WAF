import { Router } from 'express';
import { AiInsight } from '../models/AiInsight.js';
import { WafConfig } from '../models/WafConfig.js';
import { geminiDpi } from '../services/geminiDpi.js';

const router = Router();

router.get('/status', (req, res) => {
  res.json(geminiDpi.getStatus());
});

router.post('/toggle', async (req, res) => {
  try {
    const enabled = Boolean(req.body?.enabled);
    await WafConfig.findOneAndUpdate(
      { key: 'default' },
      { $set: { 'aiEngine.enabled': enabled } },
      { upsert: true, new: true }
    );
    geminiDpi.applyConfig({ enabled });
    return res.json(geminiDpi.getStatus());
  } catch (error) {
    return res.status(500).json({ error: 'Failed to toggle Gemini AI engine', details: error.message });
  }
});

router.get('/insights', async (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit, 10) || 30, 100);
    const insights = await AiInsight.find().sort({ createdAt: -1 }).limit(limit).lean();
    res.json(insights);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch AI DPI insights', details: error.message });
  }
});

router.post('/analyze', async (req, res) => {
  try {
    const { packet } = req.body ?? {};
    if (!packet || !packet.sourceIp) {
      return res.status(400).json({ error: 'Valid packet payload is required for AI analysis' });
    }
    const insight = await geminiDpi.analyzePacket(packet, { mode: 'ON_DEMAND' });
    return res.json(insight);
  } catch (error) {
    const status = error.message?.includes('disabled')
      ? 409
      : error.message?.includes('GEMINI_API_KEY')
        ? 503
        : 500;
    return res.status(status).json({
      error: error.message || 'Gemini AI DPI analysis failed',
    });
  }
});

router.post('/enforce/:id', async (req, res) => {
  try {
    const insight = await AiInsight.findById(req.params.id);
    if (!insight) {
      return res.status(404).json({ error: 'AI insight not found' });
    }
    const result = await geminiDpi.enforceIpsForInsight(insight);
    const updated = await AiInsight.findById(insight._id).lean();
    return res.json({ insight: updated, enforcement: result });
  } catch (error) {
    return res.status(500).json({
      error: 'Failed to enforce IPS block rule',
      details: error.message,
    });
  }
});

export default router;
