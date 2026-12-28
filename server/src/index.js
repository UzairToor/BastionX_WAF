import 'dotenv/config';
import { app } from './app.js';
import { connectDB } from './config/db.js';
import { nicCapture } from './services/nicCapture.js';
import { geminiDpi } from './services/geminiDpi.js';
import { ensureDefaultConfig } from './controllers/configController.js';

const PORT = process.env.PORT || 5000;

async function startServer() {
  await connectDB();

  // Wire Gemini AI IPS rule invalidation hook
  geminiDpi.setRulesChangedCallback(() => nicCapture.invalidateRulesCache());

  // Load persisted BastionX configuration from waf_db and apply to NIC & AI engines
  try {
    const config = await ensureDefaultConfig();
    const cfgObj = config.toObject();
    nicCapture.applyConfig(cfgObj);
    geminiDpi.applyConfig(cfgObj.aiEngine);
  } catch (err) {
    console.warn('Could not load saved WAF config, using defaults:', err.message);
  }

  // Auto-attach BastionX packet engine to the configured or primary host NIC via Npcap
  nicCapture.start();

  const server = app.listen(PORT, () => {
    console.log(`BastionX WAF server running on http://localhost:${PORT}`);
  });

  const shutdown = () => {
    nicCapture.stop();
    server.close(() => process.exit(0));
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

startServer();
