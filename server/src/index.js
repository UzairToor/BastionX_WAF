import 'dotenv/config';
import { app } from './app.js';
import { connectDB } from './config/db.js';
import { nicCapture } from './services/nicCapture.js';
import { ensureDefaultConfig } from './controllers/configController.js';

const PORT = process.env.PORT || 5000;

async function startServer() {
  await connectDB();

  // Load persisted BastionX configuration from waf_db and apply to NIC engine
  try {
    const config = await ensureDefaultConfig();
    nicCapture.applyConfig(config.toObject());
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
