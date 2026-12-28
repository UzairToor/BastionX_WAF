import { Router } from 'express';
import { nicCapture } from '../services/nicCapture.js';
import { geminiDpi } from '../services/geminiDpi.js';

const router = Router();

router.get('/interfaces', (req, res) => {
  try {
    const interfaces = nicCapture.listInterfaces();
    res.json({
      interfaces,
      status: nicCapture.getStatus(),
    });
  } catch (error) {
    res.status(500).json({
      error: 'Failed to enumerate host network interfaces',
      details: error.message,
      status: nicCapture.getStatus(),
    });
  }
});

router.get('/status', (req, res) => {
  res.json(nicCapture.getStatus());
});

router.post('/start', (req, res) => {
  const { deviceName } = req.body ?? {};
  const status = nicCapture.start(deviceName || null);
  if (!status.capturing && status.lastError) {
    return res.status(500).json({ error: status.lastError, status });
  }
  return res.json(status);
});

router.post('/stop', (req, res) => {
  nicCapture.stop();
  res.json(nicCapture.getStatus());
});

router.post('/enforcement', (req, res) => {
  const { enabled } = req.body ?? {};
  const status = nicCapture.setOsEnforcement(Boolean(enabled));
  res.json(status);
});

// Server-Sent Events (SSE) real-time packet stream straight from the host NIC
router.get('/stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  // Send initial snapshot of recent live NIC packets + current capture status
  const initPayload = {
    status: nicCapture.getStatus(),
    packets: nicCapture.getRecentPackets().slice(0, 120),
  };
  res.write(`event: init\ndata: ${JSON.stringify(initPayload)}\n\n`);

  const onPacket = (pkt) => {
    res.write(`event: packet\ndata: ${JSON.stringify(pkt)}\n\n`);
  };

  const onCleared = (status) => {
    res.write(`event: cleared\ndata: ${JSON.stringify(status)}\n\n`);
  };

  const onAiInsight = (insight) => {
    res.write(`event: ai_insight\ndata: ${JSON.stringify(insight)}\n\n`);
  };

  nicCapture.on('packet', onPacket);
  nicCapture.on('cleared', onCleared);
  geminiDpi.on('insight', onAiInsight);

  const heartbeat = setInterval(() => {
    res.write(`event: ping\ndata: ${JSON.stringify(nicCapture.getStatus())}\n\n`);
  }, 10000);

  req.on('close', () => {
    clearInterval(heartbeat);
    nicCapture.off('packet', onPacket);
    nicCapture.off('cleared', onCleared);
    geminiDpi.off('insight', onAiInsight);
  });
});

export default router;
