import { Router } from 'express';
import mongoose from 'mongoose';
import os from 'os';
import { nicCapture } from '../services/nicCapture.js';

const router = Router();

const READY_STATES = {
  0: 'disconnected',
  1: 'connected',
  2: 'connecting',
  3: 'disconnecting',
};

router.get('/', (req, res) => {
  const dbState = mongoose.connection.readyState;
  res.json({
    status: 'ok',
    service: 'BastionX Host-Based WAF',
    version: '2.4.0',
    host: {
      hostname: os.hostname(),
      platform: os.platform(),
      uptimeSeconds: Math.floor(process.uptime()),
    },
    database: {
      name: mongoose.connection.name || 'waf_db',
      status: READY_STATES[dbState] || 'unknown',
    },
    nic: nicCapture.getStatus(),
    timestamp: new Date().toISOString(),
  });
});

export default router;
