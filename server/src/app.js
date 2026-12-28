import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import { requireAuth, requireTrustedOrigin } from './middleware/auth.js';
import { wafFilter } from './middleware/wafFilter.js';
import authRoutes from './routes/authRoutes.js';
import healthRoutes from './routes/healthRoutes.js';
import ruleRoutes from './routes/ruleRoutes.js';
import logRoutes from './routes/logRoutes.js';
import nicRoutes from './routes/nicRoutes.js';
import configRoutes from './routes/configRoutes.js';
import aiRoutes from './routes/aiRoutes.js';

export const app = express();

app.use(helmet());
app.use(
  cors({
    origin: process.env.CLIENT_ORIGIN || 'http://localhost:5173',
  })
);
if (process.env.NODE_ENV !== 'test') app.use(morgan('dev'));

// Must stay above wafFilter: the filter copies request bodies into TrafficLog,
// which would store passwords in plain text. It also means a bad rule cannot
// lock you out of signing in.
app.use('/api/auth', authRoutes);

app.use(express.json({ limit: '1mb' }));

// Apply starter WAF filter middleware
app.use(wafFilter);

// API Routes
app.use('/api/health', healthRoutes);
app.use('/api/nic', requireAuth, requireTrustedOrigin, nicRoutes);
app.use('/api/config', requireAuth, requireTrustedOrigin, configRoutes);
app.use('/api/ai', requireAuth, requireTrustedOrigin, aiRoutes);
app.use('/api/rules', requireAuth, requireTrustedOrigin, ruleRoutes);
app.use('/api/logs', requireAuth, requireTrustedOrigin, logRoutes);

// Test endpoint protected by wafFilter
app.all('/api/inspect', (req, res) => {
  res.json({
    message: 'Request passed WAF inspection',
    method: req.method,
    path: req.originalUrl,
  });
});

// Keeps stack traces and database messages on the server.
app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  const status = error.status >= 400 && error.status < 500 ? error.status : 500;
  if (status === 500) console.error('Unhandled error:', error);
  return res
    .status(status)
    .json({ error: status === 500 ? 'Something went wrong on the server' : 'Invalid request' });
});
