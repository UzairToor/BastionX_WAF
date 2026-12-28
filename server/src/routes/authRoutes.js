import express, { Router } from 'express';
import { currentSession, login, logout } from '../controllers/authController.js';
import { requireTrustedOrigin } from '../middleware/auth.js';

const router = Router();

router.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});
router.use(requireTrustedOrigin);
router.use(express.json({ limit: '4kb' }));

router.get('/session', currentSession);
router.post('/login', login);
router.post('/logout', logout);

export default router;
