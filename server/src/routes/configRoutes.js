import { Router } from 'express';
import {
  getConfig,
  updateConfig,
  resetConfig,
  purgeTrafficLogs,
  exportBackup,
  getAuthEvents,
} from '../controllers/configController.js';

const router = Router();

router.get('/', getConfig);
router.patch('/', updateConfig);
router.post('/reset', resetConfig);
router.delete('/logs', purgeTrafficLogs);
router.get('/export', exportBackup);
router.get('/auth-events', getAuthEvents);

export default router;
