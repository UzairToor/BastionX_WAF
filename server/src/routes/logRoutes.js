import { Router } from 'express';
import { getLogs, createLog, getLogStats } from '../controllers/logController.js';

const router = Router();

router.get('/', getLogs);
router.post('/', createLog);
router.get('/stats', getLogStats);

export default router;
