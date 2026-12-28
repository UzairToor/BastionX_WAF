import { Router } from 'express';
import {
  getRules,
  createRule,
  updateRule,
  deleteRule,
} from '../controllers/ruleController.js';

const router = Router();

router.get('/', getRules);
router.post('/', createRule);
router.patch('/:id', updateRule);
router.delete('/:id', deleteRule);

export default router;
