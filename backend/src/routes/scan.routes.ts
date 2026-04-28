import express from 'express';
import { 
  startScan, 
  getScanHistory, 
  getScanById, 
  downloadReport 
} from '../controllers/scan.controller';
import { validateUrl } from '../middleware/validateUrl';
import { scanRateLimiter } from '../middleware/rateLimiter';

const router = express.Router();

router.post('/scan', scanRateLimiter, validateUrl, startScan);
router.get('/history', getScanHistory);
router.get('/:id', getScanById);
router.get('/:id/report', downloadReport);

export default router;