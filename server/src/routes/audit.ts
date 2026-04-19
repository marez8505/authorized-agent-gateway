import { Router } from 'express';
import { store } from '../db/store.js';

export const auditRouter = Router();

auditRouter.get('/', (req, res) => {
  const limit = Math.min(Number(req.query.limit ?? 100), 500);
  res.json({ events: store.listAudit(limit) });
});
