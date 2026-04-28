import { Router } from 'express';
import { store } from '../db/store.js';
import { requireAdmin } from '../services/auth.js';

export const auditRouter = Router();

auditRouter.get('/', requireAdmin, (req, res) => {
  const raw = Number(req.query.limit ?? 100);
  const limit = Number.isFinite(raw) ? Math.min(Math.max(1, Math.floor(raw)), 500) : 100;
  res.json({ events: store.listAudit(limit) });
});
