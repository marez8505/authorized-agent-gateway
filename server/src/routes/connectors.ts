import { Router } from 'express';
import { store } from '../db/store.js';
import { requireAdmin } from '../services/auth.js';

export const connectorsRouter = Router();

connectorsRouter.get('/', requireAdmin, (_req, res) => {
  res.json({ connectors: store.listConnectors() });
});
