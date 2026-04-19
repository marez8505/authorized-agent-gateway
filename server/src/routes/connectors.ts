import { Router } from 'express';
import { store } from '../db/store.js';

export const connectorsRouter = Router();

connectorsRouter.get('/', (_req, res) => {
  res.json({ connectors: store.listConnectors() });
});
