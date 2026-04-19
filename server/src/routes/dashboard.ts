import { Router } from 'express';
import { store } from '../db/store.js';

export const dashboardRouter = Router();

dashboardRouter.get('/', (_req, res) => {
  const actions = store.listActions();
  const audit = store.listAudit(20);
  const connectors = store.listConnectors();
  const pending = actions.filter((a) => a.status === 'pending');
  const executed = actions.filter((a) => a.status === 'executed' || a.status === 'auto_approved');
  const denied = actions.filter((a) => a.status === 'denied');
  const tokenExchanges = actions.filter((a) => a.tokenExchange).length;
  const avgRisk = actions.length
    ? Math.round(actions.reduce((s, a) => s + a.risk, 0) / actions.length)
    : 0;

  res.json({
    mode: process.env.AUTH0_MOCK_MODE === 'true' ? 'mock' : 'live',
    summary: {
      totalActions: actions.length,
      pending: pending.length,
      executed: executed.length,
      denied: denied.length,
      tokenExchanges,
      averageRisk: avgRisk,
      connectorsConnected: connectors.filter((c) => c.status === 'connected').length,
      connectorsTotal: connectors.length,
    },
    recentAudit: audit,
    recentActions: actions.slice(0, 8),
    connectors,
  });
});
