import { Router } from 'express';
import { z } from 'zod';
import { store } from '../db/store.js';
import { exchangeForProviderToken } from '../services/tokenVault.js';

export const approvalsRouter = Router();

approvalsRouter.get('/', (_req, res) => {
  const pending = store.listActions().filter((a) => a.status === 'pending');
  res.json({ pending });
});

const decisionSchema = z.object({
  decidedBy: z.string().default('demo.user@example.com'),
});

approvalsRouter.post('/:id/approve', async (req, res) => {
  const parsed = decisionSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });
  const action = store.getAction(req.params.id);
  if (!action) return res.status(404).json({ error: 'not_found' });
  if (action.status !== 'pending') {
    return res.status(409).json({ error: 'not_pending', status: action.status });
  }

  const tx = await exchangeForProviderToken({
    userSub: action.userSub,
    connector: action.connector,
    scopes: [action.scope],
    actionId: action.id,
  });

  const updated = store.updateAction(action.id, {
    status: 'executed',
    decidedAt: new Date().toISOString(),
    decidedBy: parsed.data.decidedBy,
    tokenExchange: {
      mode: tx.mode,
      exchangedAt: tx.exchangedAt,
      scopes: tx.scopes,
      expiresInSec: tx.expiresInSec,
      tokenFingerprint: tx.tokenFingerprint,
    },
    executionResult: `Approved by ${parsed.data.decidedBy}; executed ${action.action} via ${action.connector}.`,
  });

  store.appendAudit({
    kind: 'approval.granted',
    actor: parsed.data.decidedBy,
    detail: `Approved ${action.action} (risk=${action.risk}) for agent ${action.agentId}`,
    severity: 'info',
    relatedActionId: action.id,
  });

  res.json({ action: updated });
});

approvalsRouter.post('/:id/deny', (req, res) => {
  const parsed = decisionSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });
  const action = store.getAction(req.params.id);
  if (!action) return res.status(404).json({ error: 'not_found' });
  if (action.status !== 'pending') {
    return res.status(409).json({ error: 'not_pending', status: action.status });
  }
  const updated = store.updateAction(action.id, {
    status: 'denied',
    decidedAt: new Date().toISOString(),
    decidedBy: parsed.data.decidedBy,
    executionResult: `Denied by ${parsed.data.decidedBy}.`,
  });
  store.appendAudit({
    kind: 'approval.denied',
    actor: parsed.data.decidedBy,
    detail: `Denied ${action.action} for agent ${action.agentId}`,
    severity: 'warn',
    relatedActionId: action.id,
  });
  res.json({ action: updated });
});
