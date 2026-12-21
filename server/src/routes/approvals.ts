import { Router } from 'express';
import { z } from 'zod';
import { store } from '../db/store.js';
import { exchangeForProviderToken } from '../services/tokenVault.js';
import { requireAdmin } from '../services/auth.js';

export const approvalsRouter = Router();

const ID_RE = /^act_[A-Za-z0-9_-]{6,32}$/;

// Express types route params as string | string[]; ours are always single path segments.
const paramId = (v: string | string[] | undefined): string => (Array.isArray(v) ? (v[0] ?? '') : (v ?? ''));

approvalsRouter.get('/', requireAdmin, (_req, res) => {
  const pending = store.listActions().filter((a) => a.status === 'pending');
  res.json({ pending });
});

const decisionSchema = z.object({}).strict();

const inFlight = new Set<string>();

approvalsRouter.post('/:id/approve', requireAdmin, async (req, res) => {
  const id = paramId(req.params.id);
  if (!ID_RE.test(id)) return res.status(400).json({ error: 'invalid_id' });
  const parsed = decisionSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });

  if (inFlight.has(id)) {
    return res.status(409).json({ error: 'in_progress' });
  }
  const action = store.getAction(id);
  if (!action) return res.status(404).json({ error: 'not_found' });
  if (action.status !== 'pending') {
    return res.status(409).json({ error: 'not_pending', status: action.status });
  }

  inFlight.add(id);
  try {
    const adminId = (req as any).adminId as string;
    const claimed = store.updateAction(id, { status: 'auto_approved', decidedAt: new Date().toISOString(), decidedBy: adminId });
    if (!claimed) return res.status(404).json({ error: 'not_found' });

    let tx;
    try {
      tx = await exchangeForProviderToken({
        userSub: action.userSub,
        connector: action.connector,
        scopes: [action.scope],
        actionId: action.id,
      });
    } catch (err) {
      store.updateAction(id, { status: 'failed', executionResult: 'execution_error' });
      store.appendAudit({
        kind: 'execution.error',
        actor: adminId,
        detail: `Token exchange failed after approval for ${id}`,
        severity: 'warn',
        relatedActionId: id,
      });
      return res.status(502).json({ error: 'execution_failed' });
    }

    const updated = store.updateAction(id, {
      status: 'executed',
      tokenExchange: {
        mode: tx.mode,
        exchangedAt: tx.exchangedAt,
        scopes: tx.scopes,
        expiresInSec: tx.expiresInSec,
        tokenFingerprint: tx.tokenFingerprint,
      },
      executionResult: `Approved by ${adminId}; executed ${action.action} via ${action.connector}.`,
    });

    store.appendAudit({
      kind: 'approval.granted',
      actor: adminId,
      detail: `Approved ${action.action} (risk=${action.risk}) for agent ${action.agentId}`,
      severity: 'info',
      relatedActionId: id,
    });

    res.json({ action: updated });
  } finally {
    inFlight.delete(id);
  }
});

approvalsRouter.post('/:id/deny', requireAdmin, (req, res) => {
  const id = paramId(req.params.id);
  if (!ID_RE.test(id)) return res.status(400).json({ error: 'invalid_id' });
  const parsed = decisionSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });

  if (inFlight.has(id)) return res.status(409).json({ error: 'in_progress' });
  const action = store.getAction(id);
  if (!action) return res.status(404).json({ error: 'not_found' });
  if (action.status !== 'pending') {
    return res.status(409).json({ error: 'not_pending', status: action.status });
  }
  const adminId = (req as any).adminId as string;
  const updated = store.updateAction(id, {
    status: 'denied',
    decidedAt: new Date().toISOString(),
    decidedBy: adminId,
    executionResult: `Denied by ${adminId}.`,
  });
  store.appendAudit({
    kind: 'approval.denied',
    actor: adminId,
    detail: `Denied ${action.action} for agent ${action.agentId}`,
    severity: 'warn',
    relatedActionId: id,
  });
  res.json({ action: updated });
});
