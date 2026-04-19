import { Router } from 'express';
import { z } from 'zod';
import { store } from '../db/store.js';
import { evaluate } from '../services/policy.js';
import { exchangeForProviderToken } from '../services/tokenVault.js';
import { verify } from '../services/signature.js';

export const actionsRouter = Router();

const createSchema = z.object({
  agentId: z.string().min(1),
  userSub: z.string().min(1),
  action: z.string().min(1),
  scope: z.string().min(1),
  connector: z.string().min(1),
  params: z.record(z.unknown()).default({}),
  timestamp: z.string().min(1),
  signature: z.string().min(1),
});

actionsRouter.get('/', (_req, res) => {
  res.json({ actions: store.listActions() });
});

actionsRouter.get('/:id', (req, res) => {
  const action = store.getAction(req.params.id);
  if (!action) return res.status(404).json({ error: 'not_found' });
  res.json({ action });
});

actionsRouter.post('/', async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'invalid_request', details: parsed.error.flatten() });
  }
  const { agentId, userSub, action, scope, connector, params, timestamp, signature } = parsed.data;

  const secret = process.env.GATEWAY_SIGNING_SECRET ?? 'dev-secret';
  const valid = verify({ agentId, action, scope, params, timestamp }, signature, secret);
  if (!valid) {
    store.appendAudit({
      kind: 'signature.invalid',
      actor: `agent:${agentId}`,
      detail: `Rejected unsigned/tampered request for action "${action}"`,
      severity: 'critical',
    });
    return res.status(401).json({ error: 'invalid_signature' });
  }

  const decision = evaluate(action, scope);

  const record = store.createAction({
    agentId,
    userSub,
    action,
    scope,
    connector,
    params,
    signature,
    risk: decision.risk,
    policyDecision: decision.decision,
    status: decision.decision === 'deny' ? 'denied' : decision.decision === 'allow' ? 'auto_approved' : 'pending',
  });

  store.appendAudit({
    kind: 'policy.decision',
    actor: `agent:${agentId}`,
    detail: `action=${action} scope=${scope} risk=${decision.risk} decision=${decision.decision} — ${decision.reason}`,
    severity: decision.decision === 'deny' ? 'warn' : 'info',
    relatedActionId: record.id,
  });

  if (decision.decision === 'allow') {
    try {
      const tx = await exchangeForProviderToken({
        userSub,
        connector,
        scopes: [scope],
        actionId: record.id,
      });
      store.updateAction(record.id, {
        tokenExchange: {
          mode: tx.mode,
          exchangedAt: tx.exchangedAt,
          scopes: tx.scopes,
          expiresInSec: tx.expiresInSec,
          tokenFingerprint: tx.tokenFingerprint,
        },
        status: 'executed',
        executionResult: `Simulated ${action} against ${connector} with token ${tx.tokenFingerprint}`,
      });
    } catch (err) {
      store.updateAction(record.id, { status: 'failed', executionResult: String(err) });
    }
  }

  const finalRecord = store.getAction(record.id);
  res.status(201).json({ action: finalRecord, decision });
});
