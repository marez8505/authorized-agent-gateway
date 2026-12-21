import { Router } from 'express';
import { z } from 'zod';
import { store } from '../db/store.js';
import { evaluate } from '../services/policy.js';
import { exchangeForProviderToken } from '../services/tokenVault.js';
import { verify, checkFreshness, getSigningSecret } from '../services/signature.js';
import { redactDeep } from '../services/redact.js';

export const actionsRouter = Router();

const SAFE_STR = /^[\w.@:\-/+]+$/;

const createSchema = z.object({
  agentId: z.string().min(1).max(128).regex(SAFE_STR),
  userSub: z.string().min(1).max(256),
  action: z.string().min(1).max(128).regex(SAFE_STR),
  scope: z.string().min(1).max(128).regex(SAFE_STR),
  connector: z.string().min(1).max(64).regex(SAFE_STR),
  params: z.record(z.string(), z.unknown()).default({}),
  timestamp: z.string().min(1).max(64),
  nonce: z.string().min(8).max(128),
  signature: z.string().min(16).max(256).regex(/^[0-9a-f]+$/i),
});

function paramsTooBig(params: unknown): boolean {
  try {
    return JSON.stringify(params).length > 8192;
  } catch {
    return true;
  }
}

actionsRouter.get('/', (_req, res) => {
  res.json({ actions: store.listActions().map(redactPublicAction) });
});

actionsRouter.get('/:id', (req, res) => {
  const action = store.getAction(req.params.id);
  if (!action) return res.status(404).json({ error: 'not_found' });
  res.json({ action: redactPublicAction(action) });
});

function redactPublicAction(a: ReturnType<typeof store.getAction> & object) {
  const { signature: _sig, ...rest } = a as any;
  return {
    ...rest,
    signature: typeof _sig === 'string' ? _sig.slice(0, 16) + '…' : undefined,
    params: redactDeep(rest.params),
  };
}

actionsRouter.post('/', async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'invalid_request' });
  }
  const { agentId, userSub, action, scope, connector, params, timestamp, nonce, signature } = parsed.data;

  if (paramsTooBig(params)) {
    return res.status(413).json({ error: 'params_too_large' });
  }

  let secret: string;
  try {
    secret = getSigningSecret().secret;
  } catch (e) {
    return res.status(500).json({ error: 'server_misconfigured' });
  }

  const valid = verify({ agentId, action, scope, params, timestamp, nonce }, signature, secret);
  if (!valid) {
    store.appendAudit({
      kind: 'signature.invalid',
      actor: `agent:${agentId}`,
      detail: `Rejected unsigned/tampered request for action ${JSON.stringify(action)}`,
      severity: 'critical',
    });
    return res.status(401).json({ error: 'invalid_signature' });
  }

  const fresh = checkFreshness(timestamp, agentId, nonce);
  if (!fresh.ok) {
    store.appendAudit({
      kind: 'signature.replay_or_stale',
      actor: `agent:${agentId}`,
      detail: `Rejected request: ${fresh.reason} (action=${JSON.stringify(action)})`,
      severity: 'critical',
    });
    return res.status(401).json({ error: 'stale_or_replayed', reason: fresh.reason });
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
    detail: `action=${JSON.stringify(action)} scope=${JSON.stringify(scope)} risk=${decision.risk} decision=${decision.decision}`,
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
      store.updateAction(record.id, { status: 'failed', executionResult: 'execution_error' });
      store.appendAudit({
        kind: 'execution.error',
        actor: `agent:${agentId}`,
        detail: `Token exchange / execution failed for action ${record.id}`,
        severity: 'warn',
        relatedActionId: record.id,
      });
    }
  }

  const finalRecord = store.getAction(record.id);
  res.status(201).json({
    action: finalRecord ? redactPublicAction(finalRecord) : null,
    decision: { risk: decision.risk, decision: decision.decision, reason: decision.reason },
  });
});
