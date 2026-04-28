/**
 * Smoke test: boot the store, run a policy evaluation, execute a signed
 * action end-to-end through the services layer. Does not require a running
 * HTTP server.
 */
import { store } from '../src/db/store.js';
import { evaluate } from '../src/services/policy.js';
import { sign } from '../src/services/signature.js';
import { exchangeForProviderToken } from '../src/services/tokenVault.js';

process.env.AUTH0_MOCK_MODE = 'true';

async function main() {
  store.reset();

  const low = evaluate('calendar.read', 'calendar.read');
  if (low.decision !== 'allow') throw new Error(`expected allow, got ${low.decision}`);

  const high = evaluate('payments.transfer', 'payments.write');
  if (high.decision !== 'require_approval') throw new Error(`expected require_approval, got ${high.decision}`);

  const unmatched = evaluate('unknown.action', 'foo');
  if (unmatched.decision !== 'deny') throw new Error(`expected deny, got ${unmatched.decision}`);

  const payload = {
    agentId: 'openclaw-smoke',
    action: 'calendar.read',
    scope: 'calendar.read',
    params: { range: 'today' },
    timestamp: new Date().toISOString(),
    nonce: 'smoke-nonce-1234',
  };
  const sig = sign(payload, 'dev-secret');
  if (sig.length !== 64) throw new Error('bad signature length');

  process.env.AUTH0_CONNECTORS = 'google-calendar,google-drive,github,microsoft-365,stripe';
  const tx = await exchangeForProviderToken({
    userSub: 'auth0|smoke',
    connector: 'google-calendar',
    scopes: ['calendar.read'],
    actionId: 'act_smoke',
  });
  if (tx.mode !== 'mock') throw new Error('expected mock mode');
  if (!tx.tokenFingerprint.startsWith('tv_')) throw new Error('bad fingerprint');

  console.log('[smoke] OK — policy + signature + token-vault mock exchange all green');
}

main().catch((err) => {
  console.error('[smoke] FAIL', err);
  process.exit(1);
});
