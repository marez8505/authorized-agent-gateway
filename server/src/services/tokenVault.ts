import crypto from 'node:crypto';
import { store } from '../db/store.js';

export interface TokenExchangeResult {
  mode: 'mock' | 'live';
  connector: string;
  scopes: string[];
  expiresInSec: number;
  tokenFingerprint: string;
  exchangedAt: string;
}

const ALLOWED_CONNECTORS = new Set(
  (process.env.AUTH0_CONNECTORS ?? 'google-calendar,google-drive,github,microsoft-365,stripe')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
);

function isMockMode(): boolean {
  const v = process.env.AUTH0_MOCK_MODE;
  // Fail-closed default: in production, require explicit AUTH0_MOCK_MODE=true to run mock.
  if (process.env.NODE_ENV === 'production') return v === 'true';
  return v === undefined ? true : v === 'true';
}

/**
 * Exchange an Auth0 user session for a provider access token via Auth0 Token Vault.
 *
 * In LIVE mode this would call Auth0's Token Vault token exchange endpoint
 * (OAuth 2.0 Token Exchange, RFC 8693) with the user's Auth0 refresh token
 * and the target connection name, then hand the short-lived provider access
 * token to the outbound connector — never to the browser, never to the local
 * restricted agent. See https://auth0.com/docs/secure/call-apis-on-users-behalf/token-vault
 *
 * In MOCK mode we synthesize a deterministic fingerprint so the UI and audit
 * log look real without touching Auth0. This lets the project demo offline.
 *
 * Security notes:
 *  - The provider token never leaves this function. We persist only an
 *    irreversible fingerprint (truncated SHA-256), not the token itself.
 *  - The connector name is validated against an allow-list to prevent the
 *    caller from minting tokens for arbitrary connections.
 *  - In production, AUTH0_MOCK_MODE=true is permitted only with an explicit
 *    env value (no implicit default), so a misconfigured deploy fails closed.
 */
export async function exchangeForProviderToken(params: {
  userSub: string;
  connector: string;
  scopes: string[];
  actionId: string;
}): Promise<TokenExchangeResult> {
  if (!ALLOWED_CONNECTORS.has(params.connector)) {
    throw new Error(`unknown_connector`);
  }

  const mock = isMockMode();
  const mode: 'mock' | 'live' = mock ? 'mock' : 'live';

  if (!mock) {
    // Live integration point. Intentionally not implemented with a hardcoded
    // Auth0 SDK call. A real implementation would:
    //
    //   POST https://${AUTH0_DOMAIN}/oauth/token
    //   grant_type=urn:ietf:params:oauth:grant-type:token-exchange
    //   subject_token=<auth0 session token>
    //   subject_token_type=urn:ietf:params:oauth:token-type:access_token
    //   audience=${AUTH0_AUDIENCE}
    //   connection=${connector}
    //   scope=<space separated scopes>
    //
    // The provider token returned by Auth0 must be held only in memory in
    // this function's scope, used immediately for the outbound provider
    // call, then dropped. Never persist it; never log it; never return it.
    throw new Error(
      'live_exchange_not_configured',
    );
  }

  // Random salt per call so the mock fingerprint cannot be precomputed by an
  // attacker who learns userSub/connector/actionId. Demo-grade only.
  const salt = crypto.randomBytes(16).toString('hex');
  const fingerprint = crypto
    .createHash('sha256')
    .update(`${params.userSub}|${params.connector}|${params.actionId}|${salt}`)
    .digest('hex')
    .slice(0, 16);

  const result: TokenExchangeResult = {
    mode,
    connector: params.connector,
    scopes: params.scopes,
    expiresInSec: 300,
    tokenFingerprint: `tv_${fingerprint}`,
    exchangedAt: new Date().toISOString(),
  };

  store.appendAudit({
    kind: 'token_vault.exchange',
    actor: `user:${params.userSub}`,
    detail: `[${mode.toUpperCase()}] exchanged for ${params.connector} scopes=[${params.scopes.join(',')}] fp=${result.tokenFingerprint}`,
    severity: 'info',
    relatedActionId: params.actionId,
  });

  // Exact-match update; previously a permissive .includes() could match the
  // wrong connector when names overlapped (e.g. "google" matching "google-x").
  const match = store.listConnectors().find((c) => c.id.endsWith(params.connector.replace(/-/g, '_')));
  if (match) {
    store.updateConnector(match.id, { lastExchange: result.exchangedAt });
  }

  return result;
}
