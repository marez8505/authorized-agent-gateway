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
 */
export async function exchangeForProviderToken(params: {
  userSub: string;
  connector: string;
  scopes: string[];
  actionId: string;
}): Promise<TokenExchangeResult> {
  const mock = (process.env.AUTH0_MOCK_MODE ?? 'true') === 'true';
  const mode: 'mock' | 'live' = mock ? 'mock' : 'live';

  if (!mock) {
    // Live integration point. Intentionally not implemented with a hardcoded
    // Auth0 SDK call — the portfolio project targets the interface, not a
    // specific tenant. A real implementation would:
    //
    //   POST https://${AUTH0_DOMAIN}/oauth/token
    //   grant_type=urn:ietf:params:oauth:grant-type:token-exchange
    //   subject_token=<auth0 session token>
    //   subject_token_type=urn:ietf:params:oauth:token-type:access_token
    //   audience=${AUTH0_AUDIENCE}
    //   connection=${connector}
    //   scope=<space separated scopes>
    //
    // Auth0 returns a provider access token (+ refresh handling) scoped
    // narrowly to the requested connector. The gateway would then forward
    // the token to the matching outbound provider client, and only surface
    // the result (never the token) to the calling agent.
    throw new Error(
      'Live Auth0 Token Vault exchange not configured. Set AUTH0_MOCK_MODE=true or wire credentials.'
    );
  }

  const fingerprint = crypto
    .createHash('sha256')
    .update(`${params.userSub}|${params.connector}|${params.actionId}|${Date.now()}`)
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

  const match = store.listConnectors().find((c) => c.provider === params.connector.split('-')[0] || c.id.includes(params.connector));
  if (match) {
    store.updateConnector(match.id, { lastExchange: result.exchangedAt });
  }

  return result;
}
