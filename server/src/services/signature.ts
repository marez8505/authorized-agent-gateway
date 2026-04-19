import crypto from 'node:crypto';

/**
 * The local restricted agent (e.g. OpenClaw) signs each intention-based
 * request with an HMAC of (agentId|action|scope|paramsJSON|timestamp) using
 * a shared signing secret that it establishes once with the gateway. The
 * agent never sees provider tokens; the gateway never trusts an action that
 * does not carry a valid signature.
 *
 * In production this would be an asymmetric signature (Ed25519) with the
 * agent's public key registered at onboarding. HMAC is used here to keep
 * the demo dependency-free.
 */
export function sign(payload: {
  agentId: string;
  action: string;
  scope: string;
  params: unknown;
  timestamp: string;
}, secret: string): string {
  const body = `${payload.agentId}|${payload.action}|${payload.scope}|${JSON.stringify(payload.params)}|${payload.timestamp}`;
  return crypto.createHmac('sha256', secret).update(body).digest('hex');
}

export function verify(
  payload: {
    agentId: string;
    action: string;
    scope: string;
    params: unknown;
    timestamp: string;
  },
  signature: string,
  secret: string,
): boolean {
  const expected = sign(payload, secret);
  if (expected.length !== signature.length) return false;
  return crypto.timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(signature, 'hex'));
}
