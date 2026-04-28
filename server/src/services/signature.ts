import crypto from 'node:crypto';

/**
 * The local restricted agent (e.g. OpenClaw) signs each intention-based
 * request with an HMAC of (agentId|action|scope|paramsJSON|timestamp|nonce)
 * using a shared signing secret that it establishes once with the gateway.
 * The agent never sees provider tokens; the gateway never trusts an action
 * that does not carry a valid signature, fresh timestamp, and unique nonce.
 *
 * In production this would be an asymmetric signature (Ed25519) with the
 * agent's public key registered at onboarding. HMAC is used here to keep
 * the demo dependency-free.
 */

export interface SignedPayload {
  agentId: string;
  action: string;
  scope: string;
  params: unknown;
  timestamp: string;
  nonce: string;
}

function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(obj[k])).join(',') + '}';
}

export function buildSigningString(payload: SignedPayload): string {
  return [
    payload.agentId,
    payload.action,
    payload.scope,
    canonicalize(payload.params),
    payload.timestamp,
    payload.nonce,
  ].join('|');
}

export function sign(payload: SignedPayload, secret: string): string {
  return crypto.createHmac('sha256', secret).update(buildSigningString(payload)).digest('hex');
}

const HEX_RE = /^[0-9a-f]+$/i;

export function verify(payload: SignedPayload, signature: string, secret: string): boolean {
  if (typeof signature !== 'string' || !HEX_RE.test(signature)) return false;
  const expected = sign(payload, secret);
  let a: Buffer;
  let b: Buffer;
  try {
    a = Buffer.from(expected, 'hex');
    b = Buffer.from(signature, 'hex');
  } catch {
    return false;
  }
  if (a.length !== b.length) {
    crypto.timingSafeEqual(a, a);
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

const REPLAY_WINDOW_MS = Number(process.env.REQUEST_REPLAY_WINDOW_MS ?? 5 * 60 * 1000);
const NONCE_TTL_MS = REPLAY_WINDOW_MS * 2;

const seenNonces = new Map<string, number>();

function gcNonces(now: number) {
  if (seenNonces.size < 5000) return;
  for (const [k, t] of seenNonces) {
    if (now - t > NONCE_TTL_MS) seenNonces.delete(k);
  }
}

export interface FreshnessResult {
  ok: boolean;
  reason?: 'bad_timestamp' | 'expired' | 'future' | 'replay';
}

export function checkFreshness(timestamp: string, agentId: string, nonce: string, now = Date.now()): FreshnessResult {
  const t = Date.parse(timestamp);
  if (!Number.isFinite(t)) return { ok: false, reason: 'bad_timestamp' };
  const drift = t - now;
  if (drift > REPLAY_WINDOW_MS) return { ok: false, reason: 'future' };
  if (now - t > REPLAY_WINDOW_MS) return { ok: false, reason: 'expired' };
  if (typeof nonce !== 'string' || nonce.length < 8 || nonce.length > 128) {
    return { ok: false, reason: 'bad_timestamp' };
  }
  const key = `${agentId}|${nonce}`;
  if (seenNonces.has(key)) return { ok: false, reason: 'replay' };
  seenNonces.set(key, now);
  gcNonces(now);
  return { ok: true };
}

export function _resetNonceCacheForTest() {
  seenNonces.clear();
}

export function getSigningSecret(): { secret: string; weak: boolean } {
  const raw = process.env.GATEWAY_SIGNING_SECRET;
  const isProd = process.env.NODE_ENV === 'production';
  if (!raw || raw === 'replace-me-with-a-long-random-string' || raw === 'dev-secret') {
    if (isProd) {
      throw new Error(
        'GATEWAY_SIGNING_SECRET is not set or is using a placeholder value. Refusing to start in production.',
      );
    }
    return { secret: raw || 'dev-secret', weak: true };
  }
  if (raw.length < 32) {
    if (isProd) {
      throw new Error('GATEWAY_SIGNING_SECRET must be at least 32 characters in production.');
    }
    return { secret: raw, weak: true };
  }
  return { secret: raw, weak: false };
}
