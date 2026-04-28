const SENSITIVE_KEYS = /^(password|passwd|pwd|secret|token|access_token|refresh_token|api_key|apikey|authorization|auth|cookie|credit_?card|cvv|ssn|pin)$/i;

export function redactDeep(value: unknown, depth = 0): unknown {
  if (depth > 8) return '[truncated]';
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redactDeep(v, depth + 1));
  const out: Record<string, unknown> = {};
  let count = 0;
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (count++ > 50) {
      out['__truncated__'] = true;
      break;
    }
    if (SENSITIVE_KEYS.test(k)) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = redactDeep(v, depth + 1);
    }
  }
  return out;
}
