import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate } from '../src/services/policy.js';
import { sign, verify } from '../src/services/signature.js';

test('low-risk calendar.read is allowed under least privilege', () => {
  const d = evaluate('calendar.read', 'calendar.read');
  assert.equal(d.decision, 'allow');
  assert.ok(d.risk <= 30);
});

test('destructive payments.transfer always requires approval', () => {
  const d = evaluate('payments.transfer', 'payments.write');
  assert.equal(d.decision, 'require_approval');
  assert.ok(d.risk >= 70);
});

test('unknown actions default-deny', () => {
  const d = evaluate('unknown.op', 'whatever');
  assert.equal(d.decision, 'deny');
});

test('scope mismatch is denied even for known actions', () => {
  const d = evaluate('calendar.read', 'calendar.write');
  assert.equal(d.decision, 'deny');
});

test('signature round-trips', () => {
  const payload = {
    agentId: 'a',
    action: 'calendar.read',
    scope: 'calendar.read',
    params: { x: 1 },
    timestamp: '2026-04-19T00:00:00.000Z',
  };
  const sig = sign(payload, 's');
  assert.ok(verify(payload, sig, 's'));
  assert.ok(!verify(payload, sig, 'wrong-secret'));
});
