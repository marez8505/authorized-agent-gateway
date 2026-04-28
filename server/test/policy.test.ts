import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluate } from '../src/services/policy.js';
import { sign, verify, checkFreshness, _resetNonceCacheForTest, buildSigningString } from '../src/services/signature.js';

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

test('malformed action/scope is denied', () => {
  assert.equal(evaluate('', 'x').decision, 'deny');
  assert.equal(evaluate('x', '').decision, 'deny');
  assert.equal(evaluate('a'.repeat(200), 'b').decision, 'deny');
});

test('signature round-trips and rejects wrong secret', () => {
  const payload = {
    agentId: 'a',
    action: 'calendar.read',
    scope: 'calendar.read',
    params: { x: 1 },
    timestamp: '2026-04-19T00:00:00.000Z',
    nonce: 'nonce-12345',
  };
  const sig = sign(payload, 's');
  assert.ok(verify(payload, sig, 's'));
  assert.ok(!verify(payload, sig, 'wrong-secret'));
});

test('signature canonicalizes object key order', () => {
  const a = { agentId: 'a', action: 'x', scope: 'y', params: { a: 1, b: 2 }, timestamp: 't', nonce: 'n' };
  const b = { ...a, params: { b: 2, a: 1 } };
  assert.equal(buildSigningString(a), buildSigningString(b));
});

test('verify rejects non-hex and length-mismatched signatures without throwing', () => {
  const payload = { agentId: 'a', action: 'b', scope: 'c', params: {}, timestamp: 't', nonce: 'n123abcd' };
  assert.equal(verify(payload, 'not-hex-!!!!', 's'), false);
  assert.equal(verify(payload, 'aabb', 's'), false);
  assert.equal(verify(payload, '', 's'), false);
});

test('replay protection: same nonce within window is rejected', () => {
  _resetNonceCacheForTest();
  const ts = new Date().toISOString();
  const r1 = checkFreshness(ts, 'agent1', 'unique-nonce-aaa');
  const r2 = checkFreshness(ts, 'agent1', 'unique-nonce-aaa');
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, false);
  assert.equal(r2.reason, 'replay');
});

test('replay protection: stale timestamp rejected', () => {
  _resetNonceCacheForTest();
  const old = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  const r = checkFreshness(old, 'agent1', 'fresh-nonce-1');
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'expired');
});

test('replay protection: future-skewed timestamp rejected', () => {
  _resetNonceCacheForTest();
  const future = new Date(Date.now() + 10 * 60 * 1000).toISOString();
  const r = checkFreshness(future, 'agent1', 'fresh-nonce-2');
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'future');
});

test('replay protection: malformed timestamp rejected', () => {
  _resetNonceCacheForTest();
  const r = checkFreshness('not-a-date', 'agent1', 'fresh-nonce-3');
  assert.equal(r.ok, false);
});

test('replay protection: short nonce rejected', () => {
  _resetNonceCacheForTest();
  const r = checkFreshness(new Date().toISOString(), 'agent1', 'short');
  assert.equal(r.ok, false);
});
