import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

process.env.NODE_ENV = 'test';
process.env.AUTH0_MOCK_MODE = 'true';
process.env.GATEWAY_SIGNING_SECRET = 'a'.repeat(32);
process.env.ADMIN_API_KEY = 'b'.repeat(32);
process.env.ALLOWED_ORIGINS = 'http://localhost:5173';
process.env.AUTH0_CONNECTORS = 'google-calendar,github,stripe';

const supertest = (await import('supertest')).default;
const { app, resolveHost } = await import('../src/index.js');
const { _resetNonceCacheForTest } = await import('../src/services/signature.js');
const { store } = await import('../src/db/store.js');

const SECRET = process.env.GATEWAY_SIGNING_SECRET!;
const ADMIN = process.env.ADMIN_API_KEY!;

function canonicalize(value: any): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
}
function signBody(p: any) {
  const body = `${p.agentId}|${p.action}|${p.scope}|${canonicalize(p.params)}|${p.timestamp}|${p.nonce}`;
  return crypto.createHmac('sha256', SECRET).update(body).digest('hex');
}
function makeRequest(overrides: Partial<any> = {}) {
  const base = {
    agentId: 'openclaw-local-dev',
    userSub: 'auth0|test',
    action: 'calendar.read',
    scope: 'calendar.read',
    connector: 'google-calendar',
    params: { range: 'today' },
    timestamp: new Date().toISOString(),
    nonce: crypto.randomBytes(16).toString('hex'),
  };
  const merged = { ...base, ...overrides };
  const signature = overrides.signature ?? signBody(merged);
  return { ...merged, signature };
}

before(() => {
  store.reset();
  _resetNonceCacheForTest();
});

test('gateway defaults to loopback but supports an explicit host override', async () => {
  assert.equal(resolveHost(undefined), '127.0.0.1');
  assert.equal(resolveHost(''), '127.0.0.1');
  assert.equal(resolveHost(' 0.0.0.0 '), '0.0.0.0');
});

test('rejects missing signature', async () => {
  const req = makeRequest();
  delete (req as any).signature;
  const r = await supertest(app).post('/api/actions').send(req);
  assert.equal(r.status, 400);
});

test('rejects tampered signature', async () => {
  const req = makeRequest();
  req.signature = 'a'.repeat(64);
  const r = await supertest(app).post('/api/actions').send(req);
  assert.equal(r.status, 401);
  assert.equal(r.body.error, 'invalid_signature');
});

test('rejects replay (same nonce twice)', async () => {
  _resetNonceCacheForTest();
  const req = makeRequest({ nonce: 'replay-nonce-aaaaaa' });
  const r1 = await supertest(app).post('/api/actions').send(req);
  assert.equal(r1.status, 201);
  const r2 = await supertest(app).post('/api/actions').send(req);
  assert.equal(r2.status, 401);
  assert.equal(r2.body.error, 'stale_or_replayed');
});

test('rejects stale timestamp', async () => {
  _resetNonceCacheForTest();
  const req = makeRequest({ timestamp: new Date(Date.now() - 10 * 60_000).toISOString() });
  const r = await supertest(app).post('/api/actions').send(req);
  assert.equal(r.status, 401);
});

test('admin endpoints require key', async () => {
  const r = await supertest(app).get('/api/audit');
  assert.equal(r.status, 401);
  const r2 = await supertest(app).get('/api/audit').set('x-admin-key', ADMIN);
  assert.equal(r2.status, 200);
});

test('approve requires admin key (no anonymous approval)', async () => {
  _resetNonceCacheForTest();
  // Create a pending high-risk action
  const req = makeRequest({
    action: 'payments.transfer',
    scope: 'payments.write',
    connector: 'stripe',
    params: { amountUsd: 100 },
  });
  const post = await supertest(app).post('/api/actions').send(req);
  assert.equal(post.status, 201);
  const id = post.body.action.id;

  const anon = await supertest(app).post(`/api/approvals/${id}/approve`).send({});
  assert.equal(anon.status, 401);

  const ok = await supertest(app).post(`/api/approvals/${id}/approve`).set('x-admin-key', ADMIN).send({});
  assert.equal(ok.status, 200);
  assert.equal(ok.body.action.status, 'executed');
});

test('approve rejects invalid id format (no path traversal)', async () => {
  const r = await supertest(app)
    .post('/api/approvals/..%2Fevil/approve')
    .set('x-admin-key', ADMIN)
    .send({});
  assert.equal(r.status, 400);
});

test('approve is idempotent / not_pending after first', async () => {
  _resetNonceCacheForTest();
  const req = makeRequest({
    action: 'email.send.external',
    scope: 'mail.send',
    connector: 'github',
    params: { to: 'x@y' },
  });
  const post = await supertest(app).post('/api/actions').send(req);
  const id = post.body.action.id;

  const a1 = await supertest(app).post(`/api/approvals/${id}/approve`).set('x-admin-key', ADMIN).send({});
  assert.equal(a1.status, 200);
  const a2 = await supertest(app).post(`/api/approvals/${id}/approve`).set('x-admin-key', ADMIN).send({});
  assert.equal(a2.status, 409);
});

test('action listing redacts signature', async () => {
  const r = await supertest(app).get('/api/actions');
  assert.equal(r.status, 200);
  for (const a of r.body.actions) {
    if (a.signature) {
      assert.ok(a.signature.length < 40, 'signature should be truncated');
    }
  }
});

test('policy bypass: payments.transfer never auto-approves regardless of env', async () => {
  _resetNonceCacheForTest();
  process.env.HIGH_RISK_THRESHOLD = '999';
  process.env.AUTO_APPROVE_LOW_RISK = 'true';
  const req = makeRequest({
    action: 'payments.transfer',
    scope: 'payments.write',
    connector: 'stripe',
    params: { amountUsd: 1 },
  });
  const r = await supertest(app).post('/api/actions').send(req);
  assert.equal(r.status, 201);
  assert.equal(r.body.decision.decision, 'require_approval');
  process.env.HIGH_RISK_THRESHOLD = '70';
});

test('unknown connector rejected at exchange', async () => {
  _resetNonceCacheForTest();
  const req = makeRequest({ connector: 'unknown-thing' });
  const r = await supertest(app).post('/api/actions').send(req);
  // schema rejects malformed first; pattern allows it though, so it goes to exchange
  // The action will be auto_approved decision but exchange fails → status 'failed'.
  if (r.status === 201) {
    assert.notEqual(r.body.action.status, 'executed');
  }
});

test('CORS rejects disallowed origin', async () => {
  const r = await supertest(app)
    .get('/api/actions')
    .set('Origin', 'http://evil.example.com');
  // CORS middleware throws cors_blocked → handled by error handler as 403
  assert.equal(r.status, 403);
});

test('oversized params rejected', async () => {
  _resetNonceCacheForTest();
  const big = { blob: 'x'.repeat(10000) };
  const req = makeRequest({ params: big });
  const r = await supertest(app).post('/api/actions').send(req);
  assert.equal(r.status, 413);
});

test('schema rejects unsafe action name (regex)', async () => {
  const req = makeRequest({ action: 'calendar.read; DROP TABLE' });
  const r = await supertest(app).post('/api/actions').send(req);
  assert.equal(r.status, 400);
});

test('health endpoint does not leak mode', async () => {
  const r = await supertest(app).get('/health');
  assert.equal(r.status, 200);
  assert.equal(r.body.mode, undefined);
});

test('helmet adds security headers', async () => {
  const r = await supertest(app).get('/health');
  assert.ok(r.headers['x-content-type-options']);
  assert.ok(r.headers['content-security-policy']);
  assert.equal(r.headers['x-powered-by'], undefined);
});
