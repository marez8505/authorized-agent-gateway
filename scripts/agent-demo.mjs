#!/usr/bin/env node
// Simulates a restricted local AI agent (OpenClaw-style) that cannot hold
// long-lived provider credentials. It sends intention-based, signed action
// requests to the Authorized Agent Gateway and prints the policy verdict.
//
// Run with:   npm run agent:demo
// Prereqs:    the gateway must be running (`npm run dev:server` or `npm run dev`)

import crypto from 'node:crypto';

const GATEWAY = process.env.GATEWAY_URL ?? 'http://localhost:4000';
const SECRET = process.env.GATEWAY_SIGNING_SECRET ?? 'dev-secret';
const AGENT_ID = process.env.LOCAL_AGENT_ID ?? 'openclaw-local-dev';
const USER_SUB = process.env.DEMO_USER_SUB ?? 'auth0|demo-user-001';

function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
}

function sign({ agentId, action, scope, params, timestamp, nonce }) {
  const body = `${agentId}|${action}|${scope}|${canonicalize(params)}|${timestamp}|${nonce}`;
  return crypto.createHmac('sha256', SECRET).update(body).digest('hex');
}

async function request({ action, scope, connector, params }) {
  const timestamp = new Date().toISOString();
  const nonce = crypto.randomBytes(16).toString('hex');
  const signature = sign({ agentId: AGENT_ID, action, scope, params, timestamp, nonce });
  const res = await fetch(`${GATEWAY}/api/actions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-agent-id': AGENT_ID },
    body: JSON.stringify({
      agentId: AGENT_ID,
      userSub: USER_SUB,
      action,
      scope,
      connector,
      params,
      timestamp,
      nonce,
      signature,
    }),
  });
  const body = await res.json();
  return { status: res.status, body };
}

function pretty(label, { status, body }) {
  const a = body.action;
  const d = body.decision;
  const mark =
    a?.status === 'executed' || a?.status === 'auto_approved' ? '\u2713' :
    a?.status === 'pending' ? '?' :
    a?.status === 'denied' ? '\u2717' : '!';
  console.log(
    `\n[${mark}] ${label}\n    http=${status}  id=${a?.id ?? '—'}  status=${a?.status ?? '—'}\n    risk=${a?.risk ?? '—'}  decision=${d?.decision ?? '—'}\n    reason: ${d?.reason ?? '—'}` +
    (a?.tokenExchange ? `\n    token: ${a.tokenExchange.tokenFingerprint} (mode=${a.tokenExchange.mode}, scopes=[${a.tokenExchange.scopes.join(',')}])` : '')
  );
}

async function main() {
  console.log(`\u2192 Authorized Agent Gateway demo\n  gateway: ${GATEWAY}\n  agent:   ${AGENT_ID}\n  user:    ${USER_SUB}`);

  try {
    await fetch(`${GATEWAY}/health`).then((r) => r.json());
  } catch {
    console.error('\nGateway is not reachable. Start it with `npm run dev:server` first.');
    process.exit(1);
  }

  pretty('1. calendar.read (low risk, auto-approved)', await request({
    action: 'calendar.read',
    scope: 'calendar.read',
    connector: 'google-calendar',
    params: { range: 'today' },
  }));

  pretty('2. drive.file.summarize (read-only, auto-approved)', await request({
    action: 'drive.file.summarize',
    scope: 'drive.file.read',
    connector: 'google-drive',
    params: { fileId: '1AbCdEfGhIjKl' },
  }));

  pretty('3. github.issue.create (medium risk, auto-approved, scoped)', await request({
    action: 'github.issue.create',
    scope: 'repo.issues.write',
    connector: 'github',
    params: { repo: 'marez8505/authorized-agent-gateway', title: 'Agent demo: automated issue', body: 'Created via signed gateway request.' },
  }));

  pretty('4. payments.transfer (HIGH RISK — requires approval)', await request({
    action: 'payments.transfer',
    scope: 'payments.write',
    connector: 'stripe',
    params: { amountUsd: 500, toAccount: 'acct_demo' },
  }));

  pretty('5. unknown.action (default-deny)', await request({
    action: 'some.unlisted.action',
    scope: 'anything',
    connector: 'none',
    params: {},
  }));

  console.log('\nOpen http://localhost:5173 to approve pending requests, review audit, and inspect token exchanges.');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
