# Architecture

## Components

### 1. Local restricted agent (not in this repo)

An OpenClaw-style agent running locked-down on a developer's machine. It:

- Holds a **signing key** (HMAC secret in the demo; Ed25519 in production).
- Has no network access to third-party APIs directly.
- Expresses intent by POSTing to the gateway.

`scripts/agent-demo.mjs` is a self-contained simulation of this agent for the demo.

### 2. Gateway (server-side, trusted)

Express + TypeScript. Responsibilities:

| Module | File | Role |
|---|---|---|
| HTTP | `server/src/index.ts` | Mounts routes, installs audit middleware, CORS |
| Routes | `server/src/routes/*` | `/api/actions`, `/api/approvals`, `/api/audit`, etc. |
| Policy engine | `server/src/services/policy.ts` | Evaluates `(action, scope) → {risk, decision, rule}` |
| Signature | `server/src/services/signature.ts` | HMAC sign/verify with timing-safe compare |
| Token Vault client | `server/src/services/tokenVault.ts` | Mock or live RFC 8693 exchange against Auth0 |
| Store | `server/src/db/store.ts` | JSON-file persistence for actions, audit, connectors |

### 3. Dashboard (browser-side, *not* trusted with provider tokens)

Vite + React + TypeScript single-page app. The browser never sees provider access tokens — only fingerprints of them in the audit log.

### 4. Auth0 Token Vault (external)

The gateway calls Auth0's token-exchange endpoint with an Auth0 subject token + a target `connection` name, and gets back a short-lived provider access token scoped to the single upcoming call.

## Request lifecycle

1. **Agent signs intent** (agentId, action, scope, params, timestamp) → HMAC-SHA256.
2. **Gateway verifies signature.** Bad sig → `401 invalid_signature`, logged `severity=critical`.
3. **Policy engine evaluates** `(action, scope)`:
   - No rule → **deny**.
   - Scope not in `allowedScopes` → **deny**.
   - `requireApproval || risk ≥ HIGH_RISK_THRESHOLD` → **require_approval** (status `pending`).
   - Otherwise → **allow** (status `auto_approved`).
4. **If allowed:** gateway exchanges via Token Vault (mock or live), executes the provider call server-side, returns the result to the agent, audits.
5. **If approval required:** request sits in `/api/approvals`. A human visits the dashboard and approves or denies. Approve → same exchange + execute flow as step 4.
6. **Audit event is always written** with severity, actor, kind, detail, and `relatedActionId`.

## Why JSON-file storage?

This is a portfolio / demo build. The store interface (`server/src/db/store.ts`) is small and synchronous — swapping it for SQLite (via `better-sqlite3`) or Postgres is a drop-in refactor. The point is the *shape* of the data and the *mediation pattern*, not the storage engine.

## What's intentionally out of scope for the demo

- Real OAuth UI for connector onboarding — mocked as connected in `data/seed.json`.
- Distributed deployment — single-process, single-machine.
- Rate limiting / per-agent quotas — mentioned in policy rationale, not implemented.
- Real RAR / CIBA payloads from Auth0 — the approval loop is shaped correctly but served locally.
