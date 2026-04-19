# Authorized Agent Gateway

> A security-focused intermediary between restricted local AI agents (e.g. [OpenClaw](https://github.com/anthropics/anthropic-cookbook) running locked-down) and real third-party APIs. The local agent never holds long-lived provider credentials; it sends **signed, intention-based action requests** to the gateway, which evaluates policy, gates high-risk actions on human approval, exchanges short-lived provider access tokens via **Auth0 Token Vault**, and records an immutable audit trail.

[![status](https://img.shields.io/badge/status-hackathon%20demo-53f2c7)](#) [![mode](https://img.shields.io/badge/Auth0-mock%20mode%20ok-4ea7ff)](#) [![stack](https://img.shields.io/badge/stack-Node%20%7C%20Vite%20%7C%20React%20%7C%20TS-1f7a63)](#)

---

## Why this exists

Local AI agents are increasingly useful, but they create a hard security problem: if an agent can take actions on your behalf (send email, create tickets, move money), it needs credentials — and those credentials are now sitting on a laptop, in a process that can be prompt-injected, inside a CLI you only half-trust.

The Authorized Agent Gateway flips the trust model:

- **The local agent never holds provider tokens.** It holds exactly one thing: a signing key that proves *it* is the one making a request.
- **Every action is an intention, not an execution.** The agent asks for `calendar.read`; the gateway decides whether to do it.
- **Auth0 Token Vault brokers the actual credentials**, short-lived, per-request, narrowly scoped — exchanged via [OAuth 2.0 Token Exchange (RFC 8693)](https://auth0.com/ai/docs/intro/token-vault).
- **High-risk actions require a human**, surfaced through an async approval UI (the shape of Auth0's [CIBA / RAR async authorization](https://auth0.com/ai/docs/intro/asynchronous-authorization)).
- **Everything is audited**, signed, and inspectable.

## Demo in 60 seconds

```bash
# 1. install (Node ≥ 20)
npm run install:all

# 2. configure (mock mode works with no Auth0 tenant)
cp .env.example .env

# 3. run gateway + dashboard
npm run dev              # gateway on :4000, UI on :5173

# 4. in another terminal: simulate a local restricted agent
npm run agent:demo
```

Then open **http://localhost:5173**:

- **Overview** — metrics, trust boundary, live audit stream.
- **Actions** — every request the agent sent, with risk, scope, and token-exchange fingerprint.
- **Approvals** — approve or deny the high-risk `payments.transfer` the demo agent just tried.
- **Audit Log** — append-only evidence trail.
- **Policy** — rules engine: `(action, scope) → decision`.
- **Connectors** — Auth0 Token Vault connected accounts and scope grants.

## Architecture

```mermaid
flowchart LR
    subgraph Local["Local / Untrusted Zone"]
      A["Restricted AI Agent<br/>(OpenClaw-style)"]
    end

    subgraph Gateway["Authorized Agent Gateway (server-side, trusted)"]
      S[Signature Verify]
      P[Policy Engine]
      Q[Approval Queue]
      T[Token Vault Client]
      L[(Audit Log)]
    end

    subgraph Auth0["Auth0"]
      TV[Token Vault]
    end

    subgraph Providers["Third-party APIs"]
      GC[Google Calendar]
      GH[GitHub]
      GD[Google Drive]
      M[Microsoft 365]
    end

    U[Human Approver<br/>via Dashboard]

    A -- signed action request --> S
    S --> P
    P -- low risk --> T
    P -- high risk --> Q
    Q -- approved --> T
    Q -.-> U
    U -.-> Q
    T -- token exchange (RFC 8693) --> TV
    TV -- short-lived provider token --> T
    T --> GC & GH & GD & M
    T -- result only (no token) --> A
    S & P & Q & T --> L
```

**Key property:** the line between Local and Gateway is a trust boundary. Provider tokens live *only* between Gateway and Auth0/Providers. They never cross back to the agent or to the browser.

## Security model

| Threat | Mitigation |
|---|---|
| Prompt-injected local agent asks for unexpected action | Policy engine default-denies unknown actions; requires exact `(action, scope)` match |
| Local agent impersonation | HMAC-signed requests; signature covers `agentId|action|scope|params|timestamp`; timing-safe compare |
| Token exfiltration from local process | Agent never receives provider tokens; only action results |
| Token exfiltration from browser | Browser never sees provider tokens; only audit fingerprints |
| Destructive actions (delete repo, transfer money) | Always gated on human approval regardless of score |
| Scope creep over time | Each exchange is per-request with exactly the scopes the policy allows |
| Lost audit trail | Append-only log with severity, actor, relatedActionId |
| Compromised Auth0 tenant creds in dev | `AUTH0_MOCK_MODE=true` — no real creds needed for demo |

See `docs/SECURITY.md` for a longer treatment.

## Auth0 Token Vault integration

The gateway is designed around the Auth0 Token Vault pattern described here:

- [Token Vault — call APIs on users' behalf](https://auth0.com/docs/secure/call-apis-on-users-behalf/token-vault)
- [Auth0 for AI Agents — Token Vault](https://auth0.com/ai/docs/intro/token-vault)
- [Auth0 for AI Agents — overview](https://auth0.com/ai/docs/intro/overview)
- [Async Authorization (CIBA / RAR)](https://auth0.com/ai/docs/intro/asynchronous-authorization) + [quickstart](https://auth0.com/ai/docs/get-started/asynchronous-authorization)

### Where the exchange lives

`server/src/services/tokenVault.ts` is the single place that would call Auth0. The live path is commented with the exact RFC 8693 token-exchange request shape. In mock mode the function synthesizes a deterministic `tokenFingerprint` so the UI and audit log behave identically without needing a real tenant. See `docs/AUTH0.md` for how to wire live credentials.

### Environment variables

All Auth0 config is env-driven — nothing is hardcoded.

| Var | Purpose |
|---|---|
| `AUTH0_MOCK_MODE` | `true` by default. Set to `false` to call Auth0 for real. |
| `AUTH0_DOMAIN` | `your-tenant.us.auth0.com` |
| `AUTH0_CLIENT_ID` / `AUTH0_CLIENT_SECRET` | Machine-to-machine app registered in Auth0 |
| `AUTH0_AUDIENCE` | API identifier |
| `AUTH0_CONNECTORS` | Comma-separated Token Vault connection names |
| `GATEWAY_SIGNING_SECRET` | HMAC secret shared with the local agent |
| `HIGH_RISK_THRESHOLD` | Actions ≥ this score always gate on approval (default 70) |
| `AUTO_APPROVE_LOW_RISK` | Auto-approve below threshold (default true) |

See `.env.example`.

## Repository layout

```
.
├── server/          Express + TypeScript gateway (policy, audit, token-vault, approvals)
│   ├── src/
│   │   ├── routes/        /api/{actions,approvals,audit,connectors,policy,dashboard}
│   │   ├── services/      policy.ts, tokenVault.ts, signature.ts
│   │   └── db/            JSON-file store (swap for SQLite/Postgres in prod)
│   └── test/              node:test unit tests + smoke test
├── client/          Vite + React + TypeScript dashboard (SOC-style dark UI)
│   └── src/pages/         Overview, Actions, Approvals, Audit, Policy, Connectors
├── scripts/
│   └── agent-demo.mjs     Simulates a restricted local agent sending signed requests
├── data/            JSON-file persistent store (+ seed.json)
├── docs/            Architecture, Auth0 setup, security model, demo flow
└── .env.example
```

## API surface (gateway)

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/actions` | Local agent submits a signed action request |
| `GET` | `/api/actions` | List all requests (dashboard) |
| `GET` | `/api/actions/:id` | Get one |
| `GET` | `/api/approvals` | Pending approvals |
| `POST` | `/api/approvals/:id/approve` | Human approves → triggers Token Vault exchange + execution |
| `POST` | `/api/approvals/:id/deny` | Human denies |
| `GET` | `/api/audit` | Audit events (append-only) |
| `GET` | `/api/connectors` | Token Vault connected accounts |
| `GET` | `/api/policy` | Current policy rules |
| `GET` | `/api/dashboard` | Aggregate view (metrics + recent) |
| `GET` | `/health` | Liveness + mode |

## Tests

```bash
npm test                 # node:test unit tests (policy, signature)
npm run smoke            # end-to-end smoke of services layer in mock mode
npm run build            # typecheck + production build (server + client)
```

## Portfolio / submission pitch

> **Authorized Agent Gateway** — A production-shaped reference for letting restricted local AI agents take real-world actions without ever handing them long-lived credentials. The gateway mediates every intention with a declarative policy engine, gates high-risk actions on a human approver, brokers short-lived provider tokens through Auth0 Token Vault, and writes an append-only audit trail. The demo runs offline in mock mode; the live integration points are one env flag away. Built to be the server-side contract that makes local agents safe to deploy.

## License

MIT
