# Security model

## Threat model

**Assumed adversary:** a partially-compromised local AI agent. The agent's reasoning loop may be prompt-injected or otherwise coerced into issuing actions the user did not intend. The agent process itself is not hardened.

**Assumed safe:** the gateway (server-side, deploy-controlled), the Auth0 tenant, the human approver.

## Design principles

1. **Least authority at the edge.** The local agent's only secret is an HMAC signing key. It cannot call providers directly; it cannot read files outside its sandbox; it cannot learn provider tokens.
2. **Intention ≠ execution.** Every outbound action is expressed as structured intent (`action`, `scope`, `params`) and gated by policy. The gateway decides whether to execute.
3. **Default deny.** The policy engine has no wildcard. An action not explicitly listed is denied and logged.
4. **Tight scope binding.** Each request names exactly one scope. The policy rule must list that scope in `allowedScopes` or the request is denied — even if the action name matches.
5. **High-risk always human.** `requireApproval: true` and `risk ≥ HIGH_RISK_THRESHOLD` always route through the approval queue, regardless of caller identity. There is no "trusted agent" bypass.
6. **Short-lived, per-request tokens.** Provider tokens are minted at the moment of use via Auth0 Token Vault, scoped narrowly, and never stored. The audit log records a fingerprint, not the token.
7. **No tokens cross the trust boundary.** Not to the agent, not to the browser. The gateway is the terminal consumer of every provider token.
8. **Append-only audit.** Every policy decision, approval, signature failure, and token exchange is recorded with severity, actor, and relation to the originating action.

## Concrete controls

| Control | Where |
|---|---|
| HMAC-SHA256 signed requests, timing-safe verification | `server/src/services/signature.ts` |
| `(action, scope)` policy match with default-deny | `server/src/services/policy.ts` |
| High-risk threshold + explicit `requireApproval` flag | `server/src/services/policy.ts` |
| Human approval queue with decidedBy recording | `server/src/routes/approvals.ts` |
| Token exchange isolated in one service | `server/src/services/tokenVault.ts` |
| Token fingerprint (hash prefix) in audit, never raw token | `server/src/services/tokenVault.ts` |
| Append-only audit with severity | `server/src/db/store.ts` |
| Input validation via zod on every POST | `server/src/routes/actions.ts`, `approvals.ts` |
| Env-driven secrets, `.env` gitignored, `.env.example` shipped | repo root |
| CORS with explicit allow-list (trivially extensible) | `server/src/index.ts` |
| Loopback-only default network bind (`HOST` override is explicit) | `server/src/index.ts` |

## What this project does *not* claim

- It is not a hardened production deployment. There is no TLS termination, no rate limiter, no distributed audit sink, no HSM-backed signing. The code is structured so those are additive, not rewrites.
- The mock mode is not a security feature — it is a demo convenience. Running in production requires `AUTH0_MOCK_MODE=false` and a real Token Vault wiring.
- The policy language is intentionally simple (object-matching on action + scope). For real deployments, plug in Rego / OPA behind the `evaluate()` function.

## Threats *not* mitigated in the demo

| Threat | Why it's out of scope |
|---|---|
| Gateway server compromise | If the trusted zone is breached, all bets are off. Treat this like any other high-value service (secret manager, minimal surface, hardware-attested runtime). |
| Social engineering of the approver | The approver sees `action`, `scope`, `agentId`, and risk. UX for binding message / context is deliberately minimal — a real deployment should show provider-side context. |
| Multi-instance horizontal scale | The replay-nonce cache and approval-in-flight lock are in-process; a multi-node deployment needs shared state (Redis). |

## Adversarial audit

A red-team / senior security engineer audit was performed against this codebase on 2026-04-28. See **[`SECURITY_AUDIT.md`](./SECURITY_AUDIT.md)** for the full report (vulnerability summary, detailed findings, attack chains, secure design recommendations).

Highlights of controls added as a result of that audit (all on by default; tested):

- **Replay protection.** Per-request `nonce` is part of the signed payload, with a configurable freshness window (default 5 min). Each `(agentId, nonce)` is single-use within the window.
- **Admin-key auth on every privileged route.** Approve, deny, audit, dashboard, connectors, and policy now require a constant-time `x-admin-key` check; production refuses to boot without `ADMIN_API_KEY`.
- **Double-execution lock.** Approval handler holds an in-process lock per action ID and atomically transitions status before performing the token exchange.
- **Strict CORS, helmet, rate limiting.** Browser origins are allow-listed; helmet sets CSP / `X-Content-Type-Options` / `Referrer-Policy` / `frame-ancestors 'none'`; per-IP rate limits on `/api/actions` and `/api/approvals`.
- **Canonical JSON in signing.** Object keys are sorted before HMAC, so equivalent params always produce the same signing string.
- **Token-vault hardening.** Connector names are validated against an allow-list (`AUTH0_CONNECTORS`); mock mode requires explicit env in production.
- **Input hygiene.** Strict regex/length bounds on `agentId`, `action`, `scope`, `connector`, `nonce`, `signature`; oversized `params` rejected (8 KB cap); ID format enforced on approval routes.
- **Output hygiene.** Action signatures are truncated when listed; sensitive keys (`password`, `token`, `api_key`, …) inside `params` are redacted before being shown to the dashboard.
- **No info disclosure.** `/health` no longer leaks mock-vs-live; Zod schema details are no longer reflected back in 400 responses; `x-powered-by` disabled.
