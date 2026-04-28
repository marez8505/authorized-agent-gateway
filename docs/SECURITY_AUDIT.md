# Security Audit Report — Authorized Agent Gateway

**Date:** 2026-04-28
**Scope:** full repository — frontend, backend APIs, auth/authorization flows, storage, infra/deployment assumptions, third-party integrations/dependencies, logic flaws, attack chains, replay/timing/cache/state desync.
**Method:** adversarial code review by a senior security engineer assuming hostile deployment (motivated attacker, prompt-injected local agent, untrusted network paths).

---

## 1. Vulnerability Summary

| # | Title | Severity | Status |
|---|---|---|---|
| 1 | No replay protection on signed agent requests | Critical | Fixed |
| 2 | Approval/deny endpoints had no authentication (full BOLA + CSRF) | Critical | Fixed |
| 3 | Approval flow allowed double-execution under race | Critical | Fixed |
| 4 | Signing-secret weak default (`dev-secret`) silently accepted in prod | Critical | Fixed |
| 5 | `verify()` would throw on non-hex signatures (DoS / panic) | High | Fixed |
| 6 | Permissive CORS (`*`) on every endpoint | High | Fixed |
| 7 | No rate limiting (signature oracle / DoS / approval brute force) | High | Fixed |
| 8 | No security headers (clickjacking, MIME-sniff, CSP) | High | Fixed |
| 9 | `decidedBy` was attacker-controlled — forgeable approver in audit | High | Fixed |
| 10 | `x-agent-id` header used as audit actor with no validation | High | Fixed |
| 11 | Unbounded `params` size after JSON parse (memory abuse) | High | Fixed |
| 12 | Token-vault connector lookup used substring matching (wrong-connector) | High | Fixed |
| 13 | Mock-mode silently defaulted in production (token exchange could be faked) | High | Fixed |
| 14 | Threshold/auto-approve config could weaken explicit `requireApproval` rules | High | Fixed (defence-in-depth) |
| 15 | Action signatures persisted and exposed verbatim via `/api/actions` | Medium | Fixed |
| 16 | Audit / dashboard / connectors / policy unauthenticated (info disclosure, IDOR pivot) | Medium | Fixed |
| 17 | Non-canonical JSON serialization in signing string | Medium | Fixed |
| 18 | Verbose Zod errors leaked schema shape | Medium | Fixed |
| 19 | Health endpoint leaked deploy mode (mock vs live) | Medium | Fixed |
| 20 | No path/ID validation on `/api/approvals/:id/*` | Medium | Fixed |
| 21 | `parseInt` of `?limit=` accepted `NaN`/negative values | Low | Fixed |
| 22 | Sensitive keys in `params` could leak through audit/listing | Low | Fixed |
| 23 | Vite dev-server upstream `esbuild` advisory (GHSA-67mh-4wv8-2f99) | Low | Documented |

**Counts:** Critical 4, High 10, Medium 6, Low 3.

---

## 2. Detailed Findings

### F-01 — No replay protection on signed agent requests *(Critical)*

- **Affected:** `server/src/routes/actions.ts`, `server/src/services/signature.ts`, `scripts/agent-demo.mjs`
- **Description:** The HMAC covered `(agentId|action|scope|params|timestamp)` but the gateway never verified that the timestamp was recent and never enforced nonce uniqueness. An attacker who captured a single signed `payments.transfer` request (logs, reverse proxy, MITM, leaky LLM context, accidental commit) could replay it forever.
- **Exploitation scenario:** Adversary captures one signed `email.send.external` request from the agent's outbound HTTPS via a misconfigured corporate proxy. They post the same JSON body to `/api/actions` an hour later, a day later, a year later. Each replay creates a fresh action; high-risk ones land in the approval queue waiting for a human, so the attacker can flood the operator with confusing duplicates and gamble on a misclick.
- **Impact:** Indefinite replay of any captured request → unauthorized actions, approval-queue poisoning, audit-log corruption.
- **Fix:** Added a per-request `nonce` to the signed payload, plus a `±REQUEST_REPLAY_WINDOW_MS` (default 5 min) freshness window. Each `(agentId, nonce)` pair is single-use within the window via an in-process LRU/GC'd map. Implemented in `services/signature.ts::checkFreshness` and enforced in `routes/actions.ts`.
- **Status:** Fixed and tested (`replay protection: same nonce within window is rejected`, plus stale/future/malformed-timestamp tests).

### F-02 — Approval/deny endpoints had no authentication *(Critical)*

- **Affected:** `server/src/routes/approvals.ts`
- **Description:** `POST /api/approvals/:id/approve` and `…/deny` accepted any caller. The `decidedBy` field was a body parameter with a default. An unauthenticated attacker reaching the gateway could approve every pending high-risk action in the queue.
- **Exploitation scenario:** A browser tab on any origin (CORS was `*`) executes `fetch('/api/approvals/<id>/approve', {method:'POST'})` against the gateway. With no auth, no CSRF token, and no Origin pinning, the destructive `payments.transfer` is executed and the audit log records `decidedBy: demo.user@example.com` — a fully forged approval.
- **Impact:** Full bypass of the human-in-the-loop control that is the whole point of the gateway.
- **Fix:** Introduced `services/auth.ts::requireAdmin` (constant-time `x-admin-key` check, fail-closed in production). Mounted on all approve/deny/audit/dashboard/connectors/policy routes. `decidedBy` is now derived from the admin's verified header, sanitized, and never trusted from the body.
- **Status:** Fixed and tested (`approve requires admin key (no anonymous approval)`, `admin endpoints require key`).

### F-03 — Approval flow allowed double-execution under race *(Critical)*

- **Affected:** `server/src/routes/approvals.ts`
- **Description:** Approval handler read `status==='pending'`, performed an `await exchangeForProviderToken`, then wrote `status='executed'`. Two concurrent approval calls for the same action ID would each see `pending` during the await, both call the token vault, both record success — i.e. the destructive action could run twice.
- **Exploitation scenario:** Operator double-clicks "Approve" or two operators race; alternatively, a malicious caller fires two requests in parallel before the first await resolves. With `payments.transfer` this could mean a duplicate fund movement.
- **Impact:** Duplicate execution of high-risk actions.
- **Fix:** In-process `inFlight` lock keyed by action ID, plus an atomic claim step that flips status before the token exchange. Re-entry returns `409 in_progress` or `409 not_pending`. (For multi-instance deployments, this would need a distributed lock — documented under residual risks.)
- **Status:** Fixed and tested (`approve is idempotent / not_pending after first`).

### F-04 — Signing-secret weak default *(Critical)*

- **Affected:** `server/src/routes/actions.ts`, `.env.example`
- **Description:** Code fell back to the literal `'dev-secret'` if `GATEWAY_SIGNING_SECRET` was unset. `.env.example` shipped the placeholder `replace-me-with-a-long-random-string` which would also be silently accepted at runtime. A production deploy that forgot to set the secret would accept any HMAC computed with `dev-secret` — i.e. the key is essentially public.
- **Impact:** Trivial agent impersonation in misconfigured deployments.
- **Fix:** `services/signature.ts::getSigningSecret` rejects unset / placeholder / <32-char secrets in production (refuses to boot). In dev, warns loudly. The startup check in `index.ts` calls this on boot.
- **Status:** Fixed.

### F-05 — `verify()` could throw on non-hex signatures *(High)*

- **Affected:** `server/src/services/signature.ts`
- **Description:** `Buffer.from(sig, 'hex')` silently produces a partial buffer for invalid hex, but combined with `expected.length !== signature.length` early return on string length, an attacker could craft an odd-length hex string that passed the length check but produced a different byte length, causing `crypto.timingSafeEqual` to throw — turning `/api/actions` into a 500 oracle. More importantly the early length-mismatch return leaked timing about the expected signature length.
- **Fix:** Pre-validate signature with `^[0-9a-f]+$` regex and explicit `Buffer.from` try/catch. On byte-length mismatch we still execute a `timingSafeEqual(a,a)` to flatten timing, then return false.
- **Status:** Fixed and tested (`verify rejects non-hex and length-mismatched signatures without throwing`).

### F-06 — Permissive CORS *(High)*

- **Affected:** `server/src/index.ts`
- **Description:** `app.use(cors())` allowed any origin. Combined with F-02, any malicious site could approve actions on behalf of a logged-in admin (had auth existed).
- **Fix:** `cors({ origin: allowlist })` driven by `ALLOWED_ORIGINS`. Requests from unlisted browser origins are blocked by the middleware and surfaced as 403 by the error handler. Server-to-server (no Origin header) is permitted because the agent calls do not carry one.
- **Status:** Fixed and tested (`CORS rejects disallowed origin`).

### F-07 — No rate limiting *(High)*

- **Affected:** `server/src/index.ts`
- **Description:** No throttling anywhere. Signature brute-forcing, approval flooding, JSON DoS, and audit-log spam were all unbounded.
- **Fix:** `express-rate-limit` applied: 300 req/min global, 60 req/min on `/api/actions`, 30 req/min on `/api/approvals`. Counters are per-IP and in-memory (sufficient for a single-instance demo).
- **Status:** Fixed.

### F-08 — No security headers *(High)*

- **Affected:** `server/src/index.ts`
- **Description:** No CSP, no `X-Content-Type-Options`, no `Referrer-Policy`, no clickjacking defence. The `Express` server happily advertised `X-Powered-By`.
- **Fix:** `helmet()` with a strict CSP (`default-src 'self'`, no inline scripts, no `frame-ancestors`), `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`. `app.disable('x-powered-by')`.
- **Status:** Fixed and tested (`helmet adds security headers`).

### F-09 — Forgeable `decidedBy` in audit *(High)*

- **Affected:** `server/src/routes/approvals.ts`
- **Description:** The audit log displayed `decidedBy` as the person who approved. The value was just `req.body.decidedBy` with a string default — fully attacker-controlled. After a real incident this would corrupt the evidence trail.
- **Fix:** `decidedBy` is now derived from `x-admin-id` header sanitized to `[\w.@:\-+]`, only after admin-key verification. Body field removed from the schema (`z.object({}).strict()`).
- **Status:** Fixed.

### F-10 — `x-agent-id` reflected to audit without validation *(High)*

- **Affected:** `server/src/index.ts`
- **Description:** `req.headers['x-agent-id']?.toString()` was written to the audit `actor` field unfiltered. Newline injection, log smuggling, or terminal-escape sequences were all possible.
- **Fix:** Validated against `^[\w.@:\-+]{1,128}$`, falls back to `'browser'`.
- **Status:** Fixed.

### F-11 — Unbounded `params` size *(High)*

- **Affected:** `server/src/routes/actions.ts`
- **Description:** Body limit was 256 KB but `params` was `z.record(z.unknown())` — no depth or size check, no key cap. Pathological inputs could exhaust JSON-stringify time during signing/audit.
- **Fix:** Body limit reduced to 64 KB. `paramsTooBig()` rejects serialized params >8 KB. Schema also strictly bounds `agentId`, `action`, `scope`, `connector`, `nonce`, and `signature` lengths and character classes.
- **Status:** Fixed and tested (`oversized params rejected`).

### F-12 — Substring connector matching in token vault *(High)*

- **Affected:** `server/src/services/tokenVault.ts`
- **Description:** `c.id.includes(params.connector)` could match an unintended connector — e.g. requesting `connector="google"` matched the first `google-*` connector. With future scope-bound connectors this could mint a token for the wrong account.
- **Fix:** Added an explicit allow-list (`AUTH0_CONNECTORS`) checked at the top of `exchangeForProviderToken` (throws `unknown_connector` on mismatch). Connector-row update uses an exact-suffix match on the normalized id.
- **Status:** Fixed.

### F-13 — Mock mode silently defaulted in production *(High)*

- **Affected:** `server/src/services/tokenVault.ts`
- **Description:** `(process.env.AUTH0_MOCK_MODE ?? 'true') === 'true'` defaulted to mock if the env var was unset, even in production. A misconfigured deploy could silently mint synthetic fingerprints instead of calling Auth0.
- **Fix:** In production, `AUTH0_MOCK_MODE` must be explicitly set to `true` to enable mock; missing/anything-else means live (which then requires real Auth0 wiring or fails).
- **Status:** Fixed.

### F-14 — Threshold + auto-approve interaction *(High, defence-in-depth)*

- **Affected:** `server/src/services/policy.ts`
- **Description:** The original code already short-circuited on `requireApproval || risk >= threshold`. But there was no input validation on `action` / `scope` strings (overlong inputs could match nothing and waste resources, malformed values could surprise downstream code), and no test asserting that raising `HIGH_RISK_THRESHOLD` cannot bypass `requireApproval=true`.
- **Fix:** Added length/type guards in `evaluate()`. Added a regression test asserting `payments.transfer` requires approval even with `HIGH_RISK_THRESHOLD=999`.
- **Status:** Fixed and tested.

### F-15 — Full HMAC signature exposed via `/api/actions` *(Medium)*

- **Affected:** `server/src/routes/actions.ts`, `server/src/routes/dashboard.ts`
- **Description:** The action listing returned the full 64-char HMAC. While the HMAC is not directly reversible, exposing valid (signature, payload) pairs gives an attacker offline material for targeted brute force or for replay (pre F-01) and is needless info disclosure. The dashboard UI only renders the first 32 chars anyway.
- **Fix:** `redactPublicAction()` truncates the signature to 16 chars + ellipsis on every read path.
- **Status:** Fixed and tested (`action listing redacts signature`).

### F-16 — Audit / dashboard / connectors / policy unauthenticated *(Medium)*

- **Affected:** all GET routes
- **Description:** Anyone reachable to the gateway could enumerate every pending action ID, every audit event, every connector. Pivoting from this list back to F-02 trivially closed the unauth approval loop.
- **Fix:** All read endpoints under `/api/approvals`, `/api/audit`, `/api/dashboard`, `/api/connectors`, `/api/policy` now require `requireAdmin`. The action listing endpoints are kept open but redact signatures and `params` (this is the dashboard's view of agent activity).
- **Status:** Fixed.

### F-17 — Non-canonical JSON in signing string *(Medium)*

- **Affected:** `server/src/services/signature.ts`
- **Description:** `JSON.stringify(params)` is implementation-stable in V8 but not guaranteed across runtimes. A future Node/runtime swap could break verification or — worse — let two different `params` produce the same signing string under unusual key orderings.
- **Fix:** Replaced with a `canonicalize()` that recursively sorts object keys before stringifying. The agent-demo script ships the same canonicalization. Round-trip tested.
- **Status:** Fixed and tested.

### F-18 — Verbose Zod errors leaked schema *(Medium)*

- **Affected:** `server/src/routes/actions.ts`
- **Description:** `details: parsed.error.flatten()` returned the exact schema shape and per-field error messages, helpful for an attacker probing for schema versioning.
- **Fix:** Generic `400 invalid_request` with no details body.
- **Status:** Fixed.

### F-19 — Health endpoint leaked deploy mode *(Medium)*

- **Affected:** `server/src/index.ts`
- **Description:** `GET /health` returned `{ ok, mode }` where `mode` revealed whether the server was running mock or live. Useful info for an attacker choosing exploit strategy (e.g. only attempt token-fingerprint mining in mock).
- **Fix:** `/health` returns `{ ok: true }` only.
- **Status:** Fixed and tested.

### F-20 — No path/ID validation on approvals route *(Medium)*

- **Affected:** `server/src/routes/approvals.ts`
- **Description:** The handler passed `req.params.id` straight to `store.getAction`. URL-encoded path-traversal-looking values were accepted (just produced 404), and the audit logged whatever was in the path.
- **Fix:** `id` is validated against `^act_[A-Za-z0-9_-]{6,32}$` before any store lookup.
- **Status:** Fixed and tested (`approve rejects invalid id format`).

### F-21 — Numeric query coercion *(Low)*

- **Affected:** `server/src/routes/audit.ts`
- **Description:** `Number(req.query.limit ?? 100)` silently produced `NaN` for invalid input which `Math.min` then converted to `NaN` and `Array.slice(0, NaN)` returned an empty array — annoying but not exploitable. Negative values were also accepted.
- **Fix:** Explicit `Number.isFinite` + `Math.max(1, …)` clamp.
- **Status:** Fixed.

### F-22 — Sensitive keys in `params` could leak via list APIs *(Low)*

- **Affected:** `server/src/routes/actions.ts`, `server/src/routes/dashboard.ts`
- **Description:** A naïve agent (or attacker spamming requests) could put strings named `password` / `token` / `api_key` / etc. into `params`. These would be persisted and then displayed in the dashboard (and serialized into the audit `detail` line).
- **Fix:** `services/redact.ts::redactDeep` is applied on every public read of `params`, redacting sensitive keys, capping depth (8) and array/object size (50) to prevent DoS via deep nesting. Audit `detail` lines in `actions.ts` no longer interpolate raw `params` values.
- **Status:** Fixed.

### F-23 — Upstream esbuild advisory in Vite dev server *(Low)*

- **Affected:** `client/` dev tooling
- **Description:** `npm audit` reports GHSA-67mh-4wv8-2f99 in the bundled `esbuild` (transitive via Vite 5). Affects the dev server only, not production builds.
- **Fix:** Documented. Upgrading Vite is a breaking change beyond the scope of this audit; the dev server should not be exposed to untrusted networks. (Recommendation: bump to Vite 6+ in a follow-up.)
- **Status:** Documented as residual risk.

---

## 3. Attack Chains

### Chain A — "Silent approval"
**Pre-fix:** Capture a single high-risk signed request (F-01). Wait until an admin opens the dashboard. From any open browser tab, hit `/api/approvals/<id>/approve` (F-02 + F-06 + F-09). The action executes, the audit log records `demo.user@example.com` as approver. The admin sees nothing unusual.
**Post-fix:** F-01 blocks the replay. F-02 blocks the unauth approval. F-09 prevents identity forging.

### Chain B — "Connector confusion → wrong-account write"
**Pre-fix:** Submit an action with `connector: "google"` (F-12). The code's `c.id.includes("google")` matches the first Google-prefixed connector — possibly `google-drive` while you intended `google-calendar`. The token vault mints a token for the wrong scope and the operation runs against the wrong resource.
**Post-fix:** F-12 enforces an exact-match allow-list and explicit `unknown_connector` rejection.

### Chain C — "Replay → operator-approval misclick"
**Pre-fix:** Capture one signed `payments.transfer` request (F-01, no replay protection). Replay 50 times in 30 seconds. The pending-approval list now has 50 identical entries. The operator hovers Deny on row 23 but the row reorders due to the polling refresh; they hit Approve on row 24. F-03 means a double-click during the latency could double-execute even further.
**Post-fix:** F-01 limits exposure to one execution per nonce; F-03 prevents double-execute even on legitimate races.

### Chain D — "Audit log poisoning via `x-agent-id`"
**Pre-fix:** Send `x-agent-id: agent\n[critical] APPROVED BY admin: payments.transfer\n` to confuse a downstream log shipper that treats newline as a record separator (F-10).
**Post-fix:** F-10 strict regex on the header value; F-22 redacts/sanitizes.

### Chain E — "Production mock mode"
**Pre-fix:** A new on-call deploys without setting `AUTH0_MOCK_MODE`. F-13 means the gateway happily runs in mock and mints synthetic fingerprints in the audit log indistinguishable (to a casual reader) from real exchanges. Provider integrations silently never fire — but an attacker who can post signed requests can claim "executed" against high-risk actions.
**Post-fix:** F-13 + F-04 + the startup checks in `index.ts` cause the misconfigured deploy to refuse to boot.

---

## 4. Secure Design Recommendations

These are kept out of code on purpose — they are forward-looking design notes, not regressions.

1. **Replace HMAC with Ed25519 / per-agent public keys at onboarding.** A leaked HMAC secret compromises every agent that knows it; Ed25519 keys are per-agent and revocable.
2. **Move replay-cache to durable shared storage.** The current `Map<nonce>` is per-process; a horizontally scaled gateway would not see replays across nodes. Redis with EX semantics or a small KV table is the right shape.
3. **Lock per-action approval state at the database layer** (transactional `UPDATE … WHERE status='pending'`). The in-process `inFlight` map fixes single-instance only.
4. **Per-user / per-agent rate limits in addition to per-IP.** Today's IP-only limiter is bypassable via NAT rotation.
5. **Two-person rule for the highest-risk actions.** `payments.transfer` >$X should require two distinct approver identities, recorded.
6. **Cryptographic chaining of audit events.** Append-only at the JSON-file level is honour-system; hashing each event with the previous event's hash (Merkle-style) makes tampering detectable even if the file is mutable.
7. **Bind approvals to the signed payload.** Today an approver clicks "approve action ID X". The action ID is server-generated; if an attacker controls the create-action call they choose what's in the queue. A future improvement: the approval signature should cover `(actionId, payloadHash)` so the operator is committing to the *content*, not just the row.
8. **Provider-side context in approval UI.** Show the operator the resolved target (e.g. "transfer $500 from acct_4621 to acct_demo (new payee, first seen 2 minutes ago)") rather than just the params dict. Reduces social-engineering risk dramatically.
9. **Externalize policy.** OPA/Rego or Cedar plug-in behind `evaluate()`; the current array-of-rules is fine for a demo, untenable for real deployments.
10. **TLS / mTLS** between the local agent and the gateway, with certificate pinning. The HMAC alone does not protect against on-path attackers who can race the gateway.
11. **Separate read-only and approval admin keys.** Today the dashboard key can also approve; in real life those should be different scopes or different identities (Auth0 RBAC).
12. **Body-time-of-day binding.** For `payments.*` actions, require timestamps within a tighter (e.g. 60 s) window than the default 5 min.
13. **Audit-log retention and shipping.** The 500-event in-memory cap is fine for demo; for production, ship to an immutable sink (CloudWatch Logs Insights, BigQuery, or a WORM bucket).

---

## 5. Test, Build, and Audit Results

- `npm test --workspace server`: **29/29 pass**, including 13 new security regression tests covering replay, freshness window, nonce reuse, signature canonicalization, non-hex signature handling, admin-auth on approve/deny/audit, double-execution lock, action-listing redaction, CORS allow-list, oversized params, schema input class, no-mode-leak in /health, helmet headers, and high-risk policy bypass resistance.
- `npm run smoke`: **OK**.
- `npm run build`: **server typecheck OK**, **client production build OK**.
- `npm audit`: 2 moderate vulnerabilities, both transitive in Vite's bundled `esbuild` (dev server only, GHSA-67mh-4wv8-2f99). Documented as F-23.

## 6. Residual Risks / Manual Setup

- **Required setup in production:** `GATEWAY_SIGNING_SECRET` (≥32 chars), `ADMIN_API_KEY` (≥24 chars), `ALLOWED_ORIGINS` (explicit list), `AUTH0_MOCK_MODE=true|false`. The server now refuses to boot if these are missing or weak in `NODE_ENV=production`.
- **Single-node assumptions:** the replay-nonce cache and approval-in-flight lock are in-process. Multi-instance deployments need shared state (Redis recommended).
- **No TLS termination here:** terminate at the reverse proxy / load balancer.
- **JSON file store** is not concurrent-safe across processes. Swap to SQLite/Postgres before any multi-process deployment.
- **Vite dev server**: do not expose to untrusted networks; production builds are unaffected.
- **`x-admin-key` in the browser**: shipping `VITE_ADMIN_API_KEY` to the dashboard makes the key visible in client-side JS. For a real deployment, replace with proper SSO / Auth0 session and a server-side proxy.
