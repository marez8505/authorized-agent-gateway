# Demo flow

A scripted 3-minute demo for a portfolio walk-through or hackathon judges.

## Setup (once)

```bash
npm run install:all
cp .env.example .env
```

## Terminal A — gateway + dashboard

```bash
npm run dev
```

You should see:

```
[aag] gateway listening on :4000 (Auth0 MOCK mode)
  VITE ... ready in ...ms
  Local:   http://localhost:5173/
```

Open **http://localhost:5173**.

## Talking points — Overview page

- "This is the operator's-eye view. Every action a local AI agent wants to take flows through this gateway."
- Point at the **mode pill** top-right: `Auth0 Token Vault · mock`. "Mock mode lets me demo offline — the live integration is one env flag and one commented block in `tokenVault.ts`."
- Point at the **trust boundary** banner. "The local agent never holds a Google, GitHub, or Microsoft credential. It holds one HMAC key. The gateway is the only thing that talks to Auth0, and Auth0 is the only thing that hands out provider tokens."

## Terminal B — simulate the restricted local agent

```bash
npm run agent:demo
```

Walk through the output line by line:

1. **`calendar.read`** — low risk, auto-approved, token minted, result returned.
2. **`drive.file.summarize`** — read-only, auto-approved.
3. **`github.issue.create`** — medium risk, auto-approved, scope-locked.
4. **`payments.transfer`** — **HIGH RISK → pending approval**. "This is the CIBA/RAR moment. Auth0 would push this to my phone in live mode."
5. **`some.unlisted.action`** — default-denied. "Unknown actions never reach a provider."

## Back to the dashboard

- **Actions** — "Here's the full trail. Click any row — you see the signature, the scope, the policy decision, the token fingerprint. Not the token itself, ever."
- **Approvals** — "Here's the pending payments transfer. I'm the human approver. I click Approve..." → watch the row disappear, pop over to Audit.
- **Audit Log** — "And the gateway just wrote the approval, the token exchange, and the execution as three separate events."
- **Policy** — "The rules are declarative. Default-deny. Scope-locked."
- **Connectors** — "These are the Auth0 Token Vault connections. In mock mode they're seeded; in live mode this reflects real onboarded providers."

## Closing line

> "Local AI agents are powerful, but handing them credentials is the wrong move. The gateway is the contract that lets them act on my behalf without ever becoming a credential bearer. Policy, approvals, audit, and Auth0 Token Vault all live here — so the agent can stay minimal."
