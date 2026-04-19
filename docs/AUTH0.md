# Auth0 setup (for live mode)

The project runs fully in **mock mode** by default — no Auth0 tenant required for the demo. To wire it to a real tenant and exchange real provider tokens, follow the steps below.

> References:
> - [Token Vault overview](https://auth0.com/docs/secure/call-apis-on-users-behalf/token-vault)
> - [Auth0 for AI Agents — Token Vault](https://auth0.com/ai/docs/intro/token-vault)
> - [Auth0 for AI Agents — overview](https://auth0.com/ai/docs/intro/overview)
> - [Async Authorization (CIBA / RAR)](https://auth0.com/ai/docs/intro/asynchronous-authorization)
> - [Async Authorization quickstart](https://auth0.com/ai/docs/get-started/asynchronous-authorization)

## 1. Create the Auth0 application

- Tenant → **Applications → Applications → Create**.
- Type: *Machine to Machine* (this is the credential the gateway uses to call Auth0).
- Grant types include `urn:ietf:params:oauth:grant-type:token-exchange`.
- Record `Domain`, `Client ID`, `Client Secret`.

## 2. Enable Token Vault connections

For each provider you want the gateway to broker on behalf of the user:

- **Authentication → Social / Enterprise → add connection** (Google, Microsoft, GitHub, Salesforce, etc.).
- In the connection settings, enable **Token Vault** / offline access / the provider scopes you need (e.g. `https://www.googleapis.com/auth/calendar.readonly`).
- Note the connection name — this is the `connection` parameter in the token-exchange request.

## 3. Define the API (audience)

- **Applications → APIs → Create API**.
- Set the *Identifier* (used as `audience`).
- Add scopes that your policy engine will hand out (`calendar.read`, `repo.issues.write`, etc.). These should match `allowedScopes` in `server/src/services/policy.ts`.

## 4. Configure the gateway

```env
AUTH0_MOCK_MODE=false
AUTH0_DOMAIN=your-tenant.us.auth0.com
AUTH0_CLIENT_ID=...
AUTH0_CLIENT_SECRET=...
AUTH0_AUDIENCE=https://your-api.example.com
AUTH0_CONNECTORS=google-calendar,google-drive,github,microsoft-365
```

## 5. Implement the live exchange

Open `server/src/services/tokenVault.ts`. The mock path is fully implemented; the live path is a commented-out specification of the RFC 8693 request:

```http
POST https://${AUTH0_DOMAIN}/oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<auth0 session/refresh token>
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&audience=${AUTH0_AUDIENCE}
&connection=<connector>
&scope=<requested scope>
&client_id=${AUTH0_CLIENT_ID}
&client_secret=${AUTH0_CLIENT_SECRET}
```

Response contains a short-lived provider access token. The gateway forwards that token **server-side only** to the matching outbound connector, then returns the *result* (not the token) to the caller.

## 6. For high-risk human approvals: CIBA / RAR

The `/api/approvals` endpoints in this demo implement the shape of an async-authorization flow locally. To make them real:

1. Register a CIBA-enabled app.
2. When policy decides `require_approval`, call `/bc-authorize` with a `binding_message` that describes the action in plain language.
3. Auth0 pushes a notification to the user's trusted device.
4. Gateway polls the token endpoint for the result.
5. On approval, continue to the Token Vault exchange exactly as in mock mode.

See [asynchronous-authorization quickstart](https://auth0.com/ai/docs/get-started/asynchronous-authorization).

## Security reminders

- **Never log raw tokens.** Only fingerprints (see `tokenFingerprint` in `tokenVault.ts`).
- **Never send the token back to the agent or browser.** The gateway is the terminal consumer.
- **Short TTLs.** Tokens from Token Vault are already short-lived; don't cache.
- **Rotate `GATEWAY_SIGNING_SECRET`** on any suspected agent compromise.
