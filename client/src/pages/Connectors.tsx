import { useEffect, useState } from 'react';
import { api, Connector } from '../lib/api';
import { Badge, PageHeader } from '../components/PageHeader';

export function Connectors() {
  const [connectors, setConnectors] = useState<Connector[]>([]);
  useEffect(() => { api.connectors().then((r) => setConnectors(r.connectors)); }, []);

  return (
    <>
      <PageHeader
        title="Provider Connectors"
        subtitle="These represent Auth0 Token Vault connected accounts. The gateway never holds long-lived provider tokens — it exchanges at request time, narrowly scoped."
      />
      <div className="grid grid-2">
        {connectors.map((c) => (
          <div key={c.id} className="card section">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <div>
                <div style={{ fontSize: 15, fontWeight: 600 }}>{c.displayName}</div>
                <div style={{ color: 'var(--text-mute)', fontSize: 12, fontFamily: 'var(--mono)' }}>{c.provider} · {c.id}</div>
              </div>
              <Badge status={c.status === 'connected' ? 'executed' : c.status === 'needs_reauth' ? 'pending' : 'denied'} />
            </div>
            <dl className="kv">
              <dt>Connected User</dt><dd>{c.connectedUser}</dd>
              <dt>Granted Scopes</dt><dd>{c.scopes.join(', ')}</dd>
              <dt>Last Token Exchange</dt><dd>{c.lastExchange ? new Date(c.lastExchange).toLocaleString() : '— never —'}</dd>
            </dl>
          </div>
        ))}
      </div>

      <div className="card section" style={{ marginTop: 20 }}>
        <h2>How a Token Exchange Flows</h2>
        <pre className="code-block">{`1. Local agent sends signed action request → Gateway
2. Gateway policy engine evaluates (action, scope) → decision
3. If allowed / approved:
     POST https://\${AUTH0_DOMAIN}/oauth/token
       grant_type = urn:ietf:params:oauth:grant-type:token-exchange   (RFC 8693)
       subject_token = <Auth0 session/refresh>
       audience = \${AUTH0_AUDIENCE}
       connection = <connector>
       scope = <requested scope>
4. Auth0 Token Vault returns a short-lived provider access token
5. Gateway calls provider API server-side and returns the RESULT
   (never the token) to the calling agent
6. Audit event recorded with a token fingerprint, not the token itself
`}</pre>
      </div>
    </>
  );
}
