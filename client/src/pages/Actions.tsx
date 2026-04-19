import { useEffect, useState } from 'react';
import { api, ActionRequest } from '../lib/api';
import { Badge, PageHeader, RiskBar } from '../components/PageHeader';

export function Actions() {
  const [actions, setActions] = useState<ActionRequest[]>([]);
  const [selected, setSelected] = useState<ActionRequest | null>(null);

  useEffect(() => {
    const load = () => api.actions().then((r) => setActions(r.actions));
    load();
    const id = setInterval(load, 4000);
    return () => clearInterval(id);
  }, []);

  return (
    <>
      <PageHeader
        title="Action Requests"
        subtitle="Every intention the local agent has sent. Scope, policy decision, risk score, and token-exchange fingerprint are all immutable."
      />
      <div className="grid" style={{ gridTemplateColumns: '1fr 420px', gap: 18 }}>
        <div className="card section">
          {actions.length === 0 && <div className="empty">No actions yet — simulate one with `npm run agent:demo`</div>}
          {actions.length > 0 && (
            <table className="table">
              <thead>
                <tr>
                  <th>Created</th><th>Agent</th><th>Action</th><th>Scope</th><th>Risk</th><th>Status</th>
                </tr>
              </thead>
              <tbody>
                {actions.map((a) => (
                  <tr key={a.id} onClick={() => setSelected(a)} style={{ cursor: 'pointer', background: selected?.id === a.id ? 'var(--bg-3)' : undefined }}>
                    <td>{new Date(a.createdAt).toLocaleTimeString()}</td>
                    <td>{a.agentId}</td>
                    <td>{a.action}</td>
                    <td>{a.scope}</td>
                    <td style={{ minWidth: 120 }}><RiskBar risk={a.risk} /></td>
                    <td><Badge status={a.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="card section">
          <h2>Action Detail</h2>
          {!selected && <div className="empty">Select an action from the table</div>}
          {selected && (
            <dl className="kv">
              <dt>ID</dt><dd>{selected.id}</dd>
              <dt>Agent</dt><dd>{selected.agentId}</dd>
              <dt>User (Auth0 sub)</dt><dd>{selected.userSub}</dd>
              <dt>Action</dt><dd>{selected.action}</dd>
              <dt>Scope (least privilege)</dt><dd>{selected.scope}</dd>
              <dt>Connector</dt><dd>{selected.connector}</dd>
              <dt>Params</dt><dd><pre className="code-block" style={{ padding: 8, fontSize: 11 }}>{JSON.stringify(selected.params, null, 2)}</pre></dd>
              <dt>Risk</dt><dd>{selected.risk}</dd>
              <dt>Policy Decision</dt><dd>{selected.policyDecision}</dd>
              <dt>Status</dt><dd><Badge status={selected.status} /></dd>
              <dt>Signature</dt><dd style={{ fontSize: 11 }}>{selected.signature?.slice(0, 32)}…</dd>
              {selected.tokenExchange && (
                <>
                  <dt>Token Exchange</dt>
                  <dd>
                    <Badge status="info" /> {selected.tokenExchange.mode.toUpperCase()}<br />
                    fingerprint: {selected.tokenExchange.tokenFingerprint}<br />
                    scopes: {selected.tokenExchange.scopes.join(', ')}<br />
                    ttl: {selected.tokenExchange.expiresInSec}s
                  </dd>
                </>
              )}
              {selected.executionResult && (
                <>
                  <dt>Result</dt><dd>{selected.executionResult}</dd>
                </>
              )}
            </dl>
          )}
        </div>
      </div>
    </>
  );
}
