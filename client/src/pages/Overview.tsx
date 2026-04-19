import { useEffect, useState } from 'react';
import { api } from '../lib/api';
import { Badge, PageHeader, RiskBar } from '../components/PageHeader';

export function Overview() {
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = () => api.dashboard().then((d) => !cancelled && setData(d)).catch((e) => setErr(String(e)));
    load();
    const id = setInterval(load, 4000);
    return () => { cancelled = true; clearInterval(id); };
  }, []);

  if (err) return <div className="empty">Failed to load dashboard: {err}</div>;
  if (!data) return <div className="empty">Loading...</div>;

  const s = data.summary;

  return (
    <>
      <PageHeader
        title="Gateway Overview"
        subtitle="Every action the local restricted agent attempts is mediated here: signed, policy-checked, token-brokered, audit-logged."
      />

      <div className="trust-box" style={{ marginBottom: 24 }}>
        TRUST BOUNDARY &nbsp;·&nbsp; local agent (signed requests, no long-lived creds) &nbsp;→&nbsp; <strong style={{ color: 'var(--accent)' }}>Gateway</strong> &nbsp;→&nbsp; Auth0 Token Vault &nbsp;→&nbsp; provider APIs
      </div>

      <div className="grid grid-4" style={{ marginBottom: 24 }}>
        <div className="card">
          <h3>Total Actions</h3>
          <div className="metric">{s.totalActions}</div>
          <div className="metric-sub">mediated by gateway</div>
        </div>
        <div className="card">
          <h3>Pending Approvals</h3>
          <div className="metric" style={{ color: s.pending > 0 ? 'var(--amber)' : undefined }}>{s.pending}</div>
          <div className="metric-sub">awaiting human sign-off</div>
        </div>
        <div className="card">
          <h3>Token Vault Exchanges</h3>
          <div className="metric">{s.tokenExchanges}</div>
          <div className="metric-sub">provider tokens minted</div>
        </div>
        <div className="card">
          <h3>Avg Risk Score</h3>
          <div className="metric" style={{ color: s.averageRisk >= 70 ? 'var(--red)' : s.averageRisk >= 40 ? 'var(--amber)' : 'var(--accent)' }}>
            {s.averageRisk}
          </div>
          <div className="metric-sub">0 = safe · 100 = destructive</div>
        </div>
      </div>

      <div className="grid grid-2">
        <div className="card section">
          <h2>Recent Actions</h2>
          {data.recentActions.length === 0 && <div className="empty">No actions yet — run `npm run agent:demo`</div>}
          {data.recentActions.length > 0 && (
            <table className="table">
              <thead>
                <tr><th>Action</th><th>Risk</th><th>Status</th></tr>
              </thead>
              <tbody>
                {data.recentActions.map((a: any) => (
                  <tr key={a.id}>
                    <td>{a.action}<div style={{ color: 'var(--text-mute)', fontSize: 11 }}>{a.agentId}</div></td>
                    <td style={{ width: 130 }}><RiskBar risk={a.risk} /><div style={{ color: 'var(--text-mute)', fontSize: 11, marginTop: 4 }}>{a.risk}</div></td>
                    <td><Badge status={a.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="card section">
          <h2>Audit Stream</h2>
          {data.recentAudit.map((e: any) => (
            <div key={e.id} className="event-row">
              <span className="event-time">{new Date(e.at).toLocaleTimeString()}</span>
              <span className="event-kind">{e.kind}</span>
              <span className="event-detail">
                <Badge status={e.severity} /> {e.detail}
              </span>
            </div>
          ))}
        </div>
      </div>

      <div className="card section" style={{ marginTop: 24 }}>
        <h2>Provider Connectors (Auth0 Token Vault)</h2>
        <table className="table">
          <thead>
            <tr><th>Provider</th><th>Status</th><th>Scopes</th><th>Connected User</th><th>Last Exchange</th></tr>
          </thead>
          <tbody>
            {data.connectors.map((c: any) => (
              <tr key={c.id}>
                <td>{c.displayName}<div style={{ color: 'var(--text-mute)', fontSize: 11 }}>{c.provider}</div></td>
                <td><Badge status={c.status === 'connected' ? 'executed' : c.status === 'needs_reauth' ? 'pending' : 'denied'} /></td>
                <td>{c.scopes.join(', ')}</td>
                <td>{c.connectedUser}</td>
                <td>{c.lastExchange ? new Date(c.lastExchange).toLocaleString() : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
