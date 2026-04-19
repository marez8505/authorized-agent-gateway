import { useEffect, useState } from 'react';
import { api, ActionRequest } from '../lib/api';
import { Badge, PageHeader, RiskBar } from '../components/PageHeader';

export function Approvals() {
  const [pending, setPending] = useState<ActionRequest[]>([]);
  const [busy, setBusy] = useState<string | null>(null);

  const load = () => api.approvals().then((r) => setPending(r.pending));
  useEffect(() => {
    load();
    const id = setInterval(load, 4000);
    return () => clearInterval(id);
  }, []);

  const decide = async (id: string, verb: 'approve' | 'deny') => {
    setBusy(id);
    try {
      if (verb === 'approve') await api.approve(id);
      else await api.deny(id);
      await load();
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <PageHeader
        title="Pending Approvals"
        subtitle="High-risk or explicitly gated actions land here. Approving triggers Auth0 Token Vault exchange and executes via the provider connector."
      />
      <div className="card section">
        {pending.length === 0 && (
          <div className="empty">No pending approvals. Try the high-risk demo: <code>npm run agent:demo</code></div>
        )}
        {pending.map((a) => (
          <div key={a.id} style={{ borderBottom: '1px solid var(--border)', padding: '16px 0', display: 'grid', gridTemplateColumns: '1fr auto', gap: 16, alignItems: 'center' }}>
            <div>
              <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginBottom: 8 }}>
                <code style={{ fontSize: 13, color: 'var(--accent)' }}>{a.action}</code>
                <Badge status="pending" />
                <span style={{ color: 'var(--text-mute)', fontSize: 12 }}>risk {a.risk}</span>
              </div>
              <div style={{ color: 'var(--text-dim)', fontSize: 12.5, marginBottom: 8 }}>
                {a.policyDecision === 'require_approval' ? 'Policy requires human approval.' : a.policyDecision}
              </div>
              <div style={{ maxWidth: 280 }}><RiskBar risk={a.risk} /></div>
              <div style={{ color: 'var(--text-mute)', fontSize: 11, marginTop: 8, fontFamily: 'var(--mono)' }}>
                agent={a.agentId} · scope={a.scope} · connector={a.connector} · user={a.userSub}
              </div>
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="primary" disabled={busy === a.id} onClick={() => decide(a.id, 'approve')}>
                {busy === a.id ? '...' : 'Approve'}
              </button>
              <button className="danger" disabled={busy === a.id} onClick={() => decide(a.id, 'deny')}>
                Deny
              </button>
            </div>
          </div>
        ))}
      </div>
    </>
  );
}
