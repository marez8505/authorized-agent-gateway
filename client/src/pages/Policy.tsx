import { useEffect, useState } from 'react';
import { api } from '../lib/api';
import { PageHeader } from '../components/PageHeader';

export function Policy() {
  const [data, setData] = useState<any>(null);
  useEffect(() => { api.policy().then(setData); }, []);

  return (
    <>
      <PageHeader
        title="Policy Engine"
        subtitle="Declarative rules map (action, scope) → (risk, decision). Unknown actions default-deny. High-risk actions always require human approval."
      />
      <div className="grid grid-2" style={{ marginBottom: 20 }}>
        <div className="card">
          <h3>High-Risk Threshold</h3>
          <div className="metric">{data?.highRiskThreshold ?? '—'}</div>
          <div className="metric-sub">anything ≥ this score gates on approval</div>
        </div>
        <div className="card">
          <h3>Auto-Approve Low Risk</h3>
          <div className="metric">{data ? (data.autoApproveLowRisk ? 'ON' : 'OFF') : '—'}</div>
          <div className="metric-sub">auto_approve when risk &lt; threshold</div>
        </div>
      </div>

      <div className="card section">
        <h2>Policy Rules</h2>
        <table className="table">
          <thead>
            <tr><th>Action</th><th>Allowed Scopes</th><th>Risk</th><th>Requires Approval</th><th>Rationale</th></tr>
          </thead>
          <tbody>
            {data?.rules?.map((r: any) => (
              <tr key={r.match.action}>
                <td><code>{r.match.action}</code></td>
                <td>{r.allowedScopes.join(', ')}</td>
                <td style={{ color: r.risk >= 70 ? 'var(--red)' : r.risk >= 40 ? 'var(--amber)' : 'var(--accent)' }}>{r.risk}</td>
                <td>{r.requireApproval ? 'YES' : 'no'}</td>
                <td style={{ color: 'var(--text-dim)' }}>{r.rationale}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card section" style={{ marginTop: 20 }}>
        <h2>Raw Policy JSON</h2>
        <pre className="code-block">{JSON.stringify(data, null, 2)}</pre>
      </div>
    </>
  );
}
