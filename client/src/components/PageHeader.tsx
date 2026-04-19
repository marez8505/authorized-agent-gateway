import { useEffect, useState } from 'react';

export function PageHeader({ title, subtitle }: { title: string; subtitle?: string }) {
  const [mode, setMode] = useState<'mock' | 'live' | 'unknown'>('unknown');
  useEffect(() => {
    fetch('/health').then((r) => r.json()).then((j) => setMode(j.mode)).catch(() => {});
  }, []);
  return (
    <header className="page-header">
      <div>
        <h1 className="page-title">{title}</h1>
        {subtitle && <p className="page-sub">{subtitle}</p>}
      </div>
      <div className={`mode-pill ${mode === 'live' ? 'live' : ''}`}>
        Auth0 Token Vault · {mode}
      </div>
    </header>
  );
}

export function Badge({ status }: { status: string }) {
  return <span className={`badge badge-${status}`}>{status.replace('_', ' ')}</span>;
}

export function RiskBar({ risk }: { risk: number }) {
  const level = risk >= 70 ? 'high' : risk >= 40 ? 'med' : 'low';
  return (
    <div className={`risk-bar risk-${level}`}>
      <div style={{ width: `${Math.min(100, risk)}%` }} />
    </div>
  );
}
