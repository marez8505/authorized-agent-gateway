import { NavLink, Outlet } from 'react-router-dom';
import { useEffect, useState } from 'react';

export function Layout() {
  const [mode, setMode] = useState<'mock' | 'live' | 'unknown'>('unknown');
  useEffect(() => {
    fetch('/health')
      .then((r) => r.json())
      .then((j) => setMode(j.mode))
      .catch(() => setMode('unknown'));
  }, []);

  const items = [
    { to: '/', label: 'Overview' },
    { to: '/actions', label: 'Actions' },
    { to: '/approvals', label: 'Approvals' },
    { to: '/audit', label: 'Audit Log' },
    { to: '/policy', label: 'Policy' },
    { to: '/connectors', label: 'Connectors' },
  ];

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" />
          <div>
            <div className="brand-name">Authorized Agent Gateway</div>
            <div className="brand-sub">aag // {mode}</div>
          </div>
        </div>
        <nav className="nav">
          {items.map((it) => (
            <NavLink key={it.to} to={it.to} end={it.to === '/'}>
              {({ isActive }: { isActive: boolean }) => (
                <>
                  <span className="nav-dot" />
                  <span>{it.label}</span>
                  {isActive && null}
                </>
              )}
            </NavLink>
          ))}
        </nav>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  );
}
