import { useEffect, useState } from 'react';
import { api, AuditEvent } from '../lib/api';
import { Badge, PageHeader } from '../components/PageHeader';

export function Audit() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  useEffect(() => {
    const load = () => api.audit().then((r) => setEvents(r.events));
    load();
    const id = setInterval(load, 3000);
    return () => clearInterval(id);
  }, []);

  return (
    <>
      <PageHeader
        title="Audit Log"
        subtitle="Append-only stream of every decision, approval, signature check, and token-vault exchange. This is the gateway's evidence trail."
      />
      <div className="card section">
        {events.length === 0 && <div className="empty">No audit events yet.</div>}
        {events.map((e) => (
          <div key={e.id} className="event-row">
            <span className="event-time">{new Date(e.at).toLocaleString()}</span>
            <span className="event-kind">{e.kind}</span>
            <span className="event-detail">
              <Badge status={e.severity} />
              <span style={{ color: 'var(--text-mute)', marginLeft: 6 }}>[{e.actor}]</span> {e.detail}
              {e.relatedActionId && <span style={{ color: 'var(--text-mute)', marginLeft: 8 }}>→ {e.relatedActionId}</span>}
            </span>
          </div>
        ))}
      </div>
    </>
  );
}
