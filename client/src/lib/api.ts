export interface ActionRequest {
  id: string;
  agentId: string;
  userSub: string;
  action: string;
  scope: string;
  connector: string;
  params: Record<string, unknown>;
  risk: number;
  status: 'pending' | 'approved' | 'denied' | 'auto_approved' | 'executed' | 'failed';
  policyDecision: string;
  createdAt: string;
  decidedAt?: string;
  decidedBy?: string;
  signature?: string;
  tokenExchange?: {
    mode: 'mock' | 'live';
    exchangedAt?: string;
    scopes: string[];
    expiresInSec: number;
    tokenFingerprint: string;
  };
  executionResult?: string;
}

export interface AuditEvent {
  id: string;
  at: string;
  kind: string;
  actor: string;
  detail: string;
  severity: 'info' | 'warn' | 'critical';
  relatedActionId?: string;
}

export interface Connector {
  id: string;
  provider: string;
  displayName: string;
  scopes: string[];
  status: 'connected' | 'needs_reauth' | 'disconnected';
  connectedUser: string;
  lastExchange?: string;
}

const ADMIN_KEY = (import.meta as any).env?.VITE_ADMIN_API_KEY ?? '';

function authHeaders(): Record<string, string> {
  return ADMIN_KEY ? { 'x-admin-key': ADMIN_KEY, 'x-admin-id': 'dashboard' } : {};
}

async function get<T>(path: string): Promise<T> {
  const r = await fetch(path, { headers: authHeaders() });
  if (!r.ok) throw new Error(`GET ${path} → ${r.status}`);
  return r.json();
}

async function post<T>(path: string, body: unknown): Promise<T> {
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...authHeaders() },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`POST ${path} → ${r.status}`);
  return r.json();
}

export const api = {
  dashboard: () => get<any>('/api/dashboard'),
  actions: () => get<{ actions: ActionRequest[] }>('/api/actions'),
  approvals: () => get<{ pending: ActionRequest[] }>('/api/approvals'),
  approve: (id: string) => post<{ action: ActionRequest }>(`/api/approvals/${id}/approve`, {}),
  deny: (id: string) => post<{ action: ActionRequest }>(`/api/approvals/${id}/deny`, {}),
  audit: () => get<{ events: AuditEvent[] }>('/api/audit'),
  connectors: () => get<{ connectors: Connector[] }>('/api/connectors'),
  policy: () => get<any>('/api/policy'),
};
