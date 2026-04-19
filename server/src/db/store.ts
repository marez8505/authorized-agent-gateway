import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { nanoid } from 'nanoid';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.resolve(__dirname, '../../../data');
const DB_FILE = path.join(DATA_DIR, 'gateway.json');
const SEED_FILE = path.join(DATA_DIR, 'seed.json');

export type ActionStatus =
  | 'pending'
  | 'approved'
  | 'denied'
  | 'auto_approved'
  | 'executed'
  | 'failed';

export interface ActionRequest {
  id: string;
  agentId: string;
  userSub: string;
  action: string;
  scope: string;
  connector: string;
  params: Record<string, unknown>;
  risk: number;
  status: ActionStatus;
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

interface DB {
  actions: ActionRequest[];
  audit: AuditEvent[];
  connectors: Connector[];
}

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function load(): DB {
  ensureDataDir();
  if (fs.existsSync(DB_FILE)) {
    try {
      return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    } catch {
      // fall through to seed
    }
  }
  if (fs.existsSync(SEED_FILE)) {
    const seed = JSON.parse(fs.readFileSync(SEED_FILE, 'utf8'));
    fs.writeFileSync(DB_FILE, JSON.stringify(seed, null, 2));
    return seed;
  }
  const empty: DB = { actions: [], audit: [], connectors: [] };
  fs.writeFileSync(DB_FILE, JSON.stringify(empty, null, 2));
  return empty;
}

let db: DB = load();

function persist() {
  ensureDataDir();
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

export const store = {
  listActions(): ActionRequest[] {
    return [...db.actions].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  },
  getAction(id: string): ActionRequest | undefined {
    return db.actions.find((a) => a.id === id);
  },
  createAction(partial: Omit<ActionRequest, 'id' | 'createdAt' | 'status' | 'policyDecision'> & {
    status?: ActionStatus;
    policyDecision?: string;
  }): ActionRequest {
    const action: ActionRequest = {
      id: `act_${nanoid(10)}`,
      createdAt: new Date().toISOString(),
      status: partial.status ?? 'pending',
      policyDecision: partial.policyDecision ?? 'evaluating',
      ...partial,
    };
    db.actions.unshift(action);
    persist();
    return action;
  },
  updateAction(id: string, patch: Partial<ActionRequest>): ActionRequest | undefined {
    const idx = db.actions.findIndex((a) => a.id === id);
    if (idx === -1) return undefined;
    db.actions[idx] = { ...db.actions[idx], ...patch };
    persist();
    return db.actions[idx];
  },
  listAudit(limit = 100): AuditEvent[] {
    return [...db.audit].sort((a, b) => b.at.localeCompare(a.at)).slice(0, limit);
  },
  appendAudit(evt: Omit<AuditEvent, 'id' | 'at'>): AuditEvent {
    const event: AuditEvent = {
      id: `aud_${nanoid(10)}`,
      at: new Date().toISOString(),
      ...evt,
    };
    db.audit.unshift(event);
    if (db.audit.length > 500) db.audit.length = 500;
    persist();
    return event;
  },
  listConnectors(): Connector[] {
    return db.connectors;
  },
  updateConnector(id: string, patch: Partial<Connector>): Connector | undefined {
    const idx = db.connectors.findIndex((c) => c.id === id);
    if (idx === -1) return undefined;
    db.connectors[idx] = { ...db.connectors[idx], ...patch };
    persist();
    return db.connectors[idx];
  },
  reset() {
    if (fs.existsSync(DB_FILE)) fs.unlinkSync(DB_FILE);
    db = load();
  },
};
