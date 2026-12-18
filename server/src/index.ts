import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, '../../.env') });
dotenv.config();

import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { router as apiRouter } from './routes/index.js';
import { store } from './db/store.js';
import { getSigningSecret } from './services/signature.js';
import { getAdminKey } from './services/auth.js';

const app = express();
const PORT = Number(process.env.PORT ?? 4000);
// Keep the development/demo gateway reachable only from this machine unless an operator
// explicitly chooses another interface for a trusted deployment topology.
export function resolveHost(host: string | undefined = process.env.HOST): string {
  return host?.trim() || '127.0.0.1';
}
const HOST = resolveHost();
const isProd = process.env.NODE_ENV === 'production';

// Fail-closed startup checks. In dev we warn; in prod we refuse to boot if
// secrets are missing or weak.
try {
  const sig = getSigningSecret();
  if (sig.weak) console.warn('[aag] WARNING: GATEWAY_SIGNING_SECRET is weak/default. Set a 32+ char random value.');
  const adm = getAdminKey();
  if (adm.weak) console.warn('[aag] WARNING: ADMIN_API_KEY is unset or weak. Admin endpoints are open in dev only.');
} catch (e) {
  console.error('[aag] startup misconfiguration:', (e as Error).message);
  process.exit(1);
}

app.disable('x-powered-by');
app.set('trust proxy', false);

app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      frameAncestors: ["'none'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
    },
  },
  crossOriginResourcePolicy: { policy: 'same-origin' },
  referrerPolicy: { policy: 'no-referrer' },
}));

const allowedOrigins = (process.env.ALLOWED_ORIGINS ?? 'http://localhost:5173,http://127.0.0.1:5173')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

app.use(cors({
  origin: (origin, cb) => {
    if (!origin) return cb(null, true); // server-to-server, curl, agent
    if (allowedOrigins.includes(origin)) return cb(null, true);
    return cb(new Error('cors_blocked'));
  },
  credentials: false,
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['content-type', 'x-admin-key', 'x-admin-id', 'x-agent-id'],
  maxAge: 600,
}));

// Tight body limit; the agent's payload should be small.
app.use(express.json({ limit: '64kb', strict: true }));

// Global rate limit; stricter limits live on /api/actions.
const globalLimiter = rateLimit({
  windowMs: 60_000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'rate_limited' },
});
app.use(globalLimiter);

const actionsLimiter = rateLimit({
  windowMs: 60_000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'rate_limited' },
});
app.use('/api/actions', actionsLimiter);

const approvalLimiter = rateLimit({
  windowMs: 60_000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'rate_limited' },
});
app.use('/api/approvals', approvalLimiter);

const SAFE_ID_RE = /^[\w.@:\-+]{1,128}$/;

app.use((req, _res, next) => {
  if (req.path.startsWith('/api')) {
    const rawAgent = req.headers['x-agent-id'];
    const agent = typeof rawAgent === 'string' && SAFE_ID_RE.test(rawAgent) ? rawAgent : 'browser';
    store.appendAudit({
      kind: 'http.request',
      actor: agent,
      detail: `${req.method} ${req.path}`,
      severity: 'info',
    });
  }
  next();
});

app.use('/api', apiRouter);

app.get('/health', (_req, res) => {
  // Liveness only; do not leak runtime mode to unauthenticated callers.
  res.json({ ok: true });
});

// JSON 404
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'not_found' });
});

// Last-resort error handler. Never leak stack traces or messages.
// eslint-disable-next-line @typescript-eslint/no-unused-vars
app.use((err: any, req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (err && err.message === 'cors_blocked') {
    return res.status(403).json({ error: 'cors_blocked' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'payload_too_large' });
  }
  if (err && (err.type === 'entity.parse.failed' || err instanceof SyntaxError)) {
    return res.status(400).json({ error: 'invalid_json' });
  }
  console.error('[aag] unhandled error', err?.code || err?.message || 'unknown');
  res.status(500).json({ error: 'internal_error' });
});

if (process.env.NODE_ENV !== 'test') {
  app.listen(PORT, HOST, () => {
    const mode = process.env.AUTH0_MOCK_MODE === 'true' ? 'MOCK' : 'LIVE';
    console.log(`[aag] gateway listening on ${HOST}:${PORT} (Auth0 ${mode} mode, env=${isProd ? 'prod' : 'dev'})`);
  });
}

export { app };
