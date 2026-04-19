import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(__dirname, '../../.env') });
dotenv.config();

import express from 'express';
import cors from 'cors';
import { router as apiRouter } from './routes/index.js';
import { store } from './db/store.js';

const app = express();
const PORT = Number(process.env.PORT ?? 4000);

app.use(cors());
app.use(express.json({ limit: '256kb' }));

app.use((req, _res, next) => {
  if (req.path.startsWith('/api')) {
    store.appendAudit({
      kind: 'http.request',
      actor: req.headers['x-agent-id']?.toString() ?? 'browser',
      detail: `${req.method} ${req.path}`,
      severity: 'info',
    });
  }
  next();
});

app.use('/api', apiRouter);

app.get('/health', (_req, res) => {
  res.json({ ok: true, mode: process.env.AUTH0_MOCK_MODE === 'true' ? 'mock' : 'live' });
});

app.listen(PORT, () => {
  const mode = process.env.AUTH0_MOCK_MODE === 'true' ? 'MOCK' : 'LIVE';
  console.log(`[aag] gateway listening on :${PORT} (Auth0 ${mode} mode)`);
});
