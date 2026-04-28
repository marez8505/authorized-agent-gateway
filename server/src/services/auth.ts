import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';

/**
 * Admin API key middleware. Privileged endpoints (approve/deny, audit, policy
 * mutations, full action enumeration) MUST be gated by this. The agent posts
 * its own actions are gated by HMAC signature instead — different trust path.
 *
 * Set ADMIN_API_KEY in .env. In production, an unset key fails closed; in
 * development the route is open to keep the demo usable but emits a warning.
 */
export function getAdminKey(): { key: string | null; weak: boolean } {
  const raw = process.env.ADMIN_API_KEY;
  const isProd = process.env.NODE_ENV === 'production';
  if (!raw) {
    if (isProd) {
      throw new Error('ADMIN_API_KEY must be set in production.');
    }
    return { key: null, weak: true };
  }
  if (raw.length < 24 && isProd) {
    throw new Error('ADMIN_API_KEY must be at least 24 characters in production.');
  }
  return { key: raw, weak: raw.length < 24 };
}

function constantTimeStringEq(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) {
    crypto.timingSafeEqual(ab, ab);
    return false;
  }
  return crypto.timingSafeEqual(ab, bb);
}

export function requireAdmin(req: Request, res: Response, next: NextFunction) {
  const { key } = getAdminKey();
  if (!key) {
    if (process.env.NODE_ENV === 'production') {
      return res.status(503).json({ error: 'admin_auth_unconfigured' });
    }
    (req as any).adminId = 'demo.user@example.com';
    return next();
  }
  const provided = req.header('x-admin-key');
  if (!provided || !constantTimeStringEq(provided, key)) {
    return res.status(401).json({ error: 'unauthorized' });
  }
  const adminId = (req.header('x-admin-id') || 'admin').toString().slice(0, 128);
  (req as any).adminId = adminId.replace(/[^\w.@:\-+]/g, '');
  next();
}
