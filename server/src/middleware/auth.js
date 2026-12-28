import { findSession } from '../utils/session.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// CSRF defence alongside the SameSite=Strict cookie. Browsers always send
// Origin on these methods, so a missing header is refused too.
export function requireTrustedOrigin(req, res, next) {
  const trusted = process.env.CLIENT_ORIGIN || 'http://localhost:5173';
  if (SAFE_METHODS.has(req.method) || req.headers.origin === trusted) return next();
  return res.status(403).json({ error: 'Request origin not allowed' });
}

export async function requireAuth(req, res, next) {
  try {
    res.set('Cache-Control', 'no-store');
    const session = await findSession(req);
    if (!session) return res.status(401).json({ error: 'Sign in to continue' });
    req.user = session.user;
    return next();
  } catch (error) {
    return next(error);
  }
}
