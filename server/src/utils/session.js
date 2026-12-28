import { createHash, randomBytes } from 'node:crypto';
import { Session } from '../models/Session.js';

const MINUTE = 60 * 1000;
export const IDLE_TIMEOUT = 30 * MINUTE;
export const ABSOLUTE_TIMEOUT = 8 * 60 * MINUTE;

const isProduction = process.env.NODE_ENV === 'production';
// The __Host- prefix makes browsers insist on Secure, Path=/ and no Domain.
export const COOKIE_NAME = isProduction ? '__Host-bastionx_sid' : 'bastionx_sid';
const COOKIE_OPTIONS = {
  httpOnly: true,
  sameSite: 'strict',
  secure: isProduction,
  path: '/',
};

const hashToken = (token) => createHash('sha256').update(token).digest('hex');

function readToken(req) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const split = part.indexOf('=');
    if (split > 0 && part.slice(0, split).trim() === COOKIE_NAME) {
      const value = part.slice(split + 1).trim();
      return /^[\w-]{43}$/.test(value) ? value : null;
    }
  }
  return null;
}

export async function createSession(res, userId) {
  const token = randomBytes(32).toString('base64url');
  const now = Date.now();
  await Session.create({
    tokenHash: hashToken(token),
    user: userId,
    lastSeenAt: new Date(now),
    expiresAt: new Date(now + ABSOLUTE_TIMEOUT),
  });
  res.cookie(COOKIE_NAME, token, { ...COOKIE_OPTIONS, maxAge: ABSOLUTE_TIMEOUT });
}

export async function findSession(req) {
  const token = readToken(req);
  if (!token) return null;

  const now = Date.now();
  const session = await Session.findOne({
    tokenHash: hashToken(token),
    expiresAt: { $gt: new Date(now) },
    lastSeenAt: { $gt: new Date(now - IDLE_TIMEOUT) },
  }).populate('user', 'username');
  if (!session?.user) return null;

  // One write a minute is enough to keep the idle timer honest.
  if (now - session.lastSeenAt.getTime() > MINUTE) {
    await Session.updateOne({ _id: session._id }, { lastSeenAt: new Date(now) });
  }
  return session;
}

export async function destroySession(req, res) {
  const token = readToken(req);
  res.clearCookie(COOKIE_NAME, COOKIE_OPTIONS);
  if (!token) return null;
  return Session.findOneAndDelete({ tokenHash: hashToken(token) });
}
