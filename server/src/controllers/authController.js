import { AuthEvent } from '../models/AuthEvent.js';
import { User } from '../models/User.js';
import { clearAttempts, reserveAttempt } from '../utils/loginThrottle.js';
import { PASSWORD_MAX, decoyHash, verifyPassword } from '../utils/password.js';
import { createSession, destroySession, findSession } from '../utils/session.js';

const clientIp = (req) => (req.ip || 'unknown').replace('::ffff:', '');

export async function login(req, res, next) {
  try {
    const { username, password } = req.body ?? {};
    // Only plain strings get near a query, which rules out {"$ne": null} payloads.
    if (
      typeof username !== 'string' ||
      typeof password !== 'string' ||
      !username.trim() ||
      !password ||
      username.length > 64 ||
      password.length > PASSWORD_MAX
    ) {
      return res.status(400).json({ error: 'Enter your username and password.' });
    }

    const sourceIp = clientIp(req);
    const usernameKey = username.trim().toLowerCase();

    const waitSeconds = await reserveAttempt(sourceIp, usernameKey);
    if (waitSeconds) {
      await AuthEvent.create({ type: 'LOGIN_THROTTLED', sourceIp });
      res.set('Retry-After', String(waitSeconds));
      return res.status(429).json({ error: 'Too many attempts.', retryAfter: waitSeconds });
    }

    const user = await User.findOne({ usernameKey }).select('+passwordHash');
    const matches = await verifyPassword(password, user?.passwordHash ?? decoyHash);
    if (!user || !matches) {
      await AuthEvent.create({ type: 'LOGIN_FAILED', user: user?._id, sourceIp });
      return res.status(401).json({ error: 'Username or password is incorrect.' });
    }

    await clearAttempts(sourceIp, usernameKey);
    await destroySession(req, res); // never carry an old session across a login
    await createSession(res, user._id);
    await AuthEvent.create({ type: 'LOGIN_SUCCESS', user: user._id, sourceIp });
    return res.json({ user: { username: user.username } });
  } catch (error) {
    return next(error);
  }
}

export async function logout(req, res, next) {
  try {
    const session = await destroySession(req, res);
    if (session) {
      await AuthEvent.create({ type: 'LOGOUT', user: session.user, sourceIp: clientIp(req) });
    }
    return res.status(204).end();
  } catch (error) {
    return next(error);
  }
}

export async function currentSession(req, res, next) {
  try {
    const session = await findSession(req);
    return res.json({ user: session ? { username: session.user.username } : null });
  } catch (error) {
    return next(error);
  }
}
