import assert from 'node:assert/strict';
import { after, before, beforeEach, test } from 'node:test';
import mongoose from 'mongoose';
import { app } from '../src/app.js';
import { AuthEvent } from '../src/models/AuthEvent.js';
import { FirewallRule } from '../src/models/FirewallRule.js';
import { LoginThrottle } from '../src/models/LoginThrottle.js';
import { Session } from '../src/models/Session.js';
import { TrafficLog } from '../src/models/TrafficLog.js';
import { User } from '../src/models/User.js';
import { hashPassword } from '../src/utils/password.js';

// Always a separate database, one per process so runs can overlap. Dropped at the end.
const TEST_DB = `mongodb://127.0.0.1:27017/waf_db_auth_test_${process.pid}`;
const ORIGIN = 'http://localhost:5173';
const PASSWORD = 'correct horse battery';
let server;
let base;

before(async () => {
  await mongoose.connect(TEST_DB);
  await Promise.all([User.init(), Session.init(), LoginThrottle.init()]);
  await User.deleteMany({});
  await User.create({
    username: 'Tester',
    usernameKey: 'tester',
    passwordHash: await hashPassword(PASSWORD),
  });
  server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

beforeEach(() =>
  Promise.all([LoginThrottle, Session, AuthEvent, FirewallRule, TrafficLog].map((m) => m.deleteMany({})))
);

after(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
  server.closeAllConnections();
  server.close();
});

const send = (path, { method = 'POST', body, cookie, origin = ORIGIN } = {}) =>
  fetch(base + path, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(origin && { Origin: origin }),
      ...(cookie && { Cookie: cookie }),
    },
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
  });
const signIn = (password = PASSWORD, username = 'Tester', extra = {}) =>
  send('/api/auth/login', { body: { username, password }, ...extra });
const cookieOf = (res) => res.headers.getSetCookie().at(-1).split(';')[0];

test('login opens the API and logout kills the session on the server', async () => {
  const res = await signIn();
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { user: { username: 'Tester' } });
  const setCookie = res.headers.getSetCookie().at(-1);
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /SameSite=Strict/);

  const cookie = cookieOf(res);
  assert.equal((await send('/api/rules', { method: 'GET', cookie })).status, 200);
  assert.equal((await send('/api/auth/logout', { cookie })).status, 204);
  assert.equal((await send('/api/rules', { method: 'GET', cookie })).status, 401);
});

test('rules and logs need a session', async () => {
  for (const [method, path] of [
    ['GET', '/api/rules'],
    ['POST', '/api/rules'],
    ['DELETE', '/api/rules/000000000000000000000000'],
    ['GET', '/api/logs'],
    ['GET', '/api/logs/stats'],
    ['GET', '/API/Rules'],
  ]) {
    assert.equal((await send(path, { method })).status, 401, `${method} ${path}`);
  }
});

test('unknown user and wrong password look the same', async () => {
  const wrong = await signIn('not the password');
  const unknown = await signIn('not the password', 'nobody');
  assert.equal(wrong.status, 401);
  assert.equal(unknown.status, 401);
  assert.deepEqual(await wrong.json(), await unknown.json());
});

test('NoSQL operators and malformed bodies are refused without details', async () => {
  for (const body of [
    { username: { $ne: null }, password: { $ne: null } },
    { username: 'Tester', password: { $gt: '' } },
    { username: ['Tester'], password: PASSWORD },
    '{"username":',
    {},
  ]) {
    const res = await send('/api/auth/login', { body });
    assert.equal(res.status, 400);
    assert.doesNotMatch(await res.text(), /SyntaxError|node_modules/);
  }
  assert.equal((await signIn('x'.repeat(5000))).status, 413);
});

test('parallel guesses cannot beat the limit, even with the right password last', async () => {
  const results = await Promise.all(Array.from({ length: 12 }, () => signIn('bad guess')));
  assert.equal(results.filter((r) => r.status === 401).length, 5);
  assert.equal(results.filter((r) => r.status === 429).length, 7);
  const locked = await signIn();
  assert.equal(locked.status, 429);
  assert.ok(Number(locked.headers.get('retry-after')) > 0);
});

test('other origins cannot log in or change data', async () => {
  assert.equal((await signIn(PASSWORD, 'Tester', { origin: 'https://evil.example' })).status, 403);
  assert.equal((await signIn(PASSWORD, 'Tester', { origin: null })).status, 403);
  const cookie = cookieOf(await signIn());
  const res = await send('/api/rules', { cookie, origin: 'https://evil.example', body: { name: 'x' } });
  assert.equal(res.status, 403);
});

test('each login issues a new token and retires the old one', async () => {
  const first = cookieOf(await signIn());
  const second = cookieOf(await signIn(PASSWORD, 'Tester', { cookie: first }));
  assert.notEqual(first, second);
  assert.equal((await send('/api/rules', { method: 'GET', cookie: first })).status, 401);
  assert.equal((await send('/api/rules', { method: 'GET', cookie: second })).status, 200);
});

test('idle and expired sessions stop working', async () => {
  const cookie = cookieOf(await signIn());
  await Session.updateMany({}, { lastSeenAt: new Date(Date.now() - 31 * 60 * 1000) });
  assert.equal((await send('/api/rules', { method: 'GET', cookie })).status, 401);
  await Session.updateMany({}, { lastSeenAt: new Date(), expiresAt: new Date(Date.now() - 1000) });
  assert.equal((await send('/api/rules', { method: 'GET', cookie })).status, 401);
});

test('passwords and tokens are never stored in the clear', async () => {
  await FirewallRule.create({ name: 'Log everything', action: 'LOG' });
  const token = cookieOf(await signIn()).split('=')[1];
  await send('/API/Auth/login', { body: { username: 'Tester', password: PASSWORD } });
  assert.equal(await TrafficLog.countDocuments(), 0);
  const user = await User.findOne().select('+passwordHash');
  assert.ok(!user.passwordHash.includes(PASSWORD));
  assert.equal(await Session.countDocuments({ tokenHash: token }), 0);
});
