import { createHash } from 'node:crypto';
import { LoginThrottle } from '../models/LoginThrottle.js';

const WINDOW = 15 * 60 * 1000;
export const MAX_PER_ACCOUNT = 5; // per username, per address
export const MAX_PER_ADDRESS = 20; // per address, across usernames

const digest = (value) => createHash('sha256').update(value).digest('hex');
const accountId = (ip, usernameKey) => digest(`account|${ip}|${usernameKey}`);
const addressId = (ip) => digest(`address|${ip}`);

async function increment(id, retry = true) {
  const now = new Date();
  const active = { $gt: ['$expiresAt', now] };
  try {
    return await LoginThrottle.findOneAndUpdate(
      { _id: id },
      [
        {
          $set: {
            count: { $cond: [active, { $add: ['$count', 1] }, 1] },
            expiresAt: { $cond: [active, '$expiresAt', new Date(now.getTime() + WINDOW)] },
          },
        },
      ],
      { upsert: true, returnDocument: 'after', updatePipeline: true }
    );
  } catch (error) {
    // Two first attempts raced to insert the same counter.
    if (error.code === 11000 && retry) return increment(id, false);
    throw error;
  }
}

/**
 * Counts the attempt before the password is checked, so parallel guesses
 * cannot slip past the limit. Returns seconds to wait, or 0 to go ahead.
 */
export async function reserveAttempt(ip, usernameKey) {
  const [account, address] = await Promise.all([
    increment(accountId(ip, usernameKey)),
    increment(addressId(ip)),
  ]);
  const waits = [];
  if (account.count > MAX_PER_ACCOUNT) waits.push(account.expiresAt - Date.now());
  if (address.count > MAX_PER_ADDRESS) waits.push(address.expiresAt - Date.now());
  return waits.length ? Math.max(1, Math.ceil(Math.max(...waits) / 1000)) : 0;
}

export async function clearAttempts(ip, usernameKey) {
  await Promise.all([
    LoginThrottle.deleteOne({ _id: accountId(ip, usernameKey) }),
    LoginThrottle.updateOne({ _id: addressId(ip) }, { $inc: { count: -1 } }),
  ]);
}
