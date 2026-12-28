// Creates a user, or resets the password of an existing one:
//   npm run set-user -- <username>
// The password is prompted for, or read from the NEW_USER_PASSWORD variable.
import 'dotenv/config';
import mongoose from 'mongoose';
import readline from 'node:readline';
import { connectDB } from '../src/config/db.js';
import { Session } from '../src/models/Session.js';
import { User } from '../src/models/User.js';
import { PASSWORD_MAX, PASSWORD_MIN, hashPassword } from '../src/utils/password.js';

function promptHidden(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl.question(question, (answer) => {
      rl.close();
      process.stdout.write('\n');
      resolve(answer);
    });
    rl._writeToOutput = () => {};
  });
}

const username = process.argv[2]?.trim();
if (!username || username.length > 64) {
  console.error('Usage: npm run set-user -- <username>');
  process.exit(1);
}

const password = process.env.NEW_USER_PASSWORD || (await promptHidden('Password (hidden): '));
if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) {
  console.error(`The password must be ${PASSWORD_MIN} to ${PASSWORD_MAX} characters long.`);
  process.exit(1);
}

await connectDB();
await User.init();
const user = await User.findOneAndUpdate(
  { usernameKey: username.toLowerCase() },
  { username, passwordHash: await hashPassword(password) },
  { upsert: true, returnDocument: 'after' }
);
const { deletedCount } = await Session.deleteMany({ user: user._id });
console.log(`Saved user "${user.username}". Sessions signed out: ${deletedCount}`);
await mongoose.disconnect();
