import mongoose from 'mongoose';

const authEventSchema = new mongoose.Schema({
  type: {
    type: String,
    enum: ['LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_THROTTLED', 'LOGOUT'],
    required: true,
  },
  // Set only for accounts that exist. People sometimes type a password into the
  // username box, so unknown usernames are not stored.
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
  sourceIp: { type: String, default: 'unknown' },
  createdAt: { type: Date, default: Date.now, expires: '90d' },
});

export const AuthEvent = mongoose.model('AuthEvent', authEventSchema);
