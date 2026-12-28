import mongoose from 'mongoose';

const sessionSchema = new mongoose.Schema({
  // SHA-256 of the cookie value: a leaked database holds no usable sessions.
  tokenHash: { type: String, required: true, unique: true },
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  lastSeenAt: { type: Date, required: true },
  // MongoDB removes the document after this moment.
  expiresAt: { type: Date, required: true, expires: 0 },
});

export const Session = mongoose.model('Session', sessionSchema);
