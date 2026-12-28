import mongoose from 'mongoose';

const loginThrottleSchema = new mongoose.Schema({
  _id: String,
  count: { type: Number, required: true },
  expiresAt: { type: Date, required: true, expires: 0 },
});

export const LoginThrottle = mongoose.model('LoginThrottle', loginThrottleSchema);
