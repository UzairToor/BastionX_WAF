import mongoose from 'mongoose';

const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, trim: true, maxlength: 64 },
    // Lowercased copy, so "Admin" and "admin" can never be two accounts.
    usernameKey: { type: String, required: true, unique: true },
    // Never returned by a query unless it is asked for by name.
    passwordHash: { type: String, required: true, select: false },
  },
  { timestamps: true }
);

export const User = mongoose.model('User', userSchema);
