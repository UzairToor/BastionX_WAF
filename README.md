# BastionX: Host-Based WAF (MERN Stack)

A MERN-stack environment for a **Host-Based Web Application Firewall (WAF)** for packet and request filtering, connected to your local MongoDB database `waf_db`.

## Project Structure

- `server/` — Node.js + Express + Mongoose API & starter WAF inspection middleware
  - `src/config/db.js` — Connects to `mongodb://127.0.0.1:27017/waf_db`
  - `src/models/FirewallRule.js` — Schema for packet/request filtering rules
  - `src/models/TrafficLog.js` — Schema for logged traffic/packet events
  - `src/middleware/wafFilter.js` — Starter WAF middleware that evaluates incoming requests against rules in `waf_db`
  - `src/routes/` — `/api/health`, `/api/rules`, `/api/logs`, and test route `/api/inspect`
- `client/` — React + Vite dashboard with `/api` proxy to `http://localhost:5000`

## Getting Started

1. Make sure MongoDB is running locally (accessible via MongoDB Compass at `mongodb://127.0.0.1:27017/waf_db`).
2. Start both the Express backend and React frontend together from the project root:

```powershell
npm run dev
```

- **Frontend (React + Vite):** `http://localhost:5173`
- **Backend (Express API):** `http://localhost:5000`
- **Health Check:** `http://localhost:5000/api/health`

## Signing In

The rules and logs APIs need a signed-in user. Create one, or reset a password, from `server/`:

```powershell
npm run set-user -- Admin
```

It prompts for the password (12 characters or more). Resetting a password signs that user out everywhere.

| Risk (OWASP) | Defence |
|---|---|
| Broken access control | Every `/api/rules` and `/api/logs` route checks the session on the server |
| Cryptographic failures | scrypt password hashes with a random salt; session tokens stored only as SHA-256 |
| Injection, XSS | Login accepts plain strings only; React escaping; Content-Security-Policy |
| Brute force | 5 attempts per username and address, 20 per address, every 15 minutes |
| User enumeration | Same message and same hashing work for unknown users and wrong passwords |
| Session theft, fixation | HttpOnly, SameSite=Strict cookie; new token per login; 30 min idle and 8 h total limit |
| CSRF, clickjacking | Origin check on every change; framing refused |
| Logging failures | Sign-ins, failures, lockouts and sign-outs go to the `authevents` collection |

Before deploying, serve the site over HTTPS, set `NODE_ENV=production` (the cookie then requires HTTPS)
and set `CLIENT_ORIGIN` to the real address. The API does not trust `X-Forwarded-For`, so behind a proxy
all visitors share one address for rate limiting until Express `trust proxy` is configured.

## Useful Scripts

- `npm run dev` — Run server and client concurrently
- `npm run server` — Run Express backend only (watch mode)
- `npm run client` — Run Vite frontend only
- `npm run build` — Build the React frontend for production
- `npm test --prefix server` — Run the login security tests (uses a temporary database)
