import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const csp = (extra = {}) =>
  Object.entries({
    'default-src': "'self'",
    'script-src': "'self'",
    'style-src': "'self'",
    'font-src': "'self' data:",
    'img-src': "'self' data:",
    'connect-src': "'self'",
    'object-src': "'none'",
    'base-uri': "'none'",
    'form-action': "'self'",
    'frame-ancestors': "'none'",
    ...extra,
  })
    .map(([name, value]) => `${name} ${value}`)
    .join('; ');

const securityHeaders = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true, // the API only trusts CLIENT_ORIGIN, so the port must not drift
    headers: {
      ...securityHeaders,
      // Hot reload needs inline code. The built site (npm run preview) does not.
      'Content-Security-Policy': csp({
        'script-src': "'self' 'unsafe-inline'",
        'style-src': "'self' 'unsafe-inline'",
        'connect-src': "'self' ws://localhost:5173",
      }),
    },
    proxy: {
      '/api': {
        target: 'http://localhost:5000',
        changeOrigin: true,
      },
    },
  },
  preview: {
    port: 5173,
    strictPort: true,
    headers: { ...securityHeaders, 'Content-Security-Policy': csp() },
  },
});
