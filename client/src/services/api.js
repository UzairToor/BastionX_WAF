import axios from 'axios';

export const api = axios.create({
  baseURL: '/api',
  timeout: 5000,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
  },
});

const sessionEndedListeners = new Set();

export function onSessionEnded(listener) {
  sessionEndedListeners.add(listener);
  return () => {
    sessionEndedListeners.delete(listener);
  };
}

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error.response?.status;
    const url = error.config?.url || '';
    if (status === 401 && !url.startsWith('/auth/')) {
      sessionEndedListeners.forEach((fn) => fn());
    }
    return Promise.reject(error);
  }
);

// Auth endpoints
export const fetchSession = () => api.get('/auth/session').then((r) => r.data?.user ?? null);
export const signIn = (username, password) =>
  api.post('/auth/login', { username, password }).then((r) => r.data.user);
export const signOut = () => api.post('/auth/logout').then(() => undefined);

// NIC Capture & Real-Time Filtering endpoints
export const fetchNicInterfaces = () => api.get('/nic/interfaces').then((r) => r.data);
export const fetchNicStatus = () => api.get('/nic/status').then((r) => r.data);
export const startNicCapture = (deviceName) =>
  api.post('/nic/start', { deviceName }).then((r) => r.data);
export const stopNicCapture = () => api.post('/nic/stop').then((r) => r.data);
export const setOsEnforcement = (enabled) =>
  api.post('/nic/enforcement', { enabled }).then((r) => r.data);

// WAF telemetry & rules endpoints
export const fetchHealth = () => api.get('/health').then((r) => r.data);
export const fetchRules = (params = {}) => api.get('/rules', { params }).then((r) => r.data);
export const createRule = (payload) => api.post('/rules', payload).then((r) => r.data);
export const updateRule = (id, payload) => api.patch(`/rules/${id}`, payload).then((r) => r.data);
export const toggleRule = (id, enabled) =>
  api.patch(`/rules/${id}`, { enabled }).then((r) => r.data);
export const deleteRule = (id) => api.delete(`/rules/${id}`).then((r) => r.data);
export const fetchLogs = (params = {}) => api.get('/logs', { params }).then((r) => r.data);
export const createLog = (payload) => api.post('/logs', payload).then((r) => r.data);
export const fetchLogStats = () => api.get('/logs/stats').then((r) => r.data);

// Configurations & Settings endpoints
export const fetchConfig = () => api.get('/config').then((r) => r.data);
export const updateConfig = (payload) => api.patch('/config', payload).then((r) => r.data);
export const resetConfig = () => api.post('/config/reset').then((r) => r.data);
export const purgeTrafficLogs = (mode = 'expired') =>
  api.delete('/config/logs', { params: { mode } }).then((r) => r.data);
export const exportConfigBackup = () => api.get('/config/export').then((r) => r.data);
export const fetchAuthEvents = (limit = 25) =>
  api.get('/config/auth-events', { params: { limit } }).then((r) => r.data);

// Gemini AI DPI (Autonomous IDS / IPS) endpoints
export const fetchAiStatus = () => api.get('/ai/status').then((r) => r.data);
export const toggleAiEngine = (enabled) =>
  api.post('/ai/toggle', { enabled }).then((r) => r.data);
export const fetchAiInsights = (limit = 20) =>
  api.get('/ai/insights', { params: { limit } }).then((r) => r.data);
export const analyzePacketWithAi = (packet) =>
  api.post('/ai/analyze', { packet }, { timeout: 30000 }).then((r) => r.data);
export const enforceAiInsight = (id) =>
  api.post(`/ai/enforce/${id}`).then((r) => r.data);
