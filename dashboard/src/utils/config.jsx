// The container writes the API address into /config.js at start, so it takes
// precedence over the address compiled into the bundle.
const runtimeConfig = (typeof window !== 'undefined' && window.__ODP_CONFIG__) || {};

export const resolveApiBaseUrl = (runtime = runtimeConfig, buildTime = import.meta.env.VITE_API_URL) => {
  const configured = typeof runtime.apiUrl === 'string' && runtime.apiUrl.trim()
    ? runtime.apiUrl.trim()
    : buildTime || 'http://localhost:5000';
  return configured.replace(/\/+$/, '');
};

export const API_BASE_URL = resolveApiBaseUrl();
export const DEFAULT_REFRESH_INTERVAL = 30000;
export const ALERTS_REFRESH_INTERVAL = 10000;
export const POLLING_INTERVAL = 5000;

export const getEnvironmentLabel = () => {
  if (import.meta.env.VITE_ENVIRONMENT) return import.meta.env.VITE_ENVIRONMENT;
  if (typeof window === 'undefined') return 'Local';
  return ['localhost', '127.0.0.1'].includes(window.location.hostname) ? 'Local' : 'Production';
};

export const hasInsecureProductionTransport = () => {
  if (getEnvironmentLabel().toLowerCase() !== 'production' || typeof window === 'undefined') return false;
  return window.location.protocol !== 'https:' || API_BASE_URL.startsWith('http://');
};
