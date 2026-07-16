export const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:5000';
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
