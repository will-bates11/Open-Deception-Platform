import { API_BASE_URL } from './config';
import { discardBody } from './http';

export const SESSION_EXPIRED_MESSAGE = 'Your session expired. Please sign in again.';

const AUTH_MESSAGE_KEY = 'auth_message';
const AUTH_RETURN_KEY = 'auth_return_path';
const AUTH_SESSION_SEEN_KEY = 'auth_session_seen';

const normalizeRole = (role) => (role === 'admin' ? 'admin' : 'viewer');

export const loadSession = async () => {
  const response = await fetch(`${API_BASE_URL}/auth/session`, { credentials: 'include' });
  if (response.status === 401) {
    discardBody(response);
    return null;
  }
  if (!response.ok) {
    discardBody(response);
    throw new Error('The platform could not verify this session.');
  }

  const data = await response.json();
  if (!data?.username || !data?.expires_at) throw new Error('The platform returned invalid session metadata.');
  sessionStorage.setItem(AUTH_SESSION_SEEN_KEY, '1');
  return { username: data.username, role: normalizeRole(data.role), expiresAt: data.expires_at };
};

export const hasObservedSession = () => sessionStorage.getItem(AUTH_SESSION_SEEN_KEY) === '1';
export const clearObservedSession = () => sessionStorage.removeItem(AUTH_SESSION_SEEN_KEY);

/**
 * Store a one-time message that explains why the user returned to login.
 */
export const setAuthMessage = (message) => {
  sessionStorage.setItem(AUTH_MESSAGE_KEY, message);
};

/**
 * Return and clear the pending authentication message.
 */
export const consumeAuthMessage = () => {
  const message = sessionStorage.getItem(AUTH_MESSAGE_KEY) || '';
  sessionStorage.removeItem(AUTH_MESSAGE_KEY);
  return message;
};

export const sanitizeReturnPath = (value) => {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return '/';
  try {
    const origin = typeof window === 'undefined' ? 'http://localhost' : window.location.origin;
    const target = new URL(value, origin);
    if (target.origin !== origin || target.pathname === '/login') return '/';
    return `${target.pathname}${target.search}${target.hash}`;
  } catch {
    return '/';
  }
};

export const setReturnPath = (value) => {
  sessionStorage.setItem(AUTH_RETURN_KEY, sanitizeReturnPath(value));
};

export const consumeReturnPath = (fallback = '/') => {
  const value = sessionStorage.getItem(AUTH_RETURN_KEY);
  sessionStorage.removeItem(AUTH_RETURN_KEY);
  return sanitizeReturnPath(value || fallback);
};
