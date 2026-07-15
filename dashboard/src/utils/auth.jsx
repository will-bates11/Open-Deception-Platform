/**
 * Returns true if the user has an active login session.
 * The JWT itself is stored in an httpOnly cookie (set by the server) and is
 * not accessible from JavaScript. This flag is a lightweight indicator used
 * only for client-side routing decisions.
 */
export const isLoggedIn = () => !!localStorage.getItem('auth_logged_in');

const AUTH_MESSAGE_KEY = 'auth_message';

/**
 * Mark the user as logged in (call after a successful /auth/login response).
 */
export const setLoggedIn = (role) => {
  localStorage.setItem('auth_logged_in', '1');
  localStorage.setItem('auth_role', role === 'admin' ? 'admin' : 'viewer');
  sessionStorage.removeItem(AUTH_MESSAGE_KEY);
};

/**
 * Return the server-provided role used for interface affordances.
 * API authorization remains authoritative.
 */
export const getRole = () => localStorage.getItem('auth_role') || 'viewer';

/**
 * Clear the login flag (call on logout).
 */
export const clearLoggedIn = () => {
  localStorage.removeItem('auth_logged_in');
  localStorage.removeItem('auth_role');
};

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
