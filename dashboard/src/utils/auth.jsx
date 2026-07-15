/**
 * Returns true if the user has an active login session.
 * The JWT itself is stored in an httpOnly cookie (set by the server) and is
 * not accessible from JavaScript. This flag is a lightweight indicator used
 * only for client-side routing decisions.
 */
export const isLoggedIn = () => !!localStorage.getItem('auth_logged_in');

/**
 * Mark the user as logged in (call after a successful /auth/login response).
 */
export const setLoggedIn = (role) => {
  localStorage.setItem('auth_logged_in', '1');
  localStorage.setItem('auth_role', role === 'admin' ? 'admin' : 'viewer');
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
 * Returns auth headers for API requests.
 * With httpOnly cookie auth the JWT is sent automatically by the browser,
 * so no Authorization header is needed from JS.
 */
export const getAuthHeaders = () => ({});
