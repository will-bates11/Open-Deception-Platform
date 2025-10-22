/**
 * Returns HTTP headers with a Bearer token if the user is authenticated.
 * Reads the JWT from localStorage under the key 'auth_token'.
 */
export const getAuthHeaders = () => {
  const headers = {};
  const token = localStorage.getItem('auth_token');
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  return headers;
};
