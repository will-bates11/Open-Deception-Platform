import { API_BASE_URL } from './config';
import { clearLoggedIn, setAuthMessage } from './auth';

export const SESSION_EXPIRED_MESSAGE = 'Your session expired. Please sign in again.';

export async function apiFetch(path, options = {}) {
  const url = `${API_BASE_URL}${path}`;
  const response = await fetch(url, {
    ...options,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });

  if (response.status === 401) {
    clearLoggedIn();
    setAuthMessage(SESSION_EXPIRED_MESSAGE);
    if (window.location.pathname !== '/login') {
      window.location.href = '/login';
    }
    throw new Error(SESSION_EXPIRED_MESSAGE);
  }

  if (!response.ok) {
    const errorData = await response.json().catch(() => ({}));
    throw new Error(errorData.detail || errorData.message || `HTTP ${response.status}: ${response.statusText}`);
  }

  return response.json();
}
