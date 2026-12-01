import { API_BASE_URL } from './config';
import { SESSION_EXPIRED_MESSAGE, setAuthMessage, setReturnPath } from './auth';
import { discardBody } from './http';


export class ApiError extends Error {
  constructor(message, { kind = 'server-error', status = null, technicalMessage = '', cause } = {}) {
    super(message, { cause });
    this.name = 'ApiError';
    this.kind = kind;
    this.status = status;
    this.technicalMessage = technicalMessage;
  }
}

export const getApiErrorMessage = (error) => error?.technicalMessage || error?.message || 'Unknown error';
export const isUnauthorizedError = (error) => error?.kind === 'unauthorized' || error?.status === 401;

let sessionRedirectPending = false;

const unauthorizedError = () => new ApiError(SESSION_EXPIRED_MESSAGE, {
  kind: 'unauthorized',
  status: 401,
});

const responseError = async (response) => {
  const errorData = await response.json().catch(() => ({}));
  const detail = errorData.detail;
  const technicalMessage = typeof detail === 'string'
    ? detail
    : detail?.message
      || (Array.isArray(detail) ? detail.map(item => item?.msg).filter(Boolean).join('; ') : '')
      || errorData.message
      || response.statusText;

  if (response.status === 403) {
    return new ApiError('You do not have permission to view this data.', {
      kind: 'forbidden',
      status: response.status,
      technicalMessage,
    });
  }
  if (response.status >= 500) {
    return new ApiError('The platform could not complete this request.', {
      kind: 'server-error',
      status: response.status,
      technicalMessage,
    });
  }
  return new ApiError(technicalMessage || 'The request could not be completed.', {
    kind: 'request-error',
    status: response.status,
    technicalMessage,
  });
};

// Reads that are already in flight, keyed by address. Views that mount
// together and ask for the same data share one request.
const pendingReads = new Map();

export function apiFetch(path, options = {}) {
  const method = String(options.method || 'GET').toUpperCase();
  if (method !== 'GET' || options.body != null || options.signal) return request(path, options);
  const pending = pendingReads.get(path);
  if (pending) return pending;
  const started = request(path, options).finally(() => pendingReads.delete(path));
  pendingReads.set(path, started);
  return started;
}

async function request(path, options = {}) {
  const url = `${API_BASE_URL}${path}`;
  let response;
  try {
    response = await fetch(url, {
      ...options,
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
    });
  } catch (error) {
    if (sessionRedirectPending) throw unauthorizedError();
    throw new ApiError('The platform is offline or unreachable.', {
      kind: 'offline',
      technicalMessage: error.message,
      cause: error,
    });
  }

  if (response.status !== 401) sessionRedirectPending = false;

  if (response.status === 401) {
    discardBody(response);
    sessionRedirectPending = true;
    setAuthMessage(SESSION_EXPIRED_MESSAGE);
    if (window.location.pathname !== '/login') {
      setReturnPath(`${window.location.pathname}${window.location.search}${window.location.hash}`);
      window.location.href = '/login';
    }
    throw unauthorizedError();
  }

  if (!response.ok) {
    throw await responseError(response);
  }

  return response.json();
}
