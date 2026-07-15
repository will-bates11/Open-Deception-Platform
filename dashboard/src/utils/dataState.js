export const DATA_STATE_CONTENT = {
  loading: {
    title: 'Loading data',
    description: 'Waiting for the platform to respond.',
  },
  empty: {
    title: 'No data yet',
    description: 'The platform is available, but there is nothing to show yet.',
  },
  partial: {
    title: 'Showing saved data',
    description: 'The latest refresh failed. Values shown may be out of date.',
  },
  offline: {
    title: 'Platform unavailable',
    description: 'The platform API cannot be reached. Check the service and network connection.',
  },
  unauthorized: {
    title: 'Session expired',
    description: 'Sign in again to continue.',
  },
  forbidden: {
    title: 'Access restricted',
    description: 'Your account does not have permission to view this data.',
  },
  'server-error': {
    title: 'Platform error',
    description: 'The platform could not load this data. Try again in a moment.',
  },
  'request-error': {
    title: 'Request failed',
    description: 'The request could not be completed. Review the input and try again.',
  },
};

const errorKind = (error) => {
  const kind = error?.kind;
  return DATA_STATE_CONTENT[kind] ? kind : 'server-error';
};

export const getCollectionState = ({ loading, error, hasData }) => {
  if (loading && !hasData) return { kind: 'loading', stale: false };
  if (error && hasData) {
    return { kind: 'partial', stale: true, cause: errorKind(error), error };
  }
  if (error) return { kind: errorKind(error), stale: false, error };
  if (!hasData) return { kind: 'empty', stale: false };
  return { kind: 'ready', stale: false };
};
