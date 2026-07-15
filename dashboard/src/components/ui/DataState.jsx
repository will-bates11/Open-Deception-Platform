import React from 'react';

import { DATA_STATE_CONTENT } from '../../utils/dataState';
import './DataState.css';

const DataState = ({ state, onRetry, emptyTitle, emptyDescription, compact = false }) => {
  if (!state || state.kind === 'ready') return null;

  const content = DATA_STATE_CONTENT[state.kind] || DATA_STATE_CONTENT['server-error'];
  const title = state.kind === 'empty' && emptyTitle ? emptyTitle : content.title;
  const description = state.kind === 'empty' && emptyDescription ? emptyDescription : content.description;
  const cause = state.kind === 'partial' && state.cause
    ? DATA_STATE_CONTENT[state.cause]
    : null;
  const isAlert = !['loading', 'empty'].includes(state.kind);

  return (
    <section
      className={`data-state data-state--${state.kind}${compact ? ' data-state--compact' : ''}`}
      data-testid={`data-state-${state.kind}`}
      data-state={state.kind}
      role={isAlert ? 'alert' : 'status'}
      aria-live="polite"
    >
      <div className="data-state__marker" aria-hidden="true" />
      <div className="data-state__content">
        <h3>{title}</h3>
        <p>{description}</p>
        {cause && <p className="data-state__cause">Reason: {cause.title}</p>}
      </div>
      {onRetry && !['loading', 'unauthorized'].includes(state.kind) && (
        <button type="button" onClick={onRetry}>Try again</button>
      )}
    </section>
  );
};

export default DataState;
