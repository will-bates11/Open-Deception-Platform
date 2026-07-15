import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

import { DATA_STATE_CONTENT, getCollectionState } from '../../utils/dataState';
import DataState from './DataState';

describe('shared data states', () => {
  it.each([
    'loading',
    'empty',
    'partial',
    'offline',
    'unauthorized',
    'forbidden',
    'server-error',
  ])('renders the %s operator state', (kind) => {
    const state = kind === 'partial'
      ? { kind, stale: true, cause: 'offline' }
      : { kind, stale: false };
    const html = renderToStaticMarkup(<DataState state={state} onRetry={vi.fn()} />);

    expect(html).toContain(`data-state-${kind}`);
    expect(html).toContain(DATA_STATE_CONTENT[kind].title);
    expect(html).not.toContain('HTTP 500');
  });

  it('maps collection lifecycle and errors without treating failures as empty', () => {
    expect(getCollectionState({ loading: true, error: null, hasData: false }).kind).toBe('loading');
    expect(getCollectionState({ loading: false, error: null, hasData: false }).kind).toBe('empty');
    expect(getCollectionState({ loading: false, error: null, hasData: true }).kind).toBe('ready');
    expect(getCollectionState({
      loading: false,
      error: { kind: 'offline' },
      hasData: false,
    }).kind).toBe('offline');
    expect(getCollectionState({
      loading: false,
      error: { kind: 'server-error' },
      hasData: true,
    })).toMatchObject({ kind: 'partial', stale: true, cause: 'server-error' });
  });
});
