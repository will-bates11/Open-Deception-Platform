import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';

import AssetManager from './AssetManager';

const asset = {
  id: 'asset-1',
  type: 'http',
  status: 'running',
  config: { host: '0.0.0.0', port: 8080 },
};

describe('role-aware asset controls', () => {
  it('hides mutation controls from viewers', () => {
    const html = renderToStaticMarkup(
      <AssetManager assets={[asset]} onAssetUpdate={vi.fn()} canManage={false} />,
    );

    expect(html).not.toContain('Deploy New Asset');
    expect(html).not.toContain('>Remove<');
  });

  it('shows mutation controls to admins', () => {
    const html = renderToStaticMarkup(
      <AssetManager assets={[asset]} onAssetUpdate={vi.fn()} canManage />,
    );

    expect(html).toContain('Deploy New Asset');
    expect(html).toContain('>Remove<');
  });

  it('does not present an unavailable asset request as a valid zero state', () => {
    const html = renderToStaticMarkup(
      <AssetManager
        assets={[]}
        onAssetUpdate={vi.fn()}
        canManage
        dataState={{ kind: 'offline', stale: false }}
      />,
    );

    expect(html).toContain('Deployed Assets (Unavailable)');
    expect(html).toContain('Platform unavailable');
    expect(html).not.toContain('No assets deployed');
  });

  it('preserves last known assets and marks them stale after a failed refresh', () => {
    const html = renderToStaticMarkup(
      <AssetManager
        assets={[asset]}
        onAssetUpdate={vi.fn()}
        canManage
        dataState={{ kind: 'partial', stale: true, cause: 'server-error' }}
      />,
    );

    expect(html).toContain('Showing saved data');
    expect(html).toContain('HTTP Honeypot');
    expect(html).toContain('Deployed Assets (1)');
  });
});
