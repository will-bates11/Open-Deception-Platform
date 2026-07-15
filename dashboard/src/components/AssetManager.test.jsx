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
      <AssetManager assets={[asset]} onAssetUpdate={vi.fn()} apiBase="http://localhost:5000" canManage={false} />,
    );

    expect(html).not.toContain('Deploy New Asset');
    expect(html).not.toContain('>Remove<');
  });

  it('shows mutation controls to admins', () => {
    const html = renderToStaticMarkup(
      <AssetManager assets={[asset]} onAssetUpdate={vi.fn()} apiBase="http://localhost:5000" canManage />,
    );

    expect(html).toContain('Deploy New Asset');
    expect(html).toContain('>Remove<');
  });
});
