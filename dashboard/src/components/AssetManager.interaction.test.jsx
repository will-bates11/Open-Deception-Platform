import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import AssetManager from './AssetManager';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

const asset = {
  id: 'asset-1',
  type: 'http',
  status: 'running',
  config: { host: '0.0.0.0', port: 8080 },
};

const capacity = {
  available: true,
  usage: { global_assets: 1 },
  limits: { global_assets: 100 },
  reasons: [],
};

describe('AssetManager interactions', () => {
  beforeEach(() => apiFetchMock.mockReset());

  it.each([
    ['http', /HTTP/, 8080, { response_type: 'apache' }],
    ['ftp', /FTP/, 2121, {}],
    ['ssh', /SSH/, 2222, {}],
    ['dns', /DNS/, 5353, {}],
    ['smtp', /SMTP/, 2525, {}],
    ['mysql', /MySQL/, 3307, {}],
    ['telnet', /Telnet/, 2323, {}],
  ])('preflights and deploys the %s protocol', async (type, label, port, extraConfig) => {
    const user = userEvent.setup();
    const onAssetUpdate = vi.fn();
    apiFetchMock.mockResolvedValue({ success: true });
    render(<AssetManager assets={[]} onAssetUpdate={onAssetUpdate} canManage capacity={capacity} />);

    await user.click(screen.getByRole('button', { name: 'Deploy New Asset' }));
    await user.click(screen.getByRole('radio', { name: label }));
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(screen.getByText('Preflight passed')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Deploy asset' }));

    expect(apiFetchMock).toHaveBeenCalledWith('/assets', {
      method: 'POST',
      body: JSON.stringify({ type, config: { host: '0.0.0.0', port, ...extraConfig } }),
    });
    expect(await screen.findByText(`Successfully deployed ${type} honeypot`)).toBeVisible();
    expect(onAssetUpdate).toHaveBeenCalledOnce();
  });

  it('requires confirmation before removing an asset', async () => {
    const user = userEvent.setup();
    const onAssetUpdate = vi.fn();
    apiFetchMock.mockResolvedValue({ success: true });
    render(<AssetManager assets={[asset]} onAssetUpdate={onAssetUpdate} canManage capacity={capacity} />);

    await user.click(screen.getByRole('button', { name: 'Remove', exact: true }));
    expect(screen.getByText('This permanently removes persisted configuration.')).toBeVisible();
    expect(screen.getAllByText('asset-1')).toHaveLength(2);
    await user.click(screen.getByRole('button', { name: 'Confirm remove' }));

    expect(apiFetchMock).toHaveBeenCalledWith('/assets/asset-1', {
      method: 'DELETE',
    });
    expect(await screen.findByText('Successfully removed 1 asset')).toBeVisible();
  });

  it('requires exact-scope confirmation before restarting an asset', async () => {
    const user = userEvent.setup();
    apiFetchMock.mockResolvedValue({ success: true });
    render(<AssetManager assets={[asset]} onAssetUpdate={vi.fn()} canManage capacity={capacity} />);

    await user.click(screen.getByRole('button', { name: 'Restart' }));
    expect(screen.getByText('Exact scope: 1 asset')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Confirm restart' }));

    expect(apiFetchMock).toHaveBeenCalledWith('/assets/asset-1/actions/restart', { method: 'POST' });
    expect(await screen.findByText('restart completed for 1 asset')).toBeVisible();
  });

  it('filters inventory without losing the authoritative count', async () => {
    const user = userEvent.setup();
    const ssh = { ...asset, id: 'asset-2', type: 'ssh', config: { host: '0.0.0.0', port: 2222 } };
    render(<AssetManager assets={[asset, ssh]} onAssetUpdate={vi.fn()} capacity={capacity} />);

    await user.type(screen.getByRole('searchbox', { name: 'Search assets' }), '2222');

    expect(screen.getByText('SSH honeypot')).toBeVisible();
    expect(screen.queryByText('HTTP honeypot')).not.toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Deployed Assets (2)' })).toBeVisible();
  });

});
