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

describe('AssetManager interactions', () => {
  beforeEach(() => apiFetchMock.mockReset());

  it('deploys the selected asset and requests a data refresh', async () => {
    const user = userEvent.setup();
    const onAssetUpdate = vi.fn();
    apiFetchMock.mockResolvedValue({ success: true });
    render(<AssetManager assets={[]} onAssetUpdate={onAssetUpdate} canManage />);

    await user.click(screen.getByRole('button', { name: 'Deploy New Asset' }));
    await user.selectOptions(screen.getByRole('combobox'), 'ftp');
    await user.click(screen.getByRole('button', { name: 'Deploy', exact: true }));

    expect(apiFetchMock).toHaveBeenCalledWith('/assets/deploy', {
      method: 'POST',
      body: JSON.stringify({ type: 'ftp', config: { port: 2121, host: '0.0.0.0' } }),
    });
    expect(await screen.findByText('Successfully deployed ftp honeypot')).toBeVisible();
    expect(onAssetUpdate).toHaveBeenCalledOnce();
  });

  it('requires confirmation before removing an asset', async () => {
    const user = userEvent.setup();
    const onAssetUpdate = vi.fn();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    apiFetchMock.mockResolvedValue({ success: true });
    render(<AssetManager assets={[asset]} onAssetUpdate={onAssetUpdate} canManage />);

    await user.click(screen.getByRole('button', { name: 'Remove' }));

    expect(window.confirm).toHaveBeenCalledWith('Are you sure you want to remove this asset?');
    expect(apiFetchMock).toHaveBeenCalledWith('/assets/remove', {
      method: 'POST',
      body: JSON.stringify({ id: 'asset-1' }),
    });
    expect(await screen.findByText('Successfully removed asset asset-1')).toBeVisible();
  });
});
