import React from 'react';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import AssetManager from './AssetManager';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({
  apiFetch: apiFetchMock,
  getApiErrorMessage: (error) => error?.message || 'Unknown error',
}));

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
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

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

  const bounded = { ...capacity, published_ports: { tcp: { defaults: [2121, 2222, 2323, 2525, 3307, 8080], range: [10000, 10009] }, udp: { defaults: [5353], range: [10000, 10009] } } };

  it('blocks a deployment on a port the deployment does not publish', async () => {
    const user = userEvent.setup();
    render(<AssetManager assets={[]} onAssetUpdate={vi.fn()} canManage capacity={bounded} />);

    await user.click(screen.getByRole('button', { name: 'Deploy New Asset' }));
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    const port = screen.getByLabelText(/Listener port/);
    await user.clear(port);
    await user.type(port, '1');

    expect(screen.getByText('TCP port 1 is not published by this deployment. Use 2121, 2222, 2323, 2525, 3307, 8080 or a port from 10000 to 10009.')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Continue' })).toBeDisabled();

    await user.clear(port);
    await user.type(port, '10004');
    expect(screen.getByRole('button', { name: 'Continue' })).toBeEnabled();
  });

  it('replaces the passed preflight with the refusal when the platform rejects a deployment', async () => {
    const user = userEvent.setup();
    apiFetchMock.mockRejectedValue(new Error('TCP port 8080 is already in use by another process'));
    render(<AssetManager assets={[]} onAssetUpdate={vi.fn()} canManage capacity={capacity} />);

    await user.click(screen.getByRole('button', { name: 'Deploy New Asset' }));
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    await user.click(screen.getByRole('button', { name: 'Deploy asset' }));

    const dialog = screen.getByRole('dialog');
    expect(await within(dialog).findByText('Deployment refused')).toBeVisible();
    expect(within(dialog).getByText('TCP port 8080 is already in use by another process')).toBeVisible();
    expect(within(dialog).queryByText('Preflight passed')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Back' }));
    const port = screen.getByLabelText(/Listener port/);
    await user.clear(port);
    await user.type(port, '8081');
    await user.click(screen.getByRole('button', { name: 'Continue' }));
    expect(within(dialog).getByText('Preflight passed')).toBeVisible();
  });

  it('flags a port conflict and an unpublished port while editing an asset', async () => {
    const user = userEvent.setup();
    const other = { id: 'asset-2', type: 'ssh', status: 'running', config: { host: '0.0.0.0', port: 2222 } };
    render(<AssetManager assets={[asset, other]} onAssetUpdate={vi.fn()} canManage capacity={bounded} />);

    await user.click(screen.getAllByRole('button', { name: 'Edit' })[0]);
    const port = screen.getByLabelText(/Listener port/);
    const save = screen.getByRole('button', { name: 'Save and restart' });
    expect(save).toBeEnabled();

    await user.clear(port);
    await user.type(port, '2222');
    expect(screen.getByText('TCP port 2222 is already used by asset-2. Choose another port.')).toBeVisible();
    expect(save).toBeDisabled();

    await user.clear(port);
    await user.type(port, '9000');
    expect(screen.getByText(/TCP port 9000 is not published by this deployment/)).toBeVisible();
    expect(save).toBeDisabled();
    expect(apiFetchMock).not.toHaveBeenCalled();
  });

  it('shows a rejected configuration change inside the edit dialog', async () => {
    const user = userEvent.setup();
    apiFetchMock.mockRejectedValue(new Error('TCP port 8090 is already in use by another process'));
    render(<AssetManager assets={[asset]} onAssetUpdate={vi.fn()} canManage capacity={capacity} />);

    await user.click(screen.getByRole('button', { name: 'Edit' }));
    const port = screen.getByLabelText(/Listener port/);
    await user.clear(port);
    await user.type(port, '8090');
    await user.click(screen.getByRole('button', { name: 'Save and restart' }));

    expect(await within(screen.getByRole('dialog')).findByText('TCP port 8090 is already in use by another process')).toBeVisible();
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

  it('shows aggregate event counts for the past 24 hours', () => {
    const ssh = { ...asset, id: 'asset-2', type: 'ssh', config: { host: '0.0.0.0', port: 2222 } };
    const activity = { counts: { 'asset-1': { eventCount: 18250, lastSeen: null } }, total: 18250 };
    render(<AssetManager assets={[asset, ssh]} onAssetUpdate={vi.fn()} capacity={capacity} activity={activity} />);

    const summary = screen.getByText('Recent events').closest('div');
    expect(summary).toHaveTextContent('18250');
    expect(summary).toHaveTextContent('Past 24 hours');
    expect(screen.queryByText('Latest 500 records')).not.toBeInTheDocument();
    const counts = screen.getAllByText('Events, 24 hours').map((term) => term.nextElementSibling.textContent);
    expect(counts.sort()).toEqual(['0', '18250']);
  });

  it('reports unavailable activity instead of a zero count', () => {
    render(<AssetManager assets={[asset]} onAssetUpdate={vi.fn()} capacity={capacity} activityError={new Error('offline')} />);

    expect(screen.getByText('Recent events').closest('div')).toHaveTextContent('Unavailable');
    expect(screen.getByText('Events, 24 hours').nextElementSibling).toHaveTextContent('Unavailable');
  });

  it('loads the latest events of an asset when its detail opens', async () => {
    const user = userEvent.setup();
    apiFetchMock.mockResolvedValue({
      success: true,
      data: {
        alerts: [{ id: 41, event_type: 'http_request', severity: 'low', source_ip: '203.0.113.9', timestamp: '2026-07-15T12:00:00Z' }],
        total: 912,
      },
    });
    render(<AssetManager assets={[asset]} onAssetUpdate={vi.fn()} capacity={capacity} />);

    await user.click(screen.getByRole('button', { name: /Inspect/ }));

    expect(await screen.findByText('Latest 1 of 912 events')).toBeVisible();
    expect(screen.getByText('http request')).toBeVisible();
    expect(apiFetchMock).toHaveBeenCalledWith('/alerts?honeypot_id=asset-1&limit=8');
  });

  it('states when the traffic history of an asset cannot be loaded', async () => {
    const user = userEvent.setup();
    apiFetchMock.mockImplementation(() => Promise.reject(new Error('offline')));
    render(<AssetManager assets={[asset]} onAssetUpdate={vi.fn()} capacity={capacity} />);

    await user.click(screen.getByRole('button', { name: /Inspect/ }));

    expect(await screen.findByText('Traffic history is temporarily unavailable.')).toBeVisible();
  });

});
