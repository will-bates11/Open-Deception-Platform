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
