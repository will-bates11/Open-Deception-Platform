import React from 'react';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import CredentialTable from './CredentialTable';
import SourceIPTable from './SourceIPTable';

const { apiFetchMock } = vi.hoisted(() => ({ apiFetchMock: vi.fn() }));
vi.mock('../utils/api', () => ({ apiFetch: apiFetchMock }));

describe('analytics tables', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
    apiFetchMock.mockImplementation((path) => {
      if (path.startsWith('/analytics/sources')) {
        return Promise.resolve({
          data: {
            sources: [
              { ip: '203.0.113.7', event_count: 5, protocols: ['ssh'], last_seen: '2026-07-15T12:00:00Z' },
              { ip: '198.51.100.4', event_count: 2, protocols: ['http'], last_seen: '2026-07-15T11:00:00Z' },
            ],
          },
        });
      }
      return Promise.resolve({
        data: {
          credentials: [
            { username: 'admin', password: 'password', attempt_count: 3, protocols: ['ssh'] },
            { username: 'root', password: 'toor', attempt_count: 2, protocols: ['telnet'] },
          ],
        },
      });
    });
  });

  it('encodes time bounds that carry a numeric UTC offset', async () => {
    render(<SourceIPTable timeFrom="2026-07-15T00:00:00.123456+00:00" />);
    render(<CredentialTable timeFrom="2026-07-15T00:00:00.123456+00:00" />);

    expect(await screen.findByText('203.0.113.7')).toBeVisible();
    expect(await screen.findByText('toor')).toBeVisible();
    const requested = apiFetchMock.mock.calls.map(([path]) => path);
    expect(requested).toHaveLength(2);
    for (const path of requested) {
      expect(path).toContain('time_from=2026-07-15T00%3A00%3A00.123456%2B00%3A00');
      expect(new URL(path, 'http://api.test').searchParams.get('time_from')).toBe('2026-07-15T00:00:00.123456+00:00');
    }
  });

  it('sorts from the keyboard and announces the sort state', async () => {
    const user = userEvent.setup();
    render(<SourceIPTable timeFrom="2026-07-15T00:00:00Z" />);
    await screen.findByText('203.0.113.7');
    const header = screen.getByRole('columnheader', { name: /IP Address/ });
    const firstAddress = () => screen.getAllByRole('row')[1].textContent;

    header.focus();
    await user.keyboard('{Enter}');
    expect(header).toHaveAttribute('aria-sort', 'ascending');
    expect(firstAddress()).toContain('198.51.100.4');

    await user.keyboard(' ');
    expect(header).toHaveAttribute('aria-sort', 'descending');
    expect(firstAddress()).toContain('203.0.113.7');
  });

  it('exports attacker-controlled values as inert spreadsheet text', async () => {
    apiFetchMock.mockResolvedValueOnce({
      data: {
        credentials: [
          { username: '=HYPERLINK("http://evil.example","x")', password: '+cmd|calc', count: 4, protocols: ['ssh'] },
          { username: 'pässwörd-密码', password: 'a,b"c', count: 1, protocols: ['ftp', 'telnet'] },
        ],
      },
    });
    let exported;
    const original = { createObjectURL: URL.createObjectURL, revokeObjectURL: URL.revokeObjectURL };
    URL.createObjectURL = (blob) => {
      exported = blob;
      return 'blob:test';
    };
    URL.revokeObjectURL = () => {};
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    const user = userEvent.setup();
    try {
      render(<CredentialTable timeFrom="2026-07-15T00:00:00Z" />);
      await screen.findByText('pässwörd-密码');
      await user.click(screen.getByRole('button', { name: /Export credentials as CSV/i }));
    } finally {
      Object.assign(URL, original);
      click.mockRestore();
    }

    const bytes = new Uint8Array(await exported.arrayBuffer());
    const lines = new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes.slice(3)).split('\r\n');
    expect(lines[0]).toBe('"Username","Password","Count","Protocols"');
    expect(lines[1]).toBe('"\'=HYPERLINK(""http://evil.example"",""x"")","\'+cmd|calc",4,"ssh"');
    expect(lines[2]).toBe('"pässwörd-密码","a,b""c",1,"ftp;telnet"');
  });

  it('filters source addresses without hiding the result context', async () => {
    const user = userEvent.setup();
    render(<SourceIPTable timeFrom="2026-07-15T00:00:00Z" />);

    expect(await screen.findByText('203.0.113.7')).toBeVisible();
    await user.type(screen.getByRole('textbox', { name: 'Filter by IP address' }), '198.51');
    expect(screen.getByText('198.51.100.4')).toBeVisible();
    expect(screen.queryByText('203.0.113.7')).not.toBeInTheDocument();
    expect(screen.getByText('1 result')).toBeVisible();
  });

  it('filters captured credentials by username or password', async () => {
    const user = userEvent.setup();
    render(<CredentialTable timeFrom="2026-07-15T00:00:00Z" />);

    expect(await screen.findByText('admin')).toBeVisible();
    await user.type(screen.getByRole('textbox', { name: 'Filter by username or password' }), 'toor');
    expect(screen.getByText('root')).toBeVisible();
    expect(screen.queryByText('admin')).not.toBeInTheDocument();
    expect(screen.getByText('1 result')).toBeVisible();
  });
});
