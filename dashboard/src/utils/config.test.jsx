import { describe, expect, it } from 'vitest';
import { resolveApiBaseUrl } from './config';

describe('resolveApiBaseUrl', () => {
  it('prefers the runtime address written by the container', () => {
    expect(resolveApiBaseUrl({ apiUrl: 'https://odp.example.com/api' }, 'http://build.example')).toBe('https://odp.example.com/api');
  });

  it('falls back to the build-time address and then to the local default', () => {
    expect(resolveApiBaseUrl({}, 'http://build.example:5000')).toBe('http://build.example:5000');
    expect(resolveApiBaseUrl({}, undefined)).toBe('http://localhost:5000');
  });

  it('ignores empty or non-string runtime values', () => {
    expect(resolveApiBaseUrl({ apiUrl: '   ' }, 'http://build.example')).toBe('http://build.example');
    expect(resolveApiBaseUrl({ apiUrl: 42 }, undefined)).toBe('http://localhost:5000');
  });

  it('removes trailing slashes so request paths join cleanly', () => {
    expect(resolveApiBaseUrl({ apiUrl: 'https://odp.example.com/api///' })).toBe('https://odp.example.com/api');
  });
});
