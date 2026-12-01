import { afterEach, describe, expect, it, vi } from 'vitest';
import { csvField, downloadCsv, toCsv } from './csv';

describe('csvField', () => {
  it.each([
    ['=cmd|"/c calc"!A1', '"\'=cmd|""/c calc""!A1"'],
    ['+1+1', '"\'+1+1"'],
    ['-2+3', '"\'-2+3"'],
    ['@SUM(A1:A9)', '"\'@SUM(A1:A9)"'],
    ['\t=1+1', '"\'\t=1+1"'],
    ['\r=1+1', '"\'\r=1+1"'],
  ])('neutralizes the formula trigger in %j', (value, expected) => {
    expect(csvField(value)).toBe(expected);
  });

  it('quotes separators, quotes, and line breaks so the row structure is preserved', () => {
    expect(csvField('a,b')).toBe('"a,b"');
    expect(csvField('say "hi"')).toBe('"say ""hi"""');
    expect(csvField('line1\nline2')).toBe('"line1\nline2"');
  });

  it('leaves ordinary text and Unicode unchanged apart from quoting', () => {
    expect(csvField('admin')).toBe('"admin"');
    expect(csvField('pässwörd-密码-🔑')).toBe('"pässwörd-密码-🔑"');
    expect(csvField('user@example.com')).toBe('"user@example.com"');
  });

  it('writes finite numbers bare and treats numeric-looking strings as text', () => {
    expect(csvField(42)).toBe('42');
    expect(csvField(-7)).toBe('-7');
    expect(csvField('-7')).toBe('"\'-7"');
    expect(csvField(Number.NaN)).toBe('"NaN"');
  });

  it('renders missing values as empty text', () => {
    expect(csvField(null)).toBe('""');
    expect(csvField(undefined)).toBe('""');
  });
});

describe('toCsv', () => {
  it('builds rows that a CSV parser reads back unchanged', () => {
    const csv = toCsv(['Username', 'Count'], [['root', 3], ['=HYPERLINK("http://evil")', 1]]);

    expect(csv).toBe('"Username","Count"\r\n"root",3\r\n"\'=HYPERLINK(""http://evil"")",1');
  });
});

describe('downloadCsv', () => {
  afterEach(() => vi.restoreAllMocks());

  it('downloads a UTF-8 file with a byte order mark', async () => {
    let captured;
    const createObjectURL = vi.fn((blob) => {
      captured = blob;
      return 'blob:test';
    });
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    downloadCsv('credentials.csv', ['Username'], [['=1+1']]);

    expect(click).toHaveBeenCalledOnce();
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:test');
    expect(captured.type).toBe('text/csv;charset=utf-8');
    const bytes = new Uint8Array(await captured.arrayBuffer());
    expect(Array.from(bytes.slice(0, 3))).toEqual([0xef, 0xbb, 0xbf]);
    expect(new TextDecoder('utf-8', { ignoreBOM: true }).decode(bytes.slice(3))).toBe('"Username"\r\n"\'=1+1"');
    vi.unstubAllGlobals();
  });
});
