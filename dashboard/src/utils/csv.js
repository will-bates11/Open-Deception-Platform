// CSV export for operational data that contains attacker-controlled text.

// A spreadsheet treats a cell that starts with one of these characters as a
// formula. Captured usernames, passwords, and similar values are chosen by
// attackers, so such cells are prefixed with an apostrophe, which spreadsheets
// display as literal text.
const FORMULA_TRIGGER = /^[=+\-@\t\r]/;

export const csvField = (value) => {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  const text = value === null || value === undefined ? '' : String(value);
  const safe = FORMULA_TRIGGER.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
};

export const toCsv = (header, rows) => [header, ...rows]
  .map((row) => row.map(csvField).join(','))
  .join('\r\n');

// The byte order mark makes spreadsheet applications read the file as UTF-8.
const BYTE_ORDER_MARK = String.fromCharCode(0xfeff);

export const downloadCsv = (filename, header, rows) => {
  const blob = new Blob([BYTE_ORDER_MARK, toCsv(header, rows)], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
};
