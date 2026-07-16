import { gzipSync } from 'node:zlib';
import { readFile, readdir, stat } from 'node:fs/promises';
import { dirname, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const DIST_ASSETS = join(ROOT, 'dist', 'assets');
const budgets = JSON.parse(await readFile(join(ROOT, 'quality-budgets.json'), 'utf8'));

const files = [];
for (const name of await readdir(DIST_ASSETS)) {
  const path = join(DIST_ASSETS, name);
  if ((await stat(path)).isFile()) files.push({ name, path });
}

const totals = {
  javascriptBytes: 0,
  javascriptGzipBytes: 0,
  cssBytes: 0,
  cssGzipBytes: 0,
  totalAssetBytes: 0,
};

for (const file of files) {
  const content = await readFile(file.path);
  const bytes = content.byteLength;
  const gzipBytes = gzipSync(content).byteLength;
  totals.totalAssetBytes += bytes;
  if (extname(file.name) === '.js') {
    totals.javascriptBytes += bytes;
    totals.javascriptGzipBytes += gzipBytes;
  } else if (extname(file.name) === '.css') {
    totals.cssBytes += bytes;
    totals.cssGzipBytes += gzipBytes;
  }
}

const failures = Object.entries(budgets.bundle)
  .filter(([metric, limit]) => totals[metric] > limit)
  .map(([metric, limit]) => `${metric}: ${totals[metric]} bytes exceeds ${limit} bytes`);

console.log(JSON.stringify({ budgets: budgets.bundle, measured: totals }, null, 2));
if (failures.length) {
  console.error(`Dashboard bundle budgets failed:\n- ${failures.join('\n- ')}`);
  process.exit(1);
}
