// Runs the visual suite inside the pinned Playwright container.
//
// Screenshot baselines are only comparable when the browser build, system
// fonts, and font rasterizer are identical, so CI and local runs both render
// in this image instead of on the host.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const PLAYWRIGHT_VERSION = '1.66.1';
const IMAGE =
  `mcr.microsoft.com/playwright:v${PLAYWRIGHT_VERSION}-noble` +
  '@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199';

const NODE_MODULES_VOLUME = 'odp-dashboard-visual-node-modules';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function installedPlaywrightVersion() {
  const manifest = resolve(root, 'node_modules/@playwright/test/package.json');
  try {
    return JSON.parse(readFileSync(manifest, 'utf8')).version;
  } catch {
    return null;
  }
}

const installed = installedPlaywrightVersion();
if (installed === null) {
  console.error('Install dependencies with "npm ci" before running the visual suite.');
  process.exit(1);
}
if (installed !== PLAYWRIGHT_VERSION) {
  console.error(
    `@playwright/test ${installed} does not match the container image for ${PLAYWRIGHT_VERSION}. ` +
      'Update PLAYWRIGHT_VERSION and IMAGE in scripts/run-visual-suite.mjs, then regenerate and review the baselines.',
  );
  process.exit(1);
}

const args = ['run', '--rm', '--ipc=host', '--volume', `${root}:/work`, '--workdir', '/work', '--env', 'HOME=/tmp'];
// Files written to the bind mount should belong to the invoking user. Windows
// has no numeric user to map, and Docker Desktop handles ownership itself.
if (typeof process.getuid === 'function') {
  args.push('--user', `${process.getuid()}:${process.getgid()}`);
}
if (process.env.CI) {
  args.push('--env', `CI=${process.env.CI}`);
}
const playwright = ['npx', 'playwright', 'test', '--config', 'playwright.visual.config.js'];
if (process.platform === 'linux') {
  args.push(IMAGE, ...playwright, ...process.argv.slice(2));
} else {
  // The host's node_modules holds native packages built for the host, which the
  // Linux container cannot load. A named volume takes its place there and is
  // installed from the lockfile, again whenever the lockfile changes.
  const install =
    'cmp -s package-lock.json node_modules/.visual-suite-lock || ' +
    '{ npm ci --no-audit --no-fund && cp package-lock.json node_modules/.visual-suite-lock; }';
  args.push('--volume', `${NODE_MODULES_VOLUME}:/work/node_modules`);
  args.push(IMAGE, 'sh', '-c', `${install} && exec ${playwright.join(' ')} "$@"`, 'sh', ...process.argv.slice(2));
}

const result = spawnSync('docker', args, { stdio: 'inherit' });
if (result.error) {
  console.error(`Could not start Docker: ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
