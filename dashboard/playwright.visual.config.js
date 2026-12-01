import { defineConfig, devices } from '@playwright/test';

const widths = [320, 390, 768, 1024, 1440, 1920];

export default defineConfig({
  testDir: './e2e',
  testMatch: ['visual-quality.spec.js', 'accessibility.spec.js'],
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: [
    ['list'],
    ['html', { open: 'never', outputFolder: 'playwright-report/visual' }],
    ['junit', { outputFile: 'test-results/visual.xml' }],
  ],
  snapshotPathTemplate: '{testDir}/__screenshots__/{arg}{ext}',
  expect: {
    timeout: 10_000,
    toHaveScreenshot: {
      animations: 'allow',
      caret: 'hide',
      maxDiffPixelRatio: 0.02,
      threshold: 0.2,
    },
  },
  timeout: 45_000,
  use: {
    ...devices['Desktop Chrome'],
    baseURL: 'http://127.0.0.1:4173',
    colorScheme: 'light',
    locale: 'en-US',
    reducedMotion: 'reduce',
    screenshot: 'only-on-failure',
    serviceWorkers: 'block',
    timezoneId: 'UTC',
    trace: 'retain-on-failure',
  },
  projects: [
    {
      name: 'visual-desktop',
      grepInvert: /@responsive/,
      use: { viewport: { width: 1440, height: 1000 } },
    },
    ...widths.map((width) => ({
      name: `responsive-${width}`,
      grep: /@responsive/,
      use: { viewport: { width, height: width <= 390 ? 844 : 1000 } },
    })),
  ],
  webServer: {
    command: 'npm run start -- --host 127.0.0.1 --port 4173',
    env: { VITE_API_URL: 'http://quality-api.test', VITE_ENVIRONMENT: 'testing' },
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
    url: 'http://127.0.0.1:4173/login',
  },
});
