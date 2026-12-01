# Dashboard testing

Run frontend checks from the `dashboard` directory:

```text
npm ci
npm run lint
npm run test:coverage
npm run build
npm run quality:budgets
npm run e2e:visual
```

The deterministic visual suite starts its own local Vite server and uses fixed API fixtures. It runs inside a pinned Playwright container, so it needs Docker but not the Compose stack. Baseline review and performance-budget policy are documented in [QUALITY_GATES.md](QUALITY_GATES.md). The same command runs the accessibility checks described in [ACCESSIBILITY.md](ACCESSIBILITY.md).

The browser suite uses Chromium against the real Compose API and dashboard. From the repository root, start a clean stack, then run the suite from `dashboard`:

```text
docker compose up -d --build --wait --wait-timeout 180
npm run e2e:install
npm run e2e
```

Stop and remove the test stack when the run is complete:

```text
docker compose down -v
```

The real-platform browser suite covers login, logout, dashboard rendering, asset deployment and removal, alert investigation, settings persistence, session expiry, automated WCAG A and AA checks, and a zero-console-error and zero-failed-request happy path. It signs in as `admin` with the password in the `ADMIN_PASSWORD` environment variable, which must match the value in `.env`, and reserves port `10009` for its temporary HTTP honeypot.

Failure screenshots, the local HTML report, and JUnit results are written under `playwright-report` and `test-results`. CI publishes only screenshots and JUnit results. DOM snapshots, browser traces, videos, Compose logs, and the HTML report are excluded from CI artifacts so request bodies and session data are not published.
