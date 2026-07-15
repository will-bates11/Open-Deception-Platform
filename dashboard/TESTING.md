# Dashboard testing

Run frontend checks from the `dashboard` directory:

```text
npm ci
npm run lint
npm run test:coverage
npm run build
```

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

The browser suite covers login, logout, dashboard rendering, asset deployment and removal, alert investigation, settings persistence, session expiry, and automated WCAG A and AA checks for critical routes. It uses the documented local administrator account and reserves port `10009` for its temporary HTTP honeypot.

Failure screenshots, the local HTML report, and JUnit results are written under `playwright-report` and `test-results`. CI publishes only screenshots and JUnit results. DOM snapshots, browser traces, videos, Compose logs, and the HTML report are excluded from CI artifacts so request bodies and session data are not published.
