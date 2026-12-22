# Dashboard quality gates

The dashboard has deterministic visual, responsive, accessibility-media, bundle, loading, rendering, and interaction gates. These checks run independently from the real-platform browser smoke suite so approved UI states do not depend on live event timing or host data.

## Visual baseline policy

`npm run e2e:visual` compares the current dashboard with committed Chromium baselines under `e2e/__screenshots__`. The suite fixes time, timezone, locale, API responses, animation behavior, and test ordering.

Screenshots are only comparable when the browser build, the installed fonts, and the font rasterizer are identical. `npm run e2e:visual` and `npm run e2e:visual:update` therefore run the suite inside the Playwright container pinned in `scripts/run-visual-suite.mjs`, which needs Docker, and CI uses the same command. On Windows and macOS the container installs its own packages from the lockfile into the Docker volume `odp-dashboard-visual-node-modules`, because native packages installed on the host cannot load in the Linux container; removing that volume forces a clean install. The interface font, Inter, ships with the dashboard under `src/assets/fonts` instead of being taken from the viewer's machine, so text has the same metrics for every user and in every test run. `npm run e2e:visual:host` runs the suite with the browser installed on the host for quick iteration; its screenshot comparisons are not authoritative and its output must not be committed as baselines.

When `@playwright/test` is upgraded, update the version and image digest in `scripts/run-visual-suite.mjs`, regenerate the baselines, and review them as an intentional visual change.

Approved full-route baselines cover login, dashboard, assets, alerts, and settings in light and dark themes. Dashboard baselines also cover 320, 390, 768, 1024, 1440, and 1920 pixel widths. Component baselines cover loading, empty, populated, server error, stale, offline, and permission-denied states. Forced-colors and reduced-motion checks protect accessibility media behavior.

When a visual change is intentional:

1. Run `npm run e2e:visual` and inspect the failure diff.
2. Run `npm run e2e:visual:update` to generate candidate baselines.
3. Review every changed PNG at its named theme, viewport, route, or state.
4. Commit only the baselines that match the approved design change.

Never update snapshots only to make CI pass. An unexplained baseline change is a regression until reviewed.

## Accessibility gate

`e2e/accessibility.spec.js` runs with the visual suite and checks WCAG 2.2 A and AA rules on every route, state, role, and dialog, together with structure, reflow, zoom, text spacing, keyboard operation, and focus visibility. A violation fails CI. Coverage, the manual test scripts, and their execution record are in [ACCESSIBILITY.md](ACCESSIBILITY.md).

## Performance budgets

`quality-budgets.json` is the source of truth. `npm run quality:budgets` measures the production build in `dist/assets` and fails when raw or gzip JavaScript, CSS, or total asset bytes exceed their limits. It also limits the JavaScript the sign-in page must download before it renders (`initialJavascriptBytes`, the entry module and its static imports) and the size of the largest single chunk (`maxChunkBytes`).

The real-platform browser suite counts the data requests made while the overview loads in the production build and fails when any endpoint is requested more often than `requests.overviewLoadPerEndpoint`.

The visual Playwright suite enforces route readiness and route interaction budgets against deterministic fixtures. It also renders 250 assets and 750 alerts, and pages through the alert queue beyond its first 500 events, then checks collection readiness and filter interaction latency. These volumes are deliberately above normal compact dashboard views so growth is caught before operator workflows become sluggish.

Budget increases require the same review as a baseline change. The pull request must explain the measured regression, why optimization is not appropriate, and the user impact of the new limit.

### Budget history

| Limit | Change | Reason |
| --- | --- | --- |
| `javascriptGzipBytes` | 192000 to 195000 | The limit was set at the measured size of the bundle, so every functional change failed it: runtime API address resolution, safe CSV export, keyboard sorting, and server-side alert filtering together add about 650 gzip bytes. A search for unused exports found none that the bundler does not already remove, and the remaining weight is the framework and charting dependencies. The new limit leaves about 1.2 percent of headroom. Reducing what the first page load downloads through route-level code splitting, and budgeting the initial chunk separately, is tracked in issue #114. |
| `totalAssetBytes` | 745000 to 795000 | The Inter variable font (Latin subset, 48 KB) is now bundled. The stylesheet named Inter but never loaded it, so each machine fell back to a different system font, layouts shifted between platforms, and the visual baselines could not be reproduced. The font is loaded with `font-display: swap`, is cached as an immutable asset, and does not block first render. |
| `initialJavascriptBytes`, `maxChunkBytes` | new, 200000 and 500000 | Routes load on demand, so the sizes that matter are what the sign-in page must download (measured 199140 bytes, previously the whole 650 kB bundle) and the largest single chunk (measured 367779 bytes, the overview with its charting library). |
| `javascriptBytes`, `javascriptGzipBytes`, `cssGzipBytes`, `totalAssetBytes` | 655000 to 665000, 195000 to 205000, 16000 to 22000, 795000 to 800000 | These sum every emitted file. Splitting one bundle into per-route files adds a small wrapper to each and compresses each file on its own, so the sums rise by about 5 kB uncompressed and 8 kB of JavaScript and 5 kB of CSS compressed, while no page downloads all of the files. Uncompressed CSS is unchanged. |
| `javascriptBytes`, `javascriptGzipBytes`, `cssBytes`, `totalAssetBytes` | 665000 to 690000, 205000 to 212000, 88000 to 91000, 800000 to 830000 | The administration workspace (preferences, platform health, integrations, accounts) is new functionality of about 25 kB of JavaScript and 2.5 kB of CSS. It is in its own chunk that loads only when Settings is opened, so the sign-in page (`initialJavascriptBytes`, measured 196449) and the largest chunk (`maxChunkBytes`, measured 367123) are unchanged and keep their limits. |
| `javascriptBytes`, `javascriptGzipBytes`, `totalAssetBytes` | 690000 to 790000, 212000 to 236000, 830000 to 930000 | Dependency updates. recharts 3.11 and the packages it brings in add about 76 kB to the overview chunk, and react-router 7.18.8 with the other minor updates adds about 13 kB across the remaining files. The application code is unchanged in size and already imports only the chart components it renders, so there is nothing of its own to trim; the alternative is staying on recharts 3.7. The growth is in the overview chunk, which loads after sign-in and is cached as an immutable asset. The sign-in page (`initialJavascriptBytes`, measured 198256) and the largest chunk (`maxChunkBytes`, measured 456882) stay within their unchanged limits. The new limits leave about 2 percent of headroom over the measured 773913, 231171, and 911870 bytes. |

## Production smoke policy

The real-platform Playwright suite runs against the production dashboard container and API. Its happy path fails on browser console errors or failed network requests in addition to checking login, dashboard data, settings persistence, and logout.

CI publishes failure screenshots and JUnit results. It does not publish traces, DOM snapshots, videos, session data, or request bodies.
