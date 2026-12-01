# Dashboard accessibility

The dashboard targets WCAG 2.2 level AA for every supported workflow: signing in, reading the overview, deploying and operating assets, investigating alerts, and using the settings sections. Accessibility is a release requirement. The automated checks below run in CI on every change, and a failure blocks the build in the same way as a failing test.

## Automated checks

`npm run e2e:visual` runs `e2e/accessibility.spec.js` together with the visual suite, against fixed test data in a pinned browser. `npm run e2e` repeats the rule scan against the real platform.

| Area | What is checked | Success criteria |
| --- | --- | --- |
| Rule scan | axe-core with the WCAG 2.0, 2.1, and 2.2 A and AA rule sets on the sign-in page, every route, and every settings section, in the light and dark themes; on the overview, assets, and alerts routes in the loading, empty, error, offline, and permission-denied states; as a viewer; and with each dialog, drawer, menu, and form error open | 1.1.1, 1.3.1, 1.4.3, 2.4.2, 2.5.8, 3.3.1, 3.3.2, 4.1.2 and the other criteria axe covers |
| Structure | One banner, one main region, a named primary navigation, a skip link, a page language, a descriptive title, exactly one top-level heading, and no skipped heading level, on every route | 1.3.1, 2.4.1, 2.4.2, 2.4.6, 3.1.1 |
| Reflow | No horizontal scrolling on any route at 320, 390, 768, 1024, 1440, and 1920 CSS pixels | 1.4.10 |
| Zoom | Every route laid out as a 1280 pixel window at 200 percent zoom: no horizontal scrolling, and navigation still reachable | 1.4.4 |
| Text spacing | Every route at every width with line height 1.5, paragraph spacing 2 em, letter spacing 0.12 em, and word spacing 0.16 em: no horizontal scrolling and content still present | 1.4.12 |
| Keyboard | The skip link; a deployment started, stepped through, and cancelled without a pointer; an alert opened and closed; settings sections with the arrow, Home, and End keys; focus kept inside open dialogs and returned to the trigger afterwards | 2.1.1, 2.1.2, 2.4.3 |
| Focus | Each control reached with Tab on the overview, assets, alerts, and settings routes is scrolled into view, is not covered by another layer, and shows a focus indicator | 2.4.7, 2.4.11 |
| Status messages | Saved preferences and the state of the alert stream are exposed as live regions | 4.1.3 |
| Color independence | Every health and asset state has a text label, and health states also an icon | 1.4.1 |
| Charts | The activity chart has a text summary and a data table with the same values | 1.1.1, 1.3.1 |
| Motion | Nonessential animation is removed when reduced motion is requested (visual suite) | 2.3.3 |
| Authentication | Sign-in fields declare `username` and `current-password` for password managers and accept paste | 3.3.8 |
| High contrast | Forced-colors rendering of assets and the component reference (visual suite) | 1.4.11 |

Unit tests cover the same behavior at component level: form errors are tied to their fields with `aria-invalid` and `aria-describedby`, dialogs restore focus on Escape, and tables keep row and column headers.

## Manual test scripts

Automated rules find roughly a third to a half of accessibility problems. The two scripts below cover what they cannot judge: whether the order, names, and announcements make sense to a person. Run both before a release that changes the interface, with the stack from `docker compose up` and an administrator account.

### Keyboard script

Use only the keyboard. Unplug or ignore the pointer.

1. Load the sign-in page. Press Tab. Focus goes to the username field, then the password field, the show-password control, and the sign-in button, each with a visible indicator. Submit an empty form: the error is announced in text next to the form and focus stays in the form.
2. Sign in. Press Tab once: the "Skip to main content" link appears. Press Enter: focus moves to the main region and the next Tab goes to the first control of the page, not the navigation.
3. Press Ctrl+K. The command palette opens with focus in its search field. Type "alerts", press Enter: the alerts route opens. Press Ctrl+K and then Escape: the palette closes and focus returns to where it was.
4. On Assets, Tab to "Deploy New Asset" and press Enter. Choose a protocol with the arrow keys, press Tab to "Continue" and Enter, enter a port, continue, and deploy. Focus never leaves the dialog while it is open. After it closes, focus is on "Deploy New Asset".
5. On the new asset, open "Inspect" with Enter, read the drawer, and close it with Escape. Focus returns to "Inspect". Remove the asset: the confirmation dialog takes focus, and Escape cancels without removing.
6. On Alerts, type in the search field, change each filter with the arrow keys, and move through the pages with "Next" and "Previous". Open an event with Enter, switch its sections, and close it with Escape.
7. On Settings, move between the sections with the left and right arrow keys, Home, and End. Change each preference. In Accounts, create an account, set its password, and deactivate it, confirming and cancelling each dialog once.
8. Narrow the window to 320 pixels or zoom to 400 percent. Open the navigation with its menu button, move through it, and close it with Escape. Repeat step 6.

Pass when every step can be completed, focus is always visible and never trapped outside a dialog, and no content requires horizontal scrolling.

### Screen reader script

Use NVDA with Firefox or Chrome on Windows, or VoiceOver with Safari on macOS.

1. Sign-in page: the page title and the heading "Sign in to your workspace" are announced. Both fields are announced with their labels. After a wrong password the error text is announced without moving focus.
2. Overview: list the landmarks. Expect banner, primary navigation, and main. List the headings: one level 1 heading, then sections in order. The asset, event, high-severity, and source tiles are each read as a label with its value. The activity chart is announced as a figure named "Activity trend" with a summary sentence; expand "View activity data table" and read the table by row and column, including its caption.
3. Assets: each asset is read with its protocol, identifier, and state in words ("Running", "Stopped", "Needs Attention"). Start a deployment: the dialog title is announced on opening, each step heading is announced when it changes, and "Preflight passed" or the reason for a block is announced.
4. Alerts: the state of the live stream is announced when it changes ("Live stream", "Reconnecting", "Polling every 10s"). The table is read with column headers. In the detail drawer the severity, evidence fields, and the note that credential values are restricted are read in order.
5. Settings: changing a preference announces "saved". In Platform health each dependency is read as name, explanation, and state in words. In Accounts the table is read with headers, form errors are announced with their field, and confirmation dialogs announce their title and question.
6. Throughout: icon-only buttons have names, no control is announced as "button" or "link" alone, and nothing is announced that is not on screen.

Pass when every item is announced as described and no information is available only visually.

## Execution record

| Date | Check | How it was run | Result |
| --- | --- | --- | --- |
| 2026-12-01 | Automated checks | `npm run e2e:visual` in the pinned browser container, all breakpoints | Pass |
| 2026-12-01 | Rule scan on the real platform | `npm run e2e` against the Compose stack | Pass |
| 2026-12-01 | Keyboard script, steps 2 to 7 | Driven by the browser automation in `e2e/accessibility.spec.js` and `e2e/platform.spec.js`, which sends real key events | Pass |
| Not yet run | Keyboard script, steps 1 and 8, by a person | Manual | Outstanding, accepted by the maintainer on 2026-12-01 |
| Not yet run | Screen reader script with NVDA or VoiceOver | Manual, needs assistive technology and a person to listen | Outstanding, accepted by the maintainer on 2026-12-01 |

The two outstanding manual runs were accepted when the accessibility work was closed. They have not been performed. Run them before the next release that changes the interface and replace these rows with the results.

Add a row for each manual run with the date, the browser and assistive technology versions, and any defect found. A defect is filed as an issue and blocks the release until it is fixed or explicitly accepted.

## Reporting a problem

Open an issue that names the route, the assistive technology or input method, what was expected, and what happened. Barriers in the supported workflows are treated as defects, not enhancements.
