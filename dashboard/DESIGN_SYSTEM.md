# Open Deception Platform design system

This design system provides the shared visual and interaction foundation for the operator dashboard. The living reference is available at `/design-system` after authentication.

## Principles

- Prefer calm, high-signal layouts over decorative density.
- Communicate status with text or icons in addition to color.
- Use semantic tokens and shared components instead of route-specific values.
- Keep focus visible, preserve focus through overlays, and support keyboard operation.
- Show loading, empty, partial, stale, offline, success, and error states honestly.
- Honor reduced-motion and increased-contrast preferences.

## Tokens

Tokens live in `src/styles/tokens.css` and load globally from `src/index.css`.

Use semantic tokens such as `--color-surface`, `--color-text`, `--color-primary`, and `--color-danger`. Do not use raw palette values in product components. Compatibility aliases support existing routes while they migrate to the new component system.

The token groups cover:

- Typography and line height
- Spacing and control density
- Radius, elevation, focus, motion, and breakpoints
- Canvas, surfaces, borders, overlays, and text hierarchy
- Primary interactions and operational status
- Six chart series plus chart grid color
- Light, dark, increased-contrast, reduced-motion, and forced-color behavior

CSS custom properties cannot be used directly in media query conditions. Breakpoint tokens document the approved values, while component media queries use their matching fixed values: 30rem, 48rem, 64rem, and 90rem.

## Components

| Component | Use |
| --- | --- |
| `AppShell` | Product identity, responsive navigation, route context, commands, status, and session controls |
| `Button` | Primary, secondary, danger, ghost, disabled, and loading actions |
| `Field`, `Input`, `Select`, `Textarea` | Persistent labels, guidance, validation, and errors |
| `Switch` | Immediate binary preferences or configuration |
| `Badge` | Compact categories and statuses with optional icons |
| `StatusIndicator` | Operational status paired with icon and text |
| `Card` | Group related content and actions |
| `DataTable` | Responsive tabular data with a required accessible caption |
| `Tabs` | Related panels with arrow, Home, and End key support |
| `Tooltip` | Supplemental information available on hover and focus |
| `Banner` | Inline success, warning, error, and informational feedback |
| `Modal` | Blocking decisions with focus trap and focus restoration |
| `Drawer` | Supporting detail that preserves page context |
| `Toast` | Brief action feedback announced to assistive technology |
| `SkeletonLoader` | Layout-preserving loading feedback |
| `EmptyState` and `DataState` | Honest collection and request states |

## Interaction rules

- One primary action should dominate a decision area.
- Destructive actions use the danger variant and name the affected object.
- Icon-only controls require an accessible name.
- Tooltips must not contain interactive content.
- Modal and drawer content must include at least one focusable control.
- Tables must have a caption, even when it is visually hidden.
- Error messages must explain corrective action and be programmatically connected to their control.

## Application shell

The shell uses persistent expanded navigation on wide screens, a user-controlled collapsed rail on desktop, a compact rail at the 1024 pixel layout, and a modal drawer at 768 pixels and below. Collapsed labels remain available to assistive technology, and active destinations include a check mark and `aria-current` in addition to color.

Operators can open global route search with Ctrl+K or Command+K. Route changes move focus to the main landmark, while the mobile drawer traps focus, closes with Escape, and restores focus to its trigger. The top bar exposes environment, system health, theme, role, and session context without requiring navigation to another page.

## Authentication and session experience

The sign-in route pairs product and environment context with a focused, keyboard-complete credential form. Password visibility is user controlled, authentication failures identify the next safe action, and insecure production transport prevents credential submission. Protected routes render only after the API verifies the HTTP-only cookie through `GET /auth/session`. Role and login state remain in application memory, while session storage is limited to one-time messages, a safe same-origin return path, and a non-sensitive session-observed marker. Logout revokes the server token before clearing the client session.

## Verification

Run `npm test`, `npm run lint`, `npm run build`, `npm run e2e`, and `npm run e2e:visual`. Visual coverage protects primary routes in both themes and the component reference across approved desktop, tablet, and mobile widths. Automated accessibility coverage checks primary routes and the component reference against WCAG A and AA rules.
