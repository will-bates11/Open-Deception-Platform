# API deprecation policy

Deprecated API routes remain functional for a documented compatibility window. During that window they preserve the canonical route's authorization, rate limit, audit event, success response, and error response. Every deprecated response includes:

- `Deprecation: true`
- a `Sunset` date in HTTP-date format
- a `Link` header naming the canonical successor

The server also writes an `audit deprecated_endpoint` warning so operators can identify clients that still require migration.

## Asset lifecycle routes

| Deprecated route | Canonical route | Sunset |
| --- | --- | --- |
| `POST /assets/deploy` | `POST /assets` | October 15, 2026 |
| `POST /assets/remove` with `{"id":"ASSET_ID"}` | `DELETE /assets/ASSET_ID` | October 15, 2026 |

The deprecated routes are scheduled for removal in the first release after October 15, 2026. The dashboard, CLI, examples, and automated lifecycle suites use the canonical routes now.

Deploy request bodies do not change during migration:

```json
{
  "type": "http",
  "config": {
    "host": "127.0.0.1",
    "port": 8080
  }
}
```

Removal moves the asset identifier from a JSON body into the URL path. Clients must URL-encode the identifier before constructing that path.
