# API deprecation policy

Deprecated API routes remain functional for a documented compatibility window. During that window they preserve the canonical route's authorization, rate limit, audit event, success response, and error response. Every deprecated response includes:

- `Deprecation: true`
- a `Sunset` date in HTTP-date format
- a `Link` header naming the canonical successor

The server also writes an `audit deprecated_endpoint` warning so operators can identify clients that still require migration. After the sunset date a deprecated route is removed and no longer served.

No routes are deprecated at present.

## Removed routes

| Removed route | Replacement | Sunset | Status |
| --- | --- | --- | --- |
| `POST /assets/deploy` | `POST /assets` | October 15, 2026 | Removed |
| `POST /assets/remove` with `{"id":"ASSET_ID"}` | `DELETE /assets/ASSET_ID` | October 15, 2026 | Removed |

Requests to the removed routes are answered like any other unknown route and are no longer part of the OpenAPI document. The dashboard, CLI, examples, and automated lifecycle suites use the canonical routes.

Deploy request bodies are the same on the canonical route:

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
