"""Interactive API documentation pages.

FastAPI's built-in pages load their viewer from a public CDN and render blank
when it cannot be reached, which is the normal situation for a sensor placed on
a network without outbound access. These pages load the same viewers, tell the
reader when the viewer could not be loaded and where the schema is, and carry a
Content Security Policy that allows only the origins they use.
"""

import base64
import hashlib
import html
import json

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

ASSET_ORIGIN = "https://cdn.jsdelivr.net"
SWAGGER_SCRIPT_URL = f"{ASSET_ORIGIN}/npm/swagger-ui-dist@5/swagger-ui-bundle.js"
SWAGGER_STYLE_URL = f"{ASSET_ORIGIN}/npm/swagger-ui-dist@5/swagger-ui.css"
REDOC_SCRIPT_URL = f"{ASSET_ORIGIN}/npm/redoc@2/bundles/redoc.standalone.js"

# Shows the notice when a script or stylesheet fails to load. Resource load
# errors do not bubble, so the listener is registered for the capture phase.
_FALLBACK_SCRIPT = """
window.addEventListener('error', function (event) {
  var target = event.target;
  if (target && (target.tagName === 'SCRIPT' || target.tagName === 'LINK')) {
    document.getElementById('docs-unavailable').hidden = false;
  }
}, true);
"""

_PAGE_STYLE = """
body { margin: 0; padding: 0; }
#docs-unavailable { font: 16px/1.5 system-ui, sans-serif; max-width: 40rem; margin: 3rem auto; padding: 0 1.5rem; }
"""


def _swagger_script(openapi_url: str) -> str:
    return f"""
if (window.SwaggerUIBundle) {{
  window.SwaggerUIBundle({{
    url: {json.dumps(openapi_url)},
    dom_id: '#swagger-ui',
    layout: 'BaseLayout',
    deepLinking: true,
    showExtensions: true,
    showCommonExtensions: true,
    presets: [window.SwaggerUIBundle.presets.apis, window.SwaggerUIBundle.SwaggerUIStandalonePreset],
  }});
}}
"""


def _source_hash(source: str) -> str:
    """Return the Content Security Policy hash source for an inline block."""
    digest = hashlib.sha256(source.encode("utf-8")).digest()
    return f"'sha256-{base64.b64encode(digest).decode('ascii')}'"


def _notice(openapi_url: str) -> str:
    link = html.escape(openapi_url, quote=True)
    return (
        '<div id="docs-unavailable" role="alert" hidden>'
        "<h1>Documentation viewer unavailable</h1>"
        f"<p>The viewer could not be loaded from {html.escape(ASSET_ORIGIN.removeprefix('https://'))}. "
        "This usually means this browser has no access to the public internet.</p>"
        f'<p>The API schema itself is served by this API at <a href="{link}">{link}</a> '
        "and can be opened in any OpenAPI viewer.</p>"
        "</div>"
    )


def _policy(inline_scripts: list[str], *, worker: bool) -> str:
    script_sources = " ".join([ASSET_ORIGIN, *(_source_hash(script) for script in inline_scripts)])
    directives = [
        "default-src 'none'",
        f"script-src {script_sources}",
        # Both viewers set styles from script, which a hash cannot cover.
        f"style-src {ASSET_ORIGIN} 'unsafe-inline'",
        # ReDoc also requests a vendor logo from its own CDN. It is decorative, so
        # that origin is not allowed and the request is blocked.
        "img-src 'self' data:",
        "font-src data:",
        "connect-src 'self'",
        "base-uri 'none'",
        "form-action 'none'",
        "frame-ancestors 'none'",
    ]
    if worker:
        # ReDoc searches the schema in a worker it builds from a blob.
        directives.append("worker-src blob:")
    return "; ".join(directives)


def swagger_page(title: str, openapi_url: str) -> HTMLResponse:
    """Return the Swagger UI page."""
    init_script = _swagger_script(openapi_url)
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>{_PAGE_STYLE}</style>
<script>{_FALLBACK_SCRIPT}</script>
<link rel="stylesheet" href="{SWAGGER_STYLE_URL}">
</head>
<body>
{_notice(openapi_url)}
<div id="swagger-ui"></div>
<script src="{SWAGGER_SCRIPT_URL}"></script>
<script>{init_script}</script>
</body>
</html>
"""
    policy = _policy([_FALLBACK_SCRIPT, init_script], worker=False)
    return HTMLResponse(body, headers={"Content-Security-Policy": policy})


def redoc_page(title: str, openapi_url: str) -> HTMLResponse:
    """Return the ReDoc page."""
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>{_PAGE_STYLE}</style>
<script>{_FALLBACK_SCRIPT}</script>
</head>
<body>
{_notice(openapi_url)}
<noscript>ReDoc requires JavaScript. The API schema is at {html.escape(openapi_url)}.</noscript>
<redoc spec-url="{html.escape(openapi_url, quote=True)}"></redoc>
<script src="{REDOC_SCRIPT_URL}"></script>
</body>
</html>
"""
    policy = _policy([_FALLBACK_SCRIPT], worker=True)
    return HTMLResponse(body, headers={"Content-Security-Policy": policy})


def register_documentation_pages(app: FastAPI, openapi_url: str = "/openapi.json") -> None:
    """Serve ``/docs`` and ``/redoc`` for an application that publishes its schema."""

    @app.get("/docs", include_in_schema=False)
    async def swagger_documentation() -> HTMLResponse:
        return swagger_page(f"{app.title} - Swagger UI", openapi_url)

    @app.get("/redoc", include_in_schema=False)
    async def redoc_documentation() -> HTMLResponse:
        return redoc_page(f"{app.title} - ReDoc", openapi_url)
