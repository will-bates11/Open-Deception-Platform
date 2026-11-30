# Container build and runtime policy

Container inputs are pinned and intentionally narrow. Every base and third-party service image uses a readable version plus a multi-platform digest. Updating a version requires reviewing the upstream release, replacing the digest, rebuilding every affected image without cache, and rerunning the vulnerability and runtime smoke checks.

## Reproducible dependencies

The API installs `requirements.lock` with `--require-hashes`. Standalone honeypots with third-party packages have a local `requirements.in` and generated `requirements.lock`; their Dockerfiles also require hashes. Regenerate one of those files with:

```shell
python -m piptools compile --generate-hashes --strip-extras --no-emit-index-url --output-file honeypots/TYPE_honeypot/requirements.lock honeypots/TYPE_honeypot/requirements.in
```

The dashboard uses `npm ci` with the committed `package-lock.json`.

## Build contexts

The dashboard context is an allowlist containing only runtime configuration, lockfiles, and application source. Each standalone honeypot has a `Dockerfile.dockerignore` allowlist so a repository-root build sends only its implementation, shared base class, reactor helper, runner, and lockfile.

Build a standalone image from the repository root:

```shell
docker build -f honeypots/http_honeypot/Dockerfile -t odp-http:local .
```

## Runtime restrictions

Images declare numeric non-root users and health checks. Compose additionally applies read-only root filesystems, bounded temporary filesystems, dropped Linux capabilities, disabled privilege escalation, and init-based signal forwarding. Persistent data is limited to the named API, Prometheus, and Grafana volumes.

Validate the declarations and exercise the images with:

```shell
python scripts/validate_container_policy.py
python scripts/standalone_image_smoke.py odp-dns:ci odp-ftp:ci odp-http:ci odp-mysql:ci odp-smtp:ci odp-ssh:ci odp-telnet:ci
```

CI reports image sizes against explicit upper bounds and scans all built images for fixed high and critical vulnerabilities with a pinned Trivy image.

The API image contains the bundled `plugins/` directory, so the SIEM integration loads in any deployment of the image. Docker Compose bind mounts `./plugins` over it; mount another directory at `/app/plugins`, or set `PLUGIN_DIR`, to run a custom plugin set. `GET /plugins` reports a warning when `SIEM_WEBHOOK_URL` is set but the SIEM plugin is not loaded.

## Dashboard image

The dashboard image serves the built application with nginx as an unprivileged user on port 3000.

- **API address.** `API_URL` is the address browsers use to reach the API. It is applied when the container starts, so one image serves every environment; Docker Compose sets it from `DASHBOARD_API_URL` (default `http://localhost:5000`). The value must be an `http://` or `https://` URL and is rejected otherwise. The API must list the dashboard origin in `CORS_ORIGINS`.
- **Security headers.** Every response carries a `Content-Security-Policy` that allows scripts only from the dashboard origin, limits connections to the dashboard and the configured API origin, and forbids framing, together with `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`. The nginx version is not disclosed.
- **Transfer.** Text assets are gzip compressed. Content-hashed files under `/assets/` are cached as immutable; `index.html` is revalidated and `/config.js` is never cached.

`nginx/nginx.conf` in the repository root is a reference configuration for a TLS-terminating reverse proxy in front of the stack. It is not used by Docker Compose.
