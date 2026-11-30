"""Validate reproducible build and runtime security policy declarations."""

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
HONEYPOT_TYPES = ("dns", "ftp", "http", "mysql", "smtp", "ssh", "telnet")
DEPENDENCY_TYPES = ("dns", "mysql", "smtp", "ssh", "telnet")


def fail(message: str, failures: list[str]) -> None:
    failures.append(message)


def main() -> int:
    failures: list[str] = []
    dockerfiles = [ROOT / "api" / "Dockerfile", ROOT / "dashboard" / "Dockerfile"] + [
        ROOT / "honeypots" / f"{name}_honeypot" / "Dockerfile" for name in HONEYPOT_TYPES
    ]
    for dockerfile in dockerfiles:
        text = dockerfile.read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.startswith("FROM ") and "@sha256:" not in line:
                fail(f"{dockerfile.relative_to(ROOT)} has an unpinned base image: {line}", failures)
        if "USER " not in text:
            fail(f"{dockerfile.relative_to(ROOT)} does not declare a runtime user", failures)
        if "HEALTHCHECK " not in text:
            fail(f"{dockerfile.relative_to(ROOT)} does not declare a health check", failures)

    dashboard_ignore = (ROOT / "dashboard" / ".dockerignore").read_text(encoding="utf-8")
    if not dashboard_ignore.startswith("*") or "!src/**" not in dashboard_ignore:
        fail("dashboard/.dockerignore must use an allowlist", failures)

    dashboard_nginx = (ROOT / "dashboard" / "nginx.conf").read_text(encoding="utf-8")
    for required in (
        "Content-Security-Policy",
        "frame-ancestors 'none'",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "server_tokens off",
        "gzip on",
        "immutable",
    ):
        if required not in dashboard_nginx:
            fail(f"dashboard/nginx.conf must configure {required}", failures)

    for name in HONEYPOT_TYPES:
        directory = ROOT / "honeypots" / f"{name}_honeypot"
        ignore = directory / "Dockerfile.dockerignore"
        if not ignore.exists() or not ignore.read_text(encoding="utf-8").startswith("**"):
            fail(f"{ignore.relative_to(ROOT)} must use an allowlist", failures)
    for name in DEPENDENCY_TYPES:
        directory = ROOT / "honeypots" / f"{name}_honeypot"
        if not (directory / "requirements.lock").exists():
            fail(f"{directory.relative_to(ROOT)}/requirements.lock is missing", failures)
        if "--require-hashes" not in (directory / "Dockerfile").read_text(encoding="utf-8"):
            fail(f"{directory.relative_to(ROOT)}/Dockerfile does not enforce lockfile hashes", failures)

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    for name, service in compose.get("services", {}).items():
        if "image" in service and "@sha256:" not in service["image"]:
            fail(f"Compose service {name} uses an unpinned image", failures)
        required = ("user", "read_only", "cap_drop", "security_opt", "healthcheck")
        for field in required:
            if field not in service:
                fail(f"Compose service {name} does not declare {field}", failures)
        if service.get("read_only") is not True:
            fail(f"Compose service {name} must use a read-only root filesystem", failures)
        if "ALL" not in service.get("cap_drop", []):
            fail(f"Compose service {name} must drop all Linux capabilities", failures)
        if not any(re.fullmatch(r"no-new-privileges(?::true)?", value) for value in service.get("security_opt", [])):
            fail(f"Compose service {name} must disable privilege escalation", failures)

    if failures:
        print("Container policy validation failed:", file=sys.stderr)
        for message in failures:
            print(f"- {message}", file=sys.stderr)
        return 1
    print(f"Validated {len(dockerfiles)} Dockerfiles and {len(compose['services'])} Compose services")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
