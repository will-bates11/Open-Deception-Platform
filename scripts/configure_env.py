"""Create a safe development environment file on Windows, Linux, or macOS."""

from __future__ import annotations

import argparse
import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE = ROOT / ".env.example"
DEFAULT_OUTPUT = ROOT / ".env"
SECRET_PREFIX = "JWT_SECRET_KEY="
# Template lines that receive a generated value. A commented template line is
# replaced by an active assignment.
GENERATED_PASSWORDS = ("ADMIN_PASSWORD", "VIEWER_PASSWORD", "GF_ADMIN_PASSWORD")


def _assign(lines: list[str], name: str, value: str) -> bool:
    for index, line in enumerate(lines):
        if line.startswith(f"{name}=") or line.replace(" ", "").startswith(f"#{name}="):
            lines[index] = f"{name}={value}"
            return True
    return False


def configure_environment(template: Path, output: Path, *, force: bool = False) -> bool:
    """Create an environment file with generated secrets.

    The JWT signing key and the initial administrator, viewer, and Grafana
    passwords are random, so no deployment starts with a value published in the
    repository. The file is created readable by its owner only.

    Returns true when a file was created and false when an existing file was
    preserved.
    """
    if output.exists() and not force:
        return False

    lines = template.read_text(encoding="utf-8").splitlines()
    if not _assign(lines, "JWT_SECRET_KEY", secrets.token_urlsafe(32)):
        raise ValueError(f"{template} does not define JWT_SECRET_KEY")
    for name in GENERATED_PASSWORDS:
        if not _assign(lines, name, secrets.token_urlsafe(18)):
            lines.append(f"{name}={secrets.token_urlsafe(18)}")

    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    os.chmod(output, 0o600)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", type=Path, default=DEFAULT_TEMPLATE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--force", action="store_true", help="replace an existing output file")
    args = parser.parse_args()

    created = configure_environment(args.template, args.output, force=args.force)
    if created:
        print(f"Created {args.output} with a random JWT_SECRET_KEY")
        print("Generated ADMIN_PASSWORD, VIEWER_PASSWORD, and GF_ADMIN_PASSWORD are stored in that file.")
    else:
        print(f"Preserved existing {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
