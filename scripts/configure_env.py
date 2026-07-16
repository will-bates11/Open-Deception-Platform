"""Create a safe development environment file on Windows, Linux, or macOS."""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE = ROOT / ".env.example"
DEFAULT_OUTPUT = ROOT / ".env"
SECRET_PREFIX = "JWT_SECRET_KEY="


def configure_environment(template: Path, output: Path, *, force: bool = False) -> bool:
    """Create an environment file with a generated JWT secret.

    Returns true when a file was created and false when an existing file was
    preserved.
    """
    if output.exists() and not force:
        return False

    lines = template.read_text(encoding="utf-8").splitlines()
    secret = secrets.token_urlsafe(32)
    replaced = False
    for index, line in enumerate(lines):
        if line.startswith(SECRET_PREFIX):
            lines[index] = f"{SECRET_PREFIX}{secret}"
            replaced = True
            break
    if not replaced:
        raise ValueError(f"{template} does not define JWT_SECRET_KEY")

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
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
    else:
        print(f"Preserved existing {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
