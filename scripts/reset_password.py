"""Set an account password directly in the database.

Usage:
    python scripts/reset_password.py USERNAME [--generate] [--activate]

Use this when no administrator can sign in, or before moving a database that
was created in development to production. The script works on the database
selected by DATABASE_URL, the same one the API uses, and does not need the API
to be running. Every existing session of the account ends.
"""

from __future__ import annotations

import argparse
import getpass
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from api.auth import get_password_hash  # noqa: E402
from api.config import INSECURE_PASSWORDS  # noqa: E402
from api.database import User, get_session_factory, init_db  # noqa: E402

MIN_PASSWORD_LENGTH = 12


def reset_password(username: str, password: str, *, activate: bool = False) -> None:
    """Store a new password hash for ``username`` and end its sessions."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    if password.lower() in INSECURE_PASSWORDS or password.lower() == username.lower():
        raise ValueError("Password is too easy to guess")
    init_db()
    session = get_session_factory()()
    try:
        user = session.query(User).filter(User.username == username).first()
        if user is None:
            raise LookupError(f"User {username} does not exist")
        permissions = dict(user.permissions) if isinstance(user.permissions, dict) else {}
        permissions["token_generation"] = int(permissions.get("token_generation", 0) or 0) + 1
        user.permissions = permissions
        user.password_hash = get_password_hash(password)
        if activate:
            user.is_active = True
        session.commit()
    finally:
        session.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("username")
    parser.add_argument("--generate", action="store_true", help="generate a random password and print it once")
    parser.add_argument("--activate", action="store_true", help="also reactivate a deactivated account")
    args = parser.parse_args(argv)

    if args.generate:
        password = secrets.token_urlsafe(18)
    else:
        password = getpass.getpass("New password: ")
        if password != getpass.getpass("Repeat new password: "):
            print("Passwords do not match", file=sys.stderr)
            return 1
    try:
        reset_password(args.username, password, activate=args.activate)
    except (LookupError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    if args.generate:
        print(f"New password for {args.username}: {password}")
    print(f"Password for {args.username} updated; existing sessions were ended")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
