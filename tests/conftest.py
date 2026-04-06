"""Pytest configuration: set required environment variables before any module imports."""

import os

# JWT_SECRET_KEY must be set to a non-default value; provide a test-only secret
# so the startup validation in api/app.py passes during tests.
os.environ.setdefault("JWT_SECRET_KEY", "test-only-secret-do-not-use-in-production")

# DEV_MODE=true (default) so production password checks are skipped during tests.
os.environ.setdefault("DEV_MODE", "true")
