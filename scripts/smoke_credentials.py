"""Resolve the administrator password used by the smoke scripts."""

from __future__ import annotations

import os
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parents[1] / ".env"


def admin_password(env_file: Path = ENV_FILE) -> str:
    """Return ADMIN_PASSWORD from the environment or the generated .env file."""
    configured = os.getenv("ADMIN_PASSWORD")
    if configured:
        return configured
    try:
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith("ADMIN_PASSWORD="):
                value = line.split("=", 1)[1].strip()
                if value:
                    return value
    except OSError:
        pass
    raise RuntimeError("ADMIN_PASSWORD is not set; run scripts/configure_env.py or export ADMIN_PASSWORD")
