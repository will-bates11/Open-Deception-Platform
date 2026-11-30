import logging
import os
import secrets
from enum import Enum
from pathlib import Path
from typing import List, Literal, Optional

from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict

load_dotenv()


class Environment(str, Enum):
    DEVELOPMENT = "development"
    TESTING = "testing"
    PRODUCTION = "production"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # API settings
    API_VERSION: str = "1.0.0"
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 5000
    API_ENVIRONMENT: Environment = Environment.DEVELOPMENT
    API_DEBUG: bool = False

    # Security settings
    JWT_SECRET_KEY: str = "your-secret-key-here"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    ADMIN_PASSWORD: Optional[str] = None
    VIEWER_PASSWORD: Optional[str] = None
    AUTH_COOKIE_NAME: str = "access_token"
    AUTH_COOKIE_PATH: str = "/"
    AUTH_COOKIE_DOMAIN: Optional[str] = None
    AUTH_COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"

    # CORS settings
    CORS_ORIGINS: str = "http://localhost:3000"

    # Database settings
    DATABASE_URL: str = "sqlite:///data/open_deception.db"

    # Logging settings
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = ""

    # Monitoring settings
    ENABLE_METRICS: bool = True
    # When set, /metrics requires "Authorization: Bearer <METRICS_TOKEN>".
    METRICS_TOKEN: Optional[str] = None
    # Interactive API documentation and the OpenAPI document. Unset means
    # enabled outside production and disabled in production.
    API_DOCS_ENABLED: Optional[bool] = None
    METRICS_PORT: int = 9090

    # Asset settings
    ASSET_DEPLOYMENT_TIMEOUT: int = 300

    # Plugin settings
    PLUGIN_DIR: str = "plugins"
    ENABLED_PLUGINS: List[str] = []

    @property
    def is_production(self) -> bool:
        return self.API_ENVIRONMENT == Environment.PRODUCTION

    @property
    def docs_enabled(self) -> bool:
        if self.API_DOCS_ENABLED is None:
            return not self.is_production
        return self.API_DOCS_ENABLED

    @property
    def expose_error_details(self) -> bool:
        return self.API_ENVIRONMENT == Environment.DEVELOPMENT and self.API_DEBUG


INSECURE_JWT_SECRETS = frozenset(
    {
        "",
        "your-secret-key-here",
        "CHANGE_ME_BEFORE_PRODUCTION",
    }
)
INSECURE_PASSWORDS = frozenset({"", "admin123", "viewer123", "password", "changeme"})


def validate_startup_security(config: Settings) -> None:
    """Reject unsafe or ambiguous production security configuration."""
    if not config.is_production:
        return

    problems: list[str] = []
    if config.API_DEBUG:
        problems.append("API_DEBUG must be false")

    if (
        config.JWT_SECRET_KEY in INSECURE_JWT_SECRETS
        or "CHANGE_ME" in config.JWT_SECRET_KEY.upper()
        or len(config.JWT_SECRET_KEY) < 32
    ):
        problems.append("JWT_SECRET_KEY must be a nondefault value of at least 32 characters")

    passwords = {
        "ADMIN_PASSWORD": config.ADMIN_PASSWORD or "",
        "VIEWER_PASSWORD": config.VIEWER_PASSWORD or "",
    }
    for name, password in passwords.items():
        if password.lower() in INSECURE_PASSWORDS or password.lower().startswith("change_me") or len(password) < 12:
            problems.append(f"{name} must be a nondefault value of at least 12 characters")

    if passwords["ADMIN_PASSWORD"] and passwords["ADMIN_PASSWORD"] == passwords["VIEWER_PASSWORD"]:
        problems.append("ADMIN_PASSWORD and VIEWER_PASSWORD must be different")

    origins = [origin.strip() for origin in config.CORS_ORIGINS.split(",") if origin.strip()]
    if not origins or "*" in origins or any(not origin.startswith("https://") for origin in origins):
        problems.append("CORS_ORIGINS must contain explicit HTTPS production origins")

    if problems:
        details = "; ".join(problems)
        raise RuntimeError(f"Production security configuration is invalid: {details}")


def is_insecure_jwt_secret(value: str) -> bool:
    """Return whether a signing key is empty or a placeholder published in this repository."""
    return value in INSECURE_JWT_SECRETS or "CHANGE_ME" in value.upper()


def data_directory(config: Settings) -> Path:
    """Return the directory that holds persistent API state."""
    url = config.DATABASE_URL
    if url.startswith("sqlite:///"):
        db_path = url[len("sqlite:///") :]
        if db_path and db_path != ":memory:":
            return Path(db_path).parent
    return Path("data")


def write_private_file(path: Path, content: str) -> None:
    """Create a file readable only by the owner and write ``content`` to it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.chmod(path, 0o600)


def resolve_jwt_secret(config: Settings) -> str:
    """Return the token signing key, generating one when none was configured.

    A placeholder key from the repository would let anyone forge administrator
    tokens, so it is never used. Outside production a random key is generated
    and stored next to the database so sessions survive restarts. Production
    keeps the configured value so that startup validation rejects it.
    """
    if config.is_production or not is_insecure_jwt_secret(config.JWT_SECRET_KEY):
        return config.JWT_SECRET_KEY

    logger = logging.getLogger(__name__)
    secret_path = data_directory(config) / "jwt_secret"
    try:
        stored = secret_path.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    except OSError:
        pass

    generated = secrets.token_urlsafe(48)
    try:
        write_private_file(secret_path, generated + "\n")
        logger.warning("JWT_SECRET_KEY is not configured; generated a signing key and stored it in %s", secret_path)
    except OSError as error:
        logger.warning(
            "JWT_SECRET_KEY is not configured and %s is not writable (%s); "
            "using a temporary signing key, sessions will not survive a restart",
            secret_path,
            error,
        )
    return generated


settings = Settings()
settings.JWT_SECRET_KEY = resolve_jwt_secret(settings)
