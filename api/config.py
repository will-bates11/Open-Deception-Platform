from enum import Enum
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


settings = Settings()
