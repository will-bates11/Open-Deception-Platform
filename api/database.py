from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Integer, String, create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship, sessionmaker

from .config import settings

Base = declarative_base()

_engine = None
_SessionLocal = None


def _resolve_db_url(url: str) -> str:
    """Resolve a SQLAlchemy URL by selecting an available driver when needed.

    For SQLite URLs, returns them as-is (no driver resolution needed).

    For PostgreSQL URLs:
    - If driver already specified (postgresql+X), leave as-is.
    - Else, try psycopg2 if installed.
    - Else, try psycopg (psycopg3) ONLY if SQLAlchemy supports the dialect plugin.
    - Else, return original URL (engine creation will fail later with a clear error).
    """
    # SQLite needs no driver resolution
    if url.startswith("sqlite"):
        return url

    if not url.startswith("postgresql://"):
        return url

    # Driver explicitly specified?
    scheme = url.split("://", 1)[0]
    if "+" in scheme:
        return url

    # Try psycopg2
    try:
        import psycopg2  # noqa: F401

        return url  # default psycopg2 driver will be used by SQLAlchemy
    except Exception:
        pass

    # Try psycopg3 if SQLAlchemy supports the dialect
    try:
        # This import exists only in SQLAlchemy versions that support the psycopg3 dialect
        import psycopg  # noqa: F401
        from sqlalchemy.dialects.postgresql import psycopg as _sa_psycopg  # noqa: F401

        return url.replace("postgresql://", "postgresql+psycopg://", 1)
    except Exception:
        return url


def get_engine(url: Optional[str] = None):
    """Create or return a cached SQLAlchemy engine.

    Args:
        url: Optional database URL. When *None* the global settings URL is used
             and the engine is cached in module-level ``_engine``.  When a custom
             URL is provided, a **new** engine is created each time (useful for
             ``AssetManager`` instances that own their own connection).
    """
    global _engine, _SessionLocal

    if url is not None:
        # Caller-provided URL, create a fresh, non-cached engine
        resolved = _resolve_db_url(url)
        connect_args = {"check_same_thread": False} if resolved.startswith("sqlite") else {}
        return create_engine(resolved, connect_args=connect_args)

    if _engine is None:
        resolved = _resolve_db_url(settings.DATABASE_URL)
        connect_args = {"check_same_thread": False} if resolved.startswith("sqlite") else {}
        try:
            _engine = create_engine(resolved, connect_args=connect_args)
        except Exception as e:
            raise RuntimeError(
                "Database driver not available. Install 'psycopg[binary]' on Python 3.13+ "
                "or 'psycopg2-binary' on older Python, or set DATABASE_URL to a non-PostgreSQL URL."
            ) from e
        _SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=_engine)
    return _engine


def get_session_factory():
    if _SessionLocal is None:
        get_engine()
    return _SessionLocal


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)
    email = Column(String, unique=True, index=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    permissions = Column(JSON)
    assets = relationship("Asset", back_populates="owner")


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(String, unique=True, index=True)
    type = Column(String, index=True)
    config = Column(JSON)
    status = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    owner_id = Column(Integer, ForeignKey("users.id"))
    owner = relationship("User", back_populates="assets")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(String, index=True)
    severity = Column(String)
    message = Column(String)
    details = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)
    processed = Column(Boolean, default=False)


class RevokedToken(Base):
    """Durable JWT revocation record shared by every API instance."""

    __tablename__ = "revoked_tokens"

    token_id = Column(String, primary_key=True)
    username = Column(String, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc).replace(tzinfo=None),
        nullable=False,
    )


def init_db():
    eng = get_engine()
    Base.metadata.create_all(bind=eng)


def get_db():
    db = get_session_factory()()
    try:
        yield db
    finally:
        db.close()
