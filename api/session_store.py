"""Database-backed session revocation shared across API processes."""

from datetime import datetime, timezone

from sqlalchemy import literal
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from api.database import RevokedToken


def _utc_now() -> datetime:
    """Return naive UTC for consistent SQLAlchemy comparisons across databases."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _as_utc_naive(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def purge_expired_revocations(db: Session, now: datetime | None = None) -> int:
    """Delete revocations whose tokens can no longer be accepted."""
    cutoff = _as_utc_naive(now) if now else _utc_now()
    deleted = (
        db.query(RevokedToken).filter(RevokedToken.expires_at <= literal(cutoff)).delete(synchronize_session=False)
    )
    db.commit()
    return deleted


def is_token_revoked(db: Session, token_id: str) -> bool:
    """Return whether a non-expired token identifier has been revoked."""
    return db.query(RevokedToken.token_id).filter(RevokedToken.token_id == token_id).first() is not None


def revoke_token(db: Session, token_id: str, username: str, expires_at: datetime) -> None:
    """Persist a revocation until the JWT's natural expiry time."""
    purge_expired_revocations(db)
    if db.get(RevokedToken, token_id) is None:
        db.add(
            RevokedToken(
                token_id=token_id,
                username=username,
                expires_at=_as_utc_naive(expires_at),
            )
        )
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            if db.get(RevokedToken, token_id) is None:
                raise
