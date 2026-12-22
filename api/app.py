import asyncio
import json
import logging
import os
import secrets
import sys
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from queue import Empty, Queue
from typing import Any, Awaitable, Callable, Dict, Literal

import jwt
from fastapi import Cookie, Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi import Path as PathParam
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import text
from sqlalchemy.orm import Session

# Add the parent directory to the path so we can import core modules
sys.path.append(str(Path(__file__).parent.parent))

from api.auth import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    ALGORITHM,
    SECRET_KEY,
    create_access_token,
    get_password_hash,
    verify_password,
)
from api.authorization import Permission, role_has_permission
from api.config import (
    INSECURE_PASSWORDS,
    data_directory,
    settings,
    validate_startup_security,
    write_private_file,
)
from api.database import User, get_db, init_db
from api.docs_pages import register_documentation_pages
from api.redaction import event_for_role
from api.session_store import is_token_revoked, purge_expired_revocations, revoke_token
from core import client_addresses
from core.capacity import CapacityError
from core.event_schema import normalize_ip
from core.logging_service import setup_logging
from core.monitoring import monitoring
from core.orchestrator import (
    AssetNotFoundError,
    AssetRuntimeUnavailableError,
    DeploymentError,
    Orchestrator,
)
from core.plugin_manager import PluginNotFoundError
from honeypots.factory import HoneypotFactory

logger = logging.getLogger(__name__)

DASHBOARD_RECENT_ALERT_WINDOW_HOURS = 24
DASHBOARD_ACTIVITY_RANGES = {
    "1h": (timedelta(hours=1), 5 * 60),
    "6h": (timedelta(hours=6), 15 * 60),
    "24h": (timedelta(hours=24), 60 * 60),
    "7d": (timedelta(days=7), 6 * 60 * 60),
    "30d": (timedelta(days=30), 24 * 60 * 60),
}


# Pydantic models for request/response validation
class AssetDeployRequest(BaseModel):
    type: str = Field(..., description="Type of asset to deploy", pattern="^[a-z_]+$", min_length=2, max_length=50)
    config: Dict[str, Any] | None = Field(default=None, description="Optional configuration for the asset")


class ApiResponse(BaseModel):
    success: bool
    message: str
    data: Dict[str, Any] | None = None


class LoginRequest(BaseModel):
    username: str = Field(..., description="Username for authentication", min_length=1, max_length=100)
    password: str = Field(..., description="Password for authentication", min_length=1, max_length=200)


class LoginResponse(BaseModel):
    role: str


class SessionResponse(BaseModel):
    username: str
    role: str
    expires_at: datetime


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64, pattern="^[A-Za-z0-9][A-Za-z0-9._-]*$")
    password: str = Field(..., min_length=1, max_length=200)
    role: Literal["admin", "viewer"] = "viewer"


class PasswordSetRequest(BaseModel):
    password: str = Field(..., min_length=1, max_length=200)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=200)
    new_password: str = Field(..., min_length=1, max_length=200)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str
    role: str


# Rate limiter
limiter = Limiter(key_func=get_remote_address)

# Initialize orchestrator
try:
    config_path = os.getenv("CONFIG_PATH", "config/config.yaml")
    orchestrator = Orchestrator(config_path)
except Exception as e:
    logging.error(f"Failed to initialize orchestrator: {e}")
    orchestrator = Orchestrator()  # Use default config


def _initial_password(configured: str | None, username: str, generated: Dict[str, str]) -> str:
    """Return the configured password, or generate one for a first start."""
    if configured:
        return configured
    generated[username] = secrets.token_urlsafe(18)
    return generated[username]


def _seed_users(db: Session) -> None:
    """Seed the admin and viewer accounts if the users table is empty.

    No fixed default password exists. When a password is not configured, a
    random one is generated and written to a file that only the service account
    can read; the log names the file but never contains the password.
    """
    try:
        if db.query(User).count() == 0:
            generated: Dict[str, str] = {}
            admin_pw = _initial_password(settings.ADMIN_PASSWORD, "admin", generated)
            viewer_pw = _initial_password(settings.VIEWER_PASSWORD, "viewer", generated)
            db.add(
                User(
                    username="admin",
                    password_hash=get_password_hash(admin_pw),
                    is_active=True,
                    permissions={"role": "admin"},
                )
            )
            db.add(
                User(
                    username="viewer",
                    password_hash=get_password_hash(viewer_pw),
                    is_active=True,
                    permissions={"role": "viewer"},
                )
            )
            if generated:
                credentials_path = data_directory(settings) / "initial_credentials.txt"
                lines = [
                    "Initial Open Deception Platform credentials generated at first start.",
                    "Delete this file after recording the passwords.",
                    *(f"{username}: {password}" for username, password in generated.items()),
                ]
                write_private_file(credentials_path, "\n".join(lines) + "\n")
                logger.warning(
                    "No password configured for %s; generated initial credentials were written to %s",
                    " and ".join(generated),
                    credentials_path,
                )
            db.commit()
            logger.info("Default users seeded into database")
    except Exception as e:
        db.rollback()
        logger.error(f"User seeding failed: {e}")


def _reject_default_passwords_in_production(db: Session) -> None:
    """Refuse to run in production while an account still has a well-known password.

    Startup validation covers the configured passwords, but accounts are seeded
    only once. A database first created in development keeps its old passwords.
    """
    if not settings.is_production:
        return
    known = [password for password in INSECURE_PASSWORDS if password]
    for account in db.query(User).filter(User.is_active.is_(True)).all():
        if any(verify_password(password, str(account.password_hash)) for password in known):
            raise InsecureStoredPasswordError(
                f"Account '{account.username}' has a well-known default password. "
                "Change it with scripts/reset_password.py before starting in production."
            )


class InsecureStoredPasswordError(RuntimeError):
    """Raised when a stored account password is a published default."""


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown."""
    validate_startup_security(settings)

    # Startup: configure structured logging
    setup_logging(json_format=(settings.LOG_FORMAT.lower() == "json"))

    # Startup: auto-create database tables and seed users
    try:
        from api.database import get_session_factory

        init_db()
        logger.info("Database tables initialised")
        db_factory = get_session_factory()
        if db_factory:
            db = db_factory()
            try:
                _seed_users(db)
                _reject_default_passwords_in_production(db)
                purged = purge_expired_revocations(db)
                if purged:
                    logger.info("Purged %s expired token revocations", purged)
            finally:
                db.close()
    except InsecureStoredPasswordError:
        raise
    except Exception as e:
        logger.warning(f"Database initialisation skipped: {e}")

    orchestrator.start()

    # Honeypot runtimes live in memory only; rebuild them for persisted assets.
    restored = orchestrator.restore_assets()
    if restored:
        failed = sorted(asset_id for asset_id, state in restored.items() if state == "error")
        logger.info("Restored %s persisted assets (%s failed)", len(restored), len(failed))
        if failed:
            logger.error("Assets that could not be restored: %s", ", ".join(failed))

    logger.info("Open Deception Platform API starting up")
    yield
    # Shutdown: gracefully stop orchestrator
    logger.info("Open Deception Platform API shutting down")
    orchestrator.shutdown()


# Initialize FastAPI app
app = FastAPI(
    title="Open Deception Platform API",
    description="API for managing deception technologies and honeypots",
    version="1.0.0",
    # The schema describes every management operation, so it is not published
    # by a production deployment unless explicitly enabled.
    openapi_url="/openapi.json" if settings.docs_enabled else None,
    # The built-in pages render blank without access to a public CDN, so the
    # application serves its own.
    docs_url=None,
    redoc_url=None,
    lifespan=lifespan,
)
if settings.docs_enabled:
    register_documentation_pages(app)

# Attach rate limiter to app
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]

# CORS middleware with explicit method and header whitelists.
# SameSite=lax on the auth cookie mitigates CSRF for state-changing endpoints:
# cross-site POST/PUT/DELETE requests will not carry the lax cookie, so no
# separate CSRF token is required.
_cors_origins_raw = settings.CORS_ORIGINS
_cors_origins = [o.strip() for o in _cors_origins_raw.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
# Paths whose responses are public, static documentation assets.
_CACHEABLE_PATHS = frozenset({"/docs", "/redoc", "/openapi.json"})


@app.middleware("http")
async def add_security_headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    """Add baseline response headers and keep API data out of shared caches."""
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    if request.url.path not in _CACHEABLE_PATHS:
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.middleware("http")
async def record_request_metrics(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    """Record request totals and duration using templated route labels."""
    started_at = time.perf_counter()
    response_status = 500
    try:
        response = await call_next(request)
        response_status = response.status_code
        return response
    finally:
        route = request.scope.get("route")
        route_path = getattr(route, "path", "unmatched")
        monitoring.record_http_request(
            request.method,
            route_path,
            response_status,
            time.perf_counter() - started_at,
        )


# Security
security = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    access_token: str | None = Cookie(default=None, alias=settings.AUTH_COOKIE_NAME),
    db: Session = Depends(get_db),
) -> Dict:
    """Authenticate the current user via Bearer token or httpOnly session cookie.

    An explicit Authorization header is authoritative: an API client that
    sends a token must not be rejected because the same client also carries a
    stale browser cookie. Without the header the session cookie is used.
    Revoked token IDs and deactivated accounts are rejected through the shared
    database.
    """
    token = (credentials.credentials if credentials else None) or access_token

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={"require": ["exp", "sub", "jti"]},
        )
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token: missing subject",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token_id = payload.get("jti")
        if not token_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token: missing identifier",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if is_token_revoked(db, token_id):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked",
                headers={"WWW-Authenticate": "Bearer"},
            )
        account = db.query(User.is_active, User.permissions).filter(User.username == username).first()
        if account is None or not account.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account is not active",
                headers={"WWW-Authenticate": "Bearer"},
            )
        # A password change, reset, or deactivation advances the account's
        # token generation, which invalidates every token issued before it.
        if int(payload.get("gen", 0) or 0) != _token_generation(account.permissions):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session ended by a credential change",
                headers={"WWW-Authenticate": "Bearer"},
            )
        expires_at = datetime.fromtimestamp(payload["exp"], tz=UTC)
        return {
            "username": username,
            "role": payload.get("role"),
            "_token_id": token_id,
            "_expires_at": expires_at,
        }
    except HTTPException:
        raise
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _token_generation(permissions: Any) -> int:
    """Return the token generation stored with an account (0 when never changed)."""
    if not isinstance(permissions, dict):
        return 0
    try:
        return int(permissions.get("token_generation", 0) or 0)
    except (TypeError, ValueError):
        return 0


def require_permission(permission: Permission) -> Callable[..., Awaitable[Dict]]:
    """Create a dependency that authorizes an authenticated role."""

    async def authorize(request: Request, user: Dict = Depends(get_current_user)) -> Dict:
        role = user.get("role")
        if not role_has_permission(role, permission):
            logger.warning(
                "audit authorization_denied permission=%s method=%s path=%s user=%s role=%s ip=%s",
                permission.value,
                request.method,
                request.url.path,
                user.get("username"),
                role or "missing",
                request.client.host if request.client else "unknown",
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return user

    return authorize


require_assets_read = require_permission(Permission.ASSETS_READ)
require_assets_manage = require_permission(Permission.ASSETS_MANAGE)
require_plugins_read = require_permission(Permission.PLUGINS_READ)
require_plugins_manage = require_permission(Permission.PLUGINS_MANAGE)
require_alerts_read = require_permission(Permission.ALERTS_READ)
require_analytics_read = require_permission(Permission.ANALYTICS_READ)
require_credentials_read = require_permission(Permission.CREDENTIALS_READ)
require_users_manage = require_permission(Permission.USERS_MANAGE)


def _audit_admin_success(request: Request, user: Dict, action: str, target: str) -> None:
    """Record a successful privileged operation."""
    logger.info(
        "audit administrative_action outcome=success action=%s target=%s user=%s role=%s ip=%s",
        action,
        target,
        user.get("username"),
        user.get("role"),
        request.client.host if request.client else "unknown",
    )


def _asset_not_found(asset_id: str) -> HTTPException:
    return HTTPException(
        status_code=404,
        detail={"code": "asset_not_found", "message": f"Asset {asset_id} was not found"},
    )


def _asset_runtime_unavailable(asset_id: str) -> HTTPException:
    return HTTPException(
        status_code=409,
        detail={
            "code": "asset_runtime_unavailable",
            "message": f"Asset {asset_id} has no active honeypot runtime",
        },
    )


def _internal_error(e: Exception, context: str) -> HTTPException:
    """Return a safe 500 HTTPException unless debug details are explicitly enabled."""
    logging.error(f"{context}: {e}")
    detail = str(e) if settings.expose_error_details else "An internal error occurred"
    return HTTPException(status_code=500, detail=detail)


# Route handlers that touch the database, the event store, or the orchestrator
# are plain functions on purpose: FastAPI runs them in its worker thread pool,
# so a slow query cannot stall the event loop and every other request with it.

# ---- Auth endpoints ----


# Verified when the account does not exist, so that a failed login costs one
# bcrypt verification whether or not the username is valid.
_DUMMY_PASSWORD_HASH = get_password_hash(secrets.token_urlsafe(16))


def _authenticate_user(body: LoginRequest, db: Session, request: Request) -> tuple[User, str]:
    """Validate credentials and return the database user and effective role."""
    user = (
        db.query(User)
        .filter(
            User.username == body.username,
            User.is_active.is_(True),
        )
        .first()
    )
    password_hash = str(user.password_hash) if user else _DUMMY_PASSWORD_HASH
    password_matches = verify_password(body.password, password_hash)
    if not user or not password_matches:
        logger.warning(
            "audit login_failed user=%r ip=%s",
            body.username[:100],
            request.client.host if request.client else "unknown",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    role = (user.permissions or {}).get("role", "viewer") if isinstance(user.permissions, dict) else "viewer"
    return user, role


@app.post("/auth/login", response_model=LoginResponse)
@limiter.limit("30/minute")
def login(request: Request, response: Response, body: LoginRequest, db: Session = Depends(get_db)):
    """Authenticate a browser session and set an HTTP-only cookie."""
    user, role = _authenticate_user(body, db, request)
    access_token = create_access_token(
        data={"sub": user.username, "role": role, "gen": _token_generation(user.permissions)}
    )

    # Set httpOnly cookie. SameSite=lax prevents CSRF on cross-site POST requests
    # while still allowing same-site navigation. Production cookies are secure
    # even when TLS terminates at a trusted reverse proxy.
    response.set_cookie(
        key=settings.AUTH_COOKIE_NAME,
        value=access_token,
        httponly=True,
        samesite=settings.AUTH_COOKIE_SAMESITE,
        secure=settings.is_production,
        max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path=settings.AUTH_COOKIE_PATH,
        domain=settings.AUTH_COOKIE_DOMAIN,
    )

    logger.info("audit login user=%s ip=%s", user.username, request.client.host if request.client else "unknown")
    return LoginResponse(role=role)


@app.post("/auth/token", response_model=TokenResponse)
@limiter.limit("30/minute")
def issue_api_token(request: Request, body: LoginRequest, db: Session = Depends(get_db)):
    """Issue a bearer token for supported non-browser API clients."""
    user, role = _authenticate_user(body, db, request)
    access_token = create_access_token(
        data={"sub": user.username, "role": role, "gen": _token_generation(user.permissions)}
    )
    logger.info(
        "audit api_token_issued user=%s ip=%s", user.username, request.client.host if request.client else "unknown"
    )
    return TokenResponse(access_token=access_token, token_type="bearer", role=role)


@app.get("/auth/session", response_model=SessionResponse)
async def get_session(user: Dict = Depends(get_current_user)):
    """Return safe metadata for the active browser or API session."""
    return SessionResponse(
        username=user["username"],
        role=user.get("role") if user.get("role") in {"admin", "viewer"} else "viewer",
        expires_at=user["_expires_at"],
    )


@app.post("/auth/logout")
def logout(response: Response, user: Dict = Depends(get_current_user), db: Session = Depends(get_db)):
    """Revoke the current token and clear the auth cookie."""
    token_id = user.get("_token_id")
    expires_at = user.get("_expires_at")
    if token_id and expires_at:
        revoke_token(db, token_id, user.get("username", "unknown"), expires_at)
    response.delete_cookie(
        key=settings.AUTH_COOKIE_NAME,
        path=settings.AUTH_COOKIE_PATH,
        domain=settings.AUTH_COOKIE_DOMAIN,
        secure=settings.is_production,
        httponly=True,
        samesite=settings.AUTH_COOKIE_SAMESITE,
    )
    logger.info("audit logout user=%s", user.get("username"))
    return {"success": True, "message": "Logged out successfully"}


# ---- User management ----

MIN_PASSWORD_LENGTH = 12


def _validate_new_password(password: str, username: str) -> None:
    """Reject passwords that are short, well known, or equal to the username."""
    problem = None
    if len(password) < MIN_PASSWORD_LENGTH:
        problem = f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
    elif password.lower() in INSECURE_PASSWORDS or password.lower() == username.lower():
        problem = "Password is too easy to guess"
    if problem:
        raise HTTPException(status_code=422, detail={"code": "weak_password", "message": problem})


def _user_role(user: User) -> str:
    permissions = user.permissions if isinstance(user.permissions, dict) else {}
    return str(permissions.get("role", "viewer"))


def _user_summary(user: User) -> Dict[str, Any]:
    return {
        "username": user.username,
        "role": _user_role(user),
        "is_active": bool(user.is_active),
        "created_at": user.created_at.replace(tzinfo=UTC).isoformat() if user.created_at else None,
    }


def _end_sessions(user: User) -> None:
    """Invalidate every token issued to the user so far."""
    permissions = dict(user.permissions) if isinstance(user.permissions, dict) else {}
    permissions["token_generation"] = _token_generation(permissions) + 1
    user.permissions = permissions


def _get_user_or_404(db: Session, username: str) -> User:
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise HTTPException(
            status_code=404, detail={"code": "user_not_found", "message": f"User {username} was not found"}
        )
    return user


def _active_admin_count(db: Session) -> int:
    return sum(1 for user in db.query(User).filter(User.is_active.is_(True)).all() if _user_role(user) == "admin")


@app.get("/users", response_model=ApiResponse)
@limiter.limit("120/minute")
def list_users(request: Request, user: Dict = Depends(require_users_manage), db: Session = Depends(get_db)):
    """List accounts. Password hashes are never returned."""
    users = [_user_summary(account) for account in db.query(User).order_by(User.username).all()]
    return ApiResponse(success=True, message="Users retrieved successfully", data={"users": users})


@app.post("/users", response_model=ApiResponse, status_code=201)
@limiter.limit("30/minute")
def create_user(
    request: Request,
    body: UserCreateRequest,
    user: Dict = Depends(require_users_manage),
    db: Session = Depends(get_db),
):
    """Create an account."""
    if db.query(User).filter(User.username == body.username).first() is not None:
        raise HTTPException(
            status_code=409, detail={"code": "user_exists", "message": f"User {body.username} already exists"}
        )
    _validate_new_password(body.password, body.username)
    account = User(
        username=body.username,
        password_hash=get_password_hash(body.password),
        is_active=True,
        permissions={"role": body.role},
    )
    db.add(account)
    db.commit()
    _audit_admin_success(request, user, "user_create", body.username)
    return ApiResponse(success=True, message=f"User {body.username} created", data=_user_summary(account))


@app.put("/users/{username}/password", response_model=ApiResponse)
@limiter.limit("30/minute")
def set_user_password(
    request: Request,
    username: str,
    body: PasswordSetRequest,
    user: Dict = Depends(require_users_manage),
    db: Session = Depends(get_db),
):
    """Set another account's password and end its sessions."""
    account = _get_user_or_404(db, username)
    _validate_new_password(body.password, username)
    account.password_hash = get_password_hash(body.password)
    _end_sessions(account)
    db.commit()
    _audit_admin_success(request, user, "user_password_reset", username)
    return ApiResponse(success=True, message=f"Password for {username} updated; existing sessions were ended")


@app.post("/users/{username}/{state}", response_model=ApiResponse)
@limiter.limit("30/minute")
def set_user_state(
    request: Request,
    username: str,
    state: Literal["activate", "deactivate"],
    user: Dict = Depends(require_users_manage),
    db: Session = Depends(get_db),
):
    """Activate or deactivate an account. Deactivation ends its sessions immediately."""
    account = _get_user_or_404(db, username)
    if state == "deactivate":
        if username == user.get("username"):
            raise HTTPException(
                status_code=409,
                detail={"code": "cannot_deactivate_self", "message": "You cannot deactivate your own account"},
            )
        if account.is_active and _user_role(account) == "admin" and _active_admin_count(db) <= 1:
            raise HTTPException(
                status_code=409,
                detail={"code": "last_admin", "message": "The last active administrator cannot be deactivated"},
            )
        account.is_active = False
        _end_sessions(account)
    else:
        account.is_active = True
    db.commit()
    _audit_admin_success(request, user, f"user_{state}", username)
    return ApiResponse(success=True, message=f"User {username} {state}d", data=_user_summary(account))


@app.post("/auth/password", response_model=ApiResponse)
@limiter.limit("10/minute")
def change_own_password(
    request: Request,
    body: PasswordChangeRequest,
    user: Dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Change the caller's password. Every existing session of the account ends."""
    account = _get_user_or_404(db, user["username"])
    if not verify_password(body.current_password, str(account.password_hash)):
        logger.warning("audit password_change_failed user=%s", user["username"])
        raise HTTPException(status_code=403, detail="Current password is incorrect")
    _validate_new_password(body.new_password, account.username)
    account.password_hash = get_password_hash(body.new_password)
    _end_sessions(account)
    db.commit()
    logger.info("audit password_changed user=%s", user["username"])
    return ApiResponse(success=True, message="Password updated; sign in again")


# ---- Public endpoints (no auth, no rate limit) ----


@app.get("/", response_model=ApiResponse)
async def root():
    """Root endpoint with API information"""
    return ApiResponse(
        success=True,
        message="Open Deception Platform API",
        data={"version": "1.0.0", "docs": "/docs", "redoc": "/redoc"},
    )


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "service": "Open Deception Platform API"}


@app.get("/metrics")
@limiter.limit("120/minute")
def metrics(request: Request, credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Prometheus metrics endpoint.

    Disabled entirely with ENABLE_METRICS=false. When METRICS_TOKEN is set, the
    scraper must present it as a bearer token.
    """
    if not settings.ENABLE_METRICS:
        raise HTTPException(status_code=404, detail="Not Found")
    if settings.METRICS_TOKEN:
        presented = credentials.credentials if credentials else ""
        if not secrets.compare_digest(presented.encode(), settings.METRICS_TOKEN.encode()):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Metrics token required",
                headers={"WWW-Authenticate": "Bearer"},
            )
    monitoring.update_assets(orchestrator.list_assets())
    monitoring.update_resources()
    monitoring.plugin_queue.set(orchestrator.plugin_manager.queue_depth)
    monitoring.update_event_store(orchestrator.event_bus.storage_stats())
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


# ---- Protected endpoints (auth required, general rate limit) ----


@app.get("/assets", response_model=ApiResponse)
@limiter.limit("120/minute")
def list_assets(request: Request, user: Dict = Depends(require_assets_read)):
    """List all deployed assets"""
    try:
        assets_by_id = orchestrator.list_assets() or {}
        asset_list = list(assets_by_id.values()) if isinstance(assets_by_id, dict) else []
        payload = {
            "assets": asset_list,
            "assets_by_id": assets_by_id if isinstance(assets_by_id, dict) else {},
            "count": len(asset_list),
        }
        return ApiResponse(success=True, message="Assets retrieved successfully", data=payload)
    except Exception as e:
        raise _internal_error(e, "Error listing assets")


@app.get("/dashboard/summary", response_model=ApiResponse)
@limiter.limit("120/minute")
def dashboard_summary(request: Request, user: Dict = Depends(require_analytics_read)):
    """Return authoritative overview counts for the operator dashboard."""
    try:
        generated_at = datetime.now(UTC)
        recent_from = generated_at - timedelta(hours=DASHBOARD_RECENT_ALERT_WINDOW_HOURS)
        assets_by_id = orchestrator.list_assets() or {}
        assets = list(assets_by_id.values()) if isinstance(assets_by_id, dict) else []

        data = {
            "total_assets": len(assets),
            "running_assets": sum(1 for asset in assets if asset.get("status") == "running"),
            "unhealthy_assets": sum(1 for asset in assets if asset.get("status") in {"unhealthy", "error"}),
            "stopped_assets": sum(1 for asset in assets if asset.get("status") == "stopped"),
            "unhealthy_asset_ids": [
                str(asset.get("id")) for asset in assets if asset.get("status") in {"unhealthy", "error"}
            ],
            "total_connections": orchestrator.event_bus.count_events(event_type="connection_started"),
            "recent_alerts": orchestrator.event_bus.count_events(
                time_from=recent_from.isoformat(),
                time_to=generated_at.isoformat(),
            ),
            "recent_alert_window": {
                "hours": DASHBOARD_RECENT_ALERT_WINDOW_HOURS,
                "from": recent_from.isoformat(),
                "to": generated_at.isoformat(),
            },
            "generated_at": generated_at.isoformat(),
        }
        return ApiResponse(success=True, message="Dashboard summary retrieved successfully", data=data)
    except Exception as e:
        raise _internal_error(e, "Error generating dashboard summary")


@app.get("/dashboard/activity", response_model=ApiResponse)
@limiter.limit("120/minute")
def dashboard_activity(
    request: Request,
    range_key: str = Query(default="24h", alias="range"),
    user: Dict = Depends(require_analytics_read),
):
    """Return authoritative event aggregation for an operator-selected range."""
    if range_key not in DASHBOARD_ACTIVITY_RANGES:
        raise HTTPException(status_code=422, detail="Unsupported dashboard range")
    try:
        duration, interval_seconds = DASHBOARD_ACTIVITY_RANGES[range_key]
        generated_at = datetime.now(UTC)
        current_from = generated_at - duration
        previous_from = current_from - duration
        previous_to = current_from - timedelta(microseconds=1)
        activity = orchestrator.event_bus.query_dashboard_activity(
            current_from.isoformat(),
            generated_at.isoformat(),
            interval_seconds,
        )
        activity.update(
            {
                "range": range_key,
                "from": current_from.isoformat(),
                "to": generated_at.isoformat(),
                "interval_seconds": interval_seconds,
                "previous_total_events": orchestrator.event_bus.count_events(
                    time_from=previous_from.isoformat(), time_to=previous_to.isoformat()
                ),
                "previous_high_severity": orchestrator.event_bus.count_events(
                    severity="high", time_from=previous_from.isoformat(), time_to=previous_to.isoformat()
                ),
                "generated_at": generated_at.isoformat(),
            }
        )
        activity["recent_high"] = [event_for_role(event, user.get("role")) for event in activity["recent_high"]]
        return ApiResponse(success=True, message="Dashboard activity retrieved successfully", data=activity)
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e, "Error aggregating dashboard activity")


def _do_deploy_asset(request: Request, body: AssetDeployRequest, user: Dict) -> ApiResponse:
    """Deploy an asset and translate orchestrator errors into API errors."""
    try:
        result = orchestrator.deploy_asset(body.type, body.config, actor=user)
        _audit_admin_success(request, user, "asset_deploy", str(result.get("id") or body.type))
        return ApiResponse(success=True, message=f"Asset {body.type} deployed successfully", data=result)
    except CapacityError as e:
        raise HTTPException(status_code=e.status_code, detail=e.as_dict())
    except DeploymentError as e:
        raise HTTPException(status_code=400, detail={"code": "deployment_failed", "message": str(e)})
    except Exception as e:
        raise _internal_error(e, "Error deploying asset")


def _do_remove_asset(request: Request, asset_id: str, user: Dict) -> ApiResponse:
    """Remove an asset and translate orchestrator errors into API errors."""
    try:
        result = orchestrator.remove_asset(asset_id)
        if result.get("status") == "not_found":
            raise _asset_not_found(asset_id)
        _audit_admin_success(request, user, "asset_remove", asset_id)
        return ApiResponse(success=True, message=f"Asset {asset_id} removed successfully", data=result)
    except HTTPException:
        raise
    except Exception as e:
        raise _internal_error(e, "Error removing asset")


@app.post("/assets", response_model=ApiResponse)
@limiter.limit("120/minute")
def create_asset(request: Request, body: AssetDeployRequest, user: Dict = Depends(require_assets_manage)):
    """Deploy a new asset."""
    return _do_deploy_asset(request, body, user)


@app.get("/capacity", response_model=ApiResponse)
@limiter.limit("120/minute")
def capacity_status(request: Request, user: Dict = Depends(require_assets_manage)):
    """Return current quota and resource admission status to administrators."""
    try:
        data = orchestrator.get_capacity_status(actor=user)
        return ApiResponse(success=True, message="Capacity status retrieved successfully", data=data)
    except Exception as e:
        raise _internal_error(e, "Error retrieving capacity status")


@app.delete("/assets/{asset_id}", response_model=ApiResponse)
@limiter.limit("120/minute")
def delete_asset(request: Request, asset_id: str, user: Dict = Depends(require_assets_manage)):
    """Remove an existing asset."""
    return _do_remove_asset(request, asset_id, user)


@app.post("/assets/{asset_id}/actions/{action}", response_model=ApiResponse)
@limiter.limit("120/minute")
def control_asset(
    request: Request,
    asset_id: str,
    action: str,
    user: Dict = Depends(require_assets_manage),
):
    """Start, stop, or restart an existing asset runtime."""
    if action not in {"start", "stop", "restart"}:
        raise HTTPException(status_code=422, detail="Unsupported asset action")
    try:
        result = orchestrator.control_asset(asset_id, action)
        _audit_admin_success(request, user, f"asset_{action}", asset_id)
        return ApiResponse(success=True, message=f"Asset {asset_id} {action} completed successfully", data=result)
    except DeploymentError as e:
        raise HTTPException(status_code=400, detail={"code": "asset_action_failed", "message": str(e)})
    except AssetNotFoundError:
        raise _asset_not_found(asset_id)
    except AssetRuntimeUnavailableError:
        raise _asset_runtime_unavailable(asset_id)
    except Exception as e:
        raise _internal_error(e, "Error controlling asset")


@app.get("/assets/{asset_id}", response_model=ApiResponse)
@limiter.limit("120/minute")
def get_asset_status(request: Request, asset_id: str, user: Dict = Depends(require_assets_read)):
    """Get the status of a specific asset"""
    try:
        result = orchestrator.get_asset_status(asset_id)
        return ApiResponse(success=True, message="Asset status retrieved successfully", data=result)
    except AssetNotFoundError:
        raise _asset_not_found(asset_id)
    except Exception as e:
        raise _internal_error(e, "Error getting asset status")


@app.put("/assets/{asset_id}/config", response_model=ApiResponse)
@limiter.limit("120/minute")
def update_asset_config(
    request: Request, asset_id: str, config: Dict[str, Any], user: Dict = Depends(require_assets_manage)
):
    """Update the configuration of an existing asset"""
    try:
        result = orchestrator.update_asset_config(asset_id, config)
        _audit_admin_success(request, user, "asset_config_update", asset_id)
        return ApiResponse(success=True, message=f"Asset {asset_id} configuration updated successfully", data=result)
    except DeploymentError as e:
        raise HTTPException(status_code=400, detail={"code": "asset_config_invalid", "message": str(e)})
    except AssetNotFoundError:
        raise _asset_not_found(asset_id)
    except AssetRuntimeUnavailableError:
        raise _asset_runtime_unavailable(asset_id)
    except Exception as e:
        raise _internal_error(e, "Error updating asset config")


@app.get("/plugins", response_model=ApiResponse)
@limiter.limit("120/minute")
def list_plugins(request: Request, user: Dict = Depends(require_plugins_read)):
    """List all loaded plugins"""
    try:
        plugins = orchestrator.plugin_manager.get_plugins()
        plugin_data = [
            {
                "name": plugin.name,
                "version": plugin.version,
                "enabled": plugin.enabled,
                "status": plugin.describe(),
                "supports_test": plugin.supports_connection_test,
            }
            for plugin in plugins
        ]
        manager = orchestrator.plugin_manager
        delivery = {
            "queued": manager.queue_depth,
            "delivered": manager.delivered,
            "failed": manager.failed,
            "dropped": manager.dropped,
        }
        return ApiResponse(
            success=True,
            message="Plugins retrieved successfully",
            data={"plugins": plugin_data, "delivery": delivery, "warnings": manager.configuration_warnings()},
        )
    except Exception as e:
        raise _internal_error(e, "Error listing plugins")


@app.post("/plugins/{plugin_name}/enable", response_model=ApiResponse)
@limiter.limit("120/minute")
def enable_plugin(request: Request, plugin_name: str, user: Dict = Depends(require_plugins_manage)):
    """Enable a plugin"""
    try:
        changed = orchestrator.plugin_manager.enable_plugin(plugin_name)
        if changed:
            _audit_admin_success(request, user, "plugin_enable", plugin_name)
        return ApiResponse(success=True, message=f"Plugin {plugin_name} enabled successfully")
    except PluginNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"code": "plugin_not_found", "message": f"Plugin {plugin_name} was not found"},
        )
    except Exception as e:
        raise _internal_error(e, "Error enabling plugin")


@app.post("/plugins/{plugin_name}/disable", response_model=ApiResponse)
@limiter.limit("120/minute")
def disable_plugin(request: Request, plugin_name: str, user: Dict = Depends(require_plugins_manage)):
    """Disable a plugin"""
    try:
        changed = orchestrator.plugin_manager.disable_plugin(plugin_name)
        if changed:
            _audit_admin_success(request, user, "plugin_disable", plugin_name)
        return ApiResponse(success=True, message=f"Plugin {plugin_name} disabled successfully")
    except PluginNotFoundError:
        raise HTTPException(
            status_code=404,
            detail={"code": "plugin_not_found", "message": f"Plugin {plugin_name} was not found"},
        )
    except Exception as e:
        raise _internal_error(e, "Error disabling plugin")


def _invalid_query(parameter: str, message: str) -> HTTPException:
    return HTTPException(
        status_code=422,
        detail=[{"type": "value_error", "loc": ["query", parameter], "msg": message}],
    )


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def event_time_range(
    time_from: datetime | None = Query(
        default=None, description="Include events from this ISO 8601 timestamp. Values without an offset are UTC."
    ),
    time_to: datetime | None = Query(
        default=None, description="Include events up to this ISO 8601 timestamp. Values without an offset are UTC."
    ),
) -> tuple[str | None, str | None]:
    """Validate an optional event time range and return canonical UTC bounds."""
    lower = _as_utc(time_from) if time_from else None
    upper = _as_utc(time_to) if time_to else None
    if lower and upper and lower > upper:
        raise _invalid_query("time_from", "time_from must not be later than time_to")
    return (lower.isoformat() if lower else None, upper.isoformat() if upper else None)


@app.get("/alerts")
@limiter.limit("120/minute")
def get_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500, description="Maximum number of alerts to return"),
    offset: int = Query(default=0, ge=0, description="Number of alerts to skip"),
    honeypot_id: str | None = Query(default=None, max_length=100, description="Filter by exact honeypot identifier"),
    event_type: str | None = Query(
        default=None, max_length=64, pattern="^[A-Za-z0-9_]+$", description="Filter by event type"
    ),
    honeypot_type: str | None = Query(default=None, max_length=50, description="Filter by honeypot type"),
    protocol: str | None = Query(default=None, max_length=50, description="Filter by canonical protocol"),
    severity: Literal["low", "medium", "high", "critical"] | None = Query(
        default=None, description="Filter by severity level"
    ),
    time_range: tuple[str | None, str | None] = Depends(event_time_range),
    source_ip: str | None = Query(default=None, max_length=45, description="Filter by source IP address"),
    source_port: int | None = Query(default=None, ge=1, le=65535, description="Filter by source port"),
    session_id: str | None = Query(default=None, max_length=100, description="Filter by session ID"),
    q: str | None = Query(
        default=None,
        max_length=200,
        description="Text matched against event type, source address, session ID, and asset ID",
    ),
    sort: Literal["newest", "oldest", "severity"] = Query(default="newest", description="Result order"),
    user: Dict = Depends(require_alerts_read),
):
    """Get recent alerts/events with optional filtering.

    ``total`` and ``summary`` describe every event that matches the filters,
    not only the returned page.
    """
    known_types = set(HoneypotFactory._honeypot_classes)
    for parameter, value in (("honeypot_type", honeypot_type), ("protocol", protocol)):
        if value is not None and value.lower() not in known_types:
            raise _invalid_query(parameter, f"Unknown {parameter}; expected one of: {', '.join(sorted(known_types))}")
    honeypot_type = honeypot_type.lower() if honeypot_type else None
    protocol = protocol.lower() if protocol else None
    if source_ip is not None and not normalize_ip(source_ip):
        raise _invalid_query("source_ip", "source_ip must be an IPv4 or IPv6 address")
    time_from, time_to = time_range
    try:
        event_filters = dict(
            limit=limit,
            offset=offset,
            event_type=event_type,
            honeypot_type=honeypot_type,
            protocol=protocol,
            severity=severity,
            time_from=time_from,
            time_to=time_to,
            source_ip=source_ip,
            source_port=source_port,
            session_id=session_id,
        )
        if honeypot_id:
            event_filters["honeypot_id"] = honeypot_id
        result = orchestrator.event_bus.search_events(search=q, order=sort, **event_filters)
        events = [event_for_role(event, user.get("role")) for event in result["events"]]
        return {
            "success": True,
            "message": "Alerts retrieved successfully",
            "data": {
                "alerts": events,
                "count": len(events),
                "total": result["total"],
                "summary": {
                    "high_priority": result["high_priority"],
                    "unique_sources": result["unique_sources"],
                },
            },
        }
    except Exception as e:
        raise _internal_error(e, "Error fetching alerts")


# Seconds between heartbeat events on an idle alert stream.
STREAM_HEARTBEAT_SECONDS = 15


@app.get("/alerts/stream")
async def alerts_stream(user: Dict = Depends(require_alerts_read)):
    """SSE endpoint that streams new events in real-time."""

    async def event_generator():
        queue: Queue = Queue()

        def on_event(event: Dict[str, Any]) -> None:
            queue.put(event_for_role(event, user.get("role")))

        orchestrator.event_bus.subscribe(on_event)
        idle_seconds = 0
        try:
            # Tell the client the stream is established before any event exists.
            yield "event: heartbeat\ndata: {}\n\n"
            while True:
                try:
                    event = queue.get_nowait()
                    yield f"data: {json.dumps(event)}\n\n"
                except Empty:
                    # A comment every second lets the server notice a closed
                    # connection. Browsers do not surface comments, so a named
                    # heartbeat event is also sent for clients that need to
                    # detect a stream that has stalled without closing.
                    idle_seconds += 1
                    if idle_seconds >= STREAM_HEARTBEAT_SECONDS:
                        idle_seconds = 0
                        yield "event: heartbeat\ndata: {}\n\n"
                    else:
                        yield ": keepalive\n\n"
                    await asyncio.sleep(1)
        finally:
            orchestrator.event_bus.unsubscribe(on_event)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/plugins/{plugin_name}/test", response_model=ApiResponse)
@limiter.limit("6/minute")
def test_plugin_connection(request: Request, plugin_name: str, user: Dict = Depends(require_plugins_manage)):
    """Ask a plugin to check the external system it delivers to.

    The destination is the one configured for the deployment; the request
    cannot supply an address.
    """
    plugin = orchestrator.plugin_manager.get_plugin(plugin_name)
    if plugin is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "plugin_not_found", "message": f"Plugin {plugin_name} was not found"},
        )
    if not plugin.supports_connection_test:
        raise HTTPException(
            status_code=409,
            detail={"code": "test_not_supported", "message": f"Plugin {plugin_name} has no connection to test"},
        )
    try:
        result = plugin.test_connection()
    except Exception as e:
        raise _internal_error(e, "Error testing plugin connection")
    _audit_admin_success(request, user, "plugin_connection_test", plugin_name)
    return ApiResponse(success=True, message="Connection test completed", data=result)


# When this process started serving, for the uptime shown to operators.
API_STARTED_AT = datetime.now(UTC)


def _dependency(name: str, state: str, detail: str) -> Dict[str, str]:
    return {"name": name, "status": state, "detail": detail, "checked_at": datetime.now(UTC).isoformat()}


def _client_address_dependency(bus: Any) -> Dict[str, str]:
    """Report whether events still carry the addresses of the clients that connected."""
    name = "client_addresses"
    if not bus.has_persistent_storage:
        return _dependency(name, "healthy", "Not assessed without persistent event storage")
    since = (datetime.now(UTC) - timedelta(hours=client_addresses.WINDOW_HOURS)).isoformat()
    try:
        sources = bus.query_sources(limit=2, time_from=since)
    except Exception as error:
        logger.error("System status: client address check failed: %s", error)
        return _dependency(name, "unavailable", "Recent source addresses could not be read")
    state, detail = client_addresses.assess(sources, client_addresses.default_gateway())
    return _dependency(name, state, detail)


@app.get("/system/status", response_model=ApiResponse)
@limiter.limit("120/minute")
def system_status(request: Request, user: Dict = Depends(get_current_user), db: Session = Depends(get_db)):
    """Report the version, the state of each dependency, and the effective platform policy.

    Nothing here is a credential. Each dependency is ``healthy``, ``degraded``
    (working with a limitation the operator should know about), or
    ``unavailable``.
    """
    dependencies = []

    try:
        db.execute(text("SELECT 1"))
        dependencies.append(_dependency("database", "healthy", "Accounts and assets can be read and written"))
    except Exception as error:
        logger.error("System status: database check failed: %s", error)
        dependencies.append(_dependency("database", "unavailable", "The database did not answer"))

    bus = orchestrator.event_bus
    storage: Dict[str, Any] = {"persistent": bus.has_persistent_storage}
    if not bus.has_persistent_storage:
        dependencies.append(
            _dependency("event_store", "degraded", "Events are kept in memory only and are lost on restart")
        )
        storage.update({"event_rows": bus.event_count, "event_bytes": 0})
    else:
        try:
            stats = bus.storage_stats()
            storage.update({"event_rows": stats["rows"], "event_bytes": stats["bytes"]})
            failures = int(monitoring.persist_failures._value.get())
            if failures:
                dependencies.append(
                    _dependency(
                        "event_store", "degraded", f"{failures} events could not be stored since the API started"
                    )
                )
            else:
                dependencies.append(_dependency("event_store", "healthy", "Events are being stored"))
        except Exception as error:
            logger.error("System status: event store check failed: %s", error)
            dependencies.append(_dependency("event_store", "unavailable", "The event store did not answer"))
    dependencies.append(_client_address_dependency(bus))
    storage["retention_days"] = orchestrator.event_retention_days
    storage["max_rows"] = orchestrator.event_max_rows

    assets = list(orchestrator.asset_manager.assets.values())
    failing = [asset for asset in assets if asset.get("status") in ("error", "unhealthy")]
    if failing:
        dependencies.append(
            _dependency("honeypots", "degraded", f"{len(failing)} of {len(assets)} assets need attention")
        )
    else:
        dependencies.append(_dependency("honeypots", "healthy", f"{len(assets)} assets, none failing"))

    manager = orchestrator.plugin_manager
    warnings = manager.configuration_warnings()
    if warnings:
        dependencies.append(_dependency("integrations", "degraded", warnings[0]))
    elif manager.failed or manager.dropped:
        dependencies.append(
            _dependency(
                "integrations",
                "degraded",
                f"{manager.failed} deliveries failed and {manager.dropped} were dropped since the API started",
            )
        )
    else:
        dependencies.append(_dependency("integrations", "healthy", f"{len(manager.get_plugins())} plugins loaded"))

    if settings.ENABLE_METRICS:
        dependencies.append(_dependency("metrics", "healthy", "The metrics endpoint is enabled"))
    else:
        dependencies.append(_dependency("metrics", "unavailable", "The metrics endpoint is disabled"))

    now = datetime.now(UTC)
    data = {
        "version": settings.API_VERSION,
        "environment": settings.API_ENVIRONMENT.value,
        "started_at": API_STARTED_AT.isoformat(),
        "uptime_seconds": int((now - API_STARTED_AT).total_seconds()),
        "generated_at": now.isoformat(),
        "dependencies": dependencies,
        "storage": storage,
        "database": "postgresql" if settings.DATABASE_URL.startswith("postgres") else "sqlite",
        "session_policy": {
            "access_token_minutes": settings.ACCESS_TOKEN_EXPIRE_MINUTES,
            "cookie_same_site": settings.AUTH_COOKIE_SAMESITE,
            "cookie_secure": settings.is_production,
        },
        "monitoring": {
            "metrics_enabled": settings.ENABLE_METRICS,
            "metrics_token_required": bool(settings.METRICS_TOKEN),
        },
        "api_docs_enabled": settings.docs_enabled,
    }
    return ApiResponse(success=True, message="System status retrieved successfully", data=data)


# ---- Analytics endpoints (auth required, rate limited) ----


@app.get("/alerts/{event_id}")
@limiter.limit("120/minute")
def get_alert(
    request: Request,
    event_id: int = PathParam(ge=1, description="Event identifier"),
    user: Dict = Depends(require_alerts_read),
):
    """Get one event by its identifier."""
    try:
        event = orchestrator.event_bus.get_event(event_id)
    except Exception as e:
        raise _internal_error(e, "Error fetching alert")
    if event is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {
        "success": True,
        "message": "Alert retrieved successfully",
        "data": {"alert": event_for_role(event, user.get("role"))},
    }


@app.get("/analytics/assets")
@limiter.limit("120/minute")
def analytics_assets(
    request: Request,
    time_range: tuple[str | None, str | None] = Depends(event_time_range),
    user: Dict = Depends(require_analytics_read),
):
    """Get the number of events and the latest event time for each asset."""
    time_from, time_to = time_range
    try:
        activity = orchestrator.event_bus.query_asset_activity(time_from=time_from, time_to=time_to)
    except Exception as e:
        raise _internal_error(e, "Error fetching asset analytics")
    return {"success": True, "data": activity}


@app.get("/analytics/credentials")
@limiter.limit("120/minute")
def analytics_credentials(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100, description="Maximum number of credential combos to return"),
    time_range: tuple[str | None, str | None] = Depends(event_time_range),
    user: Dict = Depends(require_credentials_read),
):
    """Get top username/password combinations from auth events."""
    time_from, time_to = time_range
    try:
        _audit_admin_success(request, user, "credential_analytics_read", "captured_credentials")
        if not orchestrator.event_bus.has_persistent_storage:
            return {
                "success": True,
                "message": "Analytics require SQLite storage",
                "data": {"credentials": []},
            }
        credentials = orchestrator.event_bus.query_credentials(limit=limit, time_from=time_from, time_to=time_to)
        return {
            "success": True,
            "data": {"credentials": credentials},
        }
    except Exception as e:
        raise _internal_error(e, "Error fetching credential analytics")


@app.get("/analytics/sources")
@limiter.limit("120/minute")
def analytics_sources(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100, description="Maximum number of source IPs to return"),
    time_range: tuple[str | None, str | None] = Depends(event_time_range),
    user: Dict = Depends(require_analytics_read),
):
    """Get top source IPs by event count."""
    time_from, time_to = time_range
    try:
        if not orchestrator.event_bus.has_persistent_storage:
            return {
                "success": True,
                "message": "Analytics require SQLite storage",
                "data": {"sources": []},
            }
        sources = orchestrator.event_bus.query_sources(limit=limit, time_from=time_from, time_to=time_to)
        return {
            "success": True,
            "data": {"sources": sources},
        }
    except Exception as e:
        raise _internal_error(e, "Error fetching source analytics")


@app.get("/analytics/sessions")
@limiter.limit("120/minute")
def analytics_sessions(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200, description="Maximum number of sessions to return"),
    time_range: tuple[str | None, str | None] = Depends(event_time_range),
    user: Dict = Depends(require_analytics_read),
):
    """Get recent session summaries grouped by session_id."""
    time_from, time_to = time_range
    try:
        if not orchestrator.event_bus.has_persistent_storage:
            return {
                "success": True,
                "message": "Analytics require SQLite storage",
                "data": {"sessions": []},
            }
        sessions = orchestrator.event_bus.query_sessions(limit=limit, time_from=time_from, time_to=time_to)
        return {
            "success": True,
            "data": {"sessions": sessions},
        }
    except Exception as e:
        raise _internal_error(e, "Error fetching session analytics")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="0.0.0.0", port=5000, reload=True, log_level="info")
