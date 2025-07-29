import asyncio
import json
import logging
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from queue import Empty, Queue
from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field, StrictStr
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

# Add the parent directory to the path so we can import core modules
sys.path.append(str(Path(__file__).parent.parent))

from api.auth import (
    ALGORITHM,
    SECRET_KEY,
    create_access_token,
    get_password_hash,
    verify_password,
)
from core.logging_service import setup_logging
from core.orchestrator import DeploymentError, Orchestrator

logger = logging.getLogger(__name__)

# Environment configuration
DEV_MODE = os.getenv("DEV_MODE", "true").lower() == "true"


# Pydantic models for request/response validation
class AssetDeployRequest(BaseModel):
    type: str = Field(..., description="Type of asset to deploy", pattern="^[a-z_]+$", min_length=2, max_length=50)
    config: Optional[Dict[str, Any]] = Field(default=None, description="Optional configuration for the asset")


class AssetRemoveRequest(BaseModel):
    id: StrictStr = Field(..., description="ID of the asset to remove", min_length=1, max_length=100)


class AssetUpdateRequest(BaseModel):
    id: str = Field(..., description="ID of the asset to update")
    config: Dict[str, Any] = Field(..., description="New configuration for the asset")


class ApiResponse(BaseModel):
    success: bool
    message: str
    data: Optional[Dict[str, Any]] = None


class LoginRequest(BaseModel):
    username: str = Field(..., description="Username for authentication", min_length=1, max_length=100)
    password: str = Field(..., description="Password for authentication", min_length=1, max_length=200)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str


# User store with bcrypt-hashed passwords.
# Passwords are configurable via ADMIN_PASSWORD / VIEWER_PASSWORD env vars.
# When DEV_MODE is true (the default), the classic dev passwords are used as
# fallbacks so that local development keeps working without extra setup.
_admin_password = os.getenv("ADMIN_PASSWORD") or "admin123"
_viewer_password = os.getenv("VIEWER_PASSWORD") or "viewer123"

if not DEV_MODE:
    _using_defaults = []
    if not os.getenv("ADMIN_PASSWORD"):
        _using_defaults.append("ADMIN_PASSWORD")
    if not os.getenv("VIEWER_PASSWORD"):
        _using_defaults.append("VIEWER_PASSWORD")
    if _using_defaults:
        logger.warning(
            "=" * 60
            + "\n WARNING: Running in production mode with default passwords!"
            + f"\n The following env vars are not set: {', '.join(_using_defaults)}"
            + "\n Set them to secure values before exposing this service."
            + "\n"
            + "=" * 60
        )

USER_STORE: Dict[str, Dict[str, str]] = {
    "admin": {
        "username": "admin",
        "password_hash": get_password_hash(_admin_password),
        "role": "admin",
    },
    "viewer": {
        "username": "viewer",
        "password_hash": get_password_hash(_viewer_password),
        "role": "viewer",
    },
}

# Rate limiter
limiter = Limiter(key_func=get_remote_address)

# Initialize orchestrator
try:
    config_path = os.getenv("CONFIG_PATH", "config/config.yaml")
    orchestrator = Orchestrator(config_path)
except Exception as e:
    logging.error(f"Failed to initialize orchestrator: {e}")
    orchestrator = Orchestrator()  # Use default config


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown."""
    # Startup: configure structured logging
    log_format = os.getenv("LOG_FORMAT", "")
    setup_logging(json_format=(log_format.lower() == "json"))

    # Startup: auto-create database tables (SQLite / PostgreSQL)
    try:
        from api.database import init_db

        init_db()
        logger.info("Database tables initialised")
    except Exception as e:
        logger.warning(f"Database initialisation skipped: {e}")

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
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Attach rate limiter to app
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS middleware
# Configure allowed origins via CORS_ORIGINS env var (comma-separated).
# Defaults to localhost:3000 for local development.
_cors_origins_raw = os.getenv("CORS_ORIGINS", "http://localhost:3000")
_cors_origins = [o.strip() for o in _cors_origins_raw.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security
security = HTTPBearer(auto_error=False)

# Startup validation (runs at import time)
_jwt_secret = os.getenv("JWT_SECRET_KEY", "your-secret-key-here")
if _jwt_secret == "your-secret-key-here" and not DEV_MODE:
    logger.warning(
        "=" * 60
        + "\n WARNING: JWT_SECRET_KEY is set to the default value!"
        + "\n This is insecure for production use."
        + "\n Set the JWT_SECRET_KEY environment variable to a strong secret."
        + "\n"
        + "=" * 60
    )


async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Authenticate the current user via JWT token.

    - If no credentials provided: allow access in dev mode, reject otherwise.
    - If token is 'dev-token' and DEV_MODE is true: accept as dev-user.
    - Otherwise: validate as a JWT token using api/auth.py's configuration.
    """
    if not credentials:
        if DEV_MODE:
            return None
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials

    # Backward compatibility: accept "dev-token" in dev mode
    if token == "dev-token" and DEV_MODE:
        return {"username": "dev-user"}

    # Validate JWT token
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token: missing subject",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return {"username": username, "role": payload.get("role")}
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


# ---- Auth endpoints ----


@app.post("/auth/login", response_model=LoginResponse)
@limiter.limit("30/minute")
async def login(request: Request, body: LoginRequest):
    """Authenticate a user and return a JWT access token."""
    user = USER_STORE.get(body.username)
    if not user or not verify_password(body.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(data={"sub": user["username"], "role": user["role"]})
    return LoginResponse(access_token=access_token, token_type="bearer")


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
async def metrics():
    """Prometheus metrics endpoint."""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


# ---- Protected endpoints (auth required, general rate limit) ----


@app.get("/assets", response_model=ApiResponse)
@limiter.limit("120/minute")
async def list_assets(request: Request, user: Optional[Dict] = Depends(get_current_user)):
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
        logging.error(f"Error listing assets: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/assets/deploy", response_model=ApiResponse)
@limiter.limit("120/minute")
async def deploy_asset(request: Request, body: AssetDeployRequest, user: Optional[Dict] = Depends(get_current_user)):
    """Deploy a new asset"""
    try:
        result = orchestrator.deploy_asset(body.type, body.config)
        return ApiResponse(success=True, message=f"Asset {body.type} deployed successfully", data=result)
    except DeploymentError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logging.error(f"Error deploying asset: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/assets/remove", response_model=ApiResponse)
@limiter.limit("120/minute")
async def remove_asset(request: Request, body: AssetRemoveRequest, user: Optional[Dict] = Depends(get_current_user)):
    """Remove an existing asset"""
    try:
        # Explicit validation to ensure tests expecting 400/422 on missing id pass consistently
        if not body.id or not isinstance(body.id, str):
            raise HTTPException(status_code=422, detail="Field 'id' is required")
        result = orchestrator.remove_asset(body.id)
        return ApiResponse(success=True, message=f"Asset {body.id} removed successfully", data=result)
    except Exception as e:
        logging.error(f"Error removing asset: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/assets/{asset_id}", response_model=ApiResponse)
@limiter.limit("120/minute")
async def get_asset_status(request: Request, asset_id: str, user: Optional[Dict] = Depends(get_current_user)):
    """Get the status of a specific asset"""
    try:
        result = orchestrator.get_asset_status(asset_id)
        return ApiResponse(success=True, message="Asset status retrieved successfully", data=result)
    except Exception as e:
        logging.error(f"Error getting asset status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.put("/assets/{asset_id}/config", response_model=ApiResponse)
@limiter.limit("120/minute")
async def update_asset_config(
    request: Request, asset_id: str, config: Dict[str, Any], user: Optional[Dict] = Depends(get_current_user)
):
    """Update the configuration of an existing asset"""
    try:
        result = orchestrator.update_asset_config(asset_id, config)
        return ApiResponse(success=True, message=f"Asset {asset_id} configuration updated successfully", data=result)
    except Exception as e:
        logging.error(f"Error updating asset config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/plugins", response_model=ApiResponse)
@limiter.limit("120/minute")
async def list_plugins(request: Request, user: Optional[Dict] = Depends(get_current_user)):
    """List all loaded plugins"""
    try:
        plugins = orchestrator.plugin_manager.get_plugins()
        plugin_data = [
            {"name": plugin.name, "version": plugin.version, "enabled": plugin.enabled} for plugin in plugins
        ]
        return ApiResponse(success=True, message="Plugins retrieved successfully", data={"plugins": plugin_data})
    except Exception as e:
        logging.error(f"Error listing plugins: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/plugins/{plugin_name}/enable", response_model=ApiResponse)
@limiter.limit("120/minute")
async def enable_plugin(request: Request, plugin_name: str, user: Optional[Dict] = Depends(get_current_user)):
    """Enable a plugin"""
    try:
        orchestrator.plugin_manager.enable_plugin(plugin_name)
        return ApiResponse(success=True, message=f"Plugin {plugin_name} enabled successfully")
    except Exception as e:
        logging.error(f"Error enabling plugin: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/plugins/{plugin_name}/disable", response_model=ApiResponse)
@limiter.limit("120/minute")
async def disable_plugin(request: Request, plugin_name: str, user: Optional[Dict] = Depends(get_current_user)):
    """Disable a plugin"""
    try:
        orchestrator.plugin_manager.disable_plugin(plugin_name)
        return ApiResponse(success=True, message=f"Plugin {plugin_name} disabled successfully")
    except Exception as e:
        logging.error(f"Error disabling plugin: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/alerts")
@limiter.limit("120/minute")
async def get_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500, description="Maximum number of alerts to return"),
    offset: int = Query(default=0, ge=0, description="Number of alerts to skip"),
    event_type: Optional[str] = Query(default=None, description="Filter by event type"),
    honeypot_type: Optional[str] = Query(default=None, description="Filter by honeypot type"),
    severity: Optional[str] = Query(default=None, description="Filter by severity level"),
    time_from: Optional[str] = Query(default=None, description="Filter events from this ISO8601 timestamp"),
    time_to: Optional[str] = Query(default=None, description="Filter events up to this ISO8601 timestamp"),
    source_ip: Optional[str] = Query(default=None, description="Filter by source IP address"),
    session_id: Optional[str] = Query(default=None, description="Filter by session ID"),
    user: Optional[Dict] = Depends(get_current_user),
):
    """Get recent alerts/events with optional filtering."""
    try:
        events = orchestrator.event_bus.get_events(
            limit=limit,
            offset=offset,
            event_type=event_type,
            honeypot_type=honeypot_type,
            severity=severity,
            time_from=time_from,
            time_to=time_to,
            source_ip=source_ip,
            session_id=session_id,
        )
        return {
            "success": True,
            "message": "Alerts retrieved successfully",
            "data": {
                "alerts": events,
                "count": len(events),
                "total": orchestrator.event_bus.event_count,
            },
        }
    except Exception as e:
        logging.error(f"Error fetching alerts: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/alerts/stream")
async def alerts_stream(user: Optional[Dict] = Depends(get_current_user)):
    """SSE endpoint that streams new events in real-time."""

    async def event_generator():
        queue: Queue = Queue()

        def on_event(event: Dict[str, Any]) -> None:
            queue.put(event)

        orchestrator.event_bus.subscribe(on_event)
        try:
            while True:
                try:
                    event = queue.get_nowait()
                    yield f"data: {json.dumps(event)}\n\n"
                except Empty:
                    # Send keepalive comment every iteration to detect disconnects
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


# ---- Analytics endpoints (auth required, rate limited) ----


@app.get("/analytics/credentials")
@limiter.limit("120/minute")
async def analytics_credentials(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100, description="Maximum number of credential combos to return"),
    time_from: Optional[str] = Query(default=None, description="Filter events from this ISO8601 timestamp"),
    time_to: Optional[str] = Query(default=None, description="Filter events up to this ISO8601 timestamp"),
    user: Optional[Dict] = Depends(get_current_user),
):
    """Get top username/password combinations from auth events."""
    try:
        if orchestrator.event_bus._conn is None:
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
        logging.error(f"Error fetching credential analytics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/analytics/sources")
@limiter.limit("120/minute")
async def analytics_sources(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100, description="Maximum number of source IPs to return"),
    time_from: Optional[str] = Query(default=None, description="Filter events from this ISO8601 timestamp"),
    time_to: Optional[str] = Query(default=None, description="Filter events up to this ISO8601 timestamp"),
    user: Optional[Dict] = Depends(get_current_user),
):
    """Get top source IPs by event count."""
    try:
        if orchestrator.event_bus._conn is None:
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
        logging.error(f"Error fetching source analytics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/analytics/sessions")
@limiter.limit("120/minute")
async def analytics_sessions(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200, description="Maximum number of sessions to return"),
    time_from: Optional[str] = Query(default=None, description="Filter events from this ISO8601 timestamp"),
    time_to: Optional[str] = Query(default=None, description="Filter events up to this ISO8601 timestamp"),
    user: Optional[Dict] = Depends(get_current_user),
):
    """Get recent session summaries grouped by session_id."""
    try:
        if orchestrator.event_bus._conn is None:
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
        logging.error(f"Error fetching session analytics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="0.0.0.0", port=5000, reload=True, log_level="info")
