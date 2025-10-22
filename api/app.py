from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
from typing import Dict, Any, Optional
import logging
import os
import sys
from pathlib import Path

# Add the parent directory to the path so we can import core modules
sys.path.append(str(Path(__file__).parent.parent))

from core.orchestrator import Orchestrator, DeploymentError


# Pydantic models for request/response validation
class AssetDeployRequest(BaseModel):
    type: str = Field(..., description="Type of asset to deploy")
    config: Optional[Dict[str, Any]] = Field(default=None, description="Optional configuration for the asset")

class AssetRemoveRequest(BaseModel):
    id: str = Field(..., description="ID of the asset to remove")

class AssetUpdateRequest(BaseModel):
    id: str = Field(..., description="ID of the asset to update")
    config: Dict[str, Any] = Field(
        ..., description="New configuration for the asset"
    )


class ApiResponse(BaseModel):
    success: bool
    message: str
    data: Optional[Dict[str, Any]] = None


# Initialize FastAPI app
app = FastAPI(
    title="Open Deception Platform API",
    description="API for managing deception technologies and honeypots",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "https://work-1-cicghkzwtavivcnc.prod-runtime.all-hands.dev",
        "https://work-2-cicghkzwtavivcnc.prod-runtime.all-hands.dev"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security
security = HTTPBearer(auto_error=False)

# Initialize orchestrator
try:
    config_path = os.getenv('CONFIG_PATH', 'config/config.yaml')
    orchestrator = Orchestrator(config_path)
except Exception as e:
    logging.error(f"Failed to initialize orchestrator: {e}")
    orchestrator = Orchestrator()  # Use default config

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Simple authentication - in production, implement proper JWT validation"""
    if not credentials:
        # For development, allow unauthenticated access
        return None

    # TODO: Implement proper JWT token validation
    if credentials.credentials == "dev-token":
        return {"username": "dev-user"}

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


@app.get("/", response_model=ApiResponse)
async def root():
    """Root endpoint with API information"""
    return ApiResponse(
        success=True,
        message="Open Deception Platform API",
        data={
            "version": "1.0.0",
            "docs": "/docs",
            "redoc": "/redoc"
        }
    )


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "service": "Open Deception Platform API"
    }


@app.get("/assets", response_model=ApiResponse)
async def list_assets(user: Optional[Dict] = Depends(get_current_user)):
    """List all deployed assets"""
    try:
        assets = orchestrator.list_assets()
        return ApiResponse(
            success=True,
            message="Assets retrieved successfully",
            data=assets
        )
    except Exception as e:
        logging.error(f"Error listing assets: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/assets/deploy", response_model=ApiResponse)
async def deploy_asset(
    request: AssetDeployRequest,
    user: Optional[Dict] = Depends(get_current_user)
):
    """Deploy a new asset"""
    try:
        result = orchestrator.deploy_asset(request.type, request.config)
        return ApiResponse(
            success=True,
            message=f"Asset {request.type} deployed successfully",
            data=result
        )
    except DeploymentError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logging.error(f"Error deploying asset: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/assets/remove", response_model=ApiResponse)
async def remove_asset(
    request: AssetRemoveRequest,
    user: Optional[Dict] = Depends(get_current_user)
):
    """Remove an existing asset"""
    try:
        result = orchestrator.remove_asset(request.id)
        return ApiResponse(
            success=True,
            message=f"Asset {request.id} removed successfully",
            data=result
        )
    except Exception as e:
        logging.error(f"Error removing asset: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/assets/{asset_id}", response_model=ApiResponse)
async def get_asset_status(
    asset_id: str,
    user: Optional[Dict] = Depends(get_current_user)
):
    """Get the status of a specific asset"""
    try:
        result = orchestrator.get_asset_status(asset_id)
        return ApiResponse(
            success=True,
            message="Asset status retrieved successfully",
            data=result
        )
    except Exception as e:
        logging.error(f"Error getting asset status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.put("/assets/{asset_id}/config", response_model=ApiResponse)
async def update_asset_config(
    asset_id: str,
    config: Dict[str, Any],
    user: Optional[Dict] = Depends(get_current_user)
):
    """Update the configuration of an existing asset"""
    try:
        result = orchestrator.update_asset_config(asset_id, config)
        return ApiResponse(
            success=True,
            message=f"Asset {asset_id} configuration updated successfully",
            data=result
        )
    except Exception as e:
        logging.error(f"Error updating asset config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/plugins", response_model=ApiResponse)
async def list_plugins(user: Optional[Dict] = Depends(get_current_user)):
    """List all loaded plugins"""
    try:
        plugins = orchestrator.plugin_manager.get_plugins()
        plugin_data = [
            {
                "name": plugin.name,
                "version": plugin.version,
                "enabled": plugin.enabled
            }
            for plugin in plugins
        ]
        return ApiResponse(
            success=True,
            message="Plugins retrieved successfully",
            data={"plugins": plugin_data}
        )
    except Exception as e:
        logging.error(f"Error listing plugins: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/plugins/{plugin_name}/enable", response_model=ApiResponse)
async def enable_plugin(
    plugin_name: str,
    user: Optional[Dict] = Depends(get_current_user)
):
    """Enable a plugin"""
    try:
        orchestrator.plugin_manager.enable_plugin(plugin_name)
        return ApiResponse(
            success=True,
            message=f"Plugin {plugin_name} enabled successfully"
        )
    except Exception as e:
        logging.error(f"Error enabling plugin: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/plugins/{plugin_name}/disable", response_model=ApiResponse)
async def disable_plugin(
    plugin_name: str,
    user: Optional[Dict] = Depends(get_current_user)
):
    """Disable a plugin"""
    try:
        orchestrator.plugin_manager.disable_plugin(plugin_name)
        return ApiResponse(
            success=True,
            message=f"Plugin {plugin_name} disabled successfully"
        )
    except Exception as e:
        logging.error(f"Error disabling plugin: {e}")
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app:app",
        host="0.0.0.0",
        port=5000,
        reload=True,
        log_level="info"
    )
