import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional


class AssetManagerError(Exception):
    """Base exception for Asset Manager errors."""

    pass


class AssetNotFoundError(AssetManagerError):
    """Raised when an asset cannot be found."""

    pass


class AssetManager:
    def __init__(self, storage_path: Optional[str] = None, db_url: Optional[str] = None):
        self.logger = logging.getLogger(__name__)
        self.assets: Dict[str, Dict[str, Any]] = {}

        # Determine persistence backend
        self._use_db = False
        self._engine = None
        self._SessionLocal = None

        if db_url and (db_url.startswith("sqlite") or db_url.startswith("postgresql")):
            try:
                self._init_db_backend(db_url)
                self._use_db = True
            except Exception as e:
                self.logger.warning(f"Database backend init failed, falling back to JSON: {e}")
                self._use_db = False

        if not self._use_db:
            # JSON file fallback (default for tests and backward compatibility)
            self.storage_path = Path(storage_path) if storage_path else Path("assets.json")
            self._load_assets()
        else:
            self.storage_path = None
            self._load_from_db()

    def _init_db_backend(self, db_url: str) -> None:
        """Initialise SQLAlchemy engine and session factory for database persistence."""
        from sqlalchemy.orm import sessionmaker

        from api.database import Base, get_engine

        # Auto-create parent directory for SQLite databases
        if db_url.startswith("sqlite"):
            db_path = db_url.replace("sqlite:///", "", 1)
            if db_path:
                parent = Path(db_path).parent
                parent.mkdir(parents=True, exist_ok=True)

        self._engine = get_engine(url=db_url)
        self._SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self._engine)
        Base.metadata.create_all(bind=self._engine)

    # ------------------------------------------------------------------
    # JSON file persistence (original behaviour)
    # ------------------------------------------------------------------

    def _load_assets(self) -> None:
        """Load assets from storage file."""
        try:
            if self.storage_path and self.storage_path.exists():
                with open(self.storage_path) as f:
                    self.assets = json.load(f)
            self.logger.info(f"Loaded {len(self.assets)} assets from storage")
        except Exception as e:
            self.logger.error(f"Error loading assets: {e}")
            self.assets = {}

    def _save_assets(self) -> None:
        """Save assets to storage file."""
        if self._use_db:
            # When using the DB backend, _save_to_db is called per-asset instead
            return
        temp_path = self.storage_path.with_suffix(self.storage_path.suffix + ".tmp")
        try:
            with open(temp_path, "w") as f:
                json.dump(self.assets, f, indent=2)
            temp_path.replace(self.storage_path)
        except Exception as e:
            temp_path.unlink(missing_ok=True)
            self.logger.error(f"Error saving assets: {e}")
            raise AssetManagerError(f"Failed to save assets: {e}")

    # ------------------------------------------------------------------
    # Database persistence
    # ------------------------------------------------------------------

    def _load_from_db(self) -> None:
        """Load all assets from the database into the in-memory dict."""
        try:
            from api.database import Asset as AssetModel

            session = self._SessionLocal()
            try:
                rows = session.query(AssetModel).all()
                for row in rows:
                    self.assets[row.asset_id] = {
                        "id": row.asset_id,
                        "type": row.type or "",
                        "status": row.status or "unknown",
                        "config": row.config or {},
                        "owner": row.owner.username if row.owner else None,
                        "owner_role": (
                            (row.owner.permissions or {}).get("role")
                            if row.owner and isinstance(row.owner.permissions, dict)
                            else None
                        ),
                        "created_at": self._utc_isoformat(row.created_at),
                        "last_updated": self._utc_isoformat(row.updated_at),
                    }
                self.logger.info(f"Loaded {len(self.assets)} assets from database")
            finally:
                session.close()
        except Exception as e:
            self.logger.error(f"Error loading assets from database: {e}")
            self.assets = {}

    def _save_to_db(self, asset: Dict[str, Any]) -> None:
        """Upsert a single asset into the database."""
        try:
            from api.database import Asset as AssetModel
            from api.database import User

            session = self._SessionLocal()
            try:
                asset_id = asset["id"]
                row = session.query(AssetModel).filter(AssetModel.asset_id == asset_id).first()
                owner_name = asset.get("owner")
                owner = session.query(User).filter(User.username == owner_name).first() if owner_name else None
                if row is None:
                    row = AssetModel(
                        asset_id=asset_id,
                        type=asset.get("type", ""),
                        config=asset.get("config", {}),
                        status=asset.get("status", "unknown"),
                        owner_id=owner.id if owner else None,
                    )
                    session.add(row)
                else:
                    row.type = asset.get("type", "")
                    row.config = asset.get("config", {})
                    row.status = asset.get("status", "unknown")
                    row.owner_id = owner.id if owner else None
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()
        except Exception as e:
            self.logger.error(f"Error saving asset to database: {e}")
            raise AssetManagerError(f"Failed to save asset to database: {e}")

    def _delete_from_db(self, asset_id: str) -> None:
        """Delete an asset from the database."""
        try:
            from api.database import Asset as AssetModel

            session = self._SessionLocal()
            try:
                session.query(AssetModel).filter(AssetModel.asset_id == asset_id).delete()
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()
        except Exception as e:
            self.logger.error(f"Error deleting asset from database: {e}")
            raise AssetManagerError(f"Failed to delete asset from database: {e}")

    # ------------------------------------------------------------------
    # Public API (unchanged signatures)
    # ------------------------------------------------------------------

    def add_asset(self, asset: Dict[str, Any]) -> Dict[str, Any]:
        """
        Add a new asset to the manager.

        Args:
            asset: Asset configuration

        Returns:
            The added asset

        Raises:
            AssetManagerError: If asset addition fails
        """
        try:
            asset_id = asset["id"]
            if asset_id in self.assets:
                raise AssetManagerError(f"Asset with ID {asset_id} already exists")

            if self._use_db:
                self._save_to_db(asset)
            self.assets[asset_id] = asset
            if not self._use_db:
                self._save_assets()
            self.logger.info(f"Added asset {asset_id}")
            return asset
        except Exception as e:
            self.logger.error(f"Error adding asset: {e}")
            raise AssetManagerError(f"Failed to add asset: {e}")

    def remove_asset(self, asset_id: str) -> Optional[Dict[str, Any]]:
        """
        Remove an asset from the manager.

        Args:
            asset_id: ID of the asset to remove

        Returns:
            The removed asset or None if not found
        """
        try:
            asset = self.assets.pop(asset_id, None)
            if asset:
                if self._use_db:
                    self._delete_from_db(asset_id)
                else:
                    self._save_assets()
                self.logger.info(f"Removed asset {asset_id}")
            return asset
        except Exception as e:
            self.logger.error(f"Error removing asset: {e}")
            raise AssetManagerError(f"Failed to remove asset: {e}")

    def get_asset(self, asset_id: str) -> Optional[Dict[str, Any]]:
        """
        Get an asset by ID.

        Args:
            asset_id: ID of the asset to get

        Returns:
            The asset or None if not found
        """
        return self.assets.get(asset_id)

    def get_assets(self) -> List[Dict[str, Any]]:
        """
        Get all assets.

        Returns:
            List of all assets
        """
        return list(self.assets.values())

    def update_asset(self, asset_id: str, asset: Dict[str, Any]) -> Dict[str, Any]:
        """
        Update an existing asset.

        Args:
            asset_id: ID of the asset to update
            asset: New asset configuration

        Returns:
            The updated asset

        Raises:
            AssetNotFoundError: If asset doesn't exist
            AssetManagerError: If update fails
        """
        try:
            if asset_id not in self.assets:
                raise AssetNotFoundError(f"Asset {asset_id} not found")

            previous_asset = self.assets[asset_id]
            if self._use_db:
                self._save_to_db(asset)
                self.assets[asset_id] = asset
            else:
                self.assets[asset_id] = asset
                try:
                    self._save_assets()
                except Exception:
                    self.assets[asset_id] = previous_asset
                    raise
            self.logger.info(f"Updated asset {asset_id}")
            return asset
        except AssetNotFoundError:
            raise
        except Exception as e:
            self.logger.error(f"Error updating asset: {e}")
            raise AssetManagerError(f"Failed to update asset: {e}")

    def get_asset_status(self, asset_id: str) -> Dict[str, Any]:
        """
        Get the status of an asset.

        Args:
            asset_id: ID of the asset

        Returns:
            Dict containing asset status

        Raises:
            AssetNotFoundError: If asset doesn't exist
        """
        asset = self.get_asset(asset_id)
        if not asset:
            raise AssetNotFoundError(f"Asset {asset_id} not found")

        return {
            "id": asset_id,
            "status": asset.get("status", "unknown"),
            "type": asset.get("type", "unknown"),
            "last_updated": asset.get("last_updated", None),
        }

    def update_asset_status(self, asset_id: str, status: str) -> Dict[str, Any]:
        """
        Update the status of an asset.

        Args:
            asset_id: ID of the asset
            status: New status

        Returns:
            Updated asset status

        Raises:
            AssetNotFoundError: If asset doesn't exist
            AssetManagerError: If update fails
        """
        try:
            asset = self.get_asset(asset_id)
            if not asset:
                raise AssetNotFoundError(f"Asset {asset_id} not found")

            asset["status"] = status
            asset["last_updated"] = self._get_current_timestamp()
            self.update_asset(asset_id, asset)

            return self.get_asset_status(asset_id)
        except AssetNotFoundError:
            raise
        except Exception as e:
            self.logger.error(f"Error updating asset status: {e}")
            raise AssetManagerError(f"Failed to update asset status: {e}")  # nosec B608

    @staticmethod
    def _utc_isoformat(value: Any) -> Optional[str]:
        """Serialize a stored naive UTC datetime with an explicit offset."""
        if value is None:
            return None
        from datetime import timezone

        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat()

    def _get_current_timestamp(self) -> str:
        """Get current timestamp in ISO format."""
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat()
