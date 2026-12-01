"""Role permissions for protected management API operations."""

from enum import Enum


class Permission(str, Enum):
    ASSETS_READ = "assets:read"
    ASSETS_MANAGE = "assets:manage"
    PLUGINS_READ = "plugins:read"
    PLUGINS_MANAGE = "plugins:manage"
    ALERTS_READ = "alerts:read"
    ANALYTICS_READ = "analytics:read"
    CREDENTIALS_READ = "credentials:read"
    USERS_MANAGE = "users:manage"


ROLE_PERMISSIONS = {
    "admin": frozenset(Permission),
    "viewer": frozenset(
        {
            Permission.ASSETS_READ,
            Permission.PLUGINS_READ,
            Permission.ALERTS_READ,
            Permission.ANALYTICS_READ,
        }
    ),
}


def role_has_permission(role: str | None, permission: Permission) -> bool:
    """Return whether a known role grants the requested permission."""
    return permission in ROLE_PERMISSIONS.get(role or "", frozenset())
