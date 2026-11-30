"""Deployment capacity policy and host resource measurements."""

from __future__ import annotations

import importlib
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Mapping

import psutil
from dotenv import load_dotenv

load_dotenv()


class CapacityConfigurationError(ValueError):
    """Raised when capacity environment settings are invalid."""


@dataclass(frozen=True)
class CapacityLimits:
    """All enforceable deployment limits, loaded from one source."""

    global_assets: int
    role_assets: Dict[str, int]
    per_user_assets: int | None
    max_cpu_percent: float
    min_memory_available_bytes: int
    min_disk_free_bytes: int
    min_file_descriptors: int
    max_unhealthy_assets: int

    @classmethod
    def from_environment(cls) -> CapacityLimits:
        return cls(
            global_assets=_integer("MAX_ASSETS_GLOBAL", 100, minimum=1),
            role_assets={
                "admin": _integer("MAX_ASSETS_ADMIN", 100, minimum=0),
                "viewer": _integer("MAX_ASSETS_VIEWER", 0, minimum=0),
            },
            per_user_assets=_optional_integer("MAX_ASSETS_PER_USER", 10),
            max_cpu_percent=_number("ASSET_MAX_CPU_PERCENT", 99.0, minimum=1.0, maximum=100.0),
            min_memory_available_bytes=_integer("ASSET_MIN_MEMORY_AVAILABLE_MB", 128, minimum=0) * 1024 * 1024,
            min_disk_free_bytes=_integer("ASSET_MIN_DISK_FREE_MB", 256, minimum=0) * 1024 * 1024,
            min_file_descriptors=_integer("ASSET_MIN_FILE_DESCRIPTORS", 64, minimum=0),
            max_unhealthy_assets=_integer("MAX_UNHEALTHY_ASSETS", 0, minimum=0),
        )

    def as_dict(self) -> Dict[str, Any]:
        return {
            "global_assets": self.global_assets,
            "role_assets": dict(self.role_assets),
            "per_user_assets": self.per_user_assets,
            "max_cpu_percent": self.max_cpu_percent,
            "min_memory_available_bytes": self.min_memory_available_bytes,
            "min_disk_free_bytes": self.min_disk_free_bytes,
            "min_file_descriptors": self.min_file_descriptors,
            "max_unhealthy_assets": self.max_unhealthy_assets,
        }


class CapacityError(Exception):
    """Structured refusal returned when deployment capacity is exhausted."""

    def __init__(self, code: str, message: str, status_code: int, capacity: Dict[str, Any]):
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.capacity = capacity

    def as_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "message": str(self),
            "capacity": self.capacity,
        }


class CapacityEvaluator:
    """Evaluate quotas and current host pressure for an asset collection."""

    # CPU utilization is averaged over at least this many seconds. A shorter
    # window turns a momentary burst into a refused deployment.
    CPU_WINDOW_SECONDS = 15.0

    def __init__(
        self,
        limits: CapacityLimits | None = None,
        data_path: Path | None = None,
        cpu_sampler: Callable[[], float] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.limits = limits or CapacityLimits.from_environment()
        self.data_path = data_path or Path.cwd()
        # psutil reports utilization since its previous call, so the interval
        # between accepted samples is the averaging window.
        self._cpu_sampler = cpu_sampler or (lambda: float(psutil.cpu_percent(interval=None)))
        self._clock = clock
        self._cpu_lock = threading.Lock()
        self._cpu_sampler()
        self._cpu_sampled_at = self._clock()
        self._cpu_percent = 0.0

    def _averaged_cpu_percent(self) -> float:
        """Return CPU utilization averaged over the most recent complete window."""
        with self._cpu_lock:
            now = self._clock()
            if now - self._cpu_sampled_at >= self.CPU_WINDOW_SECONDS:
                self._cpu_percent = float(self._cpu_sampler())
                self._cpu_sampled_at = now
            return self._cpu_percent

    def status(
        self,
        assets: Mapping[str, Mapping[str, Any]] | Iterable[Mapping[str, Any]],
        actor: Mapping[str, Any] | None = None,
    ) -> Dict[str, Any]:
        values = list(assets.values() if isinstance(assets, Mapping) else assets)
        username = str((actor or {}).get("username") or "system")
        role = str((actor or {}).get("role") or "system")
        global_used = len(values)
        role_used = sum(1 for asset in values if asset.get("owner_role") == role)
        user_used = sum(1 for asset in values if asset.get("owner") == username)
        unhealthy_used = sum(1 for asset in values if asset.get("status") == "unhealthy")
        role_limit = self.limits.role_assets.get(role)
        resources = self._resources()

        reasons = []
        if global_used >= self.limits.global_assets:
            reasons.append(_reason("global_limit", "Global asset limit reached", 409))
        if role_limit is not None and role_used >= role_limit:
            reasons.append(_reason("role_limit", f"Asset limit reached for role '{role}'", 409))
        if actor and self.limits.per_user_assets is not None and user_used >= self.limits.per_user_assets:
            reasons.append(_reason("user_limit", f"Asset limit reached for user '{username}'", 409))
        if unhealthy_used > self.limits.max_unhealthy_assets:
            reasons.append(_reason("deployment_health", "Unhealthy assets exceed the deployment threshold", 503))
        if resources["cpu_percent"] >= self.limits.max_cpu_percent:
            reasons.append(_reason("cpu_pressure", "CPU usage is above the deployment threshold", 503))
        if resources["memory_available_bytes"] < self.limits.min_memory_available_bytes:
            reasons.append(_reason("memory_pressure", "Available memory is below the deployment threshold", 503))
        if resources["disk_free_bytes"] < self.limits.min_disk_free_bytes:
            reasons.append(_reason("disk_pressure", "Available disk space is below the deployment threshold", 503))
        descriptors = resources["file_descriptors_available"]
        if descriptors is not None and descriptors < self.limits.min_file_descriptors:
            reasons.append(
                _reason(
                    "file_descriptor_pressure", "Available file descriptors are below the deployment threshold", 503
                )
            )

        return {
            "available": not reasons,
            "limits": self.limits.as_dict(),
            "usage": {
                "global_assets": global_used,
                "role_assets": role_used,
                "user_assets": user_used,
                "unhealthy_assets": unhealthy_used,
                "role": role,
                "username": username,
            },
            "resources": resources,
            "reasons": reasons,
        }

    def require_available(
        self,
        assets: Mapping[str, Mapping[str, Any]] | Iterable[Mapping[str, Any]],
        actor: Mapping[str, Any] | None = None,
    ) -> Dict[str, Any]:
        capacity = self.status(assets, actor)
        if capacity["reasons"]:
            reason = capacity["reasons"][0]
            raise CapacityError(reason["code"], reason["message"], reason["status_code"], capacity)
        return capacity

    def _resources(self) -> Dict[str, Any]:
        memory = psutil.virtual_memory()
        disk_path = self.data_path.resolve()
        if not disk_path.exists():
            disk_path = Path.cwd()
        disk = psutil.disk_usage(str(disk_path))
        process = psutil.Process(os.getpid())
        descriptor_available: int | None = None
        if hasattr(process, "num_fds"):
            try:
                resource_module = importlib.import_module("resource")
                getrlimit = resource_module.__dict__["getrlimit"]
                nofile_limit = resource_module.__dict__["RLIMIT_NOFILE"]
                soft_limit, _ = getrlimit(nofile_limit)
                descriptor_available = max(0, int(soft_limit) - int(process.num_fds()))
            except (AttributeError, ImportError, KeyError, OSError, ValueError, psutil.Error):
                descriptor_available = None

        return {
            "cpu_percent": self._averaged_cpu_percent(),
            "cpu_window_seconds": self.CPU_WINDOW_SECONDS,
            "memory_available_bytes": self._memory_available_bytes(int(memory.available)),
            "disk_free_bytes": int(disk.free),
            "file_descriptors_available": descriptor_available,
        }

    @staticmethod
    def _memory_available_bytes(host_available: int) -> int:
        """Return available memory constrained by cgroup limits when present."""
        paths = (
            (Path("/sys/fs/cgroup/memory.max"), Path("/sys/fs/cgroup/memory.current")),
            (
                Path("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
                Path("/sys/fs/cgroup/memory/memory.usage_in_bytes"),
            ),
        )
        for limit_path, usage_path in paths:
            try:
                raw_limit = limit_path.read_text(encoding="utf-8").strip()
                if raw_limit == "max":
                    continue
                limit = int(raw_limit)
                usage = int(usage_path.read_text(encoding="utf-8").strip())
                if limit > 0:
                    return min(host_available, max(0, limit - usage))
            except (OSError, ValueError):
                continue
        return host_available


def _reason(code: str, message: str, status_code: int) -> Dict[str, Any]:
    return {"code": code, "message": message, "status_code": status_code}


def _integer(name: str, default: int, minimum: int) -> int:
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except ValueError as error:
        raise CapacityConfigurationError(f"{name} must be an integer") from error
    if value < minimum:
        raise CapacityConfigurationError(f"{name} must be at least {minimum}")
    return value


def _optional_integer(name: str, default: int) -> int | None:
    raw = os.getenv(name, str(default)).strip()
    if raw.lower() in {"", "none", "disabled"}:
        return None
    try:
        value = int(raw)
    except ValueError as error:
        raise CapacityConfigurationError(f"{name} must be a positive integer or 'disabled'") from error
    if value < 1:
        raise CapacityConfigurationError(f"{name} must be a positive integer or 'disabled'")
    return value


def _number(name: str, default: float, minimum: float, maximum: float) -> float:
    raw = os.getenv(name, str(default))
    try:
        value = float(raw)
    except ValueError as error:
        raise CapacityConfigurationError(f"{name} must be a number") from error
    if not minimum <= value <= maximum:
        raise CapacityConfigurationError(f"{name} must be between {minimum} and {maximum}")
    return value
