"""Pytest configuration: set required environment variables before any module imports."""

import os
import tempfile

import pytest

# JWT_SECRET_KEY must be set to a non-default value; provide a test-only secret
# so the startup validation in api/app.py passes during tests.
os.environ.setdefault("JWT_SECRET_KEY", "test-only-secret-do-not-use-in-production")

# Use the explicit testing environment so development and production behavior
# can be tested independently.
os.environ.setdefault("API_ENVIRONMENT", "testing")
os.environ.setdefault("API_DEBUG", "false")

# The platform has no default account passwords. Tests use fixed, explicit ones.
os.environ.setdefault("ADMIN_PASSWORD", "admin123")
os.environ.setdefault("VIEWER_PASSWORD", "viewer123")

# Use a SQLite file in a private temporary directory so all connections share
# the same initialized database. Events and other persistent state are stored
# next to the database, so the directory must be unique to this test session.
_test_state_dir = tempfile.mkdtemp(prefix="odp-tests-")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{os.path.join(_test_state_dir, 'open_deception.db')}")

# Initialize DB tables and seed default users once before tests run.
try:
    from api.app import _seed_users
    from api.database import get_session_factory, init_db

    init_db()
    _db_factory = get_session_factory()
    if _db_factory:
        _db = _db_factory()
        try:
            _seed_users(_db)
        finally:
            _db.close()
except Exception:
    pass


# Classes that test real JWT validation and must NOT have get_current_user bypassed.
_REAL_AUTH_CLASSES = frozenset(
    {
        "TestJWTAuth",
        "TestTokenRevocation",
        "TestInvalidJWTToken",
    }
)


@pytest.fixture(autouse=True, scope="session")
def _idle_host_cpu():
    """Report an idle CPU to the deployment admission gate during tests.

    The gate refuses deployments while the host is saturated. A test run can
    saturate a small CI runner by itself, which made deployment tests fail at
    random. Tests of the gate inject their own sampler and are unaffected.
    """
    import core.capacity

    original = core.capacity.psutil.cpu_percent
    core.capacity.psutil.cpu_percent = lambda interval=None, percpu=False: 0.0
    yield
    core.capacity.psutil.cpu_percent = original


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    """Keep endpoint rate limits isolated between tests."""
    from api.app import limiter

    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture(autouse=True)
def _bypass_auth(request):
    """Override get_current_user so protected endpoints return 200 in most tests.

    Excluded for classes that test real auth rejection.
    """
    if request.cls and request.cls.__name__ in _REAL_AUTH_CLASSES:
        yield
        return

    try:
        from api.app import app, get_current_user

        app.dependency_overrides[get_current_user] = lambda: {
            "username": "test-admin",
            "role": "admin",
            "_token": "test-token",
        }
        yield
        app.dependency_overrides.pop(get_current_user, None)
    except ImportError:
        yield


_REPOSITORY_DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
_DATA_DIR_EXISTED = os.path.exists(_REPOSITORY_DATA_DIR)


def pytest_sessionfinish(session, exitstatus):
    """Fail the run if tests wrote into the repository's operational data directory."""
    import shutil

    shutil.rmtree(_test_state_dir, ignore_errors=True)
    if not _DATA_DIR_EXISTED and os.path.exists(_REPOSITORY_DATA_DIR) and exitstatus == 0:
        session.exitstatus = 1
        print(f"\nERROR: the test run created {_REPOSITORY_DATA_DIR}; tests must use temporary storage")
