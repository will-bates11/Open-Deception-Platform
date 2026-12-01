"""Standalone honeypot images must contain every first-party module they import."""

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HONEYPOT_TYPES = ("dns", "ftp", "http", "mysql", "smtp", "ssh", "telnet")
FIRST_PARTY = ("core", "honeypots", "api", "plugins")


def _module_path(module: str) -> Path | None:
    """Return the source file of a first-party module, if it is one."""
    candidate = ROOT.joinpath(*module.split("."))
    if candidate.with_suffix(".py").exists():
        return candidate.with_suffix(".py")
    if (candidate / "__init__.py").exists():
        return candidate / "__init__.py"
    return None


def _imports(path: Path) -> set[str]:
    """Return the first-party modules a source file imports at any nesting level."""
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        names = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module]
        found.update(name for name in names if name.split(".")[0] in FIRST_PARTY)
    return found


def _required_files(honeypot_type: str) -> set[Path]:
    """Follow first-party imports from the standalone runner and the honeypot module."""
    pending = [ROOT / "honeypots" / "standalone.py", ROOT / "honeypots" / f"{honeypot_type}_honeypot" / "app.py"]
    required: set[Path] = set()
    while pending:
        path = pending.pop()
        if path in required:
            continue
        required.add(path)
        for module in _imports(path):
            source = _module_path(module)
            if source is not None:
                pending.append(source)
    return required


def _copied_sources(dockerfile: Path) -> set[str]:
    """Return the repository paths named as sources by COPY instructions."""
    sources = set()
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if parts[:1] == ["COPY"] and not any(part.startswith("--from") for part in parts):
            sources.update(part for part in parts[1:-1] if not part.startswith("--"))
    return sources


@pytest.mark.parametrize("honeypot_type", HONEYPOT_TYPES)
def test_standalone_image_copies_every_imported_first_party_module(honeypot_type):
    directory = ROOT / "honeypots" / f"{honeypot_type}_honeypot"
    copied = _copied_sources(directory / "Dockerfile")
    allowed = (directory / "Dockerfile.dockerignore").read_text(encoding="utf-8").splitlines()

    for path in _required_files(honeypot_type):
        relative = path.relative_to(ROOT).as_posix()
        if path.name == "__init__.py":
            # Package markers are created empty in the image.
            continue
        assert relative in copied, f"{relative} is imported but not copied into the {honeypot_type} image"
        assert f"!{relative}" in allowed, f"{relative} is excluded from the {honeypot_type} build context"
