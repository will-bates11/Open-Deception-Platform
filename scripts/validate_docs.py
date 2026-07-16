"""Validate documentation links, configuration coverage, and API examples."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

MARKDOWN_LINK = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
ENDPOINT_ROW = re.compile(r"^\|\s*(GET|POST|PUT|DELETE|PATCH)\s*\|\s*`([^`]+)`\s*\|", re.MULTILINE)
ENV_ASSIGNMENT = re.compile(r"^#?\s*([A-Z][A-Z0-9_]*)=", re.MULTILINE)
DOCUMENTED_VARIABLE = re.compile(r"^\|\s*`([A-Z][A-Z0-9_]*)`\s*\|", re.MULTILINE)


def markdown_files() -> list[Path]:
    excluded = {".git", ".venv", ".claire", ".codex-remote-attachments", "node_modules"}
    return sorted(path for path in ROOT.rglob("*.md") if not excluded.intersection(path.parts))


def validate_local_links(errors: list[str]) -> None:
    for document in markdown_files():
        text = document.read_text(encoding="utf-8")
        for raw_target in MARKDOWN_LINK.findall(text):
            target = raw_target.strip().strip("<>").split("#", 1)[0]
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (document.parent / target).resolve()
            if not resolved.exists():
                errors.append(f"{document.relative_to(ROOT)} links to missing path {raw_target}")


def validate_configuration_docs(errors: list[str]) -> None:
    configuration = (ROOT / "docs" / "configuration.md").read_text(encoding="utf-8")
    documented = set(DOCUMENTED_VARIABLE.findall(configuration))
    configured: set[str] = set()
    for template_name in (".env.example", ".env.template"):
        configured.update(ENV_ASSIGNMENT.findall((ROOT / template_name).read_text(encoding="utf-8")))
    missing = sorted(configured - documented)
    if missing:
        errors.append(f"environment templates have undocumented variables: {', '.join(missing)}")

    expected_yaml = {"log_level": "INFO"}
    for config_name in (Path("config/config.yaml"), Path("api/config/config.yaml")):
        parsed = yaml.safe_load((ROOT / config_name).read_text(encoding="utf-8"))
        if parsed != expected_yaml:
            errors.append(f"{config_name.as_posix()} does not match the documented YAML schema")


def validate_openapi_examples(errors: list[str]) -> None:
    from api.app import app, orchestrator

    try:
        schema = app.openapi()
        documented: set[tuple[str, str]] = set()
        for document_name in ("README.md", "SETUP.md"):
            text = (ROOT / document_name).read_text(encoding="utf-8")
            documented.update((method.lower(), path) for method, path in ENDPOINT_ROW.findall(text))

        required = {
            ("post", "/auth/login"),
            ("get", "/health"),
            ("get", "/assets"),
            ("post", "/assets"),
            ("delete", "/assets/{asset_id}"),
            ("get", "/alerts"),
        }
        missing = sorted(required - documented)
        if missing:
            errors.append(f"documentation omits required endpoints: {missing}")

        for method, path in sorted(documented):
            if path not in schema["paths"] or method not in schema["paths"][path]:
                errors.append(f"documented endpoint is absent from OpenAPI: {method.upper()} {path}")
    finally:
        orchestrator.shutdown()


def main() -> int:
    errors: list[str] = []
    validate_local_links(errors)
    validate_configuration_docs(errors)
    validate_openapi_examples(errors)
    if errors:
        print("Documentation validation failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print(f"Validated {len(markdown_files())} Markdown files, configuration templates, and OpenAPI examples")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
