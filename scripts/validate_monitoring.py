"""Validate the monitoring catalog, alert rules, and Grafana queries."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import urlopen

import yaml

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "monitoring" / "metrics.yml"
RULES_PATH = ROOT / "monitoring" / "rules" / "alerts.yml"
DASHBOARD_PATH = ROOT / "monitoring" / "grafana" / "dashboards" / "open-deception.json"
DERIVED_SUFFIXES = ("_bucket", "_count", "_sum", "_created")
CUSTOM_PREFIXES = ("honeypot_", "http_requests_", "http_request_", "active_honeypots")


def load_inputs() -> tuple[set[str], list[tuple[str, str]]]:
    catalog = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
    rules = yaml.safe_load(RULES_PATH.read_text(encoding="utf-8"))
    dashboard = json.loads(DASHBOARD_PATH.read_text(encoding="utf-8"))

    entries = catalog.get("metrics", []) if isinstance(catalog, dict) else []
    names = {entry.get("name") for entry in entries if isinstance(entry, dict)}
    names.discard(None)
    if not names:
        raise ValueError("Metric catalog is empty")
    if len(names) != len(entries):
        raise ValueError("Metric catalog contains a missing or duplicate name")

    expressions: list[tuple[str, str]] = []
    for group in rules.get("groups", []):
        for rule in group.get("rules", []):
            expression = rule.get("expr")
            if expression:
                expressions.append((f"alert {rule.get('alert', '<unnamed>')}", str(expression)))
    for panel in dashboard.get("panels", []):
        for target in panel.get("targets", []):
            expression = target.get("expr")
            if expression:
                expressions.append((f"dashboard panel {panel.get('title', '<unnamed>')}", str(expression)))
    if not expressions:
        raise ValueError("No alert or dashboard expressions were found")
    return {str(name) for name in names}, expressions


def custom_metric_tokens(expression: str) -> set[str]:
    tokens = set()
    current = []
    for character in expression:
        if character.isalnum() or character in "_:":
            current.append(character)
        elif current:
            tokens.add("".join(current))
            current = []
    if current:
        tokens.add("".join(current))
    return {token for token in tokens if token.startswith(CUSTOM_PREFIXES)}


def base_metric_name(name: str, catalog: set[str]) -> str:
    if name in catalog:
        return name
    for suffix in DERIVED_SUFFIXES:
        if name.endswith(suffix) and name[: -len(suffix)] in catalog:
            return name[: -len(suffix)]
    return name


def query_prometheus(base_url: str, source: str, expression: str) -> None:
    query_url = f"{base_url.rstrip('/')}/api/v1/query?{urlencode({'query': expression})}"
    try:
        with urlopen(query_url, timeout=15) as response:  # nosec B310
            payload: Any = json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise ValueError(f"{source} was rejected by Prometheus: HTTP {error.code}: {detail}") from error
    except URLError as error:
        raise ValueError(f"Prometheus query failed for {source}: {error.reason}") from error
    if payload.get("status") != "success":
        raise ValueError(f"Prometheus query failed for {source}: {payload}")


def validate(prometheus_url: str | None = None) -> int:
    try:
        catalog, expressions = load_inputs()
        failures = []
        for source, expression in expressions:
            unsupported = sorted(
                token for token in custom_metric_tokens(expression) if base_metric_name(token, catalog) not in catalog
            )
            if unsupported:
                failures.append(f"{source} references unsupported metrics: {', '.join(unsupported)}")
                continue
            if not custom_metric_tokens(expression) and "up" not in expression:
                failures.append(f"{source} does not reference a cataloged metric")
                continue
            if prometheus_url:
                query_prometheus(prometheus_url, source, expression)
        if failures:
            raise ValueError("\n".join(failures))
    except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError) as error:
        print(f"Monitoring validation failed: {error}", file=sys.stderr)
        return 1

    live_text = " and live Prometheus queries" if prometheus_url else ""
    print(f"Validated {len(catalog)} metrics and {len(expressions)} expressions{live_text}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--prometheus-url", help="Also execute every expression against Prometheus")
    args = parser.parse_args()
    return validate(args.prometheus_url)


if __name__ == "__main__":
    raise SystemExit(main())
