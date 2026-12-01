"""Check the rendered Kubernetes overlays against the deployment policy.

Usage:
    python scripts/validate_kubernetes.py [--kubectl kubectl] [OVERLAY ...]

Each overlay under kubernetes/overlays is rendered with ``kubectl kustomize``
and checked for the properties the platform relies on: pinned images,
probes, resource bounds, restrictive security contexts, no embedded
credentials, and a management port that is never exposed with the honeypot
listeners. Schema validation is separate (kubeconform in CI).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

import yaml

ROOT = Path(__file__).resolve().parents[1]
OVERLAYS = ROOT / "kubernetes" / "overlays"
MANAGEMENT_PORT = 5000
# Overlays that describe a production deployment must pin images by digest.
# The CI overlay runs images built by the job, which have no registry digest.
DIGEST_EXEMPT_OVERLAYS = {"ci"}
# The only overlay in which the API pod may share the node network.
HOST_NETWORK_OVERLAYS = {"host-network"}
SECRET_NAME_PATTERN = re.compile(r"(SECRET|PASSWORD|TOKEN|KEY)", re.IGNORECASE)
WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet"}


def render(overlay: Path, kubectl: str) -> list[dict[str, Any]]:
    """Render one overlay and return its documents."""
    result = subprocess.run(  # nosec B603
        [kubectl, "kustomize", str(overlay)], check=False, capture_output=True, text=True
    )
    if result.returncode != 0:
        raise RuntimeError(f"kubectl kustomize failed for {overlay.name}: {result.stderr.strip()}")
    return [document for document in yaml.safe_load_all(result.stdout) if document]


def _port_range(value: str) -> tuple[int, int]:
    start, end = value.split("-", 1)
    return int(start), int(end)


def _policy_ports(policy: dict[str, Any], protocol: str) -> set[int]:
    ports: set[int] = set()
    for rule in policy.get("spec", {}).get("ingress") or []:
        for entry in rule.get("ports") or []:
            if entry.get("protocol", "TCP") == protocol:
                ports.update(range(entry["port"], entry.get("endPort", entry["port"]) + 1))
    return ports


def check_documents(documents: Iterable[dict[str, Any]], overlay: str, compose_images: set[str]) -> list[str]:
    """Return the policy violations found in the documents of one overlay."""
    documents = list(documents)
    problems: list[str] = []

    def problem(message: str) -> None:
        problems.append(f"{overlay}: {message}")

    by_kind: dict[str, list[dict[str, Any]]] = {}
    for document in documents:
        by_kind.setdefault(document.get("kind", ""), []).append(document)

    for secret in by_kind.get("Secret", []):
        problem(f"Secret {secret['metadata']['name']} is part of the manifests; credentials must be created separately")

    for kind in WORKLOAD_KINDS:
        for workload in by_kind.get(kind, []):
            name = f"{kind} {workload['metadata']['name']}"
            pod = workload["spec"]["template"]["spec"]
            pod_security = pod.get("securityContext") or {}
            if pod_security.get("runAsNonRoot") is not True:
                problem(f"{name} must set runAsNonRoot")
            if (pod_security.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
                problem(f"{name} must use the RuntimeDefault seccomp profile")
            if pod.get("automountServiceAccountToken") is not False:
                problem(f"{name} must not mount a service account token")
            if pod.get("hostNetwork") and overlay not in HOST_NETWORK_OVERLAYS:
                problem(f"{name} must not use the host network")
            if pod.get("hostPID") or pod.get("hostIPC"):
                problem(f"{name} must not share host process or IPC namespaces")
            for container in pod.get("containers", []) + pod.get("initContainers", []):
                label = f"{name} container {container['name']}"
                image = container.get("image", "")
                reference = image.rsplit("/", 1)[-1]
                if "@sha256:" not in image and (":" not in reference or reference.endswith(":latest")):
                    problem(f"{label} uses the unpinned image {image!r}")
                if overlay not in DIGEST_EXEMPT_OVERLAYS and "@sha256:" not in image:
                    problem(f"{label} must reference its image by digest, found {image!r}")
                if ("prometheus" in image or "grafana" in image) and compose_images and image not in compose_images:
                    problem(f"{label} image {image!r} differs from the one pinned in docker-compose.yml")
                for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
                    if probe not in container:
                        problem(f"{label} has no {probe}")
                resources = container.get("resources") or {}
                for section in ("requests", "limits"):
                    for resource in ("cpu", "memory"):
                        if resource not in (resources.get(section) or {}):
                            problem(f"{label} has no {resource} {section[:-1]}")
                security = container.get("securityContext") or {}
                if security.get("allowPrivilegeEscalation") is not False:
                    problem(f"{label} must set allowPrivilegeEscalation to false")
                if security.get("readOnlyRootFilesystem") is not True:
                    problem(f"{label} must use a read-only root filesystem")
                if "ALL" not in ((security.get("capabilities") or {}).get("drop") or []):
                    problem(f"{label} must drop all capabilities")
                if security.get("privileged"):
                    problem(f"{label} must not be privileged")
                for variable in container.get("env") or []:
                    if SECRET_NAME_PATTERN.search(variable["name"]) and "value" in variable:
                        problem(f"{label} sets {variable['name']} to a literal value; use a Secret reference")

    for config_map in by_kind.get("ConfigMap", []):
        for key in config_map.get("data") or {}:
            if SECRET_NAME_PATTERN.search(key) and not key.endswith("_URL"):
                problem(f"ConfigMap {config_map['metadata']['name']} holds {key}; credentials belong in a Secret")

    policies = {policy["metadata"]["name"]: policy for policy in by_kind.get("NetworkPolicy", [])}
    default_deny = policies.get("default-deny-ingress")
    if not default_deny or default_deny["spec"].get("podSelector") != {} or default_deny["spec"].get("ingress"):
        problem("a default-deny-ingress NetworkPolicy that selects every pod is required")

    config = next(
        (
            item.get("data") or {}
            for item in by_kind.get("ConfigMap", [])
            if item["metadata"]["name"] == "open-deception-config"
        ),
        {},
    )
    deception = policies.get("api-deception")
    if deception is None:
        problem("the api-deception NetworkPolicy is missing")
    else:
        for protocol, variable in (("TCP", "HONEYPOT_TCP_PORT_RANGE"), ("UDP", "HONEYPOT_UDP_PORT_RANGE")):
            allowed = _policy_ports(deception, protocol)
            if MANAGEMENT_PORT in allowed:
                problem("the api-deception NetworkPolicy must not admit the management port")
            if variable in config:
                start, end = _port_range(config[variable])
                missing = set(range(start, end + 1)) - allowed
                if missing:
                    problem(
                        f"the api-deception NetworkPolicy does not admit {protocol} ports {min(missing)}-{max(missing)} of {variable}"
                    )

    for service in by_kind.get("Service", []):
        name = service["metadata"]["name"]
        spec = service["spec"]
        exposed = spec.get("type") in ("LoadBalancer", "NodePort")
        targets = {port.get("targetPort") for port in spec.get("ports", [])}
        if exposed and (MANAGEMENT_PORT in targets or "management" in targets):
            problem(f"Service {name} exposes the management port outside the cluster")
        if exposed and spec.get("externalTrafficPolicy") != "Local":
            problem(f"Service {name} must use externalTrafficPolicy Local so that client addresses are kept")
        if name.startswith("open-deception-honeypots-"):
            protocol = name.rsplit("-", 1)[-1].upper()
            variable = f"HONEYPOT_{protocol}_PORT_RANGE"
            if variable in config:
                start, end = _port_range(config[variable])
                published = {port["targetPort"] for port in spec.get("ports", [])}
                missing = set(range(start, end + 1)) - published
                if missing:
                    problem(f"Service {name} does not publish ports {min(missing)}-{max(missing)} of {variable}")

    for ingress in by_kind.get("Ingress", []):
        if not ingress["spec"].get("tls"):
            problem(f"Ingress {ingress['metadata']['name']} must terminate TLS")
    return problems


def compose_pinned_images() -> set[str]:
    """Return the third-party images pinned in docker-compose.yml."""
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    return {service["image"] for service in compose.get("services", {}).values() if "image" in service}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("overlays", nargs="*", help="overlay names; all overlays when omitted")
    parser.add_argument("--kubectl", default="kubectl")
    arguments = parser.parse_args()

    names = arguments.overlays or sorted(path.name for path in OVERLAYS.iterdir() if path.is_dir())
    images = compose_pinned_images()
    problems: list[str] = []
    total = 0
    for name in names:
        try:
            documents = render(OVERLAYS / name, arguments.kubectl)
        except (OSError, RuntimeError) as error:
            problems.append(str(error))
            continue
        total += len(documents)
        problems.extend(check_documents(documents, name, images))
    if problems:
        print("Kubernetes manifest policy failed:\n- " + "\n- ".join(problems), file=sys.stderr)
        return 1
    print(f"Validated {total} Kubernetes resources in {len(names)} overlays")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
