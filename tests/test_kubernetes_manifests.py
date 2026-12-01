"""Policy checks for the Kubernetes manifests."""

import copy
import importlib.util
import shutil
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("validate_kubernetes", ROOT / "scripts" / "validate_kubernetes.py")
validator = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(validator)

GOOD = yaml.safe_load_all(
    """
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: open-deception-api}
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: api
          image: registry.example.com/odp/api@sha256:1111111111111111111111111111111111111111111111111111111111111111
          env:
            - name: JWT_SECRET_KEY
              valueFrom: {secretKeyRef: {name: open-deception-secrets, key: JWT_SECRET_KEY}}
          startupProbe: {httpGet: {path: /health, port: 5000}}
          readinessProbe: {httpGet: {path: /health, port: 5000}}
          livenessProbe: {httpGet: {path: /health, port: 5000}}
          resources: {requests: {cpu: 250m, memory: 256Mi}, limits: {cpu: "1", memory: 512Mi}}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: open-deception-config}
data: {HONEYPOT_TCP_PORT_RANGE: 10000-10001, HONEYPOT_UDP_PORT_RANGE: 10000-10001, DASHBOARD_API_URL: https://api.example.com}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny-ingress}
spec: {podSelector: {}, policyTypes: [Ingress]}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api-deception}
spec:
  podSelector: {}
  ingress:
    - ports:
        - {port: 2222, protocol: TCP}
        - {port: 10000, endPort: 10001, protocol: TCP}
        - {port: 10000, endPort: 10001, protocol: UDP}
---
apiVersion: v1
kind: Service
metadata: {name: open-deception-honeypots-tcp}
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local
  ports:
    - {port: 22, targetPort: 2222, protocol: TCP}
    - {port: 10000, targetPort: 10000, protocol: TCP}
    - {port: 10001, targetPort: 10001, protocol: TCP}
---
apiVersion: v1
kind: Service
metadata: {name: open-deception-honeypots-udp}
spec:
  type: LoadBalancer
  externalTrafficPolicy: Local
  ports:
    - {port: 10000, targetPort: 10000, protocol: UDP}
    - {port: 10001, targetPort: 10001, protocol: UDP}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: open-deception-management}
spec: {tls: [{hosts: [api.example.com], secretName: tls}]}
"""
)
GOOD = [document for document in GOOD if document]


def _check(documents, overlay="example"):
    return validator.check_documents(documents, overlay, set())


def _workload(documents):
    return documents[0]["spec"]["template"]["spec"]


def test_a_compliant_set_of_manifests_passes():
    assert _check(copy.deepcopy(GOOD)) == []


def _mutations():
    def container(change):
        def apply(documents):
            change(_workload(documents)["containers"][0])

        return apply

    def pod(change):
        def apply(documents):
            change(_workload(documents))

        return apply

    return {
        "latest tag": (container(lambda c: c.update(image="odp-api:latest")), "unpinned image"),
        "no tag": (container(lambda c: c.update(image="registry.example.com/odp-api")), "unpinned image"),
        "tag instead of digest": (container(lambda c: c.update(image="odp-api:1.2.3")), "by digest"),
        "missing liveness probe": (container(lambda c: c.pop("livenessProbe")), "no livenessProbe"),
        "missing startup probe": (container(lambda c: c.pop("startupProbe")), "no startupProbe"),
        "missing memory limit": (container(lambda c: c["resources"]["limits"].pop("memory")), "no memory limit"),
        "missing cpu request": (container(lambda c: c["resources"]["requests"].pop("cpu")), "no cpu request"),
        "privilege escalation": (
            container(lambda c: c["securityContext"].update(allowPrivilegeEscalation=True)),
            "allowPrivilegeEscalation",
        ),
        "writable root": (container(lambda c: c["securityContext"].pop("readOnlyRootFilesystem")), "read-only root"),
        "capabilities kept": (container(lambda c: c["securityContext"].pop("capabilities")), "drop all capabilities"),
        "privileged": (container(lambda c: c["securityContext"].update(privileged=True)), "must not be privileged"),
        "literal secret": (
            container(lambda c: c["env"].append({"name": "ADMIN_PASSWORD", "value": "hunter2hunter2"})),
            "literal value",
        ),
        "runs as root": (pod(lambda p: p["securityContext"].pop("runAsNonRoot")), "runAsNonRoot"),
        "no seccomp": (pod(lambda p: p["securityContext"].pop("seccompProfile")), "seccomp"),
        "token mounted": (pod(lambda p: p.pop("automountServiceAccountToken")), "service account token"),
        "host network": (pod(lambda p: p.update(hostNetwork=True)), "host network"),
        "host pid": (pod(lambda p: p.update(hostPID=True)), "host process"),
        "secret in config": (lambda d: d[1]["data"].update(ADMIN_PASSWORD="x"), "credentials belong in a Secret"),
        "embedded secret": (
            lambda d: d.append({"kind": "Secret", "metadata": {"name": "s"}, "data": {"k": "dg=="}}),
            "created separately",
        ),
        "no default deny": (lambda d: d.pop(2), "default-deny-ingress"),
        "default deny with rule": (lambda d: d[2]["spec"].update(ingress=[{}]), "default-deny-ingress"),
        "management in deception policy": (
            lambda d: d[3]["spec"]["ingress"][0]["ports"].append({"port": 5000, "protocol": "TCP"}),
            "must not admit the management port",
        ),
        "policy misses range": (
            lambda d: d[3]["spec"]["ingress"][0]["ports"].__setitem__(1, {"port": 10000, "protocol": "TCP"}),
            "does not admit TCP ports 10001-10001",
        ),
        "management published": (
            lambda d: d[4]["spec"]["ports"].append({"port": 5000, "targetPort": 5000, "protocol": "TCP"}),
            "exposes the management port",
        ),
        "client address lost": (lambda d: d[4]["spec"].pop("externalTrafficPolicy"), "externalTrafficPolicy Local"),
        "service misses range": (lambda d: d[5]["spec"]["ports"].pop(), "does not publish ports 10001-10001"),
        "ingress without tls": (lambda d: d[6]["spec"].pop("tls"), "must terminate TLS"),
    }


@pytest.mark.parametrize("name", sorted(_mutations()))
def test_each_policy_violation_is_reported(name):
    mutate, expected = _mutations()[name]
    documents = copy.deepcopy(GOOD)
    mutate(documents)

    problems = _check(documents)

    assert any(expected in problem for problem in problems), problems


def test_overlay_specific_allowances():
    tagged = copy.deepcopy(GOOD)
    _workload(tagged)["containers"][0]["image"] = "odp-api:ci"
    assert _check(tagged, overlay="ci") == []

    host = copy.deepcopy(GOOD)
    _workload(host)["hostNetwork"] = True
    assert _check(host, overlay="host-network") == []


def test_third_party_images_must_match_the_compose_pins():
    documents = copy.deepcopy(GOOD)
    _workload(documents)["containers"][0]["image"] = "prom/prometheus:v3.0.0@sha256:" + "2" * 64

    problems = validator.check_documents(documents, "example", {"prom/prometheus:v3.13.1@sha256:" + "3" * 64})

    assert any("differs from the one pinned in docker-compose.yml" in problem for problem in problems)


def test_compose_pins_are_read():
    images = validator.compose_pinned_images()

    assert any(image.startswith("prom/prometheus:") and "@sha256:" in image for image in images)
    assert any(image.startswith("grafana/grafana:") and "@sha256:" in image for image in images)


@pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl is not installed")
@pytest.mark.parametrize("overlay", sorted(path.name for path in validator.OVERLAYS.iterdir() if path.is_dir()))
def test_committed_overlays_render_and_meet_the_policy(overlay):
    documents = validator.render(validator.OVERLAYS / overlay, "kubectl")

    assert validator.check_documents(documents, overlay, validator.compose_pinned_images()) == []
    kinds = {document["kind"] for document in documents}
    assert {"StatefulSet", "Deployment", "Service", "Ingress", "NetworkPolicy", "ConfigMap", "Namespace"} <= kinds
    assert "Secret" not in kinds


def test_manifests_do_not_contain_credentials_or_floating_tags():
    for path in sorted((ROOT / "kubernetes").rglob("*.y*ml")):
        text = path.read_text(encoding="utf-8")
        assert "kind: Secret" not in text, path
        assert ":latest" not in text, path
