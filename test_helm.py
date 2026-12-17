"""Render deployments without talking to Kubernetes or a real connector."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

HELM = os.getenv("HELM") or shutil.which("helm")


def render(*values, error=None):
    if not HELM:
        pytest.skip("set HELM or install the Helm CLI")
    args = [HELM, "template", "stratum", "chart"]
    for setting in values:
        args.extend(["--set", setting])
    proc = subprocess.run(args, capture_output=True, text=True, timeout=20, check=False)
    if error:
        assert proc.returncode and error in proc.stderr
        return
    assert proc.returncode == 0, proc.stderr
    return list(yaml.safe_load_all(proc.stdout))


def pods(resources):
    return [
        obj["spec"]["template"]["spec"]
        for obj in resources
        if obj and obj["kind"] == "Deployment"
    ]


def verify_mounts(pod):
    volumes = {v["name"] for v in pod["volumes"]}
    states = set()
    for container in pod["containers"]:
        assert container["securityContext"]["readOnlyRootFilesystem"] is True
        mounts = {v["mountPath"]: v["name"] for v in container["volumeMounts"]}
        assert volumes.issuperset(mounts.values())
        assert "/tmp" in mounts and mounts["/state"] not in states
        states.add(mounts["/state"])
        assert "secretRef" in container["envFrom"][-1]


def test_plain_kubernetes():
    (pod,) = pods(yaml.safe_load_all(Path("k8s.yaml").read_text(encoding="utf-8")))
    verify_mounts(pod)
    assert pod["containers"][0]["envFrom"][0]["configMapRef"]["optional"]


def test_chart_defaults_and_direct_hub():
    (default,) = pods(render())
    verify_mounts(default)
    assert all(len(c["envFrom"]) == 1 for c in default["containers"])
    deployments = pods(
        render(
            "connectorHubSecret=hub",
            "connectorSigningSecret=sign",
            "consoleSecret=ssh",
            "consoleOrigin=https://ui.example.test",
        )
    )
    assert len(deployments) == 2
    for pod in deployments:
        verify_mounts(pod)
        for c in pod["containers"]:
            names = {m["name"] for m in c["volumeMounts"]}
            assert ("release-key" in names) == (c["name"] == "hub")
            assert ("console" in names) == (c["name"] == "api")


def test_chart_tunnel():
    settings = ["runtime.CONNECTOR_TUNNEL=1", "runtime.CONNECTOR_HOST=ui.example.test"]
    render(*settings, error="apiStateClaim")
    settings.append("apiStateClaim=identity")
    render(*settings, "replicas=2", error="one replica")
    render(*settings, "connectorHubSecret=hub", error="separate direct TLS hub")
    render("runtime.STRATUM_KEY=example", error="Unsupported runtime key")
    docs = render(
        *settings,
        "logTlsSecret=forward",
        "runtime.STRATUM_LOG_LEVEL=info",
        "runtime.STRATUM_LOG_FORWARD_CA=/logging-tls/ca.pem",
    )
    (config,) = [obj for obj in docs if obj["kind"] == "ConfigMap"]
    assert config["data"]["CONNECTOR_TUNNEL"] == "1"
    (pod,) = pods(docs)
    verify_mounts(pod)
    volumes = {v["name"]: v for v in pod["volumes"]}
    assert volumes["api-state"]["persistentVolumeClaim"]["claimName"] == "identity"
    assert "emptyDir" in volumes["worker-state"]
    for c in pod["containers"]:
        assert c["envFrom"][0]["configMapRef"]["name"] == config["metadata"]["name"]
        assert any(m["name"] == "log-tls" and m["readOnly"] for m in c["volumeMounts"])
