"""Tests for harness.sandbox (Sandbox)."""

from __future__ import annotations

import base64
import json
import types
from pathlib import Path
from typing import Any

import pytest
import yaml

from harness.sandbox import Sandbox


def test_scoped_prefix() -> None:
    sb = Sandbox("test-social-network")
    cmd = "kubectl get pods -n test-social-network"
    scoped_cmd = sb.scoped(cmd)
    assert (
        scoped_cmd
        == "export KUBECONFIG=/root/.kube/aiops-agent.conf; kubectl get pods -n test-social-network"
    )
    assert (
        sb.scoped("ls -la")
        == "export KUBECONFIG=/root/.kube/aiops-agent.conf; ls -la"
    )
    assert sb.scoped("") == "export KUBECONFIG=/root/.kube/aiops-agent.conf; "


def test_yaml_rendering_and_parsing() -> None:
    sb = Sandbox("custom-app-ns")
    rendered = sb.render_namespace_yaml()
    assert "${NAMESPACE}" not in rendered
    assert "custom-app-ns" in rendered

    docs = list(yaml.safe_load_all(rendered))
    assert len(docs) == 3
    kinds = [d["kind"] for d in docs]
    assert kinds == ["Role", "RoleBinding", "ResourceQuota"]

    role = docs[0]
    assert role["metadata"]["name"] == "aiops-agent-edit"
    assert role["metadata"]["namespace"] == "custom-app-ns"

    rb = docs[1]
    assert rb["metadata"]["name"] == "aiops-agent-edit-binding"
    assert rb["metadata"]["namespace"] == "custom-app-ns"
    assert rb["roleRef"]["name"] == "aiops-agent-edit"
    assert rb["subjects"][0]["name"] == "aiops-agent"

    quota = docs[2]
    assert quota["metadata"]["name"] == "aiops-agent-objects"
    assert quota["metadata"]["namespace"] == "custom-app-ns"


def test_cluster_role_rules_no_secrets_or_wildcards() -> None:
    sb = Sandbox("test-social-network")
    rbac_path = sb.configs_dir / "agent-rbac.yaml"
    assert rbac_path.exists()

    docs = list(yaml.safe_load_all(rbac_path.read_text(encoding="utf-8")))
    cluster_roles = [d for d in docs if d.get("kind") == "ClusterRole"]
    assert len(cluster_roles) == 1
    cr = cluster_roles[0]
    assert cr["metadata"]["name"] == "aiops-agent-read"

    has_non_resource = False
    for rule in cr["rules"]:
        resources = rule.get("resources", [])
        for r in resources:
            assert r != "secrets", f"Disallowed 'secrets' found in ClusterRole rule: {rule}"
            assert r != "*", f"Disallowed wildcard '*' resource found in ClusterRole rule: {rule}"
            assert "secret" not in r.lower(), f"Suspicious secret resource '{r}'"

        api_groups = rule.get("apiGroups", [])
        for ag in api_groups:
            assert ag != "*", f"Disallowed wildcard '*' apiGroup in ClusterRole rule: {rule}"

        if "nonResourceURLs" in rule:
            has_non_resource = True
            assert "/version" in rule["nonResourceURLs"]
            assert "/healthz" in rule["nonResourceURLs"]
            assert "get" in rule["verbs"]

    assert has_non_resource, "ClusterRole should include nonResourceURLs rules"


def test_quota_limits_no_cpu_or_memory() -> None:
    sb = Sandbox("test-social-network")
    quota = sb.get_quota()

    expected_keys = {
        "pods": "60",
        "services": "40",
        "configmaps": "60",
        "secrets": "40",
        "persistentvolumeclaims": "10",
        "count/deployments.apps": "40",
        "count/jobs.batch": "5",
    }
    assert quota == expected_keys

    for k in quota.keys():
        k_lower = k.lower()
        assert "cpu" not in k_lower, f"Disallowed cpu quota key: {k}"
        assert "memory" not in k_lower, f"Disallowed memory quota key: {k}"


def test_install_exec_hook_fake_module_and_undo() -> None:
    sb = Sandbox("test-social-network")

    # 1. Fake module / namespace object
    fake_mod = types.SimpleNamespace()
    received_cmds: list[str] = []

    def mock_exec(cmd: str, timeout: int = 30) -> str:
        received_cmds.append(cmd)
        return f"out: {cmd}"

    fake_mod.exec_shell = mock_exec

    undo = sb.install_exec_hook(fake_mod)
    res = fake_mod.exec_shell("kubectl get pods")
    assert res == "out: export KUBECONFIG=/root/.kube/aiops-agent.conf; kubectl get pods"
    assert received_cmds == ["export KUBECONFIG=/root/.kube/aiops-agent.conf; kubectl get pods"]

    undo()
    res_after = fake_mod.exec_shell("kubectl get pods")
    assert res_after == "out: kubectl get pods"
    assert received_cmds[-1] == "kubectl get pods"

    # 2. Fake class with staticmethod
    class FakeActions:
        @staticmethod
        def exec_shell(cmd: str, timeout: int = 30) -> str:
            return f"class_out: {cmd}"

    undo_cls = sb.install_exec_hook(FakeActions)
    assert FakeActions.exec_shell("cat /tmp/test") == (
        "class_out: export KUBECONFIG=/root/.kube/aiops-agent.conf; cat /tmp/test"
    )
    undo_cls()
    assert FakeActions.exec_shell("cat /tmp/test") == "class_out: cat /tmp/test"


def test_install_exec_hook_preserves_action_metadata() -> None:
    sb = Sandbox("test-social-network")

    def action(method: Any) -> Any:
        method.is_action = True
        return method

    class Target:
        @staticmethod
        @action
        def exec_shell(command: str, timeout: int = 30) -> str:
            """Execute any shell command in a predefined debugging environment."""
            return f"exec: {command} (timeout={timeout})"

    orig_doc = getattr(Target, "exec_shell").__doc__
    assert getattr(Target, "exec_shell").is_action is True

    undo = sb.install_exec_hook(Target)

    hooked_method = getattr(Target, "exec_shell")
    assert hooked_method.__doc__ == orig_doc
    assert getattr(hooked_method, "is_action", False) is True
    assert Target.exec_shell("echo hi") == (
        "exec: export KUBECONFIG=/root/.kube/aiops-agent.conf; echo hi (timeout=30)"
    )

    undo()

    restored_method = getattr(Target, "exec_shell")
    assert restored_method.__doc__ == orig_doc
    assert getattr(restored_method, "is_action", False) is True
    assert Target.exec_shell("echo hi") == "exec: echo hi (timeout=30)"

def test_install_cluster_objects_command_sequence() -> None:
    calls: list[tuple[list[str], str | None]] = []

    def fake_runner(cmd: list[str], input: str | None = None) -> str:
        calls.append((list(cmd), input))
        if "get" in cmd and "secret" in cmd:
            return json.dumps({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "aiops-agent-token", "namespace": "aiops-harness"},
                "data": {
                    "token": base64.b64encode(b"my-secret-agent-token").decode("utf-8"),
                    "ca.crt": base64.b64encode(b"my-ca-cert-pem").decode("utf-8"),
                },
            })
        return "ok"

    sb = Sandbox("test-social-network", runner=fake_runner)
    sb.install_cluster_objects(retry_count=1, retry_interval=0.0)

    assert len(calls) == 4
    # Call 0: kubectl apply -f - (agent-rbac.yaml)
    assert calls[0][0] == ["kubectl", "--context", "kind-kind", "apply", "-f", "-"]
    assert "kind: ClusterRole" in (calls[0][1] or "")
    assert "kind: ServiceAccount" in (calls[0][1] or "")

    # Call 1: kubectl get secret aiops-agent-token
    assert calls[1][0] == [
        "kubectl",
        "--context",
        "kind-kind",
        "get",
        "secret",
        "aiops-agent-token",
        "-n",
        "aiops-harness",
        "-o",
        "json",
    ]
    assert calls[1][1] is None

    # Call 2: docker exec write kubeconfig
    assert calls[2][0] == [
        "docker",
        "exec",
        "-i",
        "kind-control-plane",
        "sh",
        "-c",
        "mkdir -p /root/.kube && cat > /root/.kube/aiops-agent.conf",
    ]
    kubeconfig_str = calls[2][1] or ""
    assert "my-secret-agent-token" in kubeconfig_str
    parsed_kc = yaml.safe_load(kubeconfig_str)
    assert parsed_kc["users"][0]["user"]["token"] == "my-secret-agent-token"
    assert parsed_kc["clusters"][0]["cluster"]["server"] == "https://127.0.0.1:6443"

    # Call 3: chmod 600
    assert calls[3][0] == [
        "docker",
        "exec",
        "kind-control-plane",
        "chmod",
        "600",
        "/root/.kube/aiops-agent.conf",
    ]
    assert calls[3][1] is None


def test_bind_namespace_command_sequence() -> None:
    calls: list[tuple[list[str], str | None]] = []

    def fake_runner(cmd: list[str], input: str | None = None) -> str:
        calls.append((list(cmd), input))
        return "ok"

    sb = Sandbox("test-social-network", runner=fake_runner)
    sb.bind_namespace()

    assert len(calls) == 1
    assert calls[0][0] == ["kubectl", "--context", "kind-kind", "apply", "-f", "-"]
    assert "namespace: test-social-network" in (calls[0][1] or "")
    assert "kind: ResourceQuota" in (calls[0][1] or "")


def test_describe() -> None:
    sb = Sandbox("test-social-network")
    desc = sb.describe()

    assert desc["sa"] == "aiops-agent"
    assert desc["kubeconfig_path"] == "/root/.kube/aiops-agent.conf"
    assert desc["namespace"] == "test-social-network"
    assert isinstance(desc["quota"], dict)
    assert desc["quota"]["pods"] == "60"

    assert isinstance(desc["rbac_sha256"], dict)
    assert "agent_rbac" in desc["rbac_sha256"]
    assert "agent_namespace" in desc["rbac_sha256"]
    assert len(desc["rbac_sha256"]["agent_rbac"]) == 64
    assert len(desc["rbac_sha256"]["agent_namespace"]) == 64


def test_secret_retry_exhaustion() -> None:
    def fake_runner(cmd: list[str], input: str | None = None) -> str:
        if "get" in cmd and "secret" in cmd:
            return json.dumps({"apiVersion": "v1", "kind": "Secret", "data": {}})
        return "ok"

    sb = Sandbox("test-social-network", runner=fake_runner)
    with pytest.raises(RuntimeError, match="Timed out waiting for secret"):
        sb.install_cluster_objects(retry_count=2, retry_interval=0.0)
