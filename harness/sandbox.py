"""Sandbox environment scoping agent kubectl credentials to the application namespace."""

from __future__ import annotations

import base64
import functools
import hashlib
import inspect
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Sequence

import yaml

def _default_runner(cmd: list[str], input_data: str | None = None) -> str:
    res = subprocess.run(
        cmd,
        input=input_data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30.0,
        check=True,
    )
    return res.stdout


class Sandbox:
    """Sandbox scoping agent commands inside the kind cluster."""

    def __init__(
        self,
        namespace: str,
        *,
        node: str = "kind-control-plane",
        kubectl_cmd: Sequence[str] = ("kubectl", "--context", "kind-kind"),
        runner: Callable[[list[str]], str] | None = None,
        configs_dir: Path | None = None,
    ) -> None:
        self.namespace = namespace
        self.node = node
        self.kubectl_cmd = tuple(kubectl_cmd)
        self.runner = runner
        self.configs_dir = (
            configs_dir
            if configs_dir is not None
            else (Path(__file__).resolve().parent.parent / "configs" / "sandbox")
        )
        self.sa = "aiops-agent"
        self.sa_namespace = "aiops-harness"
        self.kubeconfig_path = "/root/.kube/aiops-agent.conf"

    def scoped(self, command: str) -> str:
        """Prefix command with KUBECONFIG pointing to the agent's scoped kubeconfig."""
        return f"export KUBECONFIG={self.kubeconfig_path}; {command}"

    def install_exec_hook(self, target: Any = None) -> Callable[[], None]:
        """Monkeypatch exec_shell on target (default TaskActions) to scope commands. Returns undo callable."""
        if target is None:
            try:
                from aiopslab.orchestrator.actions.base import TaskActions  # type: ignore[import-not-found]

                target = TaskActions
            except ImportError:
                aiopslab_root = Path(__file__).resolve().parent.parent / "third_party" / "AIOpsLab"
                if aiopslab_root.exists() and str(aiopslab_root) not in sys.path:
                    sys.path.insert(0, str(aiopslab_root))
                try:
                    from aiopslab.orchestrator.actions.base import TaskActions  # type: ignore[import-not-found]

                    target = TaskActions
                except ImportError as exc:
                    raise RuntimeError(
                        "Could not import aiopslab.orchestrator.actions.base.TaskActions. "
                        "Pass target explicitly if running outside AIOpsLab environment."
                    ) from exc

        orig_func = getattr(target, "exec_shell")
        orig_descriptor = (
            target.__dict__.get("exec_shell")
            if hasattr(target, "__dict__") and "exec_shell" in target.__dict__
            else None
        )

        @functools.wraps(orig_func)
        def wrapped_exec_shell(command: str, *args: Any, **kwargs: Any) -> Any:
            return orig_func(self.scoped(command), *args, **kwargs)
        if isinstance(target, type) or isinstance(orig_descriptor, staticmethod):
            setattr(target, "exec_shell", staticmethod(wrapped_exec_shell))
        else:
            setattr(target, "exec_shell", wrapped_exec_shell)

        def undo() -> None:
            if orig_descriptor is not None:
                setattr(target, "exec_shell", orig_descriptor)
            else:
                setattr(target, "exec_shell", orig_func)

        return undo

    def render_namespace_yaml(self) -> str:
        """Render agent-namespace.yaml substituting ${NAMESPACE}."""
        ns_template_path = self.configs_dir / "agent-namespace.yaml"
        text = ns_template_path.read_text(encoding="utf-8")
        return text.replace("${NAMESPACE}", self.namespace)

    def get_quota(self) -> dict[str, str]:
        """Extract object quota limits defined in agent-namespace.yaml."""
        ns_template_path = self.configs_dir / "agent-namespace.yaml"
        if ns_template_path.exists():
            rendered = self.render_namespace_yaml()
            for doc in yaml.safe_load_all(rendered):
                if isinstance(doc, dict) and doc.get("kind") == "ResourceQuota":
                    hard = doc.get("spec", {}).get("hard", {})
                    return {str(k): str(v) for k, v in hard.items()}
        return {
            "pods": "60",
            "services": "40",
            "configmaps": "60",
            "secrets": "40",
            "persistentvolumeclaims": "10",
            "count/deployments.apps": "40",
            "count/jobs.batch": "5",
        }

    def _file_sha256(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def describe(self) -> dict[str, Any]:
        """Return sandbox metadata for run manifest."""
        rbac_file = self.configs_dir / "agent-rbac.yaml"
        ns_file = self.configs_dir / "agent-namespace.yaml"
        rbac_hash = self._file_sha256(rbac_file) if rbac_file.exists() else ""
        ns_hash = self._file_sha256(ns_file) if ns_file.exists() else ""
        return {
            "sa": self.sa,
            "kubeconfig_path": self.kubeconfig_path,
            "namespace": self.namespace,
            "quota": self.get_quota(),
            "rbac_sha256": {
                "agent_rbac": rbac_hash,
                "agent_namespace": ns_hash,
                "cluster": rbac_hash,
                "namespace": ns_hash,
            },
        }

    def _run_cmd(self, cmd: list[str], input_data: str | None = None) -> str:
        if self.runner is not None:
            sig = inspect.signature(self.runner)
            params = list(sig.parameters.values())
            accepts_input = False
            for p in params:
                if p.kind == inspect.Parameter.VAR_KEYWORD:
                    accepts_input = True
                    break
                if p.name in ("input", "input_data", "stdin"):
                    accepts_input = True
                    break
            if not accepts_input and len(params) > 1:
                accepts_input = True

            if accepts_input:
                try:
                    return self.runner(cmd, input=input_data)
                except TypeError:
                    return self.runner(cmd, input_data=input_data)
            else:
                return self.runner(cmd)
        return _default_runner(cmd, input_data=input_data)

    def install_cluster_objects(self, retry_count: int = 15, retry_interval: float = 0.5) -> None:
        """Apply cluster RBAC, wait for token secret, generate kubeconfig and write to node."""
        rbac_path = self.configs_dir / "agent-rbac.yaml"
        rbac_text = rbac_path.read_text(encoding="utf-8")
        apply_cmd = [*self.kubectl_cmd, "apply", "-f", "-"]
        self._run_cmd(apply_cmd, input_data=rbac_text)

        get_secret_cmd = [
            *self.kubectl_cmd,
            "get",
            "secret",
            f"{self.sa}-token",
            "-n",
            self.sa_namespace,
            "-o",
            "json",
        ]
        token_b64 = None
        ca_b64 = None
        for _ in range(retry_count):
            try:
                secret_raw = self._run_cmd(get_secret_cmd)
                secret_obj = json.loads(secret_raw)
                data = secret_obj.get("data", {})
                if data.get("token") and data.get("ca.crt"):
                    token_b64 = data["token"]
                    ca_b64 = data["ca.crt"]
                    break
            except Exception:
                pass
            if retry_interval > 0:
                time.sleep(retry_interval)

        if not token_b64 or not ca_b64:
            raise RuntimeError(
                f"Timed out waiting for secret '{self.sa}-token' in namespace '{self.sa_namespace}' to be populated"
            )

        token_str = base64.b64decode(token_b64).decode("utf-8")
        kubeconfig_data = {
            "apiVersion": "v1",
            "kind": "Config",
            "clusters": [
                {
                    "cluster": {
                        "certificate-authority-data": ca_b64,
                        "server": "https://127.0.0.1:6443",
                    },
                    "name": "kind-cluster",
                }
            ],
            "contexts": [
                {
                    "context": {
                        "cluster": "kind-cluster",
                        "namespace": self.namespace,
                        "user": self.sa,
                    },
                    "name": "default",
                }
            ],
            "current-context": "default",
            "preferences": {},
            "users": [
                {
                    "name": self.sa,
                    "user": {
                        "token": token_str,
                    },
                }
            ],
        }
        kubeconfig_yaml = yaml.dump(kubeconfig_data, default_flow_style=False)

        write_cmd = [
            "docker",
            "exec",
            "-i",
            self.node,
            "sh",
            "-c",
            f"mkdir -p /root/.kube && cat > {self.kubeconfig_path}",
        ]
        self._run_cmd(write_cmd, input_data=kubeconfig_yaml)

        chmod_cmd = ["docker", "exec", self.node, "chmod", "600", self.kubeconfig_path]
        self._run_cmd(chmod_cmd)

    def bind_namespace(self) -> None:
        """Render and apply per-namespace RBAC and ResourceQuota."""
        rendered_yaml = self.render_namespace_yaml()
        apply_cmd = [*self.kubectl_cmd, "apply", "-f", "-"]
        self._run_cmd(apply_cmd, input_data=rendered_yaml)
