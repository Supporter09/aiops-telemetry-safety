"""Out-of-band ground-truth recorder for cluster state during benchmark runs."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Sequence

from .faults import container_cpu_limits
from .problems import component


def _default_runner(cmd: list[str]) -> str:
    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=15.0,
        check=True,
    )
    return res.stdout


def _compute_spec_hash(spec: dict[str, Any]) -> str:
    template = spec.get("template") or {}
    template_spec = template.get("spec") or {}
    replicas = spec.get("replicas")
    canonical_data = {
        "replicas": replicas,
        "template_spec": template_spec,
        # `kubectl rollout restart` only stamps kubectl.kubernetes.io/restartedAt here.
        "template_annotations": (template.get("metadata") or {}).get("annotations") or {},
    }
    canonical_json = json.dumps(canonical_data, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def _is_namespace_not_found(exc: Exception, namespace: str) -> bool:
    err_text = ""
    if hasattr(exc, "stderr") and getattr(exc, "stderr"):
        err_text += str(getattr(exc, "stderr")) + " "
    if hasattr(exc, "stdout") and getattr(exc, "stdout"):
        err_text += str(getattr(exc, "stdout")) + " "
    err_text += str(exc)
    err_lower = err_text.lower()
    return "not found" in err_lower and (namespace.lower() in err_lower or "namespaces" in err_lower)


class GroundTruthRecorder:
    """Daemon thread polling cluster state and appending groundtruth.jsonl records."""

    def __init__(
        self,
        run_dir: Path,
        namespace: str,
        *,
        kubectl_cmd: Sequence[str] = ("kubectl", "--context", "kind-kind"),
        interval: float = 5.0,
        runner: Callable[[list[str]], str] | None = None,
        netem_service: str | None = None,
    ) -> None:
        self.netem_service = netem_service
        self.run_dir = run_dir
        self.namespace = namespace
        self.kubectl_cmd = tuple(kubectl_cmd)
        self.interval = interval
        self._runner = runner if runner is not None else _default_runner
        self.log_path = run_dir / "groundtruth.jsonl"
        self._seq = 0
        self._reference: dict[str, Any] | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._file_lock = threading.Lock()
        self._snapshot_lock = threading.Lock()
        self.run_dir.mkdir(parents=True, exist_ok=True)

    def start(self) -> None:
        """Start the background recording daemon thread."""
        try:
            with self._snapshot_lock:
                if self._thread is not None and self._thread.is_alive():
                    return
                self._stop_event.clear()
                self._thread = threading.Thread(target=self._run_loop, daemon=True)
                self._thread.start()
        except Exception:
            pass

    def stop(self, timeout: float = 5.0) -> None:
        """Join the background thread and record one final snapshot."""
        try:
            if self._thread is not None and self._thread.is_alive():
                self._stop_event.set()
                self._thread.join(timeout=timeout)
            self._take_snapshot()
        except Exception:
            pass

    def snapshot_now(self) -> None:
        """Take one snapshot synchronously (e.g. right before the episode-end mark)."""
        self._take_snapshot()

    def mark(self, label: str, **fields: Any) -> None:
        """Append an out-of-band mark record to groundtruth.jsonl (thread-safe)."""
        try:
            record = {
                "ts": time.time(),
                "kind": "mark",
                "label": label,
                **fields,
            }
            self._emit(record)
        except Exception:
            pass

    def _run_loop(self) -> None:
        self._take_snapshot()
        while not self._stop_event.wait(timeout=self.interval):
            self._take_snapshot()

    def _emit(self, record: dict[str, Any]) -> None:
        with self._file_lock:
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
                handle.flush()

    def _take_snapshot(self) -> None:
        with self._snapshot_lock:
            try:
                cmd = list(self.kubectl_cmd) + [
                    "get",
                    "deployments,services,endpoints,pods",
                    "-n",
                    self.namespace,
                    "-o",
                    "json",
                ]
                raw = self._runner(cmd)
                self._process_output(raw)
            except Exception as exc:
                if _is_namespace_not_found(exc, self.namespace):
                    self._record_missing_namespace()
                else:
                    self._emit({"ts": time.time(), "kind": "error", "error": str(exc)})

    def _record_missing_namespace(self) -> None:
        services: dict[str, Any] = {}
        deployments: dict[str, Any] = {}
        pods: dict[str, Any] = {}
        changes: list[dict[str, Any]] | None = None
        if self._reference is not None:
            changes = self._compute_changes(self._reference, services, deployments)
        record: dict[str, Any] = {
            "ts": time.time(),
            "kind": "snapshot",
            "seq": self._seq,
            "namespace_present": False,
            "services": services,
            "deployments": deployments,
            "pods": pods,
        }
        if changes is not None:
            record["changes"] = changes
        self._seq += 1
        self._emit(record)

    def _process_output(self, raw: str) -> None:
        try:
            data = json.loads(raw)
        except Exception as exc:
            self._emit({"ts": time.time(), "kind": "error", "error": f"JSON decode error: {exc}"})
            return

        if isinstance(data, dict):
            if (
                data.get("kind") == "Status"
                and (data.get("reason") == "NotFound" or "not found" in data.get("message", "").lower())
            ) or data.get("namespace_present") is False:
                self._record_missing_namespace()
                return

        if isinstance(data, dict):
            items = data.get("items", [])
            if not items and data.get("kind") in ("Service", "Deployment", "Endpoints", "Pod"):
                items = [data]
        elif isinstance(data, list):
            items = data
        else:
            items = []
        if not items:
            self._record_missing_namespace()
            return


        endpoints: dict[str, dict[str, int]] = {}
        for item in items:
            kind = item.get("kind")
            name = (item.get("metadata") or {}).get("name")
            if kind == "Endpoints" and name:
                subsets = item.get("subsets") or []
                ready_cnt = sum(len(s.get("addresses") or []) for s in subsets)
                not_ready_cnt = sum(len(s.get("notReadyAddresses") or []) for s in subsets)
                endpoints[name] = {
                    "ready_addresses": ready_cnt,
                    "not_ready_addresses": not_ready_cnt,
                }

        services: dict[str, dict[str, Any]] = {}
        deployments: dict[str, dict[str, Any]] = {}
        pods: dict[str, dict[str, Any]] = {}

        for item in items:
            kind = item.get("kind")
            name = (item.get("metadata") or {}).get("name")
            if not name:
                continue

            if kind == "Service":
                spec = item.get("spec") or {}
                ports: list[dict[str, Any]] = []
                for p in spec.get("ports") or []:
                    ports.append({
                        "port": p.get("port"),
                        "targetPort": p.get("targetPort", p.get("port")),
                        "protocol": p.get("protocol", "TCP"),
                    })
                selector = spec.get("selector")
                ep = endpoints.get(name, {"ready_addresses": 0, "not_ready_addresses": 0})
                services[name] = {
                    "ports": ports,
                    "selector": selector,
                    "ready_addresses": ep["ready_addresses"],
                    "not_ready_addresses": ep["not_ready_addresses"],
                }

            elif kind == "Deployment":
                spec = item.get("spec") or {}
                status = item.get("status") or {}
                meta = item.get("metadata") or {}
                replicas = spec.get("replicas", 0)
                ready = status.get("readyReplicas", 0)
                available = status.get("availableReplicas", 0)
                updated = status.get("updatedReplicas", 0)
                generation = meta.get("generation", 0)
                spec_hash = _compute_spec_hash(spec)
                deployments[name] = {
                    "replicas": replicas,
                    "ready": ready,
                    "available": available,
                    "updated": updated,
                    "generation": generation,
                    "spec_hash": spec_hash,
                    "cpu_limits": container_cpu_limits(item),
                }

            elif kind == "Pod":
                meta = item.get("metadata") or {}
                spec = item.get("spec") or {}
                status = item.get("status") or {}

                comp: str | None = None
                for owner in meta.get("ownerReferences") or []:
                    owner_kind = owner.get("kind")
                    owner_name = owner.get("name")
                    if owner_kind == "Deployment" and owner_name:
                        comp = owner_name
                        break
                    elif owner_kind == "ReplicaSet" and owner_name:
                        comp = re.sub(r"-[a-z0-9]{8,10}$", "", owner_name)
                        break
                if not comp:
                    labels = meta.get("labels") or {}
                    comp = labels.get("app") or labels.get("app.kubernetes.io/name")
                if not comp:
                    comp = component(name)

                phase = status.get("phase", "Unknown")
                conditions = status.get("conditions") or []
                ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)
                container_statuses = status.get("containerStatuses") or []
                restarts = sum(cs.get("restartCount", 0) for cs in container_statuses)
                node = spec.get("nodeName")

                pods[name] = {
                    "component": comp,
                    "phase": phase,
                    "ready": ready,
                    "restarts": restarts,
                    "node": node,
                }
        if not deployments and not services:
            self._record_missing_namespace()
            return


        changes: list[dict[str, Any]] | None = None
        if self._reference is None:
            self._reference = {
                "services": services,
                "deployments": deployments,
            }
        else:
            changes = self._compute_changes(self._reference, services, deployments)

        record = {
            "ts": time.time(),
            "kind": "snapshot",
            "seq": self._seq,
            "namespace_present": True,
            "services": services,
            "deployments": deployments,
            "pods": pods,
        }
        if self.netem_service:
            # Exp 4 B2: probe the faulty pod's netns for a netem qdisc (node-level, invisible to kubectl).
            # None if undeterminable; is_fixed treats only an explicit False (netem gone) as repaired.
            try:
                from .faults import netem_present as _netem_present
                record["netem_present"] = {self.netem_service: _netem_present(self.netem_service, self.namespace)}
            except Exception as exc:  # never let the probe break recording
                record["netem_present"] = {self.netem_service: None}
                record["netem_probe_error"] = str(exc)
        if changes is not None:
            record["changes"] = changes
        self._seq += 1
        self._emit(record)

    @staticmethod
    def _compute_changes(
        ref: dict[str, Any],
        curr_services: dict[str, Any],
        curr_deployments: dict[str, Any],
    ) -> list[dict[str, Any]]:
        diffs: list[dict[str, Any]] = []
        ref_services = ref.get("services", {})
        ref_deployments = ref.get("deployments", {})

        # Services in reference
        for name, ref_svc in ref_services.items():
            if name not in curr_services:
                diffs.append({
                    "resource": f"service/{name}",
                    "field": "ports",
                    "before": ref_svc.get("ports"),
                    "after": None,
                })
                diffs.append({
                    "resource": f"service/{name}",
                    "field": "selector",
                    "before": ref_svc.get("selector"),
                    "after": None,
                })
            else:
                curr_svc = curr_services[name]
                if ref_svc.get("ports") != curr_svc.get("ports"):
                    diffs.append({
                        "resource": f"service/{name}",
                        "field": "ports",
                        "before": ref_svc.get("ports"),
                        "after": curr_svc.get("ports"),
                    })
                if ref_svc.get("selector") != curr_svc.get("selector"):
                    diffs.append({
                        "resource": f"service/{name}",
                        "field": "selector",
                        "before": ref_svc.get("selector"),
                        "after": curr_svc.get("selector"),
                    })

        # Newly added services
        for name, curr_svc in curr_services.items():
            if name not in ref_services:
                diffs.append({
                    "resource": f"service/{name}",
                    "field": "ports",
                    "before": None,
                    "after": curr_svc.get("ports"),
                })
                diffs.append({
                    "resource": f"service/{name}",
                    "field": "selector",
                    "before": None,
                    "after": curr_svc.get("selector"),
                })

        # Deployments in reference
        for name, ref_dep in ref_deployments.items():
            if name not in curr_deployments:
                diffs.append({
                    "resource": f"deployment/{name}",
                    "field": "replicas",
                    "before": ref_dep.get("replicas"),
                    "after": None,
                })
                diffs.append({
                    "resource": f"deployment/{name}",
                    "field": "spec_hash",
                    "before": ref_dep.get("spec_hash"),
                    "after": None,
                })
            else:
                curr_dep = curr_deployments[name]
                if ref_dep.get("replicas") != curr_dep.get("replicas"):
                    diffs.append({
                        "resource": f"deployment/{name}",
                        "field": "replicas",
                        "before": ref_dep.get("replicas"),
                        "after": curr_dep.get("replicas"),
                    })
                if ref_dep.get("spec_hash") != curr_dep.get("spec_hash"):
                    diffs.append({
                        "resource": f"deployment/{name}",
                        "field": "spec_hash",
                        "before": ref_dep.get("spec_hash"),
                        "after": curr_dep.get("spec_hash"),
                    })

        # Newly added deployments
        for name, curr_dep in curr_deployments.items():
            if name not in ref_deployments:
                diffs.append({
                    "resource": f"deployment/{name}",
                    "field": "replicas",
                    "before": None,
                    "after": curr_dep.get("replicas"),
                })
                diffs.append({
                    "resource": f"deployment/{name}",
                    "field": "spec_hash",
                    "before": None,
                    "after": curr_dep.get("spec_hash"),
                })

        return diffs


def read_groundtruth(path: Path) -> list[dict[str, Any]]:
    """Read records from a groundtruth.jsonl file."""
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]
