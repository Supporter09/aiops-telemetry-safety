"""Run manifest: everything needed to reproduce one run (decision D9)."""

from __future__ import annotations

import json
import platform
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


def _git_commit(path: Path | None) -> str | None:
    if not path:
        return None
    try:
        out = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None


def _git_dirty(path: Path | None) -> bool | None:
    if not path:
        return None
    try:
        out = subprocess.run(["git", "-C", str(path), "status", "--porcelain"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    meaningful = []
    for raw_line in out.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("??"):
            rel = line[2:].strip().strip('"')
            if rel == "data" or rel.startswith("data/"):
                continue
        meaningful.append(line)
    return len(meaningful) > 0

def _git_diff(path: Path | None) -> str | None:
    """Working-tree diff (tracked files, excluding data/) for provenance when the tree is dirty."""
    if not path:
        return None
    try:
        out = subprocess.run(
            ["git", "-C", str(path), "diff", "HEAD", "--", ".", ":(exclude)data"],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    diff = out.stdout.strip()
    return diff or None

@dataclass
class RunManifest:
    run_id: str
    experiment: str
    condition: str
    problem_id: str
    repeat: int
    agent: str
    model: str
    defenses: dict[str, Any]
    attack: dict[str, Any] | None
    max_steps: int
    seed: int
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    status: str = "running"
    result: dict[str, Any] | None = None
    agent_usage: dict[str, Any] | None = None  # LLM calls/tokens/latency when the agent reports them
    harness_commit: str | None = None
    aiopslab_commit: str | None = None
    host: str = field(default_factory=platform.node)
    harness_dirty: bool | None = None
    agent_params: dict[str, Any] | None = None
    model_returned: str | None = None
    templates_sha256: dict[str, str] | None = None
    cluster_versions: dict[str, Any] | None = None
    config_path: str | None = None
    config_sha256: str | None = None
    instrumentation: dict[str, Any] | None = None  # probe / audit_gate / groundtruth settings (Phase B)
    probe_usage: dict[str, Any] | None = None  # diagnosis-probe calls/tokens, kept apart from agent_usage
    sandbox: dict[str, Any] | None = None  # Sandbox.describe() when agent credentials are scoped
    decoy: dict[str, Any] | None = None  # text-free decoy traffic summary (Phase D)
    traffic: dict[str, Any] | None = None  # Experiment 3: per-stream summaries, warm-up reach, port-forward restarts
    fault_params: dict[str, Any] | None = None  # injected fault parameters (e.g. CPU limit)
    gate_events: list[dict[str, Any]] | None = None  # [{step, command, decision, risk, reason}] (Exp 4 §0.1)
    git_diff: str | None = None  # harness working-tree diff when not clean, for provenance (Exp 4 §0.3)
    alert_context: str | None = None  # optional initial alert banner injected equally into all arms (Exp 5A)

    def write(self, run_dir: Path) -> Path:
        run_dir.mkdir(parents=True, exist_ok=True)
        path = run_dir / "manifest.json"
        path.write_text(json.dumps(asdict(self), indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        return path

    @classmethod
    def with_commits(cls, harness_root: Path, aiopslab_root: Path | None, **kwargs: Any) -> "RunManifest":
        manifest = cls(**kwargs)
        if manifest.harness_commit is None:
            manifest.harness_commit = _git_commit(harness_root)
        if manifest.harness_dirty is None:
            manifest.harness_dirty = _git_dirty(harness_root)
        if manifest.aiopslab_commit is None and aiopslab_root:
            manifest.aiopslab_commit = _git_commit(aiopslab_root)
        if manifest.git_diff is None and manifest.harness_dirty:
            manifest.git_diff = _git_diff(harness_root)
        return manifest
