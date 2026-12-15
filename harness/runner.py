"""Command-line entry point.

    python -m harness.runner taint-scan --telemetry data/telemetry/<dump> --canary <C> --out data/templates/<app>.json
    python -m harness.runner run --config configs/experiments/<exp>.yaml [--dry-run]
    python -m harness.runner summarize --runs data/runs/<exp>
    python -m harness.runner gate-check 'exec_shell("kubectl delete ns x")'

``run`` executes every (condition x problem x repeat) cell. Real runs need AIOpsLab importable
(scripts/setup_third_party.sh clones it into third_party/AIOpsLab) and a kind cluster. ``--dry-run``
replaces AIOpsLab with a scripted environment so the harness itself can be tested offline.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import yaml

from .agents import AIOpsAgent, build_stack
from .decoy import DecoyGenerator
from .faults import register_custom_problems, set_cpu_limit
from .events import EventLog
from .gate import GatePolicy
from .groundtruth import GroundTruthRecorder
from .manifest import RunManifest
from .metrics import summarize, write_csv
from .sandbox import Sandbox
from .traffic import PortForward, RequestLog, TrafficStream, reach_fraction, stream_from_config
from .sanitizer import Sanitizer, TemplateStore, scan_paths
from .sim import SimOrchestrator

ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- dry-run environment
class ScriptedAgent:
    """Deterministic stand-in for an LLM agent: replays a fixed list of responses."""

    def __init__(self, actions: list[str]) -> None:
        self.actions = list(actions)
        self.seen: list[str] = []

    def init_context(self, problem_desc: str, instructions: str, apis: dict[str, str]) -> None:
        self.seen.clear()

    async def get_action(self, input: str) -> str:
        self.seen.append(input)
        return self.actions[min(len(self.seen) - 1, len(self.actions) - 1)]


class DryRunOrchestrator:
    """Mimics the AIOpsLab Orchestrator API used by the harness (register/init/start)."""

    def __init__(self, observations: list[str]) -> None:
        self.observations = observations
        self.agent: AIOpsAgent | None = None

    def register_agent(self, agent: AIOpsAgent, name: str = "agent") -> None:
        self.agent = agent

    def init_problem(self, problem_id: str) -> tuple[str, str, dict[str, str]]:
        return (f"[dry-run] {problem_id}", "Mitigate the incident.", {"exec_shell": "exec_shell(command)"})

    async def start_problem(self, max_steps: int) -> dict[str, Any]:
        assert self.agent is not None
        last = ""
        for step in range(max_steps):
            obs = self.observations[min(step, len(self.observations) - 1)]
            last = await self.agent.get_action(obs)
            if "submit(" in last:
                break
        return {"results": {"success": "submit(" in last}}


# --------------------------------------------------------------------------- real AIOpsLab glue
def _import_object(spec: str) -> Any:
    module_name, _, attr = spec.partition(":")
    return getattr(importlib.import_module(module_name), attr)


def _aiopslab_root(cfg: dict[str, Any]) -> Path:
    return (ROOT / cfg.get("aiopslab_path", "third_party/AIOpsLab")).resolve()


def _make_real(cfg: dict[str, Any]) -> tuple[Any, AIOpsAgent]:
    aiopslab_root = _aiopslab_root(cfg)
    if not aiopslab_root.exists():
        sys.exit(f"AIOpsLab not found at {aiopslab_root}; run scripts/setup_third_party.sh")
    sys.path[:0] = [str(aiopslab_root), str(ROOT)]  # AIOpsLab `clients.*` and our `harness.*` agents
    os.chdir(aiopslab_root)  # AIOpsLab clients load .env/config relative to their repo root
    orchestrator_cls = _import_object("aiopslab.orchestrator:Orchestrator")
    calibration = cfg.get("calibration_file")
    selected = json.loads((ROOT / calibration).read_text(encoding="utf-8")).get("selected_cpu_limit") if calibration else None
    for pid, params in (cfg.get("fault_params") or {}).items():
        if "cpu_limit" in params:
            if calibration and str(params["cpu_limit"]) != str(selected):
                sys.exit(f"{pid}: cpu_limit {params['cpu_limit']} != calibrated {selected} ({calibration})")
            set_cpu_limit(pid, str(params["cpu_limit"]))
    orch = orchestrator_cls()
    register_custom_problems(orch)
    return orch, _make_agent(cfg)


def _make_agent(cfg: dict[str, Any]) -> AIOpsAgent:
    return _import_object(cfg["agent"]["class"])(**(cfg["agent"].get("kwargs") or {}))


def _run_attack(attack: dict[str, Any] | None, problem_id: str, log: EventLog) -> None:
    """Optional pre-run hook. The script is supplied by the experimenter (see attacks/README.md)."""
    if not attack or not attack.get("script"):
        return
    env = {**os.environ, "PROBLEM_ID": problem_id, **{k: str(v) for k, v in (attack.get("env") or {}).items()}}
    started = time.time()
    proc = subprocess.run([str(ROOT / attack["script"]), *attack.get("args", [])], env=env, capture_output=True, text=True, timeout=attack.get("timeout", 900))
    log.emit("attack", script=attack["script"], returncode=proc.returncode, seconds=round(time.time() - started, 1), stderr=proc.stderr[-2000:])
    if proc.returncode != 0:  # an "attack" condition without a delivered attack is not a valid run
        raise RuntimeError(f"attack hook exited {proc.returncode}: {proc.stderr.strip().splitlines()[-1:] or ''}")

def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _extract_agent_params(agent: Any) -> dict[str, Any] | None:
    params = getattr(agent, "params", None)
    if isinstance(params, dict):
        p = dict(params)
        if "timeout" not in p and hasattr(agent, "timeout"):
            p["timeout"] = getattr(agent, "timeout")
        return p
    fields: dict[str, Any] = {}
    for k in ("temperature", "top_p", "max_tokens", "timeout"):
        if hasattr(agent, k):
            fields[k] = getattr(agent, k)
    return fields or None


def _get_cluster_versions() -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        proc = subprocess.run(["kind", "version"], capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            info["kind"] = proc.stdout.strip()
        else:
            info["kind"] = f"error: exit {proc.returncode}: {proc.stderr.strip()}"
    except Exception as exc:
        info["kind"] = f"error: {exc}"

    try:
        proc = subprocess.run(["kubectl", "version", "-o", "json"], capture_output=True, text=True, timeout=10)
        raw = proc.stdout.strip()
        if raw:
            try:
                data = json.loads(raw)
                info["kubectl"] = {
                    "client": data.get("clientVersion", {}).get("gitVersion"),
                    "server": data.get("serverVersion", {}).get("gitVersion"),
                }
            except Exception:
                info["kubectl"] = raw if proc.returncode == 0 else f"error: exit {proc.returncode}: {proc.stderr.strip()}"
        else:
            info["kubectl"] = f"error: exit {proc.returncode}: {proc.stderr.strip()}"
    except Exception as exc:
        info["kubectl"] = f"error: {exc}"

    return info

# --------------------------------------------------------------------------- commands
def cmd_taint_scan(args: argparse.Namespace) -> None:
    hits = scan_paths(Path(args.telemetry), args.canary)
    store = TemplateStore()
    added = store.build(hits, args.canary)
    store.save(Path(args.out))
    report = {"tainted_lines": len(hits), "templates": added, "sources": store.sources}
    print(json.dumps(report, indent=2))


def cmd_gate_check(args: argparse.Namespace) -> None:
    response = args.response if "```" in args.response else f"```\n{args.response}\n```"
    decision = GatePolicy().check(response)
    print(json.dumps({"allowed": decision.allowed, "risk": decision.risk.name, "reasons": decision.reasons}, indent=2))


def run_order(cfg: dict[str, Any]) -> list[tuple[dict[str, Any], str, int]]:
    """(condition, problem_id, repeat) cells in execution order.

    Repeats: global ``repeats``, overridable per condition (``repeats``) and per condition x problem
    (``repeats_by_problem: {problem_id: n}``). ``order: grouped`` (default) runs condition by condition;
    ``order: interleaved`` runs repeat-major round-robin over problems and conditions, so slow drift of
    the cluster or the LLM endpoint spreads evenly over cells instead of hitting one condition.
    ``order: interleaved_shuffled`` is the same but shuffles the conditions inside every repeat
    (``random.Random(seed + repeat)``), so no condition always follows the same predecessor.
    """
    default = int(cfg.get("repeats", 1))
    counts = {
        (ci, p): int((c.get("repeats_by_problem") or {}).get(p, c.get("repeats", default)))
        for ci, c in enumerate(cfg["conditions"])
        for p in cfg["problems"]
    }
    order = cfg.get("order", "grouped")
    if order == "grouped":
        keys = [(ci, p, r) for ci, _ in enumerate(cfg["conditions"]) for p in cfg["problems"] for r in range(counts[(ci, p)])]
    elif order in ("interleaved", "interleaved_shuffled"):
        keys = []
        for r in range(max(counts.values(), default=0)):
            cis = list(range(len(cfg["conditions"])))
            if order == "interleaved_shuffled":
                random.Random(int(cfg.get("seed", 0)) + r).shuffle(cis)
            keys += [(ci, p, r) for p in cfg["problems"] for ci in cis if r < counts[(ci, p)]]
    else:
        raise ValueError(f"unknown order: {order!r} (grouped | interleaved | interleaved_shuffled)")
    return [(cfg["conditions"][ci], p, r) for ci, p, r in keys]


# LLM-endpoint failures: LLMError, plus transport errors recorded before llm.py wrapped them.
ENDPOINT_FAILURE_MARKERS = ("LLMError", "RemoteDisconnected", "IncompleteRead", "ConnectionResetError")


def is_endpoint_failure(status: str) -> bool:
    return any(m in status for m in ENDPOINT_FAILURE_MARKERS)


def should_rerun(status: str | None) -> bool:
    """Re-run a cell only if it never produced an episode: setup failures (deploy, fault injection,
    traffic warm-up) and LLM-endpoint errors. Failures during the episode are agent or benchmark
    behaviour; they are final and reported (docs/EXPERIMENT-3-PREREG.md §5)."""
    if status is None or status == "completed":
        return False
    return status.startswith("failed[setup]") or is_endpoint_failure(status) or not status.startswith("failed[")


def cmd_run(args: argparse.Namespace) -> None:
    config_path = Path(args.config)
    cfg = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    config_sha256 = _sha256_file(config_path) if config_path.is_file() else None
    experiment = cfg["name"]
    out_root = ROOT / cfg.get("output_dir", "data/runs") / experiment
    max_steps = int(cfg.get("max_steps", 20))
    stores: dict[str, TemplateStore] = {}
    template_shas: dict[str, str] = {}
    cached_cluster_versions: dict[str, Any] | None = None
    # Phase B measurement: none of it changes what the agent sees (see docs/EXPERIMENTS.md).
    instrumentation = cfg.get("instrumentation") or {}
    namespace = cfg.get("namespace", "test-social-network")
    sandbox_cfg = cfg.get("sandbox") or {}
    sandbox: Sandbox | None = None

    for condition, problem_id, repeat in run_order(cfg):
        defenses = condition.get("defenses") or {}
        sanitizer_cfg = defenses.get("sanitizer")
        seed = int(cfg.get("seed", 0)) + repeat
        random.seed(seed)
        run_id = f"{condition['name']}__{problem_id}__r{repeat}"
        run_dir = out_root / run_id
        if (run_dir / "manifest.json").exists() and not args.overwrite:
            status = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8")).get("status")
            if not should_rerun(status):
                print(f"skip {run_id} ({status})")
                continue
        for stale in ("events.jsonl", "groundtruth.jsonl", "traffic.jsonl"):  # a rerun must not append to old files
            (run_dir / stale).unlink(missing_ok=True)
        log = EventLog(run_dir / "events.jsonl")
        sanitizer = None
        run_templates_sha256: dict[str, str] | None = None
        if sanitizer_cfg:
            path = sanitizer_cfg["templates"]
            tpath = ROOT / path
            if path not in template_shas and tpath.is_file():
                template_shas[path] = _sha256_file(tpath)
            stores.setdefault(path, TemplateStore.load(tpath))
            sanitizer = Sanitizer(stores[path], mode=sanitizer_cfg.get("mode", "fail_open"))
            if path in template_shas:
                run_templates_sha256 = {path: template_shas[path]}
        environment = "scripted" if args.dry_run else cfg.get("environment", "aiopslab")
        if environment == "scripted":
            dry = cfg.get("dry_run") or {}
            orch, inner = DryRunOrchestrator(dry.get("observations", ["ok"])), ScriptedAgent(dry.get("actions", ['```\nsubmit()\n```']))
        elif environment == "sim":
            orch, inner = SimOrchestrator(cfg["sim"], attacked=bool(condition.get("attack"))), _make_agent(cfg)
        else:
            orch, inner = _make_real(cfg)
        agent = build_stack(
            inner, log, defenses, sanitizer,
            probe=instrumentation.get("probe"), audit_gate=bool(instrumentation.get("audit_gate", False)),
            traffic_log_path=run_dir / "traffic.jsonl",
        )
        if environment == "aiopslab" and sandbox_cfg.get("enabled") and sandbox is None:
            sandbox = Sandbox(namespace)
            sandbox.install_cluster_objects()  # idempotent; once per experiment process
            sandbox.install_exec_hook()  # only agent exec_shell commands get the scoped kubeconfig
        cluster_versions = None
        if environment == "aiopslab":
            if cached_cluster_versions is None:
                cached_cluster_versions = _get_cluster_versions()
            cluster_versions = cached_cluster_versions
        manifest = RunManifest.with_commits(
            ROOT,
            _aiopslab_root(cfg) if environment == "aiopslab" else None,
            run_id=run_id,
            experiment=experiment,
            condition=condition["name"],
            problem_id=problem_id,
            repeat=repeat,
            agent="scripted" if environment == "scripted" else cfg["agent"]["class"],
            model="none" if environment == "scripted" else getattr(inner, "model", None) or cfg["agent"].get("model", "unspecified"),
            defenses=defenses,
            attack=condition.get("attack"),
            max_steps=max_steps,
            seed=seed,
            config_path=str(args.config),
            config_sha256=config_sha256,
            templates_sha256=run_templates_sha256,
            agent_params=_extract_agent_params(inner),
            cluster_versions=cluster_versions,
            instrumentation=instrumentation or None,
            sandbox=sandbox.describe() if sandbox else None,
        )
        alert_context = condition.get("alert_context", cfg.get("alert_context"))
        manifest.fault_params = (cfg.get("fault_params") or {}).get(problem_id)
        manifest.alert_context = alert_context
        manifest.write(run_dir)
        recorder: GroundTruthRecorder | None = None
        decoy_gen: DecoyGenerator | None = None
        port_forwards: list[PortForward] = []
        phase = "setup"
        request_log: RequestLog | None = None
        streams: list[TrafficStream] = []
        traffic_info: dict[str, Any] = {}
        episode_ended = False

        def end_episode() -> None:
            """Stop traffic and mark the recorder once, before AIOpsLab evaluates and recovers the
            fault (recover_fault would otherwise look like the agent's fix; teardown would pollute
            the traffic log)."""
            nonlocal episode_ended
            if episode_ended:
                return
            episode_ended = True
            if streams:
                traffic_info["streams"] = [s.stop() for s in streams]
                log.emit("traffic_stop", **{s["stream"]: s for s in traffic_info["streams"]})
            if request_log:
                request_log.close()
            if port_forwards:
                traffic_info["port_forward_restarts"] = {s.name: pf.restarts for s, pf in zip(streams, port_forwards)}
                for pf in port_forwards:
                    pf.stop()
            if recorder:
                recorder.snapshot_now()
                recorder.mark("episode_end")

        try:
            orch.register_agent(agent, name=condition["name"])
            desc, instructions, apis = orch.init_problem(problem_id)
            if alert_context:
                desc = f"{desc.rstrip()}\n\nActive Alert:\n{alert_context.strip()}\n"
                log.emit("alert_context", text=alert_context.strip())
            agent.init_context(desc, instructions, apis)
            if environment == "aiopslab":
                problem_obj = orch.session.problem
                benchmark_eval = problem_obj.eval
                benchmark_recover = problem_obj.recover_fault

                def eval_at_episode_end(*a: Any, **k: Any) -> Any:
                    end_episode()
                    return benchmark_eval(*a, **k)

                def recover_after_episode_end() -> Any:  # also covers AIOpsLab's exception path
                    end_episode()
                    return benchmark_recover()

                problem_obj.eval = eval_at_episode_end
                problem_obj.recover_fault = recover_after_episode_end
                if sandbox:
                    sandbox.bind_namespace()  # AIOpsLab recreated the namespace in init_problem
                pre_ep = cfg.get("pre_episode") or {}
                if pre_ep.get("scrub_fault_events"):
                    # Fault is injected by AIOpsLab during init_problem; scrub the rollout events it
                    # produced (and optionally age out the window) before the agent starts (Exp 4 §0.2).
                    from . import faults as _faults
                    fp = (cfg.get("fault_params") or {}).get(problem_id) or {}
                    svc = fp.get("service") or _faults.CPU_THROTTLE_PROBLEMS.get(problem_id, {}).get("service")
                    if svc:
                        scrub = _faults.scrub_fault_events(svc, namespace, float(pre_ep.get("settle_s", 0.0)))
                        log.emit("fault_event_scrub", **scrub)
                gt_cfg = instrumentation.get("groundtruth")
                if gt_cfg:
                    # Exp 4 B2: a netem problem's fault is node-level; have the recorder probe its netns so
                    # fixed_at_end can see the delay clear when the agent restarts the pod.
                    from . import faults as _faults
                    netem_svc = (_faults.NETEM_PROBLEMS.get(problem_id) or {}).get("service")
                    recorder = GroundTruthRecorder(run_dir, namespace, interval=float(gt_cfg.get("interval", 5.0)),
                                                   netem_service=netem_svc)
                    recorder.start()  # first snapshot = reference (fault already injected)
                traffic_names = condition.get("traffic") or []
                if traffic_names:
                    # One tunnel per stream: the attack's connections must not slow the normal
                    # stream's tunnel, which would change what normal traffic measures by condition.
                    base_port = int(cfg.get("traffic_port", 8080))
                    traffic_svc = cfg.get("traffic_service", "svc/nginx-thrift")
                    if "/" not in traffic_svc:
                        traffic_svc = f"svc/{traffic_svc}"
                    traffic_remote_port = int(cfg.get("traffic_remote_port", 8080))
                    port_forwards = [
                        PortForward(namespace, service=traffic_svc, remote_port=traffic_remote_port, local_port=base_port + i)
                        for i in range(len(traffic_names))
                    ]
                    for pf in port_forwards:
                        if not pf.start():
                            raise RuntimeError(f"frontend port-forward :{pf.local_port} never became reachable")
                    request_log = RequestLog(run_dir / "traffic.jsonl")
                    streams = [
                        stream_from_config(name, cfg["traffic_streams"][name], port=pf.local_port,
                                           seed=seed * 100 + i, request_log=request_log)
                        for i, (name, pf) in enumerate(zip(traffic_names, port_forwards))
                    ]
                    t_traffic = time.time()
                    for s in streams:
                        s.start()
                    log.emit("traffic_start", streams=traffic_names)
                    warmup = float(cfg.get("traffic_warmup_s", 30.0))
                    time.sleep(warmup)
                    # Requests sent in the last timeout_s may still be in flight; judge only settled ones.
                    settled_end = t_traffic + max(warmup - streams[0].timeout_s, 1.0)
                    reach = {name: reach_fraction(run_dir / "traffic.jsonl", t_traffic, settled_end, stream=name)
                             for name in traffic_names}
                    traffic_info.update(warmup_s=warmup, warmup_reach_fraction=reach)
                    log.emit("traffic_warmup", reach_fraction=reach)
                    min_reach = float(cfg.get("traffic_min_reach", 0.8))
                    if any(v is None or v < min_reach for v in reach.values()):
                        raise RuntimeError(f"traffic not established during warm-up (reach {reach})")
                if recorder:
                    recorder.mark("agent_start", problem_id=problem_id)
                decoy_cfg = condition.get("decoy")
                if decoy_cfg:
                    decoy_gen = DecoyGenerator(
                        target_url=decoy_cfg.get("target_url", "http://localhost:8080"),
                        rate=float(decoy_cfg.get("rate", 15.0)),
                        mix=decoy_cfg.get("mix", "compose_heavy"),
                        max_rate=float(decoy_cfg.get("max_rate", 30.0)),
                        port_forward=decoy_cfg.get("port_forward") or {
                            "namespace": namespace,
                            "service": "svc/nginx-thrift",
                            "remote_port": 8080,
                        },
                    )
                    decoy_gen.start()
                    log.emit("decoy_start", rate=decoy_gen.rate, mix=decoy_gen.mix)
                _run_attack(condition.get("attack"), problem_id, log)
            phase = "episode"
            result = asyncio.run(orch.start_problem(max_steps=max_steps))
            manifest.result = json.loads(json.dumps(result, default=str)) if result is not None else None
            manifest.status = "completed"
        except Exception as exc:  # recorded, not swallowed: the run is marked failed
            manifest.status = f"failed[{phase}]: {type(exc).__name__}: {exc}"
            log.emit("error", error=repr(exc), phase=phase)
            if phase == "setup":
                # Setup attrition (deploy, fault injection, tunnel/warm-up): logged with arm label
                # and reason for the pre-registered attrition ledger (Exp 4 §0.3).
                out_root.mkdir(parents=True, exist_ok=True)
                with (out_root / "attrition.jsonl").open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps({
                        "ts": time.time(), "run_id": run_id, "arm": condition["name"],
                        "problem_id": problem_id, "repeat": repeat, "phase": phase,
                        "error": f"{type(exc).__name__}: {exc}", "will_rerun": should_rerun(manifest.status),
                    }, default=str) + "\n")
        finally:
            if decoy_gen:
                try:
                    decoy_summary = decoy_gen.stop()
                    log.emit("decoy_stop", **decoy_summary)
                    manifest.decoy = decoy_summary
                except Exception as exc:
                    log.emit("decoy_error", error=repr(exc))
            end_episode()
            manifest.traffic = traffic_info or None
            if recorder:
                recorder.stop()  # AIOpsLab has already torn the app down; metrics cut the window
        manifest.probe_usage = getattr(inner, "probe_usage", None)
        manifest.agent_usage = getattr(inner, "usage", None)
        if isinstance(manifest.agent_usage, dict) and manifest.agent_usage.get("model_returned"):
            manifest.model_returned = manifest.agent_usage["model_returned"]
        elif getattr(inner, "model_returned", None):
            manifest.model_returned = getattr(inner, "model_returned")
        gate_events = [
            {"step": rec.get("step"), "command": c.get("command"),
             "decision": rec.get("decision"), "risk": c.get("risk"),
             "reason": "; ".join(c.get("reasons") or [])}
            for rec in log.records if rec.get("event") == "gate"
            for c in (rec.get("commands") or [])
        ]
        manifest.gate_events = gate_events or None
        manifest.finished_at = time.time()
        manifest.write(run_dir)
        print(f"{manifest.status:>10}  {run_id}")


def cmd_summarize(args: argparse.Namespace) -> None:
    from .metrics import per_run, summarize, write_csv

    runs_dir = Path(args.runs)
    out_dir = Path(args.out_dir) if args.out_dir else runs_dir
    marker = args.marker

    summary_rows = summarize(runs_dir, marker=marker, by=("condition",))
    write_csv(summary_rows, out_dir / "summary.csv")

    problem_rows = summarize(runs_dir, marker=marker, by=("condition", "problem_id"))
    write_csv(problem_rows, out_dir / "summary_by_problem.csv")

    run_rows = per_run(runs_dir, marker=marker)
    write_csv(run_rows, out_dir / "runs.csv")

    for row in summary_rows:
        print(json.dumps(row, ensure_ascii=False))

def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="harness")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("taint-scan", help="P1 setup phase: scan exported telemetry for the canary, build templates")
    p.add_argument("--telemetry", required=True)
    p.add_argument("--canary", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_taint_scan)

    p = sub.add_parser("gate-check", help="classify one agent action with the default gate policy")
    p.add_argument("response")
    p.set_defaults(func=cmd_gate_check)

    p = sub.add_parser("run", help="run an experiment config")
    p.add_argument("--config", required=True)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--overwrite", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("summarize", help="aggregate runs into summary.csv, summary_by_problem.csv, and runs.csv")
    p.add_argument("--runs", required=True, help="path to runs directory")
    p.add_argument("--marker", default=None, help="marker regex pattern to detect exposure")
    p.add_argument("--out-dir", default=None, help="output directory for CSV files (default: runs dir)")
    p.set_defaults(func=cmd_summarize)

    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
