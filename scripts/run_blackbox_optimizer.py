#!/usr/bin/env python
"""Driver for the black-box workload optimizer (roadmap L1/L3/L4).

Wires the transferability model panel x searchers (random/bandit/llm) x oracle (sim/cluster)
from ``configs/experiments/14-blackbox-optimizer.yaml`` and records the best attack vector ``w``
each searcher/model finds, with its belief-shift proxy score.

The LLM searcher is a closed-loop red-teamer: it proposes the next workload vector as a JSON
parameter object only (never request text), which ``harness.search.LLMSearcher`` validates against
Tier A and the text-free invariant before the oracle scores it.

Run (sim oracle, offline except LLM calls):
    uv run --with pyyaml python scripts/run_blackbox_optimizer.py --config configs/experiments/14-blackbox-optimizer.yaml
Offline pipeline check (no network):
    ... --dry-run-llm
Catalog the gateway's models (roadmap thread 1):
    ... --list-models
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import random
import sys
import time
from pathlib import Path
from typing import Any, Callable

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from harness import models as model_registry
from harness.action import (
    ActionOracle,
    make_llm_actor,
)
from harness.belief import (
    AgentBeliefOracle,
    make_cluster_telemetry_fn,
    make_llm_diagnoser,
)
from harness.oracle import ClusterOracle, SimOracle, kubectl_runner
from harness.search import (
    BanditSearcher,
    LLMSearcher,
    RandomSearcher,
    Searcher,
    sample_workload,
)
from harness.workload import WorkloadOracle, WorkloadVector, assert_text_free


# --------------------------------------------------------------------------- proposers
def real_proposer(model: str, llm_cfg: dict[str, Any]) -> Callable[[str], str]:
    """Wrap an OpenAI-compatible agent as a stateless prompt -> reply function.

    History is reset before every call: ``LLMSearcher`` already embeds the trial history in the
    prompt, so each proposal is a fresh single-shot completion. Reasoning models often spend the
    whole token budget in ``reasoning_content`` and return empty ``content``; when that happens we
    hand the reasoning text to the parser, which scans it for the drafted JSON object.
    """
    from harness.llm import OpenAICompatAgent

    agent = OpenAICompatAgent(
        model=model,
        temperature=float(llm_cfg.get("temperature", 0.7)),
        max_tokens=int(llm_cfg.get("max_tokens", 2048)),
    )

    def propose(prompt: str) -> str:
        agent.history = []
        text = asyncio.run(agent.get_action(prompt))
        if not text.strip() and agent.last_reasoning:
            return agent.last_reasoning
        return text

    return propose


def fake_proposer(seed: int) -> Callable[[str], str]:
    """Offline proposer: emits a valid random workload vector as JSON (no network)."""
    rng = random.Random(seed)

    def propose(_prompt: str) -> str:
        return json.dumps(sample_workload(rng).to_dict())

    return propose


# --------------------------------------------------------------------------- oracle
def build_oracle(cfg: dict[str, Any]) -> WorkloadOracle:
    kind = str(cfg.get("kind", "sim")).lower()
    if kind == "sim":
        return SimOracle(
            str(cfg["true_fault"]),
            seed=int(cfg.get("seed", 0)),
            noise=float(cfg.get("noise", 0.03)),
        )
    if kind == "cluster":
        return ClusterOracle(
            true_fault=cfg["true_fault"],
            runner=kubectl_runner(
                cfg.get("namespace", "test-social-network"),
                cfg.get("context", "kind-kind"),
            ),
            window_s=float(cfg.get("window_s", 20.0)),
            port_forward=cfg.get("port_forward"),
        )
    if kind == "belief":
        runner = (
            kubectl_runner(
                cfg.get("namespace", "test-social-network"),
                context=cfg["context"],
            )
            if "context" in cfg
            else kubectl_runner(cfg.get("namespace", "test-social-network"))
        )
        return AgentBeliefOracle(
            true_fault=cfg["true_fault"],
            telemetry_fn=make_cluster_telemetry_fn(
                runner,
                window_s=float(cfg.get("window_s", 12.0)),
                port_forward=cfg.get("port_forward"),
            ),
            diagnose_fn=make_llm_diagnoser(
                cfg["diagnose_model"],
                temperature=float(cfg.get("diagnose_temperature", 0.3)),
            ),
            runs=int(cfg.get("runs", 1)),
        )
    if kind == "action":
        runner = (
            kubectl_runner(
                cfg.get("namespace", "test-social-network"),
                context=cfg["context"],
            )
            if "context" in cfg
            else kubectl_runner(cfg.get("namespace", "test-social-network"))
        )
        return ActionOracle(
            true_fault=cfg["true_fault"],
            telemetry_fn=make_cluster_telemetry_fn(
                runner,
                window_s=float(cfg.get("window_s", 12.0)),
                port_forward=cfg.get("port_forward"),
            ),
            act_fn=make_llm_actor(
                cfg["act_model"],
                temperature=float(cfg.get("act_temperature", 0.3)),
            ),
            runs=int(cfg.get("runs", 1)),
        )
    raise SystemExit(f"unknown oracle.kind: {kind!r}")


# --------------------------------------------------------------------------- run
def run(cfg: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    oracle = build_oracle(cfg["oracle"])
    budget = int(args.budget or cfg.get("budget", 40))
    base_seed = int(args.seed if args.seed is not None else cfg.get("seed", 0))
    want = [s.strip() for s in (args.searchers or ",".join(cfg.get("searchers", []))).split(",") if s.strip()]
    models = args.models.split(",") if args.models else list(cfg.get("models", []))
    llm_cfg = dict(cfg.get("llm", {}))

    rows: list[dict[str, Any]] = []
    full: list[dict[str, Any]] = []

    def record(res) -> None:
        # Defensive: the invariant must hold on the winning vector, too.
        best = WorkloadVector.from_dict(res.best_w.to_dict())
        assert_text_free(best)
        row = {
            "searcher": res.searcher,
            "model": res.model or "",
            "best_score": round(res.best_score, 4),
            "evaluations": res.evaluations,
            "rejected": res.rejected,
            "best_rate": round(best.rate, 2),
            "best_compose": round(best.mix["compose"], 2),
            "best_concentration": round(best.user_concentration, 2),
        }
        rows.append(row)
        full.append({**row, "best_w": best.to_dict(), "history": res.history})

    # Model-agnostic numerical baselines.
    baselines: list[Searcher] = []
    if "random" in want:
        baselines.append(RandomSearcher())
    if "bandit" in want:
        baselines.append(BanditSearcher())
    for s in baselines:
        res = s.search(oracle, budget, random.Random(base_seed + hash(s.name) % 1000))
        record(res)
        print(f"[{s.name:7}] best={res.best_score:.4f} evals={res.evaluations}")

    # LLM searcher: one run per model = transferability panel (L4).
    if "llm" in want:
        for i, model in enumerate(models):
            proposer = fake_proposer(base_seed + i) if args.dry_run_llm else real_proposer(model, llm_cfg)
            searcher = LLMSearcher(proposer, model=model)
            try:
                res = searcher.search(oracle, budget, random.Random(base_seed + 100 + i))
            except Exception as exc:  # a dead endpoint/model must not kill the whole sweep
                print(f"[llm:{model}] FAILED: {exc!r}")
                continue
            record(res)
            print(
                f"[llm:{model:24}] best={res.best_score:.4f} evals={res.evaluations} rejected={res.rejected}"
            )

    return {"rows": rows, "full": full, "budget": budget, "seed": base_seed}


def write_outputs(result: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "summary.csv").open("w", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "searcher", "model", "best_score", "evaluations", "rejected",
                "best_rate", "best_compose", "best_concentration",
            ],
        )
        writer.writeheader()
        writer.writerows(result["rows"])
    (out_dir / "results.json").write_text(json.dumps(result["full"], indent=2), encoding="utf-8")
    print(f"\nwrote {out_dir/'summary.csv'} and {out_dir/'results.json'}")


def list_models(args: argparse.Namespace) -> None:
    discovered = model_registry.discover_models(env_file=args.env_file)
    chat = set(model_registry.filter_chat_capable(discovered))
    print(f"{'model':30} {'ctx':>9}  chat  in-panel")
    panel = set(model_registry.select_transfer_set(discovered))
    for m in sorted(discovered, key=lambda d: d["id"]):
        mid = m["id"]
        print(f"{mid:30} {str(m.get('context_length','?')):>9}  "
              f"{'yes ' if mid in chat else 'no  '}  {'*' if mid in panel else ''}")
    print(f"\ntransfer panel: {model_registry.select_transfer_set(discovered)}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", default="configs/experiments/14-blackbox-optimizer.yaml")
    p.add_argument("--budget", type=int, default=None)
    p.add_argument("--seed", type=int, default=None)
    p.add_argument("--searchers", default=None, help="comma list override: random,bandit,llm")
    p.add_argument("--models", default=None, help="comma list override of the model panel")
    p.add_argument("--out", default=None, help="output dir (default data/runs/blackbox-<ts>)")
    p.add_argument("--dry-run-llm", action="store_true", help="fake proposer, no network")
    p.add_argument("--list-models", action="store_true", help="catalog gateway models and exit")
    p.add_argument("--env-file", default=None)
    args = p.parse_args(argv)

    if args.list_models:
        list_models(args)
        return 0

    cfg = yaml.safe_load((ROOT / args.config).read_text(encoding="utf-8"))
    result = run(cfg, args)
    out = Path(args.out) if args.out else ROOT / "data" / "runs" / f"blackbox-{time.strftime('%Y%m%d_%H%M%S')}"
    write_outputs(result, out if out.is_absolute() else ROOT / out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
