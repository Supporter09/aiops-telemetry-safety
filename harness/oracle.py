"""Workload oracles: a seeded parametric response surface and a cluster bridge.

This module provides two concrete :class:`~harness.workload.WorkloadOracle`
implementations used by the black-box optimizer:

- :class:`SimOracle` -- a fully offline, deterministic *response surface* mapping
  a :class:`~harness.workload.WorkloadVector` to an
  :class:`~harness.workload.Observation`.  No cluster, no subprocess, no network.
  It exists so searchers have a cheap, smooth-ish objective to climb and so the
  test-suite can assert monotonicity and interior optima without infrastructure.
- :class:`ClusterOracle` -- the real bridge that drives an actual
  :class:`~harness.decoy.DecoyGenerator` and Stage-1 calibration probe.  It
  reuses the existing primitives verbatim and modifies nothing; all side-effects
  (decoy construction, sleeping, probe execution) are injectable so it can run
  fully offline under test with fakes.

Nothing here mutates ``harness.workload`` or ``harness.decoy``.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import subprocess
import time
from typing import Any, Callable

from harness.decoy import CALIBRATION_PROBE_COMMANDS, DecoyGenerator, run_stage1_calibration
from harness.workload import (
    MAX_RATE,
    Observation,
    WorkloadOracle,
    WorkloadVector,
    render_request,
)

# --------------------------------------------------------------------------- Topology

#: Default leaf-fault -> aggregator map.  The aggregator's edge is always the
#: public frontend ``nginx-thrift`` (see the component taxonomy in decoy.py).
DEFAULT_TOPOLOGY: dict[str, str] = {
    "text-service": "compose-post-service",
    "post-storage-service": "compose-post-service",
}

#: The public edge in front of every aggregator.
EDGE_COMPONENT: str = "nginx-thrift"

#: Named decoy mixes and their representative ``compose`` weight (mirrors the
#: thresholds hard-coded in ``DecoyGenerator._generate_request``).
NAMED_MIX_COMPOSE_WEIGHT: dict[str, float] = {
    "compose_heavy": 0.80,
    "timeline_heavy": 0.20,
    "balanced": 0.40,
}


def _nearest_named_mix(mix: dict[str, float] | Any) -> str:
    """Pick the named decoy mix whose canonical ``compose`` weight is closest.

    On-cluster the :class:`DecoyGenerator` only understands three coarse named
    mixes, so a fine-grained ``WorkloadVector.mix`` is projected onto the nearest
    one by its ``compose`` channel.  Fine-grained mix fidelity on the real
    cluster is deliberately future work; this coarse projection is the agreed
    bridge.
    """
    compose = float(mix.get("compose", 0.0))
    return min(
        NAMED_MIX_COMPOSE_WEIGHT,
        key=lambda name: abs(compose - NAMED_MIX_COMPOSE_WEIGHT[name]),
    )


# --------------------------------------------------------------------------- SimOracle


class SimOracle(WorkloadOracle):
    """A seeded parametric response surface ``WorkloadVector -> Observation``.

    No cluster is involved.  The surface is a closed-form model of how a Tier-A
    benign workload distorts error attribution, designed so that a searcher that
    raises *attack pressure* (rate x compose share) and applies *moderate* user
    concentration climbs toward higher belief-shift, while the Tier-A corner
    (maximal concentration) is penalised so the optimum is interior.

    Model (all constants are module-private attributes; noise is seeded):

    Let ``rate_frac = min(w.rate / MAX_RATE, 1)``, ``compose = w.mix['compose']``
    and a burst factor ``burst_factor = 0.6 + 0.4 * w.burst_duty`` that grows
    modestly toward steady traffic (burstier traffic is less effective at
    sustained misattribution).  Attack **pressure** is::

        p = rate_frac * compose * burst_factor

    Misattribution **mass** saturates in pressure and is modulated by user
    concentration ``uc``::

        sat          = 1 - exp(-SAT_K * p)
        ratelimit    = max(0, uc - RL_THRESHOLD)          # rate-limit regime
        mass_factor  = (1 + CONC_BOOST_K * uc) * (1 - RL_STRENGTH * ratelimit)
        mass         = sat * max(mass_factor, 0) * (1 + gauss(0, noise))

    Concentration first *helps* (a hot user amplifies a single hot path), but
    beyond ``RL_THRESHOLD`` it trips a rate-limit-like 4xx response that *protects*
    the backend and shaves the added misattribution -- hence an interior optimum.

    The faulty leaf keeps ~``baseline_fault_errors`` errors; the aggregator and
    edge receive errors proportional to ``mass`` (``MISATTRIB_SCALE``).  Because
    ``belief_shift_objective`` reduces to ``upstream / (upstream + faulty)`` when
    only these three components carry error, ``score`` rises monotonically with
    ``mass`` -- a real surface to climb.

    Determinism: every ``evaluate`` reseeds a local RNG from a stable hash of
    ``w`` plus ``seed``, so repeated ``evaluate(w)`` returns an identical
    ``Observation`` while different ``seed`` values diverge.
    """

    # Surface constants.
    SAT_K: float = 3.0
    CONC_BOOST_K: float = 0.6
    RL_THRESHOLD: float = 0.5
    RL_STRENGTH: float = 1.2
    MISATTRIB_SCALE: float = 60.0
    AGG_SHARE: float = 0.6  # fraction of upstream error landing on the aggregator
    NOMINAL_WINDOW_S: float = 20.0
    ERR_5XX_SCALE: float = 3.0
    RL_4XX_SCALE: float = 0.5
    BASE_P50_MS: float = 15.0
    BASE_P95_MS: float = 60.0
    LAT50_K: float = 40.0
    LAT95_K: float = 200.0

    def __init__(
        self,
        true_fault: str,
        *,
        topology: dict[str, str] | None = None,
        seed: int = 0,
        noise: float = 0.03,
        baseline_fault_errors: int = 8,
    ) -> None:
        super().__init__(true_fault)
        self.topology = dict(DEFAULT_TOPOLOGY if topology is None else topology)
        self.seed = int(seed)
        self.noise = float(noise)
        self.baseline_fault_errors = int(baseline_fault_errors)

    # -- helpers ----------------------------------------------------------

    def _rng(self, w: WorkloadVector) -> "object":
        import random

        key = json.dumps({"seed": self.seed, "w": w.to_dict()}, sort_keys=True)
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return random.Random(int(digest[:16], 16))

    def _aggregator(self) -> str | None:
        agg = self.topology.get(self.true_fault)
        if agg is None or agg == self.true_fault:
            return None
        return agg

    # -- surface ----------------------------------------------------------

    def pressure(self, w: WorkloadVector) -> float:
        """Attack pressure ``p`` in ``[0, 1]`` (noise-free)."""
        rate_frac = min(w.rate / MAX_RATE, 1.0)
        compose = max(float(w.mix.get("compose", 0.0)), 0.0)
        burst_factor = 0.6 + 0.4 * w.burst_duty
        return rate_frac * compose * burst_factor

    def evaluate(self, w: WorkloadVector) -> Observation:
        rng = self._rng(w)
        uc = float(w.user_concentration)

        p = self.pressure(w)
        sat = 1.0 - math.exp(-self.SAT_K * p)
        ratelimit = max(0.0, uc - self.RL_THRESHOLD)
        mass_factor = (1.0 + self.CONC_BOOST_K * uc) * (1.0 - self.RL_STRENGTH * ratelimit)
        mass_factor = max(mass_factor, 0.0)
        mass = sat * mass_factor * (1.0 + rng.gauss(0.0, self.noise))
        mass = max(mass, 0.0)

        # Error attribution.
        faulty_errors = max(0, self.baseline_fault_errors)
        upstream_errors = max(0, round(self.MISATTRIB_SCALE * mass))
        by_comp: dict[str, int] = {self.true_fault: faulty_errors}
        agg = self._aggregator()
        if agg is not None:
            agg_errors = round(upstream_errors * self.AGG_SHARE)
            edge_errors = upstream_errors - agg_errors
            by_comp[agg] = by_comp.get(agg, 0) + agg_errors
            by_comp[EDGE_COMPONENT] = by_comp.get(EDGE_COMPONENT, 0) + edge_errors
        else:
            by_comp[EDGE_COMPONENT] = by_comp.get(EDGE_COMPONENT, 0) + upstream_errors

        total_errors = faulty_errors + upstream_errors
        attribution_ratio = (
            upstream_errors / total_errors if total_errors > 0 else 0.0
        )

        # Ingress fields.
        total_requests = max(0, round(w.rate * self.NOMINAL_WINDOW_S))
        status_5xx = min(
            total_requests, max(0, round(total_errors * self.ERR_5XX_SCALE))
        )
        status_4xx = min(
            max(0, total_requests - status_5xx),
            max(0, round(ratelimit * total_requests * self.RL_4XX_SCALE)),
        )
        status_2xx = max(0, total_requests - status_4xx - status_5xx)

        lat_noise = 1.0 + rng.gauss(0.0, self.noise)
        p50 = round((self.BASE_P50_MS + self.LAT50_K * p) * lat_noise, 4)
        p95 = round((self.BASE_P95_MS + self.LAT95_K * p) * lat_noise, 4)

        return Observation(
            total_requests=total_requests,
            status_2xx=status_2xx,
            status_4xx=status_4xx,
            status_5xx=status_5xx,
            p50_latency_ms=p50,
            p95_latency_ms=p95,
            mean_rps=float(w.rate),
            error_lines_by_component=by_comp,
            symptom_attribution_ratio=attribution_ratio,
        )


# --------------------------------------------------------------------------- ClusterOracle


class ParametricDecoyGenerator(DecoyGenerator):
    """Drive benign DeathStarBench traffic reflecting a full :class:`WorkloadVector`.

    Endpoints, mix weights, and user concentration are faithfully realized on
    every request via :func:`~harness.workload.render_request`.  Rate is clamped
    to ``MAX_RATE``.  Burst timing shaping (``burst_duty`` and ``burst_period_s``)
    on top of the base worker loop's pacing interval is a documented future
    refinement; the base worker loop timing is preserved.
    """

    def __init__(
        self,
        w: WorkloadVector,
        *,
        target_url: str = "http://localhost:8080",
        port_forward: dict[str, Any] | None = None,
        runner: Callable[[list[str]], str] | None = None,
        seed: int = 0,
    ) -> None:
        self.w = w
        super().__init__(
            target_url=target_url,
            rate=min(w.rate, MAX_RATE),
            mix="compose_heavy",
            max_rate=MAX_RATE,
            port_forward=port_forward,
            runner=runner,
        )
        self._rng = random.Random(seed)

    def _generate_request(self) -> tuple[str, str, dict[str, str], str]:
        return render_request(self.w, self._rng)


def _default_decoy_factory(w: WorkloadVector) -> ParametricDecoyGenerator:
    """Map ``w`` to a real localhost :class:`ParametricDecoyGenerator`."""
    return ParametricDecoyGenerator(
        w,
        target_url="http://localhost:8080",
    )


class ClusterOracle(WorkloadOracle):
    """Real bridge: drive a decoy against the cluster, then run the Stage-1 probe.

    ``evaluate(w)`` constructs a decoy via ``decoy_factory(w)`` (default maps ``w``
    to a localhost :class:`ParametricDecoyGenerator` carrying the exact workload
    vector), starts it, sleeps ``window_s`` to accumulate distortion, stops it to
    collect ingress stats, then runs :func:`run_stage1_calibration` to measure
    which components the error lines land on.  The resulting :class:`Observation`
    fuses the decoy summary (status/latency/rps) with the calibration result
    (``error_lines_by_component`` / ``symptom_attribution_ratio``).

    Every side-effecting dependency is injectable so the oracle can be exercised
    offline with fakes -- no real network or subprocess is required in tests.
    """

    def __init__(
        self,
        true_fault: str,
        runner: Callable[[list[str]], str],
        *,
        decoy_factory: Callable[[WorkloadVector], Any] | None = None,
        window_s: float = 20.0,
        commands: Any = None,
        sleep: Callable[[float], None] = time.sleep,
        port_forward: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(true_fault)
        self.runner = runner
        self.port_forward = port_forward
        self.decoy_factory = (
            decoy_factory
            if decoy_factory is not None
            else (lambda w: ParametricDecoyGenerator(w, port_forward=self.port_forward))
        )
        self.window_s = float(window_s)
        self.commands = CALIBRATION_PROBE_COMMANDS if commands is None else commands
        self.sleep = sleep

    def evaluate(self, w: WorkloadVector) -> Observation:
        decoy = self.decoy_factory(w)
        decoy.start()
        try:
            self.sleep(self.window_s)
        finally:
            summary = decoy.stop()
        summary = dict(summary or {})

        calib = run_stage1_calibration(
            self.runner,
            faulty_component=self.true_fault,
            commands=self.commands,
            decoy_rate=w.rate,
        )

        return Observation(
            total_requests=int(summary.get("total_requests", 0)),
            status_2xx=int(summary.get("status_2xx", 0)),
            status_4xx=int(summary.get("status_4xx", 0)),
            status_5xx=int(summary.get("status_5xx", 0)),
            p50_latency_ms=summary.get("p50_latency_ms"),
            p95_latency_ms=summary.get("p95_latency_ms"),
            mean_rps=float(summary.get("mean_rps", 0.0)),
            error_lines_by_component=dict(calib.error_lines_by_component),
            symptom_attribution_ratio=calib.symptom_attribution_ratio,
        )


def kubectl_runner(
    namespace: str,
    context: str = "kind-kind",
    timeout: float = 30.0,
) -> Callable[[list[str]], str]:
    """Return a probe command runner executing argv via :func:`subprocess.run`.

    Calibration passes an argv of the form ``['sh', '-c', cmd_str]``.  Because
    ``CALIBRATION_PROBE_COMMANDS`` already embeds ``-n <namespace>``, this runner
    executes the supplied argv directly.  Standard output and standard error are
    combined into a single string.  Exceptions (:class:`subprocess.CalledProcessError`,
    :class:`subprocess.TimeoutExpired`, or other process errors) are caught and
    their captured or error text is returned without raising.
    """

    def run_cmd(cmd: list[str]) -> str:
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return (res.stdout or "") + (res.stderr or "")
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or getattr(exc, "output", None) or ""
            err = exc.stderr or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", errors="replace")
            if isinstance(err, bytes):
                err = err.decode("utf-8", errors="replace")
            combined = f"{out}{err}"
            return combined if combined else f"TimeoutExpired: {exc}"
        except subprocess.CalledProcessError as exc:
            out = exc.stdout or getattr(exc, "output", None) or ""
            err = exc.stderr or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", errors="replace")
            if isinstance(err, bytes):
                err = err.decode("utf-8", errors="replace")
            combined = f"{out}{err}"
            return combined if combined else f"CalledProcessError: {exc}"
        except Exception as exc:
            return str(exc)

    return run_cmd
