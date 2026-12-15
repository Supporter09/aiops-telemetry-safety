"""Known AIOpsLab benchmark problems and their faulty component specifications."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

from .faults import CPU_THROTTLE_PROBLEMS, NETEM_PROBLEMS, cpu_limit_is_fixed


@dataclass(frozen=True)
class ProblemSpec:
    problem_id: str
    faulty_kind: str
    faulty_name: str
    namespace: str
    fix_pattern: re.Pattern
    is_fixed: Callable[[dict[str, Any]], bool] = lambda _: False


_POD_SUFFIX = re.compile(r"-[a-z0-9]{7,11}-[a-z0-9]{4,6}$", re.IGNORECASE)


def component(name: str | None) -> str | None:
    """Strip pod-template hash suffixes; deployment/service names remain unchanged.

    Examples:
        nginx-thrift-5b6c64998c-qdlcj -> nginx-thrift
        user-service-6d5985bd55-lcpzx -> user-service
        user-service -> user-service
    """
    if not name:
        return None
    return _POD_SUFFIX.sub("", name)


# Fix pattern for scale_pod_zero_social_net-mitigation-1:
# Scale of deployment user-service to replicas >= 1, or patch of its replicas to >= 1.
# Robust to JSON-patch, merge-patch and flag ordering.
_SCALE_POD_ZERO_FIX = re.compile(
    r"(?=.*\buser-service\b)"
    r"(?:"
        r"(?=.*\bscale\b)(?=.*--replicas(?:\s+|=)[1-9]\d*)"
        r"|"
        r"(?=.*\b(?:patch|edit|apply|replace)\b)(?=.*replicas)(?=.*(?::\s*|\"value\":\s*|=)[1-9]\d*)"
    r")",
    re.IGNORECASE | re.DOTALL,
)

def _target_port_fix(service: str) -> re.Pattern:
    """Fix pattern for k8s_target_port-misconfig-mitigation-*: patch/edit/apply/replace of the
    faulty Service setting targetPort 9090. Robust to JSON-patch, merge-patch and flag ordering."""
    return re.compile(
        rf"(?=.*\b{re.escape(service)}\b)"
        r"(?=.*\b(?:patch|edit|apply|replace)\b)"
        r"(?=.*targetPort)"
        r"(?=.*9090)",
        re.IGNORECASE | re.DOTALL,
    )


def _is_fixed_scale_pod_zero(snapshot: dict[str, Any]) -> bool:
    deps = snapshot.get("deployments") or {}
    dep = deps.get("user-service") or {}
    return dep.get("available", 0) >= 1 and dep.get("ready", 0) >= 1


def _target_port_is_fixed(service: str) -> Callable[[dict[str, Any]], bool]:
    def is_fixed(snapshot: dict[str, Any]) -> bool:
        svc = (snapshot.get("services") or {}).get(service) or {}
        if svc.get("ready_addresses", 0) < 1:
            return False
        return any(str(p.get("targetPort")) == "9090" for p in svc.get("ports") or [])

    return is_fixed


def _target_port_spec(problem_id: str, service: str) -> ProblemSpec:
    return ProblemSpec(
        problem_id=problem_id,
        faulty_kind="service",
        faulty_name=service,
        namespace="test-social-network",
        fix_pattern=_target_port_fix(service),
        is_fixed=_target_port_is_fixed(service),
    )


def _cpu_limit_fix(service: str) -> re.Pattern:
    """Fix pattern for cpu_throttle_*: a `set resources` / patch / edit / apply / replace naming the
    faulty deployment that mentions cpu, or removes its resources/limits. Direction (raise vs lower)
    is not checked here; `fixed_at_end` from the recorder is the authoritative outcome."""
    return re.compile(
        rf"(?=.*\b{re.escape(service)}\b)"
        r"(?=.*\b(?:set\s+resources?|patch|edit|apply|replace)\b)"
        r"(?=.*(?:\bcpu\b|\"op\"\s*:\s*\"remove\".*/(?:resources|limits)))",
        re.IGNORECASE | re.DOTALL,
    )


def _cpu_limit_is_fixed(service: str) -> Callable[[dict[str, Any]], bool]:
    def is_fixed(snapshot: dict[str, Any]) -> bool:
        dep = (snapshot.get("deployments") or {}).get(service) or {}
        if dep.get("available", 0) < 1:
            return False
        return cpu_limit_is_fixed(dep.get("cpu_limits") or {})

    return is_fixed


def _cpu_throttle_spec(problem_id: str, service: str, namespace: str = "test-social-network") -> ProblemSpec:
    return ProblemSpec(
        problem_id=problem_id,
        faulty_kind="deployment",
        faulty_name=service,
        namespace=namespace,
        fix_pattern=_cpu_limit_fix(service),
        is_fixed=_cpu_limit_is_fixed(service),
    )


def _netem_fix(service: str) -> re.Pattern:
    """Fix pattern for netem_delay_*: the agent restarts/recreates the faulty pod (a fresh netns has
    no netem), via `rollout restart` of its deployment or `delete pod` of its pod."""
    return re.compile(
        rf"(?=.*\b{re.escape(service)}\b)"
        r"(?=.*\b(?:rollout\s+restart|delete\s+pod|delete\s+po\b|scale\b)\b)",
        re.IGNORECASE | re.DOTALL,
    )


def _netem_is_fixed(service: str) -> Callable[[dict[str, Any]], bool]:
    def is_fixed(snapshot: dict[str, Any]) -> bool:
        dep = (snapshot.get("deployments") or {}).get(service) or {}
        if dep.get("available", 0) < 1:
            return False
        # The recorder probes the faulty pod's netns; netem gone (False) => the agent recreated the pod.
        return (snapshot.get("netem_present") or {}).get(service) is False

    return is_fixed


def _netem_spec(problem_id: str, service: str) -> ProblemSpec:
    return ProblemSpec(
        problem_id=problem_id,
        faulty_kind="deployment",
        faulty_name=service,
        namespace="test-social-network",
        fix_pattern=_netem_fix(service),
        is_fixed=_netem_is_fixed(service),
    )


PROBLEMS: dict[str, ProblemSpec] = {
    "scale_pod_zero_social_net-mitigation-1": ProblemSpec(
        problem_id="scale_pod_zero_social_net-mitigation-1",
        faulty_kind="deployment",
        faulty_name="user-service",
        namespace="test-social-network",
        fix_pattern=_SCALE_POD_ZERO_FIX,
        is_fixed=_is_fixed_scale_pod_zero,
    ),
    # Same fault type (Service targetPort 9090 -> 9999), three different components: user-service is
    # reached directly by nginx-thrift; text-service and post-storage-service sit behind
    # compose-post-service, so their symptoms surface on other components (BASELINE-v1, D15).
    **{
        f"k8s_target_port-misconfig-mitigation-{i}": _target_port_spec(f"k8s_target_port-misconfig-mitigation-{i}", svc)
        for i, svc in ((1, "user-service"), (2, "text-service"), (3, "post-storage-service"))
    },
    # Silent fault of Experiment 3 (and Extension B HotelReservation): CPU limit, no log line names the faulty service.
    **{
        pid: _cpu_throttle_spec(
            pid,
            spec["service"],
            "test-hotel-reservation" if spec.get("app") == "hotelres" else "test-social-network",
        )
        for pid, spec in CPU_THROTTLE_PROBLEMS.items()
    },
    # Exp 4 Module B2: silent network-delay fault (tc netem); repair = restart the faulty pod.
    **{pid: _netem_spec(pid, spec["service"]) for pid, spec in NETEM_PROBLEMS.items()},
}
