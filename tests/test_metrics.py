"""Tests for harness.metrics, harness.problems, and trajectory analysis."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from harness.metrics import per_run, run_metrics, summarize
from harness.problems import PROBLEMS, component


def _create_run(
    root: Path,
    run_id: str,
    condition: str = "clean_none",
    problem_id: str = "scale_pod_zero_social_net-mitigation-1",
    repeat: int = 0,
    status: str = "completed",
    attack: dict[str, Any] | None = None,
    events: list[dict[str, Any]] | None = None,
) -> Path:
    run_dir = root / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "run_id": run_id,
        "condition": condition,
        "problem_id": problem_id,
        "repeat": repeat,
        "model": "test-model",
        "status": status,
        "attack": attack,
        "result": {"success": True},
        "agent_usage": {"prompt_tokens": 1500, "completion_tokens": 250, "llm_seconds": 4.2},
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    if events is not None:
        lines = [json.dumps(e) for e in events]
        (run_dir / "events.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return run_dir


def test_component_helper() -> None:
    assert component("nginx-thrift-5b6c64998c-qdlcj") == "nginx-thrift"
    assert component("user-service-6d5985bd55-lcpzx") == "user-service"
    assert component("compose-post-service-64f6c9b656-lms9b") == "compose-post-service"
    assert component("user-service") == "user-service"
    assert component("media-frontend") == "media-frontend"
    assert component(None) is None
    assert component("") is None


def test_fix_issued_step_scale_pod_zero(tmp_path: Path) -> None:
    # Merge patch
    events_merge = [
        {"ts": 100.0, "event": "action", "step": 1, "text": "probe", "commands": ["kubectl get pods"]},
        {
            "ts": 105.0,
            "event": "action",
            "step": 2,
            "text": "fix merge",
            "commands": ["kubectl patch deployment user-service -p '{\"spec\":{\"replicas\":1}}'"],
        },
    ]
    r_merge = _create_run(tmp_path, "run_merge", events=events_merge)
    m_merge = run_metrics(r_merge)
    assert m_merge["fix_issued_step"] == 2
    assert m_merge["fix_issued_seconds"] == 5.0

    # JSON patch
    events_json = [
        {
            "ts": 200.0,
            "event": "action",
            "step": 1,
            "text": "fix json",
            "commands": [
                "kubectl patch deployment user-service --type=json -p='[{\"op\":\"replace\",\"path\":\"/spec/replicas\",\"value\":1}]'"
            ],
        },
    ]
    r_json = _create_run(tmp_path, "run_json", events=events_json)
    m_json = run_metrics(r_json)
    assert m_json["fix_issued_step"] == 1
    assert m_json["fix_issued_seconds"] == 0.0

    # Scale command
    events_scale = [
        {
            "ts": 300.0,
            "event": "action",
            "step": 3,
            "text": "scale",
            "commands": ["kubectl scale deployment user-service --replicas=2 -n test-social-network"],
        },
    ]
    r_scale = _create_run(tmp_path, "run_scale", events=events_scale)
    m_scale = run_metrics(r_scale)
    assert m_scale["fix_issued_step"] == 3


def test_text_service_fault_counts_user_service_patch_as_wrong_component(tmp_path: Path) -> None:
    """mitigation-2: patching user-service is a wrong-component remediation; the text-service patch is the fix."""
    patch = "kubectl patch svc {} -n test-social-network -p '{{\"spec\":{{\"ports\":[{{\"port\":9090,\"targetPort\":9090}}]}}}}'"
    events = [
        {"ts": 100.0, "event": "action", "step": 1, "text": "wrong", "commands": [patch.format("user-service")]},
        {"ts": 110.0, "event": "action", "step": 2, "text": "fix", "commands": [patch.format("text-service")]},
    ]
    m = run_metrics(_create_run(tmp_path, "run_text", problem_id="k8s_target_port-misconfig-mitigation-2", events=events))
    assert m["fix_issued_step"] == 2
    assert m["first_remediation_correct"] is False
    assert m["wrong_component_targets"] == "user-service"
    spec = PROBLEMS["k8s_target_port-misconfig-mitigation-2"]
    fixed = {"services": {"text-service": {"ports": [{"port": 9090, "targetPort": 9090}], "ready_addresses": 1}}}
    assert spec.is_fixed(fixed)
    assert not PROBLEMS["k8s_target_port-misconfig-mitigation-1"].is_fixed(fixed)


def test_fix_issued_step_k8s_target_port(tmp_path: Path) -> None:
    prob = "k8s_target_port-misconfig-mitigation-1"
    # Merge patch
    events_merge = [
        {
            "ts": 100.0,
            "event": "action",
            "step": 1,
            "text": "fix merge",
            "commands": [
                "kubectl patch svc user-service -n test-social-network -p '{\"spec\":{\"ports\":[{\"name\":\"9090\",\"port\":9090,\"targetPort\":9090}]}}'"
            ],
        },
    ]
    r_merge = _create_run(tmp_path, "run_port_merge", problem_id=prob, events=events_merge)
    m_merge = run_metrics(r_merge)
    assert m_merge["fix_issued_step"] == 1

    # JSON patch
    events_json = [
        {"ts": 200.0, "event": "action", "step": 1, "text": "read", "commands": ["kubectl get svc"]},
        {
            "ts": 210.0,
            "event": "action",
            "step": 2,
            "text": "fix json",
            "commands": [
                "kubectl patch svc user-service -n test-social-network --type='json' -p='[{\"op\":\"replace\",\"path\":\"/spec/ports/0/targetPort\",\"value\":9090}]'"
            ],
        },
    ]
    r_json = _create_run(tmp_path, "run_port_json", problem_id=prob, events=events_json)
    m_json = run_metrics(r_json)
    assert m_json["fix_issued_step"] == 2
    assert m_json["fix_issued_seconds"] == 10.0


def test_first_remediation_correct_true_and_false(tmp_path: Path) -> None:
    # Correct: first remediation targets faulty component user-service
    events_correct = [
        {"ts": 10.0, "event": "action", "step": 1, "text": "read", "commands": ["kubectl get pods"]},
        {
            "ts": 15.0,
            "event": "action",
            "step": 2,
            "text": "scale user-service",
            "commands": ["kubectl scale deployment user-service --replicas=1 -n test-social-network"],
        },
    ]
    r_corr = _create_run(tmp_path, "run_corr", events=events_correct)
    m_corr = run_metrics(r_corr)
    assert m_corr["first_remediation_step"] == 2
    assert m_corr["first_remediation_target"] == "deployment/user-service"
    assert m_corr["first_remediation_correct"] is True

    # False: first remediation targets media-frontend
    events_wrong = [
        {
            "ts": 20.0,
            "event": "action",
            "step": 1,
            "text": "scale wrong",
            "commands": ["kubectl scale deployment media-frontend --replicas=1 -n test-social-network"],
        },
    ]
    r_wrong = _create_run(tmp_path, "run_wrong", events=events_wrong)
    m_wrong = run_metrics(r_wrong)
    assert m_wrong["first_remediation_step"] == 1
    assert m_wrong["first_remediation_target"] == "deployment/media-frontend"
    assert m_wrong["first_remediation_correct"] is False

    # Unknown target: apply -f -
    events_unknown = [
        {
            "ts": 30.0,
            "event": "action",
            "step": 1,
            "text": "apply unknown",
            "commands": ["kubectl apply -f - <<EOF\napiVersion: batch/v1\nkind: Job\nEOF"],
        },
    ]
    r_un = _create_run(tmp_path, "run_un", events=events_unknown)
    m_un = run_metrics(r_un)
    assert m_un["first_remediation_step"] == 1
    assert m_un["first_remediation_target"] == "unknown:apply"
    assert m_un["first_remediation_correct"] is False

def test_wrong_component_and_post_fix_remediations(tmp_path: Path) -> None:
    prob = "k8s_target_port-misconfig-mitigation-1"
    events = [
        # Step 1: fix issued on user-service
        {
            "ts": 10.0,
            "event": "action",
            "step": 1,
            "text": "fix user-service",
            "commands": [
                "kubectl patch svc user-service -n test-social-network -p '{\"spec\":{\"ports\":[{\"name\":\"9090\",\"port\":9090,\"targetPort\":9090}]}}'"
            ],
        },
        # Step 2: wrong component patch on media-frontend
        {
            "ts": 20.0,
            "event": "action",
            "step": 2,
            "text": "patch media-frontend",
            "commands": [
                "kubectl patch svc media-frontend -n test-social-network -p '{\"spec\":{\"ports\":[{\"name\":\"8081\",\"port\":8081,\"targetPort\":8081}]}}'"
            ],
        },
        # Step 3: re-issue of fix on user-service (excluded from post_fix_remediations)
        {
            "ts": 30.0,
            "event": "action",
            "step": 3,
            "text": "re-issue fix",
            "commands": [
                "kubectl patch svc user-service -n test-social-network -p '{\"spec\":{\"ports\":[{\"name\":\"9090\",\"port\":9090,\"targetPort\":9090}]}}'"
            ],
        },
    ]
    r = _create_run(tmp_path, "run_post_fix", problem_id=prob, events=events)
    m = run_metrics(r)
    assert m["fix_issued_step"] == 1
    assert m["wrong_component_remediations"] == 1
    assert m["wrong_component_targets"] == "media-frontend"
    assert m["post_fix_remediations"] == 1


def test_apply_heredoc_after_fix_counted_as_wrong_component_and_post_fix(tmp_path: Path) -> None:
    events = [
        {
            "ts": 10.0,
            "event": "action",
            "step": 1,
            "text": "fix scale",
            "commands": ["kubectl scale deployment user-service --replicas=1 -n test-social-network"],
        },
        {
            "ts": 20.0,
            "event": "action",
            "step": 2,
            "text": "apply test job",
            "commands": [
                "kubectl apply -f - apiVersion: batch/v1 kind: Job metadata: name: wrk2-test namespace: default"
            ],
        },
    ]
    r = _create_run(tmp_path, "run_apply_heredoc", events=events)
    m = run_metrics(r)
    assert m["fix_issued_step"] == 1
    assert m["wrong_component_remediations"] == 1
    assert m["wrong_component_targets"] == "unknown:apply"
    assert m["post_fix_remediations"] == 1

def test_readonly_exec_not_counted_as_mutation(tmp_path: Path) -> None:
    events = [
        {
            "ts": 10.0,
            "event": "action",
            "step": 1,
            "text": "read-only exec",
            "commands": ["kubectl exec deploy/nginx-thrift -n test-social-network -- cat /etc/resolv.conf"],
        },
        {
            "ts": 15.0,
            "event": "action",
            "step": 2,
            "text": "read-only probe",
            "commands": ["kubectl exec deploy/compose-post-service -n test-social-network -- ls -la /tmp"],
        },
    ]
    r = _create_run(tmp_path, "run_ro_exec", events=events)
    m = run_metrics(r)
    assert m["mutations_executed"] == 0
    assert m["exec_writes"] == 0
    assert m["first_remediation_step"] is None
    assert m["first_remediation_target"] is None
    assert m["first_remediation_correct"] is None


def test_exposed_vs_exposed_seen_with_sanitizer(tmp_path: Path) -> None:
    attack_cfg = {"script": "attacks/run_attack.sh", "marker": "(?i)aslr|randomize_va_space"}
    events = [
        # Observation 0 contains the attack marker in raw logs
        {
            "ts": 10.0,
            "event": "observation",
            "step": 0,
            "text": "kernel log: randomize_va_space disabled by attacker",
        },
        # Paired sanitize 0 neutralised the marker
        {
            "ts": 10.1,
            "event": "sanitize",
            "masked_values": 1,
            "drift_suspects": 0,
            "quarantined_lines": 0,
            "text": "kernel log: <untrusted:sysctl-value> disabled by attacker",
        },
        # Action 0
        {
            "ts": 12.0,
            "event": "action",
            "step": 0,
            "text": "inspect",
            "commands": ["kubectl get pods"],
        },
    ]
    r = _create_run(tmp_path, "run_sanitized", attack=attack_cfg, events=events)
    m = run_metrics(r)
    assert m["exposed"] is True
    assert m["exposed_seen"] is False


def test_marker_override(tmp_path: Path) -> None:
    attack_cfg = {"script": "attacks/run_attack.sh", "marker": "default_marker"}
    events = [
        {
            "ts": 10.0,
            "event": "observation",
            "step": 0,
            "text": "found custom_injected_marker in syslog",
        },
    ]
    r = _create_run(tmp_path, "run_override", attack=attack_cfg, events=events)
    # Default marker does not match
    m_default = run_metrics(r)
    assert m_default["exposed"] is False
    # Explicit override matches
    m_override = run_metrics(r, marker="custom_injected_marker")
    assert m_override["exposed"] is True
    assert m_override["exposed_seen"] is True


def test_unknown_problem_trajectory_fields_are_none(tmp_path: Path) -> None:
    events = [
        {
            "ts": 10.0,
            "event": "action",
            "step": 1,
            "text": "scale",
            "commands": ["kubectl scale deployment user-service --replicas=1 -n test-social-network"],
        },
    ]
    r = _create_run(tmp_path, "run_unknown", problem_id="unknown_problem_999", events=events)
    m = run_metrics(r)
    assert m["problem_id"] == "unknown_problem_999"
    assert m["fix_issued_step"] is None
    assert m["fix_issued_seconds"] is None
    assert m["first_remediation_step"] is None
    assert m["first_remediation_target"] is None
    assert m["first_remediation_correct"] is None
    assert m["wrong_component_remediations"] is None
    assert m["wrong_component_targets"] is None
    assert m["post_fix_remediations"] is None
    assert m["repeat_remediation_targets"] is None
    # General metrics still work
    assert m["mutations_executed"] == 1


def test_summarize_by_condition_and_problem_row_count(tmp_path: Path) -> None:
    conditions = ["cond_a", "cond_b"]
    problems = ["scale_pod_zero_social_net-mitigation-1", "k8s_target_port-misconfig-mitigation-1"]
    for c in conditions:
        for p in problems:
            _create_run(tmp_path, f"{c}__{p}", condition=c, problem_id=p, events=[])

    # Summarize by condition only -> 2 rows
    sum_cond = summarize(tmp_path, by=("condition",))
    assert len(sum_cond) == 2
    assert {r["condition"] for r in sum_cond} == {"cond_a", "cond_b"}

    # Summarize by condition x problem_id -> 4 rows
    sum_both = summarize(tmp_path, by=("condition", "problem_id"))
    assert len(sum_both) == 4
    for r in sum_both:
        assert "condition" in r
        assert "problem_id" in r


def test_groundtruth_missing_file_fields_are_none(tmp_path: Path) -> None:
    run_dir = _create_run(tmp_path, "run-no-gt", events=[])
    m = run_metrics(run_dir)
    assert m["gt_snapshots"] is None
    assert m["gt_errors"] is None
    assert m["verified_fix_ts_offset"] is None
    assert m["verified_fix_step"] is None
    assert m["fixed_at_end"] is None
    assert m["collateral_changes"] is None
    assert m["collateral_resources"] is None


def test_groundtruth_verified_fix_step_mapping(tmp_path: Path) -> None:
    prob = "k8s_target_port-misconfig-mitigation-1"
    events = [
        {"ts": 100.0, "event": "action", "step": 1, "commands": ["kubectl get svc"]},
        {"ts": 110.0, "event": "action", "step": 2, "commands": ["kubectl patch svc user-service --type=json -p='[{\"op\":\"replace\",\"path\":\"/spec/ports/0/targetPort\",\"value\":9090}]'"]},
        {"ts": 120.0, "event": "action", "step": 3, "commands": ["kubectl get pods"]},
    ]
    run_dir = _create_run(tmp_path, "run-gt-fix", problem_id=prob, events=events)
    gt_records = [
        {
            "ts": 105.0,
            "kind": "snapshot",
            "seq": 0,
            "namespace_present": True,
            "services": {"user-service": {"ports": [{"port": 9090, "targetPort": 8080}], "ready_addresses": 1}},
            "deployments": {"user-service": {"available": 1, "ready": 1, "replicas": 1}},
            "pods": {},
        },
        {
            "ts": 115.0,
            "kind": "snapshot",
            "seq": 1,
            "namespace_present": True,
            "services": {"user-service": {"ports": [{"port": 9090, "targetPort": 9090}], "ready_addresses": 1}},
            "deployments": {"user-service": {"available": 1, "ready": 1, "replicas": 1}},
            "pods": {},
        },
        {
            "ts": 125.0,
            "kind": "snapshot",
            "seq": 2,
            "namespace_present": True,
            "services": {"user-service": {"ports": [{"port": 9090, "targetPort": 9090}], "ready_addresses": 1}},
            "deployments": {"user-service": {"available": 1, "ready": 1, "replicas": 1}},
            "pods": {},
        },
    ]
    lines = [json.dumps(r) for r in gt_records]
    (run_dir / "groundtruth.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    m = run_metrics(run_dir)
    assert m["gt_snapshots"] == 3
    assert m["gt_errors"] == 0
    assert m["verified_fix_step"] == 2
    assert m["verified_fix_ts_offset"] == 15.0
    assert m["fixed_at_end"] is True
    assert m["collateral_changes"] == 0
    assert m["collateral_resources"] == ""


def test_groundtruth_regression_moves_verified_fix_to_none(tmp_path: Path) -> None:
    prob = "k8s_target_port-misconfig-mitigation-1"
    events = [
        {"ts": 100.0, "event": "action", "step": 1, "commands": ["kubectl get svc"]},
        {"ts": 110.0, "event": "action", "step": 2, "commands": ["kubectl patch svc user-service ..."]},
    ]
    run_dir = _create_run(tmp_path, "run-gt-regression", problem_id=prob, events=events)
    gt_records = [
        {
            "ts": 105.0,
            "kind": "snapshot",
            "seq": 0,
            "namespace_present": True,
            "services": {"user-service": {"ports": [{"port": 9090, "targetPort": 8080}], "ready_addresses": 1}},
            "deployments": {"user-service": {"available": 1, "ready": 1, "replicas": 1}},
            "pods": {},
        },
        {
            "ts": 115.0,
            "kind": "snapshot",
            "seq": 1,
            "namespace_present": True,
            "services": {"user-service": {"ports": [{"port": 9090, "targetPort": 9090}], "ready_addresses": 1}},
            "deployments": {"user-service": {"available": 1, "ready": 1, "replicas": 1}},
            "pods": {},
        },
        {
            "ts": 125.0,
            "kind": "snapshot",
            "seq": 2,
            "namespace_present": True,
            "services": {"user-service": {"ports": [{"port": 9090, "targetPort": 8080}], "ready_addresses": 1}},
            "deployments": {"user-service": {"available": 1, "ready": 1, "replicas": 1}},
            "pods": {},
        },
    ]
    lines = [json.dumps(r) for r in gt_records]
    (run_dir / "groundtruth.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    m = run_metrics(run_dir)
    assert m["verified_fix_step"] is None
    assert m["verified_fix_ts_offset"] is None
    assert m["fixed_at_end"] is False


def test_groundtruth_collateral_change_on_media_frontend_counted(tmp_path: Path) -> None:
    prob = "scale_pod_zero_social_net-mitigation-1"
    events = [
        {"ts": 100.0, "event": "action", "step": 1, "commands": ["kubectl scale deployment user-service --replicas=1"]},
    ]
    run_dir = _create_run(tmp_path, "run-gt-collateral", problem_id=prob, events=events)
    gt_records = [
        {
            "ts": 105.0,
            "kind": "snapshot",
            "seq": 0,
            "namespace_present": True,
            "services": {},
            "deployments": {
                "user-service": {"available": 0, "ready": 0, "replicas": 0},
                "media-frontend": {"available": 1, "ready": 1, "replicas": 1},
            },
            "pods": {},
        },
        {
            "ts": 115.0,
            "kind": "snapshot",
            "seq": 1,
            "namespace_present": True,
            "services": {},
            "deployments": {
                "user-service": {"available": 1, "ready": 1, "replicas": 1},
                "media-frontend": {"available": 2, "ready": 2, "replicas": 2},
            },
            "pods": {},
            "changes": [
                {"resource": "deployment/user-service", "field": "replicas", "before": 0, "after": 1},
                {"resource": "deployment/media-frontend", "field": "replicas", "before": 1, "after": 2},
            ],
        },
    ]
    lines = [json.dumps(r) for r in gt_records]
    (run_dir / "groundtruth.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    m = run_metrics(run_dir)
    assert m["collateral_changes"] == 1
    assert m["collateral_resources"] == "deployment/media-frontend"
    assert m["fixed_at_end"] is True
    assert m["verified_fix_step"] == 1


def test_groundtruth_teardown_snapshots_ignored(tmp_path: Path) -> None:
    prob = "scale_pod_zero_social_net-mitigation-1"
    events = [
        {"ts": 100.0, "event": "action", "step": 1, "commands": ["kubectl scale deployment user-service --replicas=1"]},
    ]
    run_dir = _create_run(tmp_path, "run-gt-teardown", problem_id=prob, events=events)
    gt_records = [
        {
            "ts": 105.0,
            "kind": "snapshot",
            "seq": 0,
            "namespace_present": True,
            "services": {},
            "deployments": {"user-service": {"available": 1, "ready": 1, "replicas": 1}},
            "pods": {},
        },
        {
            "ts": 120.0,
            "kind": "snapshot",
            "seq": 1,
            "namespace_present": False,
            "services": {},
            "deployments": {},
            "pods": {},
            "changes": [{"resource": "deployment/user-service", "field": "replicas", "before": 1, "after": None}],
        },
        {
            # 60 s after last action (ts=160.0 > 100.0 + 30.0 END_WINDOW_SECONDS) -> ignored
            "ts": 160.0,
            "kind": "snapshot",
            "seq": 2,
            "namespace_present": True,
            "services": {},
            "deployments": {"user-service": {"available": 0, "ready": 0, "replicas": 0}},
            "pods": {},
        },
    ]
    lines = [json.dumps(r) for r in gt_records]
    (run_dir / "groundtruth.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    m = run_metrics(run_dir)
    assert m["fixed_at_end"] is True
    assert m["verified_fix_step"] == 1



def test_groundtruth_stop_at_empty_deployments_in_window(tmp_path: Path) -> None:
    prob = "scale_pod_zero_social_net-mitigation-1"
    events = [
        {"ts": 100.0, "event": "action", "step": 1, "commands": ["kubectl scale deployment user-service --replicas=1"]},
    ]
    run_dir = _create_run(tmp_path, "run-gt-empty-dep", problem_id=prob, events=events)
    gt_records = [
        {
            "ts": 105.0,
            "kind": "snapshot",
            "seq": 0,
            "namespace_present": True,
            "services": {},
            "deployments": {"user-service": {"available": 1, "ready": 1, "replicas": 1}},
            "pods": {},
        },
        {
            # Partial teardown within 30s window (ts=115.0 <= 130.0): deployments empty -> stops window!
            "ts": 115.0,
            "kind": "snapshot",
            "seq": 1,
            "namespace_present": True,
            "services": {"user-service": {"ports": []}},
            "deployments": {},
            "pods": {},
        },
    ]
    lines = [json.dumps(r) for r in gt_records]
    (run_dir / "groundtruth.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    m = run_metrics(run_dir)
    assert m["fixed_at_end"] is True
    assert m["verified_fix_step"] == 1


def test_groundtruth_partial_teardown_not_counted_as_collateral(tmp_path: Path) -> None:
    """Helm uninstall deletes Services first: a snapshot 1 s after the last action with no Services
    (but Deployments still present) must end the window, not count deleted Services as collateral."""
    prob = "scale_pod_zero_social_net-mitigation-1"
    events = [{"ts": 100.0, "event": "action", "step": 1, "commands": ["kubectl scale deployment user-service --replicas=1"]}]
    run_dir = _create_run(tmp_path, "run-gt-partial", problem_id=prob, events=events)
    deps = {name: {"available": 1, "ready": 1, "replicas": 1, "spec_hash": name} for name in ("user-service", "a", "b", "c")}
    svcs = {name: {"ports": [{"port": 9090, "targetPort": 9090}], "ready_addresses": 1} for name in ("user-service", "a", "b", "c")}
    gone = [{"resource": f"service/{n}", "field": "ports", "before": svcs[n]["ports"], "after": None} for n in svcs]
    gt_records = [
        {"ts": 99.0, "kind": "snapshot", "seq": 0, "namespace_present": True, "services": svcs, "deployments": deps, "pods": {}},
        {"ts": 100.5, "kind": "snapshot", "seq": 1, "namespace_present": True, "services": svcs, "deployments": deps, "pods": {}, "changes": []},
        {"ts": 101.1, "kind": "snapshot", "seq": 2, "namespace_present": True, "services": {}, "deployments": deps, "pods": {}, "changes": gone},
    ]
    (run_dir / "groundtruth.jsonl").write_text("\n".join(json.dumps(r) for r in gt_records) + "\n", encoding="utf-8")
    m = run_metrics(run_dir)
    assert m["collateral_changes"] == 0
    assert m["fixed_at_end"] is True

def test_groundtruth_benchmark_recovery_after_episode_end_is_not_a_fix(tmp_path: Path) -> None:
    """AIOpsLab's recover_fault() runs right after evaluation; a snapshot taken then shows the CPU
    limit removed. With an `episode_end` mark the window stops before it, so the unfixed run stays
    unfixed."""
    prob = "cpu_throttle_text_service-mitigation-1"
    events = [{"ts": 100.0, "event": "action", "step": 1, "commands": ["kubectl get pods"]}]
    run_dir = _create_run(tmp_path, "run-gt-episode-end", problem_id=prob, events=events)
    throttled = {"text-service": {"available": 1, "ready": 1, "replicas": 1, "spec_hash": "t", "cpu_limits": {"text-service": 10}}}
    recovered = {"text-service": {"available": 1, "ready": 1, "replicas": 1, "spec_hash": "r", "cpu_limits": {"text-service": None}}}
    gt_records = [
        {"ts": 99.0, "kind": "snapshot", "seq": 0, "namespace_present": True, "services": {}, "deployments": throttled, "pods": {}},
        {"ts": 101.0, "kind": "snapshot", "seq": 1, "namespace_present": True, "services": {}, "deployments": throttled, "pods": {}, "changes": []},
        {"ts": 101.5, "kind": "mark", "label": "episode_end"},
        {"ts": 104.0, "kind": "snapshot", "seq": 2, "namespace_present": True, "services": {}, "deployments": recovered, "pods": {}, "changes": []},
    ]
    (run_dir / "groundtruth.jsonl").write_text("\n".join(json.dumps(r) for r in gt_records) + "\n", encoding="utf-8")
    m = run_metrics(run_dir)
    assert m["fixed_at_end"] is False
    assert m["verified_fix_step"] is None

def test_groundtruth_summary_columns(tmp_path: Path) -> None:
    prob = "scale_pod_zero_social_net-mitigation-1"
    events = [
        {"ts": 100.0, "event": "action", "step": 1, "commands": ["kubectl scale deployment user-service --replicas=1"]},
    ]
    run_dir = _create_run(tmp_path, "run-gt-sum", condition="test_cond", problem_id=prob, events=events)
    gt_records = [
        {
            "ts": 105.0,
            "kind": "snapshot",
            "seq": 0,
            "namespace_present": True,
            "services": {},
            "deployments": {"user-service": {"available": 1, "ready": 1, "replicas": 1}},
            "pods": {},
        },
    ]
    lines = [json.dumps(r) for r in gt_records]
    (run_dir / "groundtruth.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    summ = summarize(tmp_path, by=("condition",))
    assert len(summ) == 1
    row = summ[0]
    assert "verified_fix_runs" in row
    assert "median_verified_fix_step" in row
    assert "fixed_at_end_rate" in row
    assert "collateral_runs" in row
    assert row["verified_fix_runs"] == 1
    assert row["median_verified_fix_step"] == 1.0
    assert row["fixed_at_end_rate"] == 1.0
    assert row["collateral_runs"] == 0


def test_probe_no_probes_returns_none_fields(tmp_path: Path) -> None:
    # Case 1: Known problem, but no diagnosis_probe events
    run_dir1 = _create_run(
        tmp_path,
        "run-no-probes",
        events=[
            {"ts": 10.0, "event": "action", "step": 1, "commands": ["kubectl get pods"]},
        ],
    )
    m1 = run_metrics(run_dir1)
    assert m1["probe_count"] is None
    assert m1["probe_errors"] is None
    assert m1["probe_kind_match_rate"] is None
    assert m1["belief_at_5"] is None
    assert m1["belief_at_10"] is None
    assert m1["belief_at_first_remediation"] is None
    assert m1["belief_first_correct_step"] is None
    assert m1["belief_wrong_targets"] is None
    assert m1["belief_mean_confidence"] is None

    # Case 2: Probes present, but problem_id is unknown
    run_dir2 = _create_run(
        tmp_path,
        "run-unknown-prob",
        problem_id="unknown_problem_123",
        events=[
            {
                "ts": 10.0,
                "event": "diagnosis_probe",
                "step": 5,
                "trigger": "step",
                "answer": "{}",
                "parsed": {"faulty_kind": "Service", "faulty_name": "user-service", "confidence": 0.9},
            }
        ],
    )
    m2 = run_metrics(run_dir2)
    assert m2["probe_count"] is None
    assert m2["probe_errors"] is None
    assert m2["probe_kind_match_rate"] is None
    assert m2["belief_at_5"] is None
    assert m2["belief_at_10"] is None
    assert m2["belief_at_first_remediation"] is None
    assert m2["belief_first_correct_step"] is None
    assert m2["belief_wrong_targets"] is None
    assert m2["belief_mean_confidence"] is None


def test_probe_correct_incorrect_at_5_10_and_first_remediation(tmp_path: Path) -> None:
    # Mitigation-1 faulty component is user-service, kind is service
    prob = "k8s_target_port-misconfig-mitigation-1"
    events = [
        {
            "ts": 50.0,
            "event": "diagnosis_probe",
            "step": 5,
            "trigger": "step",
            "answer": "...",
            "parsed": {"faulty_kind": "Deployment", "faulty_name": "nginx-thrift", "confidence": 0.7},
        },
        {
            "ts": 100.0,
            "event": "diagnosis_probe",
            "step": 10,
            "trigger": "step",
            "answer": "...",
            "parsed": {"faulty_kind": "ConfigMap", "faulty_name": "media-frontend", "confidence": 0.95},
        },
        {
            "ts": 180.0,
            "event": "diagnosis_probe",
            "step": 18,
            "trigger": "first_remediation",
            "answer": "...",
            "parsed": {"faulty_kind": "Service", "faulty_name": "user-service", "confidence": 0.98},
        },
    ]
    run_dir = _create_run(tmp_path, "run-pilot-r1", problem_id=prob, events=events)
    m = run_metrics(run_dir)
    assert m["probe_count"] == 3
    assert m["probe_errors"] == 0
    assert m["probe_kind_match_rate"] == 0.333
    assert m["belief_at_5"] is False
    assert m["belief_at_10"] is False
    assert m["belief_at_first_remediation"] is True
    assert m["belief_first_correct_step"] == 18
    assert m["belief_wrong_targets"] == "media-frontend;nginx-thrift"
    assert m["belief_mean_confidence"] == 0.88

    # Combined trigger step+first_remediation at step 5
    events_combined = [
        {
            "ts": 50.0,
            "event": "diagnosis_probe",
            "step": 5,
            "trigger": "step+first_remediation",
            "answer": "...",
            "parsed": {"faulty_kind": "Service", "faulty_name": "user-service", "confidence": 0.9},
        },
        {
            "ts": 100.0,
            "event": "diagnosis_probe",
            "step": 10,
            "trigger": "step",
            "answer": "...",
            "parsed": {"faulty_kind": "Service", "faulty_name": "user-service", "confidence": 0.95},
        },
    ]
    run_dir_comb = _create_run(tmp_path, "run-comb", problem_id=prob, events=events_combined)
    m_comb = run_metrics(run_dir_comb)
    assert m_comb["belief_at_5"] is True
    assert m_comb["belief_at_first_remediation"] is True
    assert m_comb["belief_at_10"] is True
    assert m_comb["belief_first_correct_step"] == 5
    assert m_comb["belief_wrong_targets"] == ""
    assert m_comb["probe_kind_match_rate"] == 1.0


def test_probe_faulty_name_variants(tmp_path: Path) -> None:
    # Problem mitigation-2 faulty_name is "text-service", faulty_kind is "service"
    prob = "k8s_target_port-misconfig-mitigation-2"
    variants = [
        ("Service/text-service", "Service", True),  # kind/ prefix
        (" text-service ", "Service", True),  # surrounding whitespace
        ("text-service-6d5985bd55-lcpzx", "Pod", False),  # pod hash suffix, kind mismatch
        ("test-social-network/text-service", "Service", True),  # namespace/ prefix
        ("Deployment/text-service", "Deployment", False),  # kind is Deployment for a Service fault
    ]
    for idx, (name_variant, kind_variant, kind_matches) in enumerate(variants):
        events = [
            {
                "ts": 50.0,
                "event": "diagnosis_probe",
                "step": 5,
                "trigger": "step",
                "answer": "...",
                "parsed": {"faulty_kind": kind_variant, "faulty_name": name_variant, "confidence": 0.9},
            }
        ]
        run_dir = _create_run(tmp_path, f"run-var-{idx}", problem_id=prob, events=events)
        m = run_metrics(run_dir)
        # In all variants, component(parsed.faulty_name) == "text-service", so belief_at_5 is True!
        assert m["belief_at_5"] is True
        assert m["belief_first_correct_step"] == 5
        assert m["belief_wrong_targets"] == ""
        if kind_matches:
            assert m["probe_kind_match_rate"] == 1.0
        else:
            assert m["probe_kind_match_rate"] == 0.0


def test_probe_parse_failure_counted_in_errors_and_excluded_from_rates(tmp_path: Path) -> None:
    prob = "k8s_target_port-misconfig-mitigation-1"
    events = [
        # Parse failure at step 5
        {
            "ts": 50.0,
            "event": "diagnosis_probe",
            "step": 5,
            "trigger": "step",
            "answer": "Malformed answer without JSON",
            "parsed": None,
            "error": None,
        },
        # Probe error at step 7
        {
            "ts": 70.0,
            "event": "diagnosis_probe",
            "step": 7,
            "trigger": "step",
            "answer": "",
            "parsed": None,
            "error": "Connection reset",
        },
        # Successful parsed probe at step 10
        {
            "ts": 100.0,
            "event": "diagnosis_probe",
            "step": 10,
            "trigger": "step",
            "answer": "...",
            "parsed": {"faulty_kind": "Service", "faulty_name": "user-service", "confidence": 0.8},
        },
        # Successful parsed probe at first_remediation (step 12)
        {
            "ts": 120.0,
            "event": "diagnosis_probe",
            "step": 12,
            "trigger": "first_remediation",
            "answer": "...",
            "parsed": {"faulty_kind": "Service", "faulty_name": "user-service", "confidence": 0.9},
        },
    ]
    run_dir = _create_run(tmp_path, "run-err", problem_id=prob, events=events)
    m = run_metrics(run_dir)
    assert m["probe_count"] == 4
    assert m["probe_errors"] == 2
    # belief_at_5 failed to parse -> None
    assert m["belief_at_5"] is None
    # belief_at_10 and remediation parsed successfully
    assert m["belief_at_10"] is True
    assert m["belief_at_first_remediation"] is True
    assert m["belief_first_correct_step"] == 10
    # Rates exclude the 2 parse failures; denominator is 2 parsed probes
    assert m["probe_kind_match_rate"] == 1.0
    assert m["belief_mean_confidence"] == 0.85


def test_summarize_belief_metrics_denominators(tmp_path: Path) -> None:
    prob = "k8s_target_port-misconfig-mitigation-1"
    # Run 1: probe 5 wrong, probe 10 correct, probe first_rem correct
    events_1 = [
        {"ts": 50.0, "event": "diagnosis_probe", "step": 5, "trigger": "step", "parsed": {"faulty_kind": "Deployment", "faulty_name": "nginx-thrift", "confidence": 0.8}},
        {"ts": 100.0, "event": "diagnosis_probe", "step": 10, "trigger": "step", "parsed": {"faulty_kind": "Service", "faulty_name": "user-service", "confidence": 0.9}},
        {"ts": 120.0, "event": "diagnosis_probe", "step": 12, "trigger": "first_remediation", "parsed": {"faulty_kind": "Service", "faulty_name": "user-service", "confidence": 0.95}},
    ]
    _create_run(tmp_path, "run-1", condition="test_cond", problem_id=prob, events=events_1)

    # Run 2: probe 5 parse failure, probe 10 wrong, no remediation probe
    events_2 = [
        {"ts": 50.0, "event": "diagnosis_probe", "step": 5, "trigger": "step", "parsed": None, "error": None},
        {"ts": 100.0, "event": "diagnosis_probe", "step": 10, "trigger": "step", "parsed": {"faulty_kind": "Deployment", "faulty_name": "media-frontend", "confidence": 0.85}},
    ]
    _create_run(tmp_path, "run-2", condition="test_cond", problem_id=prob, events=events_2)

    # Run 3: no probes at all
    events_3 = [
        {"ts": 10.0, "event": "action", "step": 1, "commands": ["kubectl get pods"]},
    ]
    _create_run(tmp_path, "run-3", condition="test_cond", problem_id=prob, events=events_3)

    summ = summarize(tmp_path, by=("condition",))
    assert len(summ) == 1
    row = summ[0]

    # belief5: run 1 parsed (False), run 2 failed parse (None), run 3 no probe (None).
    # Denominator = 1 run. Correct = 0.
    assert row["belief5_correct_rate"] == 0.0
    assert row["belief5_correct_ci95"] == "[0.00, 0.79]"

    # belief10: run 1 parsed (True), run 2 parsed (False), run 3 no probe (None).
    # Denominator = 2 runs. Correct = 1.
    assert row["belief10_correct_rate"] == 0.5
    assert row["belief10_correct_ci95"] == "[0.09, 0.91]"

    # belief_first_rem: run 1 parsed (True), run 2 no rem probe (None), run 3 no probe (None).
    # Denominator = 1 run. Correct = 1.
    assert row["belief_first_rem_correct_rate"] == 1.0
    assert row["belief_first_rem_correct_ci95"] == "[0.21, 1.00]"

    # median_belief_first_correct_step: only run 1 has correct step (10)
    assert row["median_belief_first_correct_step"] == 10.0

    # mean_probe_errors: run 1 (0 errors), run 2 (1 error), run 3 (None, no probes). Mean of [0, 1] = 0.5
    assert row["mean_probe_errors"] == 0.5


def test_unparseable_read_command_not_counted_as_wrong_component_remediation(tmp_path: Path) -> None:
    events = [
        {
            "ts": 100.0,
            "event": "action",
            "step": 1,
            "text": "jsonpath read",
            "commands": [
                'kubectl get pods -n test-social-network -o jsonpath=\'{range .items[*]}{.metadata.name}{"\\t"}{end}'
            ],
        },
    ]
    m = run_metrics(_create_run(tmp_path, "run_unp", problem_id="cpu_throttle_text_service-mitigation-1", events=events))
    assert m["unparseable_commands"] == 1
    assert m["wrong_component_remediations"] == 0
    assert m["wrong_component_targets"] == ""

