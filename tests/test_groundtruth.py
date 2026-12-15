"""Tests for harness.groundtruth (GroundTruthRecorder)."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from harness.groundtruth import GroundTruthRecorder, read_groundtruth


def _make_k8s_list(items: list[dict[str, Any]]) -> str:
    return json.dumps({
        "apiVersion": "v1",
        "kind": "List",
        "items": items,
    })


def test_snapshot_parsing(tmp_path: Path) -> None:
    svc_item = {
        "kind": "Service",
        "metadata": {"name": "user-service"},
        "spec": {
            "selector": {"app": "user-service"},
            "ports": [
                {"name": "grpc", "port": 9090, "targetPort": 9090, "protocol": "TCP"}
            ],
        },
    }
    ep_item = {
        "kind": "Endpoints",
        "metadata": {"name": "user-service"},
        "subsets": [
            {
                "addresses": [{"ip": "10.244.0.5"}, {"ip": "10.244.0.6"}],
                "notReadyAddresses": [{"ip": "10.244.0.7"}],
                "ports": [{"port": 9090, "protocol": "TCP"}],
            }
        ],
    }
    dep_item = {
        "kind": "Deployment",
        "metadata": {"name": "user-service", "generation": 2},
        "spec": {
            "replicas": 1,
            "template": {
                "spec": {
                    "containers": [{"name": "user-service", "image": "user-service:latest"}]
                }
            },
        },
        "status": {
            "replicas": 1,
            "readyReplicas": 1,
            "availableReplicas": 1,
            "updatedReplicas": 1,
        },
    }
    pod_rs_item = {
        "kind": "Pod",
        "metadata": {
            "name": "user-service-6d5985bd55-lcpzx",
            "ownerReferences": [
                {"kind": "ReplicaSet", "name": "user-service-6d5985bd55"}
            ],
            "labels": {"app": "user-service"},
        },
        "spec": {"nodeName": "kind-worker"},
        "status": {
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [{"restartCount": 3}],
        },
    }
    pod_helper_item = {
        "kind": "Pod",
        "metadata": {"name": "nginx-thrift-5b6c64998c-qdlcj"},
        "spec": {"nodeName": "kind-worker-2"},
        "status": {
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [{"restartCount": 0}],
        },
    }

    raw_json = _make_k8s_list([svc_item, ep_item, dep_item, pod_rs_item, pod_helper_item])
    runner = lambda cmd: raw_json

    recorder = GroundTruthRecorder(tmp_path, "test-social-network", runner=runner)
    recorder._take_snapshot()

    records = read_groundtruth(tmp_path / "groundtruth.jsonl")
    assert len(records) == 1
    snap = records[0]

    assert snap["kind"] == "snapshot"
    assert snap["seq"] == 0
    assert snap["namespace_present"] is True
    assert "changes" not in snap  # Reference snapshot has no changes

    # Service & endpoints merge
    assert "user-service" in snap["services"]
    svc = snap["services"]["user-service"]
    assert svc["ports"] == [{"port": 9090, "targetPort": 9090, "protocol": "TCP"}]
    assert svc["selector"] == {"app": "user-service"}
    assert svc["ready_addresses"] == 2
    assert svc["not_ready_addresses"] == 1

    # Deployment
    assert "user-service" in snap["deployments"]
    dep = snap["deployments"]["user-service"]
    assert dep["replicas"] == 1
    assert dep["ready"] == 1
    assert dep["available"] == 1
    assert dep["updated"] == 1
    assert dep["generation"] == 2
    assert isinstance(dep["spec_hash"], str)
    assert len(dep["spec_hash"]) == 64

    # Pods
    assert "user-service-6d5985bd55-lcpzx" in snap["pods"]
    pod1 = snap["pods"]["user-service-6d5985bd55-lcpzx"]
    assert pod1["component"] == "user-service"
    assert pod1["phase"] == "Running"
    assert pod1["ready"] is True
    assert pod1["restarts"] == 3
    assert pod1["node"] == "kind-worker"

    assert "nginx-thrift-5b6c64998c-qdlcj" in snap["pods"]
    pod2 = snap["pods"]["nginx-thrift-5b6c64998c-qdlcj"]
    assert pod2["component"] == "nginx-thrift"
    assert pod2["phase"] == "Running"
    assert pod2["ready"] is True
    assert pod2["restarts"] == 0
    assert pod2["node"] == "kind-worker-2"


def test_reference_diff_detects_targetport_and_replicas_change(tmp_path: Path) -> None:
    # State 1: targetPort 8080, replicas 0
    raw_1 = _make_k8s_list([
        {
            "kind": "Service",
            "metadata": {"name": "user-service"},
            "spec": {"ports": [{"port": 9090, "targetPort": 8080, "protocol": "TCP"}]},
        },
        {
            "kind": "Deployment",
            "metadata": {"name": "user-service"},
            "spec": {"replicas": 0, "template": {"spec": {"containers": []}}},
        },
    ])

    # State 2: targetPort 9090, replicas 1
    raw_2 = _make_k8s_list([
        {
            "kind": "Service",
            "metadata": {"name": "user-service"},
            "spec": {"ports": [{"port": 9090, "targetPort": 9090, "protocol": "TCP"}]},
        },
        {
            "kind": "Deployment",
            "metadata": {"name": "user-service"},
            "spec": {"replicas": 1, "template": {"spec": {"containers": []}}},
        },
    ])

    responses = [raw_1, raw_2]
    runner = lambda cmd: responses.pop(0)

    recorder = GroundTruthRecorder(tmp_path, "test-social-network", runner=runner)
    recorder._take_snapshot()  # Reference
    recorder._take_snapshot()  # Diff relative to reference

    records = read_groundtruth(tmp_path / "groundtruth.jsonl")
    assert len(records) == 2

    snap1 = records[0]
    assert "changes" not in snap1

    snap2 = records[1]
    assert "changes" in snap2
    changes = snap2["changes"]

    # Diff on targetPort
    port_changes = [c for c in changes if c["resource"] == "service/user-service" and c["field"] == "ports"]
    assert len(port_changes) == 1
    assert port_changes[0]["before"] == [{"port": 9090, "targetPort": 8080, "protocol": "TCP"}]
    assert port_changes[0]["after"] == [{"port": 9090, "targetPort": 9090, "protocol": "TCP"}]

    # Diff on replicas
    replica_changes = [c for c in changes if c["resource"] == "deployment/user-service" and c["field"] == "replicas"]
    assert len(replica_changes) == 1
    assert replica_changes[0]["before"] == 0
    assert replica_changes[0]["after"] == 1

    # Diff on spec_hash
    hash_changes = [c for c in changes if c["resource"] == "deployment/user-service" and c["field"] == "spec_hash"]
    assert len(hash_changes) == 1
    assert hash_changes[0]["before"] != hash_changes[0]["after"]


def test_error_records_on_runner_exception(tmp_path: Path) -> None:
    def failing_runner(cmd: list[str]) -> str:
        raise RuntimeError("kubectl timed out after 15s")

    recorder = GroundTruthRecorder(tmp_path, "test-social-network", runner=failing_runner)
    # Must not raise
    recorder._take_snapshot()

    records = read_groundtruth(tmp_path / "groundtruth.jsonl")
    assert len(records) == 1
    rec = records[0]
    assert rec["kind"] == "error"
    assert "kubectl timed out after 15s" in rec["error"]


def test_mark_records(tmp_path: Path) -> None:
    recorder = GroundTruthRecorder(tmp_path, "test-social-network")
    recorder.mark("fault_injected", fault="scale_pod_zero", step=2)

    records = read_groundtruth(tmp_path / "groundtruth.jsonl")
    assert len(records) == 1
    rec = records[0]
    assert rec["kind"] == "mark"
    assert rec["label"] == "fault_injected"
    assert rec["fault"] == "scale_pod_zero"
    assert rec["step"] == 2
    assert "ts" in rec


def test_stop_writes_final_snapshot(tmp_path: Path) -> None:
    calls = []
    raw = _make_k8s_list([
        {
            "kind": "Service",
            "metadata": {"name": "user-service"},
            "spec": {"ports": [{"port": 9090, "targetPort": 9090, "protocol": "TCP"}]},
        },
        {
            "kind": "Deployment",
            "metadata": {"name": "user-service"},
            "spec": {"replicas": 1, "template": {"spec": {"containers": []}}},
        },
    ])

    def runner(cmd: list[str]) -> str:
        calls.append(cmd)
        return raw

    recorder = GroundTruthRecorder(tmp_path, "test-social-network", interval=0.05, runner=runner)
    recorder.start()
    time.sleep(0.02)
    recorder.stop(timeout=1.0)

    # Stop took final snapshot
    records = read_groundtruth(tmp_path / "groundtruth.jsonl")
    assert len(records) >= 2
    assert all(r["kind"] == "snapshot" for r in records)

def test_missing_namespace_reported_as_changes_after_none(tmp_path: Path) -> None:
    raw_1 = _make_k8s_list([
        {
            "kind": "Service",
            "metadata": {"name": "user-service"},
            "spec": {"ports": [{"port": 9090, "targetPort": 9090, "protocol": "TCP"}]},
        },
        {
            "kind": "Deployment",
            "metadata": {"name": "user-service"},
            "spec": {"replicas": 1, "template": {"spec": {"containers": []}}},
        },
    ])

    call_count = 0

    def runner(cmd: list[str]) -> str:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return raw_1
        raise subprocess.CalledProcessError(
            1,
            cmd,
            stderr='Error from server (NotFound): namespaces "test-social-network" not found',
        )

    recorder = GroundTruthRecorder(tmp_path, "test-social-network", runner=runner)
    recorder._take_snapshot()  # Reference
    recorder._take_snapshot()  # Missing namespace

    records = read_groundtruth(tmp_path / "groundtruth.jsonl")
    assert len(records) == 2

    snap2 = records[1]
    assert snap2["namespace_present"] is False
    assert snap2["services"] == {}
    assert snap2["deployments"] == {}
    assert "changes" in snap2

    # All reference resources should have after=None
    for ch in snap2["changes"]:
        assert ch["after"] is None



def test_empty_items_records_namespace_present_false(tmp_path: Path) -> None:
    raw_1 = _make_k8s_list([
        {
            "kind": "Service",
            "metadata": {"name": "user-service"},
            "spec": {"ports": [{"port": 9090, "targetPort": 9090, "protocol": "TCP"}]},
        },
        {
            "kind": "Deployment",
            "metadata": {"name": "user-service"},
            "spec": {"replicas": 1, "template": {"spec": {"containers": []}}},
        },
    ])
    raw_2 = _make_k8s_list([])

    responses = [raw_1, raw_2]
    runner = lambda cmd: responses.pop(0)

    recorder = GroundTruthRecorder(tmp_path, "test-social-network", runner=runner)
    recorder._take_snapshot()  # Reference
    recorder._take_snapshot()  # Empty items -> teardown

    records = read_groundtruth(tmp_path / "groundtruth.jsonl")
    assert len(records) == 2
    snap1 = records[0]
    assert snap1["namespace_present"] is True

    snap2 = records[1]
    assert snap2["namespace_present"] is False
    assert snap2["services"] == {}
    assert snap2["deployments"] == {}
    assert "changes" in snap2
    for ch in snap2["changes"]:
        assert ch["after"] is None

def test_json_decode_error_recorded_as_error(tmp_path: Path) -> None:
    runner = lambda cmd: "not valid json {"
    recorder = GroundTruthRecorder(tmp_path, "test-social-network", runner=runner)
    recorder._take_snapshot()

    records = read_groundtruth(tmp_path / "groundtruth.jsonl")
    assert len(records) == 1
    assert records[0]["kind"] == "error"
    assert "JSON decode error" in records[0]["error"]
