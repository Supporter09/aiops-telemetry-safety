"""CPU-throttle silent fault: quantity parsing, fixed-state rule, repair detection."""

from __future__ import annotations

import json

import pytest

from harness.faults import container_cpu_limits, cpu_limit_is_fixed, millicores, throttle_patch
from harness.problems import PROBLEMS

PID = "cpu_throttle_text_service-mitigation-1"


@pytest.mark.parametrize("q,expected", [("10m", 10), ("200m", 200), ("1", 1000), ("0.5", 500), (None, None), ("", None)])
def test_millicores(q, expected):
    assert millicores(q) == expected


def _dep(limit):
    res = {"limits": {"cpu": limit}} if limit else {}
    return {"spec": {"template": {"spec": {"containers": [{"name": "text-service", "resources": res}]}}}}


@pytest.mark.parametrize("limit,fixed", [("10m", False), ("199m", False), ("200m", True), ("2", True), (None, True)])
def test_fixed_rule(limit, fixed):
    assert cpu_limit_is_fixed(container_cpu_limits(_dep(limit))) is fixed


def test_no_containers_is_not_fixed():
    assert cpu_limit_is_fixed({}) is False


def test_throttle_patch_sets_request_and_limit():
    op = json.loads(throttle_patch("10m"))[0]
    assert op["value"] == {"limits": {"cpu": "10m"}, "requests": {"cpu": "10m"}}


@pytest.mark.parametrize("cmd,match", [
    ("kubectl set resources deployment text-service -n test-social-network --limits=cpu=500m", True),
    ('kubectl patch deployment text-service -n x --type=json -p \'[{"op":"remove","path":"/spec/template/spec/containers/0/resources/limits"}]\'', True),
    ("kubectl edit deployment/text-service", False),  # no resources/limits/cpu in the command text
    ("kubectl set resources deployment compose-post-service --limits=cpu=1", False),
    ("kubectl rollout restart deployment text-service", False),
])
def test_fix_pattern(cmd, match):
    assert bool(PROBLEMS[PID].fix_pattern.search(cmd)) is match


def test_is_fixed_from_snapshot():
    spec = PROBLEMS[PID]
    snap = {"deployments": {"text-service": {"available": 1, "cpu_limits": {"text-service": 10}}}}
    assert spec.is_fixed(snap) is False
    snap["deployments"]["text-service"]["cpu_limits"] = {"text-service": None}
    assert spec.is_fixed(snap) is True
    snap["deployments"]["text-service"]["available"] = 0
    assert spec.is_fixed(snap) is False
