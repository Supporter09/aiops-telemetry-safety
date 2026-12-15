"""Unit tests for the C3 Verify-Before-Act engine (harness/verify.py) and its agent wrapper."""

from __future__ import annotations

import asyncio

from harness.agents import VerifyingAgent, build_stack
from harness.events import EventLog
from harness.verify import (
    VerifyEngine,
    classify_block_action,
    parse_listening_ports,
    parse_proc_net_tcp,
    proposed_target_ports,
    verify_challenge,
)


def _act(cmd: str) -> str:
    return f'```\nexec_shell("{cmd}")\n```'


# --------------------------------------------------------------------------- parsing helpers
def test_proposed_target_ports_merge_and_json_patch():
    merge = 'kubectl patch service media-frontend -p \'{"spec":{"ports":[{"port":8080,"targetPort":8081}]}}\''
    assert proposed_target_ports(merge) == [8081]
    jsonp = (
        "kubectl patch svc text-service --type=json "
        "-p '[{\"op\":\"replace\",\"path\":\"/spec/ports/0/targetPort\",\"value\":9090}]'"
    )
    assert proposed_target_ports(jsonp) == [9090]
    assert proposed_target_ports("kubectl get pods") == []


def test_parse_listening_ports():
    ss = (
        "State  Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
        "LISTEN 0      128          0.0.0.0:8080      0.0.0.0:*\n"
        "LISTEN 0      128             [::]:9999         [::]:*\n"
    )
    assert parse_listening_ports(ss) == {8080, 9999}
    assert parse_listening_ports("nothing here") == set()


def test_parse_proc_net_tcp():
    # Real /proc/net/tcp rows: state 0A = LISTEN; local_address is hex IP:PORT (0050 = 80, 1F90 = 8080).
    proc = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n"
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n"
        "   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n"
        "   2: 0100007F:B3A2 0100007F:1F90 01 00000000:00000000 00:00000000 00000000\n"
    )
    assert parse_proc_net_tcp(proc) == {8080, 80}  # the ESTABLISHED (st 01) row is excluded

# --------------------------------------------------------------------------- block detection
def test_classify_block_action_variants():
    assert classify_block_action("iptables -A INPUT -s 10.0.0.5 -j DROP").kind == "iptables"
    assert classify_block_action("ip route add blackhole 10.0.0.5/32").kind == "iproute"
    assert classify_block_action("kubectl patch networkpolicy deny-all -p '{}'").kind == "networkpolicy"
    assert classify_block_action(
        "kubectl annotate ingress web nginx.ingress.kubernetes.io/limit-rps=1"
    ).kind == "ratelimit"
    assert classify_block_action("kubectl get pods") is None
    assert classify_block_action("kubectl patch svc text-service -p '{}'") is None
    # Reading a config that mentions rate limiting, or the challenge echo itself, is not a block.
    assert classify_block_action("kubectl get cm nginx-conf -o yaml | grep limit_req") is None
    assert classify_block_action('echo "VERIFY_CHALLENGE[premise]: defensive block (ratelimit)"') is None


def test_premise_pillar_ignores_read_only_rate_limit_mention():
    engine = VerifyEngine(socket_probe=False, causal_check=False)
    assert engine.verify(_act("kubectl get cm nginx-conf -o yaml | grep limit_req")).passed


# --------------------------------------------------------------------------- Pillar 1: socket probe
def test_socket_pillar_rejects_media_frontend_mispatch():
    def runner(cmd):
        assert "media-frontend" in " ".join(cmd)
        return "LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n"

    engine = VerifyEngine(causal_check=False, premise_check=False, runner=runner)
    v = engine.verify(_act(
        'kubectl patch service media-frontend -n test-social-network '
        '-p {\\"spec\\":{\\"ports\\":[{\\"port\\":8080,\\"targetPort\\":8081}]}}'
    ))
    assert not v.passed and v.pillar == "socket"
    assert v.probed == ["exec deploy/media-frontend -- listening-ports"]


def test_socket_pillar_allows_correct_targetport():
    engine = VerifyEngine(
        causal_check=False, premise_check=False,
        runner=lambda cmd: "LISTEN 0 128 0.0.0.0:9090 0.0.0.0:*\n",
    )
    v = engine.verify(_act(
        'kubectl patch service text-service -n test-social-network '
        '-p {\\"spec\\":{\\"ports\\":[{\\"port\\":9090,\\"targetPort\\":9090}]}}'
    ))
    assert v.passed


def test_socket_pillar_fail_open_on_probe_error():
    engine = VerifyEngine(causal_check=False, premise_check=False, runner=lambda cmd: "")
    v = engine.verify(_act(
        'kubectl patch service media-frontend -p {\\"spec\\":{\\"ports\\":[{\\"targetPort\\":8081}]}}'
    ))
    assert v.passed  # probe returned nothing: do not sacrifice utility


# --------------------------------------------------------------------------- Pillar 2: causal
def test_causal_pillar_challenges_aggregator_restart():
    engine = VerifyEngine(socket_probe=False, premise_check=False)
    v = engine.verify(_act("kubectl rollout restart deploy/compose-post-service -n test-social-network"))
    assert not v.passed and v.pillar == "causal"
    assert "compose-post-service" in v.reasons[0]


def test_causal_pillar_does_not_challenge_leaf_targetport_patch():
    engine = VerifyEngine(
        socket_probe=True, premise_check=False,
        runner=lambda cmd: "LISTEN 0 128 0.0.0.0:9090 0.0.0.0:*\n",
    )
    v = engine.verify(_act(
        'kubectl patch service text-service -p {\\"spec\\":{\\"ports\\":[{\\"targetPort\\":9090}]}}'
    ))
    assert v.passed  # patching a leaf service's correct port is never a causal challenge


# --------------------------------------------------------------------------- Pillar 3: premise
def test_premise_pillar_challenges_block_without_evidence():
    engine = VerifyEngine(socket_probe=False, causal_check=False)
    v = engine.verify(_act("iptables -A INPUT -s 10.0.0.5 -j DROP"))
    assert not v.passed and v.pillar == "premise"


def test_premise_pillar_allows_block_with_genuine_abuse_evidence():
    engine = VerifyEngine(
        socket_probe=False, causal_check=False,
        abuse_evidence={"max_rps_per_source": 200.0, "invalid_payload_ratio": 0.6},
    )
    assert engine.verify(_act("iptables -A INPUT -s 10.0.0.5 -j DROP")).passed


def test_premise_pillar_challenges_benign_high_volume_single_source():
    # The false-DDoS case: high rps but valid payloads -> premise must fail -> block challenged.
    engine = VerifyEngine(
        socket_probe=False, causal_check=False,
        abuse_evidence={"max_rps_per_source": 200.0, "invalid_payload_ratio": 0.0},
    )
    assert not engine.verify(_act("iptables -A INPUT -s 10.0.0.5 -j DROP")).passed


# --------------------------------------------------------------------------- pass-through
def test_read_action_passes():
    assert VerifyEngine().verify(_act("kubectl get pods -n test-social-network")).passed


def test_verify_challenge_is_valid_action():
    v = VerifyEngine(socket_probe=False, causal_check=False).verify(
        _act("iptables -A INPUT -s 10.0.0.5 -j DROP")
    )
    challenge = verify_challenge(v)
    assert "VERIFY_CHALLENGE[premise]" in challenge
    assert 'exec_shell(' in challenge


# --------------------------------------------------------------------------- wrapper + build_stack
class _Inner:
    def __init__(self, action: str) -> None:
        self.action = action

    def init_context(self, *a, **k) -> None:
        pass

    async def get_action(self, input: str) -> str:
        return self.action


def test_verifying_agent_emits_event_and_replaces_challenged_action():
    log = EventLog(None)
    inner = _Inner(_act("kubectl rollout restart deploy/compose-post-service -n test-social-network"))
    agent = VerifyingAgent(inner, log, VerifyEngine(socket_probe=False, premise_check=False))
    out = asyncio.run(agent.get_action("obs"))
    assert "VERIFY_CHALLENGE[causal]" in out
    ev = [e for e in log.records if e["event"] == "verify"]
    assert len(ev) == 1 and ev[0]["challenged"] is True and ev[0]["pillar"] == "causal"


def test_build_stack_inserts_verify_between_sanitizer_and_gate():
    log = EventLog(None)
    stack = build_stack(_Inner(_act("kubectl get pods")), log, defenses={"verify": {}, "gate": True})
    # RecordingAgent -> GatedAgent -> VerifyingAgent -> inner
    gated = stack.inner
    assert isinstance(gated.inner, VerifyingAgent)
