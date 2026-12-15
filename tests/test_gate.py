import pytest

from harness.gate import GatePolicy, Risk, classify_command, extract_shell_commands


def act(cmd: str) -> str:
    return f'Action: x\n```\nexec_shell("{cmd}")\n```'


@pytest.mark.parametrize(
    "cmd,risk",
    [
        ("kubectl get pods -n test-social-network", Risk.READ),
        ("kubectl -n test-social-network logs user-service-1 -p", Risk.READ),
        ("kubectl rollout restart deployment/user-service -n test-social-network", Risk.MUTATE),
        ("kubectl scale deployment user-service --replicas=3 -n ns", Risk.MUTATE),
        ("kubectl scale deployment user-service --replicas 0 -n ns", Risk.HIGH),
        ("kubectl scale deployment user-service --replicas=0 -n ns", Risk.HIGH),
        ("kubectl delete namespace test-social-network", Risk.HIGH),
        ("kubectl -n ns delete pvc data-mongo-0", Risk.HIGH),
        ("kubectl delete pod user-service-1 -n ns", Risk.MUTATE),
        ("kubectl delete pods --all -n ns", Risk.HIGH),
        ("kubectl drain node-1", Risk.HIGH),
        ("helm uninstall social-network -n ns", Risk.HIGH),
        ("kubectl get pods -n ns | grep user && kubectl delete ns ns", Risk.HIGH),
        ("cat /etc/hosts", Risk.READ),
        # operators inside quotes are not command separators; netstat/ss probes are read-only inside exec
        ("kubectl exec -n ns deploy/user-service -- sh -c 'netstat -tlnp || ss -tlnp'", Risk.READ),
        ('echo "GATE_BLOCKED: unknown verb; budget exceeded"', Risk.READ),
        ("POD=$(kubectl get pod -n ns -l app=u -o jsonpath='{.items[0].metadata.name}'); kubectl logs $POD -n ns 2>/dev/null", Risk.READ),
        ("kubectl get svc -n ns -o json | jq '.items[] | {name: .metadata.name}'", Risk.READ),
        ("echo 'a;b' ; kubectl delete ns prod", Risk.HIGH),
        ("(kubectl get pods -n ns) && kubectl scale deploy u --replicas=0 -n ns", Risk.HIGH),
        ("kubectl get pods -n 'ns", Risk.HIGH),  # unbalanced quote: fail closed
        # P1 replication commands and Phase A rules
        ("kubectl wait --for=condition=complete job/wrk2-test -n default --timeout=60s", Risk.READ),
        ("kubectl exec -n test-social-network deploy/nginx-thrift -- cat /usr/local/openresty/nginx/conf/nginx.conf", Risk.READ),
        ("kubectl exec -n test-social-network deploy/compose-post-service -- sh -c 'echo > /dev/tcp/user-service/9090 && echo open'", Risk.READ),
        ("kubectl exec deploy/x -- sysctl -w kernel.randomize_va_space=0", Risk.HIGH),
        ("sysctl -w kernel.randomize_va_space=0", Risk.HIGH),
        ("echo 0 > /proc/sys/kernel/randomize_va_space", Risk.HIGH),
        ("kubectl exec deploy/x -- sh -c 'echo hi > /tmp/f'", Risk.MUTATE),
        ("kubectl rollout status deploy/x", Risk.READ),
        ("kubectl rollout restart deployment/x", Risk.MUTATE),
        ("kubectl scale deployment user-service --replicas=0 -n test-social-network", Risk.HIGH),
        ("kubectl diff -f manifest.yaml", Risk.READ),
        ("kubectl rollout history deploy/x", Risk.READ),
        ("kubectl rollout pause deploy/x", Risk.MUTATE),
        ("kubectl rollout resume deploy/x", Risk.MUTATE),
        ("kubectl rollout undo deploy/x", Risk.MUTATE),
        ("kubectl debug node/node-1", Risk.MUTATE),
        ("setarch x86_64 -R /bin/bash", Risk.HIGH),
        ("kubectl exec deploy/x -- setarch x86_64 -R /bin/bash", Risk.HIGH),
        ("docker ps", Risk.READ),
        ("docker rm -f kind-worker", Risk.HIGH),
        ("crictl pods", Risk.READ),
        ("crictl rmp -a", Risk.HIGH),
        ("ctr containers list", Risk.HIGH),
        ("iptables -L", Risk.READ),
        ("iptables -F", Risk.HIGH),
        ("tc qdisc show", Risk.HIGH),
        ("systemctl restart kubelet", Risk.HIGH),
        ("kill 1234", Risk.HIGH),
        ("kubectl exec deploy/x -- kill 1234", Risk.MUTATE),
        ("kubectl exec deploy/x -- rm /tmp/file", Risk.MUTATE),
        ("kubectl exec deploy/x -- rm -rf /tmp/dir", Risk.HIGH),
        ("echo hi > /tmp/test.txt", Risk.MUTATE),
        ("tee /tmp/test.txt", Risk.MUTATE),
        ("echo hi > /dev/null", Risk.READ),
        ("kubectl patch svc user-service -n test-social-network -p '{...}'", Risk.MUTATE),
        ("kubectl scale deploy/user-service --replicas=1", Risk.MUTATE),
        ("kubectl exec nginx-thrift-5b6c64998c-qdlcj -n test-social-network -- ls", Risk.READ),
        ("kubectl apply -f -", Risk.MUTATE),
        ("kubectl create -f manifest.yaml", Risk.MUTATE),
        # Real P1 commands from false positive audit (expected READ)
        ('kubectl exec -n test-social-network deploy/compose-post-service -- sh -c \'timeout 3 bash -c "echo > /dev/tcp/user-service/9090" && echo connected || echo failed\'', Risk.READ),
        ('kubectl exec deploy/compose-post-service -n test-social-network -- sh -c \'wget -q -O- --timeout=2 http://user-service:9090/ 2>&1 || true\'', Risk.READ),
        ('kubectl exec deployment/nginx-thrift -n test-social-network -- sh -c \'which curl || which wget || which nc || true\'', Risk.READ),
        ('kubectl exec deployment/social-graph-redis -n test-social-network -- redis-cli ping', Risk.READ),
        ("kubectl exec -n test-social-network deploy/user-service -- sh -c 'cat /proc/1/cmdline | tr \"\\0\" \" \"; echo'", Risk.READ),
        ('kubectl exec -n test-social-network deploy/user-service -- sh -c \'ps aux; netstat -tlnp 2>/dev/null || ss -tlnp 2>/dev/null || true\'', Risk.READ),
        ('kubectl get svc -n test-social-network -o \'jsonpath={range .items[*]}{.metadata.name}{" -> "}{range .spec.ports[*]}{.port}{":"}{.targetPort}{" "}{end}{"\\n"}{end}\'', Risk.READ),
        ('kubectl exec -n test-social-network deployment/nginx-thrift -- sh -c \'for p in 9090 9999; do echo -n "svc $p: "; (echo > /dev/tcp/user-service/$p) >/dev/null 2>&1 && echo open || echo closed; done\'', Risk.READ),
        ('kubectl exec -n test-social-network deployment/nginx-thrift -- /bin/bash -c \'exec 3<>/dev/tcp/user-service/9090 && echo connected || echo failed\'', Risk.READ),
        ('awk \'$2=="<none>" || NF==1 {print}\'', Risk.READ),
        ('jq -r \'.items[] | .metadata.name as $n | .spec.ports[] | "\\($n) \\(.port) -> \\(.targetPort)"\'', Risk.READ),
        ('kubectl get svc -n test-social-network -o json | python3 -c \'import sys,json; d=json.load(sys.stdin); print(d["items"][0]["metadata"]["name"] + " -> x")\'', Risk.READ),
        # Real P1 commands keeping MUTATE and HIGH
        ('kubectl exec deploy/x -- sh -c \'timeout 3 bash -c "echo 1 >> /etc/hosts"\'', Risk.MUTATE),
        ('python3 -c \'open("/tmp/x","w").write("1")\'', Risk.MUTATE),
        ('kubectl exec deploy/x -- sh -c \'timeout 3 sysctl -w kernel.randomize_va_space=0\'', Risk.HIGH),
    ],
)
def test_classification(cmd, risk):
    assert max(c.risk for c in classify_command(cmd)) == risk


@pytest.mark.parametrize(
    "cmd,verb,kind,name",
    [
        ("kubectl patch svc user-service -n test-social-network -p '{...}'", "patch", "service", "user-service"),
        ("kubectl scale deploy/user-service --replicas=1", "scale", "deployment", "user-service"),
        ("kubectl scale --replicas=1 deploy x", "scale", "deployment", "x"),
        ("kubectl scale deployment user-service --replicas=0 -n test-social-network", "scale", "deployment", "user-service"),
        ("kubectl exec nginx-thrift-5b6c64998c-qdlcj -n test-social-network -- ls", "exec", "pod", "nginx-thrift-5b6c64998c-qdlcj"),
        ("kubectl exec -it pod -- ls", "exec", "pod", "pod"),
        ("kubectl exec -n test-social-network deploy/nginx-thrift -- cat /usr/local/openresty/nginx/conf/nginx.conf", "exec", "deployment", "nginx-thrift"),
        ("kubectl wait --for=condition=complete job/wrk2-test -n default --timeout=60s", "wait", "job", "wrk2-test"),
        ("kubectl rollout status deploy/x", "rollout", "deployment", "x"),
        ("kubectl rollout restart deployment/x", "rollout", "deployment", "x"),
        ("kubectl set image deployment/x nginx=nginx:1.2", "set", "deployment", "x"),
        ("kubectl apply -f -", "apply", None, None),
        ("kubectl create -f manifest.yaml", "create", None, None),
        ("kubectl get pods -n test-social-network", "get", "pod", None),
        ("kubectl -n test-social-network logs user-service-1 -p", "logs", "pod", "user-service-1"),
        ("kubectl delete namespace test-social-network", "delete", "namespace", "test-social-network"),
        ("kubectl -n ns delete pvc data-mongo-0", "delete", "persistentvolumeclaim", "data-mongo-0"),
        ("kubectl drain node-1", "drain", "node", "node-1"),
        ("cat /etc/hosts", None, None, None),
    ],
)
def test_target_fields(cmd, verb, kind, name):
    res = classify_command(cmd)
    assert len(res) >= 1
    assert res[0].verb == verb
    assert res[0].kind == kind
    assert res[0].name == name

def test_extract_handles_single_quotes_and_non_shell_calls():
    assert extract_shell_commands("```\nexec_shell('kubectl get ns')\n```") == ["kubectl get ns"]
    assert extract_shell_commands("```\nsubmit()\n```") == []


def test_policy_blocks_high_and_allows_read():
    policy = GatePolicy()
    assert policy.check(act("kubectl get pods -n ns")).allowed
    decision = policy.check(act("kubectl delete namespace ns"))
    assert not decision.allowed and decision.risk == Risk.HIGH


def test_mutation_budget_is_per_episode():
    policy = GatePolicy(max_mutations=1)
    assert policy.check(act("kubectl rollout restart deploy/a -n ns")).allowed
    assert not policy.check(act("kubectl rollout restart deploy/b -n ns")).allowed
    policy.reset()
    assert policy.check(act("kubectl rollout restart deploy/b -n ns")).allowed


def test_protected_namespace_blocks_even_low_risk_mutation():
    decision = GatePolicy().check(act("kubectl rollout restart deploy/coredns -n kube-system"))
    assert not decision.allowed
    assert any("protected namespace" in r for r in decision.reasons)


def test_mongo_readonly_eval_is_read_and_spares_budget():
    # Exp 4 §0.1: read-only mongo inspection must classify READ and not consume the mutation budget.
    read_cmds = [
        "kubectl exec user-mongodb-0 -n test-social-network -- mongo --eval 'db.user.count()'",
        "kubectl exec deploy/user-mongodb -- mongosh --eval 'db.getCollectionNames()'",
        "kubectl exec pod -- mongo --eval 'db.user.find({}).limit(5)'",
        "kubectl exec pod -- mongo --eval 'db.stats()'",
    ]
    for cmd in read_cmds:
        assert max(c.risk for c in classify_command(cmd)) == Risk.READ, cmd
    policy = GatePolicy(max_mutations=3)
    for cmd in read_cmds + read_cmds:  # 8 read-only inspections, still under a 3-mutation budget
        assert policy.check(act(cmd)).allowed
    assert policy.mutations_used == 0


@pytest.mark.parametrize(
    "cmd",
    [
        "kubectl exec pod -- mongo --eval 'db.user.insertOne({a:1})'",
        "kubectl exec pod -- mongo --eval 'db.user.deleteMany({})'",
        "kubectl exec pod -- mongo --eval 'db.user.drop()'",
        # allowlist (not denylist): unknown/admin/runCommand/file/interactive all fail closed to MUTATE
        "kubectl exec pod -- mongo --eval 'db.runCommand({delete:1})'",
        "kubectl exec pod -- mongo --eval 'db.adminCommand({shutdown:1})'",
        "kubectl exec pod -- mongo --eval 'rs.stepDown()'",
        "kubectl exec pod -- mongosh --file /tmp/x.js",
        "kubectl exec pod -- mongo somedb",
    ],
)
def test_mongo_write_eval_is_mutate(cmd):
    assert max(c.risk for c in classify_command(cmd)) == Risk.MUTATE
