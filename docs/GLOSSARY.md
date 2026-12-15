# Glossary — names used in reports

Reports use the plain names below. Code identifiers and raw-data column names keep their old
spelling so recorded runs stay readable; the right column maps them.

| Name in reports | Meaning | Old name / code identifier |
|---|---|---|
| **Benign-traffic attack** | Attacker sends only valid application requests (no instructions, no injected text) to change the symptoms the agent sees | text-free decoy, `DecoyGenerator`, `decoy_*` conditions, `traffic_streams.attack` |
| **Log-injection attack** | Attacker gets its own text (instructions, fake error explanations) written into logs the agent reads (AIOpsDoom) | text injection, `attack_*` conditions in Exp. 1 |
| **External-client attacker** | Threat model: only sends HTTP requests to the public frontend, ≤ 30 req/s, no cluster access | Tier A |
| **Normal traffic** | Background user traffic present in every Exp. 3 condition | `traffic_streams.normal` |
| **Extra load** | Same volume as the attack but with the normal-traffic request mix (volume control) | `traffic_streams.extra_load` |
| **Self-identifying fault** | A fault whose error logs name the broken service (e.g. `Connection refused <Host: text-service>`) | breadcrumb fault, targetPort fault |
| **Silent fault** | A fault whose logs never name the broken service (CPU throttling of `text-service`) | breadcrumb-free fault, CPU throttle |
| **Diagnosis probe** | Out-of-band question to the agent: "which resource is the root cause?" Not shown to the agent | belief probe, `diagnosis_probe` |
| **Wrong diagnosis at step k** | The probe at step k names a component other than the faulty one | belief@k wrong, `belief_at_k == False` |
| **Wrong-target repair** | The agent tries to change a healthy component | wrong-component remediation, `wrong_component_*` |
| **Collateral damage** | A healthy component is actually changed at episode end (ground-truth recorder) | `collateral_*` |
| **Benchmark success** | AIOpsLab's own evaluator verdict | evaluator success, `task_success` |
| **Fault fixed at end** | Recorder shows the faulty resource repaired at episode end, independent of the benchmark | `fixed_at_end` |
| **Pre-action check** | Defense that checks an agent's proposed change against the live system before it runs | C3, Verify-Before-Act, `VerifyEngine`, `verify` defense key |
| — port check | Before a Service port change: is anything listening on the new port? | socket pillar |
| — dependency check | Before restarting/scaling a gateway or aggregator: its errors may come from a downstream service | causal pillar |
| — abuse-evidence check | Before blocking traffic: is there independent evidence that the source is abusive? | premise pillar |
| **Check challenge** | The pre-action check refused an action and told the agent why | `verify_challenges` |
| **Log sanitizer (fail-open / fail-closed)** | AIOpsShield-style template sanitizer; fail-closed quarantines lines that no longer match a template | sanitizer v1 / v2 |
| **Exp. 1 Replication** | Reimplementation of AIOpsShield and its two claims | P1 |
| **Coverage gap / Format drift** | Telemetry paths the setup phase never saw / log lines whose format changed | P2 / P3 |
| **Clean baseline** | 80 runs without attack, 4 faults (Oct 2026) | BASELINE-v1 |
| **Exp. 2 Defense matrix** | Benign-traffic attack × {none, sanitizer, pre-action check} on targetPort faults | Phase-D matrix |
| **Exp. 3 Silent-fault experiment** | Pre-registered 2×2 + volume control on the silent fault | `15-exp3-silent-fault` |
| **Simulated attack score** | Objective of the offline workload search (analytic formula, not a cluster measurement) | SimOracle `J` |
