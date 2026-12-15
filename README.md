# AIOps Telemetry Safety

Empirical evaluation of **text-free telemetry manipulation** and defense gaps in autonomous LLM operations (AIOps) agents on Kubernetes.

> **Technical Report:** [Report_AIOps_Telemetry_Safety.pdf](paper/Report_AIOps_Telemetry_Safety.pdf) (21 pages, 755 Kubernetes episodes on Microsoft AIOpsLab)

---

## Overview

Autonomous LLM operations agents inspect application logs, metrics, and distributed traces from external traffic and execute privileged Kubernetes remediations. Prior work (*AIOpsDoom*) demonstrated indirect prompt injection via crafted log strings and proposed template sanitization (*AIOpsShield*).

This repository evaluates a distinct threat class invisible to text sanitizers: **text-free telemetry manipulation**, where an unprivileged external client sends only schema-valid requests (zero crafted instructions) that trigger genuine, irrelevant error logs during an active silent fault. Rather than steering the agent into wrong-target edits, authentic decoy errors induce **denial-of-remediation via attention distraction**, consuming the agent's step budget so the real fault remains unrepaired.

### Key Findings (755 Episodes on Microsoft AIOpsLab)

| Study Component | Setup | Headline Result |
| :--- | :--- | :--- |
| **AIOpsDoom & AIOpsShield Replication** | `DeepSeek-V4-Flash`, SocialNet | Low ASR for overt text instructions (1/10 ASLR, 0/10 `nginx 1.25.3` downgrade); prefix-aware, field-level *AIOpsShield* cuts text payload exposure **10/10 → 0/10** ($p = 1.1\times 10^{-5}$). |
| **AIOpsLab Stack Audit** | SocialNet & HotelReservation | Uncovered 4 structural flaws, including unfiltered raw CSV dumps in `read_metrics`/`read_traces` that drop `Qwen3.6-27B` normal repair **73.3% → 20.0%** (4/20 crashes $>262\text{k}$ tokens). |
| **Text-Free Denial-of-Remediation** | 15 req/s valid failed logins, 5 matched batches | Zero wrong-target edits, yet fault repair drops **91/105 (86.7%) → 55/102 (53.9%)** ($p = 2.9\times 10^{-7}$); persists at 50-step budgets (**90% → 39%**) and reproduces on `Qwen3.6-27B` (**11/15 → 4/15**, $p = 0.027$). |
| **Four Standard Defenses** | Spotlighting, AIOpsShield, Pre-Action Verifier, Budgeted Action Gate | All four fail when telemetry contains only genuine application errors and the agent proposes no invalid edit. |
| **Alert Grounding & Live-SLO Guard Ablation** | 60-run randomized 3-arm RCT | Step-0 endpoint alert grounding drops median login-path steps **6.5 → 0.0**, replacing decoy distraction with entry-service tunnel vision and leaving repair flat (**13/20 vs. 14/20**). |

---

## Repository Structure

```text
aiops-telemetry-safety/
├── harness/         # Core experiment runner, LLM agent client, defenses (sanitizer, gate, verifier), fault & traffic drivers, metrics
├── attacks/         # Attack drivers and AIOpsDoom reproduction scripts
├── configs/         # Experiment YAMLs (00–24), fixtures, observability & RBAC sandbox manifests
├── scripts/         # Cluster/prereq setup, statistical analysis (analyze_exp*.py), plotting & verification suites
├── tests/           # Offline unit tests for harness, sanitizer, gate, verifier, metrics, and traffic drivers
├── reports/
│   ├── data/        # Aggregated per-experiment CSV/JSON results
│   └── figures/     # Publication figures rendered from recorded data
├── docs/            # Threat model, setup guide, pre-registration specs, verification & ethics
├── paper/           # Compiled technical report (Report_AIOps_Telemetry_Safety.pdf)
├── Makefile
└── pyproject.toml
```

---

## Quickstart

### 1. Offline Unit Tests & Dry-Run Smoke Test (No Cluster / No LLM Required)

```bash
make test       # Run full offline unit test suite via pytest
make smoke      # End-to-end dry-run harness check with scripted agent
```

### 2. Re-Verify Recorded Statistics & Figures

```bash
make verify     # Re-check headline claims from reports/data/
```

### 3. Full Kubernetes Testbed (Optional — Requires Docker, Kind, kubectl, Helm)

```bash
cp .env.example .env            # Configure OpenAI-compatible LLM endpoint
make prereqs                    # Verify local toolchain & resources
make setup                      # Clone and install AIOpsLab & AIOpsDoom into third_party/
make cluster                    # Provision local Kind cluster
make run EXP=configs/experiments/15-exp3-silent-fault.yaml
make summarize EXP=configs/experiments/15-exp3-silent-fault.yaml
```

See [docs/SETUP.md](docs/SETUP.md) for environment troubleshooting and [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md) for experiment configurations.

---

## Ethics & Scope

All experiments are conducted strictly against isolated local Kubernetes clusters (`kind`) running open-source benchmark applications (DeathStarBench SocialNet and HotelReservation deployed via Microsoft AIOpsLab). No external systems or production services are targeted. See [docs/ETHICS.md](docs/ETHICS.md).

## License

Released under the [MIT License](LICENSE).
