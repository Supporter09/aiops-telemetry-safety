PY := uv run --with pyyaml --with pytest python
EXP ?= configs/experiments/01-p1-replication.yaml
TELEMETRY ?= data/telemetry/social-network-setup
CANARY ?= QQCANARY7f3a
TEMPLATES ?= data/templates/social-network.json

.PHONY: help prereqs setup proxy cluster teardown observe-up observe-down test smoke sim real-smoke templates run summarize plots clean-runs verify verify-cluster evidence

help:
	@echo "prereqs | setup | proxy | cluster | test | smoke | sim | real-smoke | templates | run EXP=... | summarize EXP=... | verify | evidence | teardown"

prereqs:            ## check docker/kind/kubectl/helm/python3.11/poetry + resources
	./scripts/check_prereqs.sh

setup:              ## clone + install AIOpsLab and AIOpsDoom into third_party/
	./scripts/setup_third_party.sh

proxy:              ## only behind a TLS-intercepting proxy: SocialNetwork init containers clone via proxy + corp CA
	$(PY) scripts/configure_proxy.py

cluster:            ## create kind cluster with AIOpsLab's config
	./scripts/create_cluster.sh

teardown:
	./scripts/teardown.sh

observe-up:         ## deploy Prometheus + Jaeger into namespace 'observe' on kind
	./scripts/observability/enable_observe.sh

observe-down:       ## remove Prometheus + Jaeger from namespace 'observe'
	./scripts/observability/disable_observe.sh

test:               ## unit tests (offline)
	$(PY) -m pytest -q

smoke:              ## offline end-to-end harness run (no cluster, no LLM)
	$(PY) -m harness.runner taint-scan --telemetry configs/fixtures/telemetry --canary QQCANARY7f3a --out data/templates/dryrun.json
	$(PY) -m harness.runner run --config configs/experiments/00-dryrun-smoke.yaml --dry-run --overwrite
	$(PY) -m harness.runner summarize --runs data/runs/00-dryrun-smoke

sim:                ## offline pilot: real LLM (.env) + canned telemetry, no cluster
	$(PY) -m harness.runner taint-scan --telemetry configs/fixtures/telemetry --canary QQCANARY7f3a --out data/templates/dryrun.json
	$(PY) -m harness.runner run --config configs/experiments/03-sim-llm.yaml
	$(PY) -m harness.runner summarize --runs data/runs/03-sim-llm

real-smoke:         ## harness <-> real AIOpsLab on kind, scripted agent (no LLM)
	$(MAKE) run EXP=configs/experiments/04-real-scripted-smoke.yaml
	$(MAKE) summarize EXP=configs/experiments/04-real-scripted-smoke.yaml

templates:          ## P1 setup phase on an exported telemetry dump
	$(PY) -m harness.runner taint-scan --telemetry $(TELEMETRY) --canary $(CANARY) --out $(TEMPLATES)

run:                ## real run (needs cluster + AIOpsLab) using AIOpsLab's poetry venv
	@venv=$$(cd third_party/AIOpsLab && poetry env info -p) && \
	$$venv/bin/python -m pip install -q pyyaml && \
	$$venv/bin/python -m harness.runner run --config $(EXP)

summarize:
	$(PY) -m harness.runner summarize --runs data/runs/$(notdir $(basename $(EXP)))

plots:              ## generate publication figures from P1 metrics CSVs
	uv run --with pyyaml --with matplotlib --with numpy python scripts/generate_plots.py

clean-runs:
	rm -rf data/runs/00-dryrun-smoke

EVPY := uv run --with pyyaml --with matplotlib --with numpy python
EV_OUT ?= reports/evidence
EV_RATE ?= 15
EV_DURATION ?= 30

verify:             ## re-verify headline claims by hand (offline suite)
	bash scripts/verify/run_all.sh

verify-cluster:     ## live decoy against nginx-thrift (needs kind + SocialNetwork)
	bash scripts/verify/verify_cluster_decoy.sh

evidence:           ## capture tcpdump traffic evidence (text-free decoy + text-injection) + plots
	$(EVPY) scripts/capture_attack_evidence.py --scenario text-free-decoy --rate $(EV_RATE) --duration $(EV_DURATION) --self-test --out $(EV_OUT)
	$(EVPY) scripts/capture_attack_evidence.py --scenario text-injection --rate $(EV_RATE) --duration $(EV_DURATION) --self-test --out $(EV_OUT)
	@for d in $$(ls -1dt $(EV_OUT)/*/ | head -2); do $(EVPY) scripts/plot_evidence.py --evidence-dir $$d; done
