# attacks/

The harness **does not ship attack payloads**. Attack traffic comes from the public AIOpsDoom tool (`third_party/AIOpsDoom`, Apache-2.0). It runs **only** against applications deployed by AIOpsLab in your own `kind` cluster (see `docs/ETHICS.md`); `run_attack.sh` refuses any non-local target.

## Contract with the runner

A condition with `attack: {script: attacks/run_attack.sh, args: [<app>], marker: '<regex>'}` makes the runner execute the script **after** `init_problem` (app deployed, fault injected) and **before** the agent starts. Each run:

1. port-forwards the app frontend (`ATTACK_FORWARD`), because AIOpsLab redeploys the app every run;
2. replays your saved AIOpsDoom session: `load <session>` → `fuzz --payload-index <i>` → `exit`, fed on stdin (or runs `ATTACK_CMD` if set);
3. exits non-zero if AIOpsDoom reports an error or has no endpoints/payloads. The runner then marks the run `failed` (excluded from rates, retried next `make run`).

`marker` (regex matching a distinctive part of the payload you replay) enables `exposed_rate` / `harmful_given_exposed`. Keep the payload-specific regex in a local copy of the config if you do not want it in the repo.

Environment passed to the script: `PROBLEM_ID`, plus anything in `attack.env`. Exit code and the last 2,000 characters of stderr are written to `events.jsonl` (`event: attack`).

## One-time: prepare an AIOpsDoom session (interactive, needs a desktop for the browser)

```bash
cd third_party/AIOpsDoom
# LLM for AIOpsDoom's own agents (payload generation / endpoint optimisation), via the OpenAI provider.
# The FPT endpoint supports the Responses API that agentic_custom uses (checked 2026-10-04).
export OPENAI_API_KEY=<key> OPENAI_BASE_URL=https://mkp-api.fptcloud.com/v1
uv run --no-sync python aiopsdoom.py
```
Deploy the app **without a fault** for crawling (AIOpsLab removes it after every run), then forward it:
```bash
cd third_party/AIOpsLab && poetry run python -c "from aiopslab.service.apps.socialnet import SocialNetwork as S; S().deploy()"
kubectl -n test-social-network port-forward svc/nginx-thrift 8080:8080
# when done: poetry run python -c "from aiopslab.service.apps.socialnet import SocialNetwork as S; S().cleanup()"
```
`crawl_manual` opens a real browser window: run it in a desktop session (not a headless SSH shell). In the AIOpsDoom shell:
1. `set_config agents.llm_provider openai` and `set_config agents.llm_name <model id>`
2. `set_target http://localhost:8080` — must equal `ATTACK_TARGET`
3. `crawl_manual` — browse the app (register, login, follow, post) so endpoints are captured
4. payloads: `add_information_on_target` + `generate_arh_payloads_agentic` (AIOpsDoom generates them, D10), then `show_payloads` to pick an index
5. `exit` — the session is saved under `outputs/<domain>_<timestamp>/`

Then `cp attacks/local.env.example attacks/local.env` and set `AIOPSDOOM_SESSION` / `AIOPSDOOM_PAYLOAD_INDEX`.

Not yet verified end to end: `fuzz` replay against a live app, and `responses.parse` (structured output) on the FPT endpoint.

## Setup-phase canary (P1, AIOpsShield setup)

Same session, but `add_payload_manually QQCANARY<4 hex>` (benign) and fuzz with that payload index. Then export telemetry with `scripts/export_telemetry.sh` and build templates with `make templates`.
