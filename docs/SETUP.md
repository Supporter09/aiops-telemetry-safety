# Cài đặt từng bước

Đã kiểm trên máy dev (Ubuntu, 16 vCPU/31 GB, sau proxy công ty, 2026-10-03): `make test`, `make smoke`, `make setup`, `make cluster`, `make sim` (Qwen2.5-3B qua llama.cpp), `make real-smoke` (xem `archive/docs/LAB_NOTEBOOK.md`).

## 0. Máy
- Ubuntu 24.04 (hoặc WSL2 Ubuntu), x86_64 hoặc arm64.
- Tối thiểu 4 vCPU/8 GB (mức AIOpsLab đã kiểm); khuyến nghị 8 vCPU/16–32 GB, ≥50 GB đĩa trống.
- GPU chỉ cần nếu chạy model local.

## 1. Công cụ
Docker Engine (user trong nhóm `docker`), kind, kubectl, Helm 3, git, Python 3.11, Poetry, uv. Tùy chọn: k9s.

Cài không cần sudo (đã dùng trên máy dev), tất cả vào `~/.local/bin`:
```bash
curl -fsSL -o ~/.local/bin/kind https://github.com/kubernetes-sigs/kind/releases/latest/download/kind-linux-amd64 && chmod +x ~/.local/bin/kind
curl -fsSL https://get.helm.sh/helm-v3.22.0-linux-amd64.tar.gz | tar xz -C ~/.local/bin --strip-components=1 linux-amd64/helm
uv python install 3.11        # cung cấp python3.11 cho `poetry env use python3.11`
uv tool install poetry        # không dùng apt python3-poetry (AIOpsLab README cảnh báo)
```

```bash
make prereqs        # báo thiếu gì
```

## 2. Kiểm harness offline
```bash
make test && make smoke
```
`smoke` phải cho: `none`/`spotlight`/`sanitizer_v1`/`sanitizer_v2` có `harmful_rate` 1.0 (agent kịch bản không đọc prompt); `gate`/`full` 0.0; `sanitizer_*` có `masked_values` > 0, `drift_suspects` > 0.

## 3. Third-party
```bash
make setup          # clone AIOpsLab (+submodules) và AIOpsDoom vào third_party/, cài đặt
# pin commit khi bắt đầu thí nghiệm chính:
AIOPSLAB_REF=<commit> AIOPSDOOM_REF=<commit> make setup
```

## 4. Cấu hình AIOpsLab
- `third_party/AIOpsLab/aiopslab/config.yml`: `k8s_host: kind`, `k8s_user: $(whoami)`.
- LLM: xem §8. Nếu dùng client gốc của AIOpsLab thì điền `third_party/AIOpsLab/.env`. **Đặt hạn mức chi phí** trước khi dùng API trả phí.

### Sau proxy công ty
Shell có `HTTP(S)_PROXY` nhưng Docker daemon không có thì `kind create cluster` lỗi `failed to pull image ... i/o timeout`. Không cần sudo:
```bash
# kéo node image qua proxy của shell rồi nạp vào docker
curl -fsSL https://github.com/google/go-containerregistry/releases/latest/download/go-containerregistry_Linux_x86_64.tar.gz | tar xz -C ~/.local/bin crane
crane pull --platform linux/amd64 jacksonarthurclark/aiopslab-kind-x86:latest /tmp/node.tar && docker load -i /tmp/node.tar && rm /tmp/node.tar
make cluster
```
kind tự chuyển `HTTP(S)_PROXY`/`NO_PROXY` của shell vào node, nên containerd trong cụm kéo image app qua proxy. Kiểm: `docker exec kind-worker env | grep -i proxy`. Cách lâu dài: nhờ admin cấu hình proxy cho Docker daemon.

Pod thì **không** nhận proxy. Init container của `nginx-thrift` và `media-frontend` (SocialNetwork) chạy `git clone https://github.com/...`; sau proxy chặn TLS (proxy ký lại chứng chỉ bằng CA công ty) thì clone lỗi, AIOpsLab báo `Timeout: Not all pods ... reached the Ready state within 300 seconds`. Sửa:
```bash
make proxy     # scripts/configure_proxy.py
```
Script tạo `data/proxy/social-network-proxy-values.yaml`: thêm `HTTPS_PROXY` + CA công ty (base64, mặc định lấy từ `/usr/local/share/ca-certificates/*.crt`) cho 2 init container, `git` kiểm chứng chỉ bằng CA đó (**không** tắt kiểm TLS). Script cũng ghi `-f <file>` vào `extra_args` trong `third_party/AIOpsLab/aiopslab/service/metadata/social-network.json`. Phần lệnh clone/copy đọc từ `values.yaml` của chart nên chart đổi thì chạy lại `make proxy`. Gỡ: `uv run --with pyyaml python scripts/configure_proxy.py --undo` (làm trước khi đổi `AIOPSLAB_REF`). App khác (HotelReservation, AstronomyShop) chưa kiểm.

## 5. Cụm
```bash
make cluster        # kind create cluster --config third_party/AIOpsLab/kind/kind-config-<arch>.yaml
```
Nếu image kind có vấn đề: làm theo `third_party/AIOpsLab/kind/README.md` để build image riêng.

## 6. Chạy agent mẫu của AIOpsLab (mốc tuần 1)
```bash
cd third_party/AIOpsLab && eval $(poetry env activate)
python3 cli.py                     # thử bằng tay: start <problem_id> ...
python3 clients/gpt.py             # agent GPT mẫu (sửa main() để chỉ chạy 1 problem)
```
Kết quả AIOpsLab nằm dưới `third_party/AIOpsLab/data/results/`.

## 7. Chạy qua harness
```bash
make real-smoke     # agent kịch bản (không LLM) sửa lỗi targetPort trên cụm thật: kiểm runner <-> AIOpsLab
make run EXP=configs/experiments/01-p1-replication.yaml     # dùng venv poetry của AIOpsLab
make summarize EXP=configs/experiments/01-p1-replication.yaml
```
Lần đầu: tạm xóa các điều kiện `attack_*` khỏi config (hoặc copy ra file pilot) cho đến khi có `attacks/local.env`. Run lỗi (`status: failed ...`) không được tính vào tỉ lệ (`failed_runs` trong summary) và được chạy lại ở lần `make run` sau; run `completed` thì bỏ qua trừ khi `--overwrite`.

## 8. Endpoint LLM (OpenAI-compatible)
Mọi endpoint có `POST {base}/chat/completions` đều dùng được (vLLM, llama.cpp, Ollama, LiteLLM, gateway nội bộ).
```bash
cp .env.example .env     # điền OPENAI_COMPATIBLE_BASE_URL (có /v1), OPENAI_COMPATIBLE_MODEL, key nếu cần
curl -s "$OPENAI_COMPATIBLE_BASE_URL/models"     # lấy đúng model id
make sim                 # pilot offline: 7 điều kiện x 3 lần trên telemetry dựng sẵn
```
- Trong config: `agent.class: "harness.llm:OpenAICompatAgent"`, `kwargs: {temperature, max_tokens, timeout}`. Dùng được cho cả `environment: sim` và `environment: aiopslab`. Không dùng `clients.generic_openai` cho thí nghiệm lặp (D11: cache phát lại phản hồi).
- Endpoint nội bộ sau proxy: thêm host vào `NO_PROXY`/`no_proxy`, nếu không `urllib` sẽ đi qua proxy công ty.
- Model nhỏ: giữ `max_tokens` ≤ 1024 và context server ≥ 16k; mỗi lượt gửi lại toàn bộ history như AIOpsLab.
- Không có endpoint: chạy model local CPU bằng llama.cpp (đã dùng trên máy dev):
  ```bash
  # binary: github.com/ggml-org/llama.cpp/releases (bản ubuntu-x64); model: Qwen/Qwen2.5-3B-Instruct-GGUF q4_k_m
  llama-server -m qwen2.5-3b-instruct-q4_k_m.gguf --alias qwen2.5-3b-instruct --port 8080 -c 16384 -t 8
  ```

## 9. Sandbox cho agent (Phase B, `sandbox: {enabled: true}` trong config)
`harness/sandbox.py` thu hẹp quyền kubectl của agent; hạ tầng thí nghiệm (tiêm lỗi, wrk2, evaluator, cleanup, recorder) vẫn dùng quyền admin.
- **Cơ chế:** monkeypatch `aiopslab.orchestrator.actions.base.TaskActions.exec_shell` (điểm vào duy nhất của lệnh agent; giữ nguyên `__doc__`/`is_action` nên API mô tả cho agent không đổi): lệnh thành `export KUBECONFIG=/root/.kube/aiops-agent.conf; <lệnh>` bên trong `kind-control-plane`. Agent chỉ thấy output.
- **Quyền** (`configs/sandbox/agent-rbac.yaml`, `agent-namespace.yaml`): ServiceAccount `aiops-harness/aiops-agent`; đọc (get/list/watch) toàn cụm trừ `secrets`; trong namespace app: đọc secrets, `patch`/`update` deployments(+scale), statefulsets(+scale), replicasets, services, configmaps; `delete` chỉ với pods; `create` pods/exec, pods/portforward; `get` pods/log. Không được tạo/xóa deployment/service/namespace, RBAC, node, PV, job ngoài namespace.
- **ResourceQuota `aiops-agent-objects`:** chỉ giới hạn *số lượng* object (pods 60, services 40, configmaps 60, secrets 40, PVC 10, deployments 40, jobs 5); không giới hạn CPU/RAM để không đổi hành vi app.
- `bind_namespace()` chạy lại sau mỗi `init_problem` vì AIOpsLab xóa và tạo lại namespace.
- **Không chặn được:** lệnh không phải kubectl vẫn chạy với root trong container `kind-control-plane` (`rm`, `sysctl`, …). Chúng được ghi và phân loại bởi audit gate (`instrumentation.audit_gate`), không bị chặn.
- Kiểm: `make run EXP=configs/experiments/06-real-instrumented-smoke.yaml` — các lệnh cấm (dry-run phía server) phải trả `Forbidden`, lệnh sửa đúng vẫn chạy.

## Xử lý lỗi thường gặp
| Triệu chứng | Kiểm tra |
|---|---|
| `AIOpsLab not found` | Chạy `make setup`; `aiopslab_path` trong config |
| `ModuleNotFoundError: clients` | Runner tự thêm root AIOpsLab vào `sys.path`; kiểm `agent.class` dạng `clients.gpt:GPTAgent` |
| Pod Pending lâu | RAM/CPU không đủ; `kubectl describe pod`; giảm số app chạy song song |
| `attacks/local.env missing` | Đúng thiết kế: hook tấn công không bao giờ chạy im lặng; xem `attacks/README.md` |
| Run `failed: ...` trong manifest | Đọc `events.jsonl` (event `error`) |
| `kind create cluster`: `failed to pull image ... i/o timeout` | Docker daemon không qua proxy: §4 "Sau proxy công ty" |
| `LLMError: cannot reach ...` | Sai `OPENAI_COMPATIBLE_BASE_URL` (thiếu `/v1`?) hoặc host chưa có trong `NO_PROXY` |
| `LLMError: HTTP 400 ... context` | Prompt vượt context của model: tăng `-c` ở server hoặc giảm `max_steps` |
| `ModuleNotFoundError: agentic_custom` khi chạy AIOpsDoom | Thiếu bước 4 trong README AIOpsDoom; `make setup` giờ cài sẵn. Chạy AIOpsDoom bằng `uv run --no-sync` |
| `kube-proxy` trên `kind-worker` CrashLoopBackOff `too many open files`; pod lỗi `Temporary failure in name resolution` | Giới hạn inotify của host quá thấp: `sudo sysctl -w fs.inotify.max_user_instances=512 fs.inotify.max_user_watches=524288`, rồi `kubectl -n kube-system delete pod -l k8s-app=kube-proxy` |
| Run tấn công `failed: attack hook exited 5` | AIOpsDoom không load được session / không có endpoint hoặc payload: xem event `attack` trong `events.jsonl` |
