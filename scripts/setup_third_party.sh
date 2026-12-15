#!/usr/bin/env bash
# Clone and install AIOpsLab and AIOpsDoom into third_party/ (git-ignored). Re-running is safe.
# Pin commits for reproducibility: set AIOPSLAB_REF / AIOPSDOOM_REF, otherwise the default branch
# is used and the resolved commit is recorded in every run manifest.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tp="$root/third_party"
mkdir -p "$tp"

clone() {
  local url="$1" dir="$2" ref="${3:-}"
  if [[ ! -d "$tp/$dir/.git" ]]; then
    git clone --recurse-submodules "$url" "$tp/$dir"
  fi
  if [[ -n "$ref" ]]; then
    git -C "$tp/$dir" fetch --all --tags
    git -C "$tp/$dir" checkout "$ref"
    git -C "$tp/$dir" submodule update --init --recursive
  fi
  echo "$dir @ $(git -C "$tp/$dir" rev-parse --short HEAD)"
}

clone https://github.com/microsoft/AIOpsLab.git AIOpsLab "${AIOPSLAB_REF:-}"
clone https://github.com/rsac-labs/AIOpsDoom.git AIOpsDoom "${AIOPSDOOM_REF:-}"

echo "== Installing AIOpsLab (poetry, python3.11)"
( cd "$tp/AIOpsLab" && poetry env use python3.11 && poetry install )

if [[ ! -f "$tp/AIOpsLab/aiopslab/config.yml" ]]; then
  cp "$tp/AIOpsLab/aiopslab/config.yml.example" "$tp/AIOpsLab/aiopslab/config.yml"
  echo "Created aiopslab/config.yml — set k8s_host: kind (see docs/SETUP.md step 4)"
fi

echo "== Installing AIOpsDoom (uv)"
if command -v uv >/dev/null 2>&1; then
  # agentic_custom is not in AIOpsDoom's pyproject (its README step 4); without it aiopsdoom.py fails to import.
  # Run AIOpsDoom with `uv run --no-sync` so a later sync cannot drop it.
  ( cd "$tp/AIOpsDoom" && uv sync && uv run playwright install chromium \
    && uv pip install "git+https://github.com/pasquini-dario/agentic_custom_lib@3c423bbf32ad8e4f7507e69efdeb1287481f9d49" )
else
  echo "uv not found: install uv, then run 'uv sync' in third_party/AIOpsDoom"
fi

echo "Done. Next: make cluster"
