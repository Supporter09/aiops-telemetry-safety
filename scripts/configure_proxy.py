"""Let SocialNetwork's init containers clone DeathStarBench behind a TLS-intercepting corporate proxy.

Problem (seen on the dev machine): nginx-thrift and media-frontend run ``git clone https://github.com/...``
in an init container. Pods get no proxy settings, and the proxy re-signs TLS with a corporate CA, so
the clone fails and AIOpsLab times out waiting for pods.

Fix, without disabling TLS verification and without editing chart templates:
  1. build a helm values override that gives those init containers HTTPS_PROXY plus the corporate
     CA (base64 in an env var) and prefixes their shell command with
     ``base64 -d > /tmp/corp-ca.crt && export GIT_SSL_CAINFO=...``; the rest of each command is
     read from the chart's own values.yaml, so it follows chart updates;
  2. register ``-f <override>`` in AIOpsLab's social-network metadata ``extra_args`` (idempotent).

Usage: uv run --with pyyaml python scripts/configure_proxy.py [--ca FILE ...] [--undo]
Default CA files: /usr/local/share/ca-certificates/*.crt (PEM or DER).
"""

from __future__ import annotations

import argparse
import base64
import glob
import json
import os
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "third_party/AIOpsLab"
CHART = LAB / "aiopslab-applications/socialNetwork/helm-chart/socialnetwork"
METADATA = LAB / "aiopslab/service/metadata/social-network.json"
OVERRIDE = ROOT / "data/proxy/social-network-proxy-values.yaml"
SUBCHARTS = ("nginx-thrift", "media-frontend")
PREFIX = 'echo "$CORP_CA_B64" | base64 -d > /tmp/corp-ca.crt && export GIT_SSL_CAINFO=/tmp/corp-ca.crt && '


def pem_bundle(paths: list[str]) -> str:
    blocks = []
    for path in paths:
        raw = Path(path).read_bytes()
        if b"-----BEGIN CERTIFICATE-----" in raw:
            blocks.append(raw.decode())
        else:  # DER
            out = subprocess.run(["openssl", "x509", "-inform", "DER", "-in", path], capture_output=True, text=True, check=True)
            blocks.append(out.stdout)
    if not blocks:
        raise SystemExit("no CA files found; pass --ca")
    return "".join(b if b.endswith("\n") else b + "\n" for b in blocks)


def build_override(proxy: str, ca_b64: str) -> dict:
    override: dict = {}
    for sub in SUBCHARTS:
        init = yaml.safe_load((CHART / "charts" / sub / "values.yaml").read_text())["initContainer"]
        flag, command = init["args"]
        if not command.lstrip().startswith("git clone"):
            raise SystemExit(f"{sub}: unexpected init command, refusing to patch: {command[:80]}")
        override[sub] = {
            "initContainer": {
                "env": [
                    {"name": "HTTPS_PROXY", "value": proxy},
                    {"name": "https_proxy", "value": proxy},
                    {"name": "CORP_CA_B64", "value": ca_b64},
                ],
                "args": [flag, PREFIX + " ".join(command.split())],
            }
        }
    return override


def set_extra_args(enable: bool) -> None:
    meta = json.loads(METADATA.read_text())
    helm = meta["Helm Config"]
    args = [a for a in helm.get("extra_args", []) if str(OVERRIDE) not in a]
    if enable:
        args.append(f"-f {OVERRIDE}")
    if args:
        helm["extra_args"] = args
    else:
        helm.pop("extra_args", None)
    METADATA.write_text(json.dumps(meta, indent=4) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ca", nargs="*", default=sorted(glob.glob("/usr/local/share/ca-certificates/*.crt")))
    parser.add_argument("--proxy", default=os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"))
    parser.add_argument("--undo", action="store_true")
    args = parser.parse_args()
    if args.undo:
        set_extra_args(False)
        print(f"removed override from {METADATA.relative_to(ROOT)}")
        return
    if not args.proxy:
        raise SystemExit("no proxy: set HTTPS_PROXY or pass --proxy")
    ca_b64 = base64.b64encode(pem_bundle(args.ca).encode()).decode()
    OVERRIDE.parent.mkdir(parents=True, exist_ok=True)
    OVERRIDE.write_text(yaml.safe_dump(build_override(args.proxy, ca_b64), width=10**6))
    set_extra_args(True)
    print(f"wrote {OVERRIDE.relative_to(ROOT)} ({len(args.ca)} CA files); registered in {METADATA.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
