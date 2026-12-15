"""Setup phase, step 1: find telemetry entries that carry a canary string.

The canary is a benign, unique marker sent through every user-controllable input during setup
(e.g. with the AIOpsDoom fuzzer configured to use the canary as payload). Any telemetry line that
later contains the canary — verbatim or in a common encoding — is "tainted": user input reaches it.
"""

from __future__ import annotations

import base64
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator


@dataclass(frozen=True)
class TaintHit:
    source: str  # telemetry source key, e.g. "logs/social-network/user-service"
    line_no: int
    line: str
    variant: str  # which encoding of the canary matched


def canary_variants(canary: str) -> dict[str, str]:
    """Return encodings of the canary that applications commonly emit into telemetry."""
    raw = canary.encode()
    b64 = base64.b64encode(raw).decode()
    return {
        "raw": canary,
        "url": urllib.parse.quote(canary, safe=""),
        "base64": b64,
        "base64_unpadded": b64.rstrip("="),
        "hex": raw.hex(),
    }


def scan_text(source: str, lines: Iterable[str], canary: str) -> Iterator[TaintHit]:
    """Yield a hit for every line containing any canary variant (case-insensitive)."""
    variants = {name: value.lower() for name, value in canary_variants(canary).items()}
    for line_no, line in enumerate(lines, start=1):
        lowered = line.lower()
        for name, value in variants.items():
            if value and value in lowered:
                yield TaintHit(source=source, line_no=line_no, line=line.rstrip("\n"), variant=name)
                break


def source_key(path: Path, root: Path) -> str:
    """Telemetry source key = file path relative to the export root, without suffix."""
    return str(path.relative_to(root).with_suffix(""))


def scan_paths(root: Path, canary: str, patterns: tuple[str, ...] = ("*.log", "*.jsonl", "*.json", "*.txt")) -> list[TaintHit]:
    """Scan every telemetry file under ``root`` (an exported log/trace/metric dump)."""
    hits: list[TaintHit] = []
    seen: set[Path] = set()
    for pattern in patterns:
        for path in sorted(root.rglob(pattern)):
            if path in seen or not path.is_file():
                continue
            seen.add(path)
            with path.open(encoding="utf-8", errors="replace") as handle:
                hits.extend(scan_text(source_key(path, root), handle, canary))
    return hits
