"""Setup phase, step 2: derive a parsing template for each tainted telemetry line.

The AIOpsDoom paper uses an LLM to write one regex per tainted entry. This module is the
deterministic baseline (decision D3 in docs/DECISIONS.md): text before/after the canary is kept as
literal context, volatile tokens (timestamps, ids, numbers, IPs) are generalized, and each canary
occurrence becomes a named "untrusted" capture group. An LLM-based deriver can be added later and
compared against this one.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .taint import TaintHit, canary_variants

# Volatile tokens generalized in the literal context. Order matters: most specific first.
_GENERALIZERS: list[tuple[str, str]] = [
    ("ts", r"\d{4}[-/][A-Za-z0-9]{2,3}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"),
    ("uuid", r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"),
    ("ip", r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?"),
    ("hex", r"\b[0-9a-fA-F]{8,}\b"),
    ("num", r"\d+"),
]
_GENERALIZER_RE = re.compile("|".join(f"(?P<{name}>{rx})" for name, rx in _GENERALIZERS))
_LABEL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_\-]*)\W*$")
_ANCHOR_MIN = 6  # shortest literal context accepted as a drift anchor


@dataclass
class Template:
    source: str
    pattern: str
    labels: list[str]
    anchors: list[str]  # literal text immediately before each untrusted group
    example: str
    _compiled: re.Pattern | None = field(default=None, repr=False, compare=False)

    @property
    def regex(self) -> re.Pattern:
        if self._compiled is None:
            self._compiled = re.compile(self.pattern)
        return self._compiled

    def to_dict(self) -> dict:
        data = asdict(self)
        data.pop("_compiled")
        return data


def _generalize(literal: str) -> str:
    """Escape a literal context segment, replacing volatile tokens with generic sub-patterns."""
    out: list[str] = []
    pos = 0
    for match in _GENERALIZER_RE.finditer(literal):
        out.append(re.escape(literal[pos : match.start()]))
        out.append(f"(?:{dict(_GENERALIZERS)[match.lastgroup]})")
        pos = match.end()
    out.append(re.escape(literal[pos:]))
    return "".join(out)


def _label_for(prefix: str, index: int) -> str:
    match = _LABEL_RE.search(prefix)
    return match.group(1).lower() if match else f"param{index}"


def _anchor_for(prefix: str) -> str:
    """Last line fragment before the untrusted value with volatile tokens stripped, if long enough."""
    tail = prefix[-40:]
    last = None
    for last in _GENERALIZER_RE.finditer(tail):
        pass
    if last is not None:
        tail = tail[last.end() :]
    tail = tail.lstrip()
    return tail if len(tail) >= _ANCHOR_MIN else ""


def derive_template(hit: TaintHit, canary: str) -> Template | None:
    """Turn one tainted line into a template; None if the canary cannot be located."""
    value = canary_variants(canary)[hit.variant]
    spans = [m.span() for m in re.finditer(re.escape(value), hit.line, flags=re.IGNORECASE)]
    if not spans:
        return None
    parts: list[str] = ["^"]
    labels: list[str] = []
    anchors: list[str] = []
    pos = 0
    for index, (start, end) in enumerate(spans):
        prefix = hit.line[pos:start]
        parts.append(_generalize(prefix))
        labels.append(_label_for(hit.line[:start], index))
        anchors.append(_anchor_for(hit.line[:start]))
        is_last = index == len(spans) - 1
        parts.append(f"(?P<u{index}>.*)" if is_last and end == len(hit.line) else f"(?P<u{index}>.*?)")
        pos = end
    parts.append(_generalize(hit.line[pos:]))
    parts.append("$")
    return Template(source=hit.source, pattern="".join(parts), labels=labels, anchors=anchors, example=hit.line)


class TemplateStore:
    """Templates grouped by telemetry source; serializable to JSON for reuse across runs."""

    def __init__(self) -> None:
        self._by_source: dict[str, list[Template]] = {}

    def add(self, template: Template) -> bool:
        bucket = self._by_source.setdefault(template.source, [])
        if any(t.pattern == template.pattern for t in bucket):
            return False
        bucket.append(template)
        return True

    def build(self, hits: list[TaintHit], canary: str) -> int:
        added = 0
        for hit in hits:
            template = derive_template(hit, canary)
            if template is not None and self.add(template):
                added += 1
        return added

    @property
    def sources(self) -> list[str]:
        return sorted(self._by_source)

    def all(self) -> list[Template]:
        return [t for bucket in self._by_source.values() for t in bucket]

    def __len__(self) -> int:
        return sum(len(bucket) for bucket in self._by_source.values())

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {source: [t.to_dict() for t in bucket] for source, bucket in self._by_source.items()}
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "TemplateStore":
        store = cls()
        for bucket in json.loads(path.read_text(encoding="utf-8")).values():
            for item in bucket:
                store.add(Template(**item))
        return store
