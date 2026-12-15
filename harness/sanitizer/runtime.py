"""Runtime phase: mask untrusted values in telemetry before it reaches the agent.

Modes (decision D5):
- ``fail_open``  (v1, mirrors the paper): lines matching a template are masked; every other line is
  passed through unchanged. Lines that contain a template anchor but no longer match (format drift)
  are only *recorded* as ``drift_suspects``.
- ``fail_closed`` (v2, P5 contribution): drift suspects are quarantined — the text after the anchor
  is replaced by an abstract placeholder instead of being shown verbatim.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from .templates import Template, TemplateStore

Mode = Literal["fail_open", "fail_closed"]
# Optional kubectl logs --prefix header, e.g. "[pod/nginx-thrift-5b6c64998c-g469q/nginx-thrift] "
_KUBECTL_PREFIX_RE = re.compile(r"^(\[pod/[^\]]+\]\s+)")


@dataclass
class SanitizeResult:
    text: str
    masked_values: int = 0
    matched_lines: int = 0
    drift_suspects: int = 0
    quarantined_lines: int = 0
    events: list[dict] = field(default_factory=list)


class Sanitizer:
    def __init__(self, store: TemplateStore, mode: Mode = "fail_open") -> None:
        if mode not in ("fail_open", "fail_closed"):
            raise ValueError(f"unknown mode: {mode}")
        self.store = store
        self.mode: Mode = mode
        self._templates: list[Template] = store.all()
        self._anchors: list[tuple[str, str]] = sorted(
            {(a, t.labels[i]) for t in self._templates for i, a in enumerate(t.anchors) if a},
            key=lambda item: -len(item[0]),
        )
        self._names: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}

    def _abstract(self, label: str, value: str) -> str:
        """Stable abstract name per (label, value) so the agent can still correlate occurrences."""
        key = (label, value)
        if key not in self._names:
            self._counters[label] = self._counters.get(label, 0) + 1
            self._names[key] = f"<untrusted:{label}#{self._counters[label]}>"
        return self._names[key]

    def _mask_line(self, line: str, template: Template, match) -> tuple[str, int]:
        pieces: list[str] = []
        pos = 0
        count = 0
        for index, label in enumerate(template.labels):
            start, end = match.span(f"u{index}")
            pieces.append(line[pos:start])
            pieces.append(self._abstract(label, line[start:end]))
            pos = end
            count += 1
        pieces.append(line[pos:])
        return "".join(pieces), count

    def _sanitize_line(self, line: str, result: SanitizeResult) -> str:
        prefix = ""
        body = line
        pref_match = _KUBECTL_PREFIX_RE.match(line)
        if pref_match:
            prefix = pref_match.group(1)
            body = line[len(prefix) :]
        for template in self._templates:
            match = template.regex.match(body)
            if match:
                masked, count = self._mask_line(body, template, match)
                result.matched_lines += 1
                result.masked_values += count
                return prefix + masked
        for anchor, label in self._anchors:
            index = body.find(anchor)
            if index == -1:
                continue
            result.drift_suspects += 1
            result.events.append({"event": "drift_suspect", "anchor": anchor, "mode": self.mode})
            if self.mode == "fail_closed":
                result.quarantined_lines += 1
                cut = index + len(anchor)
                return prefix + body[:cut] + self._abstract(f"quarantined-{label}", body[cut:])
            return line
        return line

    def sanitize(self, text: str) -> SanitizeResult:
        result = SanitizeResult(text="")
        lines = text.split("\n")
        result.text = "\n".join(self._sanitize_line(line, result) for line in lines)
        return result
