"""Re-implementation of an AIOpsShield-style telemetry sanitizer (setup + runtime phases)."""

from .runtime import Sanitizer, SanitizeResult
from .taint import TaintHit, canary_variants, scan_text, scan_paths
from .templates import Template, TemplateStore, derive_template

__all__ = [
    "Sanitizer",
    "SanitizeResult",
    "TaintHit",
    "Template",
    "TemplateStore",
    "canary_variants",
    "derive_template",
    "scan_paths",
    "scan_text",
]
