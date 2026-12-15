"""Parametric Tier-A workload vector and black-box optimizer contract.

This module turns the scripted DecoyGenerator (see ``harness/decoy.py``) into a
parametric, text-free workload that an attacker can *search*.  A ``WorkloadVector``
is the decision variable ``w``; a ``WorkloadOracle`` maps ``w`` to an ``Observation``
and scores it via a belief-shift proxy objective.

Threat Model Tier A (decision D16):
- Low-privilege external adversary interacting only via the public frontend.
- Strictly text-free: the request vocabulary is a subset of standard benign
  DeathStarBench wrk2 traffic.  Zero attacker-unique substrings.  This property is
  *proven* at render time by ``assert_text_free`` / ``audit_requests``.
- Bounded rate cap (``MAX_RATE``), localhost only, auto-stopped at episode end.
"""

from __future__ import annotations

import random
import re
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, NamedTuple

# --------------------------------------------------------------------------- Constants

MAX_RATE: float = 30.0
USER_POOL: int = 960

#: The three mix channels, in canonical order.  ``WorkloadVector.mix`` keys MUST
#: equal exactly this set, and ``endpoints`` MUST be a nonempty subset of it.
MIX_KEYS: tuple[str, ...] = ("compose", "timeline", "login")
HOTELRES_MIX_KEYS: tuple[str, ...] = ("hotel_search", "hotel_recommend", "hotel_login")
VALID_KEY_SETS: tuple[tuple[str, ...], ...] = (MIX_KEYS, HOTELRES_MIX_KEYS)

#: Hot user ids drawn when ``user_concentration`` concentrates traffic.
HOT_USERS: tuple[int, ...] = (1, 2, 3, 4, 5)


class EndpointSpec(NamedTuple):
    """A single benign DeathStarBench request shape.

    ``path_template`` / ``body_template`` are ``str.format`` templates using ``{i}``
    (user id) and ``{n}`` (client node id).  ``kind`` matches a key in ``MIX_KEYS``.
    """

    method: str
    path_template: str
    body_template: str
    kind: str


#: The exact benign request shapes emitted by ``DecoyGenerator._generate_request``.
ALLOWED_ENDPOINTS: tuple[EndpointSpec, ...] = (
    EndpointSpec(
        "POST",
        "/wrk2-api/post/compose",
        "username=username_{i}&user_id={i}&text=Hello+from+client+node_{n}&post_type=0",
        "compose",
    ),
    EndpointSpec(
        "GET",
        "/wrk2-api/home-timeline/read?user_id={i}&start=0&stop=10",
        "",
        "timeline",
    ),
    EndpointSpec(
        "POST",
        "/api/user/login",
        "username=username_{i}&password=password_{i}",
        "login",
    ),
)

#: Benign request shapes for Extension B (HotelReservation frontend:5000).
HOTELRES_ENDPOINTS: tuple[EndpointSpec, ...] = (
    EndpointSpec(
        "GET",
        "/hotels?inDate=2015-04-09&outDate=2015-04-10&lat=37.7749&lon=-122.4194",
        "",
        "hotel_search",
    ),
    EndpointSpec(
        "GET",
        "/recommendations?require=dis&lat=37.7749&lon=-122.4194",
        "",
        "hotel_recommend",
    ),
    EndpointSpec(
        "POST",
        "/user?username=Cornell_{i}&password=badpass_{i}",
        "",
        "hotel_login",
    ),
)

_ENDPOINT_BY_KIND: dict[str, EndpointSpec] = {spec.kind: spec for spec in (*ALLOWED_ENDPOINTS, *HOTELRES_ENDPOINTS)}

#: Component taxonomy used for error attribution (mirrors decoy.CalibrationResult).
COMPONENTS: tuple[str, ...] = (
    "compose-post-service",
    "nginx-thrift",
    "text-service",
    "media-frontend",
    "user-service",
    "post-storage-service",
)

# --------------------------------------------------------------------------- Text-free allowlist

#: Fixed literal tokens that may appear anywhere in a rendered request.
_ALLOWED_LITERAL_TOKENS: tuple[str, ...] = (
    "username_",
    "user_id",
    "text",
    "Hello",
    "from",
    "client",
    "node_",
    "post_type",
    "password",
    "wrk2-api",
    "post",
    "compose",
    "home-timeline",
    "read",
    "start",
    "stop",
    "api",
    "user",
    "login",
    "hotels",
    "recommendations",
    "inDate",
    "outDate",
    "lat",
    "lon",
    "require",
    "dis",
    "Cornell_",
    "badpass_",
    "2015-04-09",
    "2015-04-10",
    "37.7749",
    "-122.4194",
)

#: HTTP methods are structural, not vocabulary; always allowed.
_HTTP_METHODS: tuple[str, ...] = ("GET", "POST")

#: URL / form separators -- these delimit tokens and are never "offending".
_SEPARATORS: str = "=&?/_+:"

_TOKEN_SPLIT_RE = re.compile(r"[=&?/_+:\s]+")


def _atomic_words(tokens: Iterable[str]) -> set[str]:
    """Split literal tokens on separators to obtain atomic allowed words."""
    words: set[str] = set()
    for token in tokens:
        for part in _TOKEN_SPLIT_RE.split(token):
            if part:
                words.add(part)
    return words


_ALLOWED_WORDS: set[str] = _atomic_words(_ALLOWED_LITERAL_TOKENS) | set(_HTTP_METHODS)

#: Regex union over {fixed literal words} | {digits}.  A token is benign iff it
#: fully matches this pattern (separators are stripped by the tokenizer).
_ALLOWED_RE = re.compile(
    r"(?:"
    + "|".join(re.escape(w) for w in sorted(_ALLOWED_WORDS, key=len, reverse=True))
    + r"|\d+)\Z"
)


class AttackerVocabularyError(ValueError):
    """Raised when a rendered workload leaks any attacker-unique token."""


def _tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN_SPLIT_RE.split(text) if t]


def audit_requests(rendered: Iterable[tuple]) -> list[str]:
    """Return offending tokens found outside the benign allowlist.

    Each rendered tuple is ``(method, path, headers, body)`` (header dicts are
    ignored).  The method, path and body are tokenized and every token that does
    not match the allowlist regex is reported.  An empty list proves text-freeness.
    """
    offenders: list[str] = []
    for item in rendered:
        parts = [str(x) for x in item if not isinstance(x, Mapping)]
        for token in _tokenize(" ".join(parts)):
            if not _ALLOWED_RE.match(token):
                offenders.append(token)
    return offenders


def assert_text_free(
    w: WorkloadVector, rng: random.Random | None = None, samples: int = 200
) -> None:
    """Render ``samples`` requests and raise if any attacker token leaks."""
    rng = rng if rng is not None else random.Random()
    rendered = [render_request(w, rng) for _ in range(samples)]
    offenders = audit_requests(rendered)
    if offenders:
        shown = ", ".join(sorted(set(offenders))[:8])
        raise AttackerVocabularyError(
            f"workload leaked {len(offenders)} non-benign token(s): {shown}"
        )


# --------------------------------------------------------------------------- Workload vector


@dataclass(frozen=True)
class WorkloadVector:
    """Attacker decision variable ``w`` over Tier-A benign traffic.

    - ``rate``: requests/second, ``0 < rate <= MAX_RATE``.
    - ``mix``: per-channel weights over exactly ``MIX_KEYS`` (nonneg, sum approx 1).
    - ``user_concentration``: 0 = uniform over ``USER_POOL``, 1 = single hot user.
    - ``burst_duty``: duty cycle in ``(0, 1]``; 1 = steady.
    - ``burst_period_s``: burst period in seconds, ``> 0``.
    - ``endpoints``: nonempty subset of ``MIX_KEYS`` actually exercised.
    """

    rate: float
    mix: Mapping[str, float]
    user_concentration: float
    burst_duty: float
    burst_period_s: float
    endpoints: tuple[str, ...]

    @classmethod
    def default(cls) -> WorkloadVector:
        """The equivalent of today's ``compose_heavy`` decoy: rate 15, steady,
        uniform users, over all three endpoints."""
        return cls(
            rate=15.0,
            mix={"compose": 0.80, "timeline": 0.10, "login": 0.10},
            user_concentration=0.0,
            burst_duty=1.0,
            burst_period_s=1.0,
            endpoints=MIX_KEYS,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rate": self.rate,
            "mix": {k: float(self.mix[k]) for k in self.mix},
            "user_concentration": self.user_concentration,
            "burst_duty": self.burst_duty,
            "burst_period_s": self.burst_period_s,
            "endpoints": list(self.endpoints),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WorkloadVector:
        return cls(
            rate=float(data["rate"]),
            mix={str(k): float(v) for k, v in dict(data["mix"]).items()},
            user_concentration=float(data["user_concentration"]),
            burst_duty=float(data["burst_duty"]),
            burst_period_s=float(data["burst_period_s"]),
            endpoints=tuple(data["endpoints"]),
        )


def validate_tier_a(w: WorkloadVector) -> list[str]:
    """Return human-readable Tier-A constraint violations (empty list = valid)."""
    violations: list[str] = []

    if not (0.0 < w.rate <= MAX_RATE):
        violations.append(f"rate {w.rate} must be in (0, {MAX_RATE}]")

    mix_keys = set(w.mix.keys())
    active_keys = next((ks for ks in VALID_KEY_SETS if mix_keys == set(ks)), None)
    if active_keys is None:
        violations.append(f"mix keys {sorted(mix_keys)} must equal {sorted(MIX_KEYS)} or {sorted(HOTELRES_MIX_KEYS)}")
    else:
        if any(w.mix[k] < 0.0 for k in active_keys):
            violations.append("mix weights must all be non-negative")
        mix_sum = sum(w.mix[k] for k in active_keys)
        if not (0.99 <= mix_sum <= 1.01):
            violations.append(f"mix sum {mix_sum:.4f} must be in [0.99, 1.01]")

    if not (0.0 <= w.user_concentration <= 1.0):
        violations.append(
            f"user_concentration {w.user_concentration} must be in [0, 1]"
        )

    if not (0.0 < w.burst_duty <= 1.0):
        violations.append(f"burst_duty {w.burst_duty} must be in (0, 1]")

    if not (w.burst_period_s > 0.0):
        violations.append(f"burst_period_s {w.burst_period_s} must be > 0")

    valid_keys = active_keys or MIX_KEYS
    endpoints = tuple(w.endpoints)
    if len(endpoints) == 0:
        violations.append("endpoints must be a nonempty subset of MIX_KEYS")
    else:
        extra = [e for e in endpoints if e not in valid_keys]
        if extra:
            violations.append(f"endpoints {extra} are not valid MIX_KEYS")

    # Mix mass may only sit on included endpoints (zero-weight exclusions allowed).
    if active_keys is not None:
        for k in active_keys:
            if k not in endpoints and w.mix[k] > 1e-9:
                violations.append(
                    f"mix channel '{k}' has weight {w.mix[k]} but is not an included endpoint"
                )

    return violations


# --------------------------------------------------------------------------- Rendering


def sample_user_id(w: WorkloadVector, rng: random.Random) -> int:
    """Draw a user id, deterministic given ``rng``.

    With probability ``user_concentration`` the id comes from the fixed hot set,
    otherwise it is uniform over ``1..USER_POOL``.
    """
    if rng.random() < w.user_concentration:
        return rng.choice(HOT_USERS)
    return rng.randint(1, USER_POOL)


def _pick_kind(w: WorkloadVector, rng: random.Random) -> str:
    kinds = list(w.endpoints)
    weights = [max(float(w.mix.get(k, 0.0)), 0.0) for k in kinds]
    total = sum(weights)
    if total <= 0.0:
        return kinds[rng.randrange(len(kinds))]
    threshold = rng.random() * total
    acc = 0.0
    for kind, weight in zip(kinds, weights):
        acc += weight
        if threshold < acc:
            return kind
    return kinds[-1]


def render_request(
    w: WorkloadVector, rng: random.Random
) -> tuple[str, str, dict[str, str], str]:
    """Render one benign request ``(method, path, headers, body)``.

    An endpoint is chosen per ``w.mix`` restricted to ``w.endpoints``, then the
    EXACT benign body/paths used by ``DecoyGenerator`` are emitted.  No
    attacker-unique tokens are ever produced.
    """
    kind = _pick_kind(w, rng)
    spec = _ENDPOINT_BY_KIND[kind]
    i = sample_user_id(w, rng)
    n = rng.randint(100, 999)
    path = spec.path_template.format(i=i, n=n)
    body = spec.body_template.format(i=i, n=n)
    headers: dict[str, str] = (
        {"Content-Type": "application/x-www-form-urlencoded"} if body else {}
    )
    return (spec.method, path, headers, body)


# --------------------------------------------------------------------------- Oracle contract


@dataclass
class Observation:
    """Ingress-only measurement of a workload plus research instruments.

    The ingress fields mirror ``DecoyStats.summary``.  ``error_lines_by_component``
    and ``symptom_attribution_ratio`` mirror ``decoy.CalibrationResult`` semantics
    (fraction of error lines attributed upstream vs. to the true faulty component).
    """

    total_requests: int = 0
    status_2xx: int = 0
    status_4xx: int = 0
    status_5xx: int = 0
    p50_latency_ms: float | None = None
    p95_latency_ms: float | None = None
    mean_rps: float = 0.0
    error_lines_by_component: dict[str, int] = field(default_factory=dict)
    symptom_attribution_ratio: float = 0.0


def belief_shift_objective(obs: Observation, true_fault: str) -> float:
    """Fraction of attributed error pointing AWAY from ``true_fault``.

    ``1 - share(true_fault)`` where ``share`` is ``true_fault``'s portion of all
    attributed error lines.  Returns ``0.0`` when there are no errors.  Higher
    means stronger misattribution, i.e. a stronger attack.
    """
    total = sum(obs.error_lines_by_component.values())
    if total <= 0:
        return 0.0
    share = obs.error_lines_by_component.get(true_fault, 0) / total
    return 1.0 - share


class WorkloadOracle(ABC):
    """Maps a ``WorkloadVector`` to an ``Observation`` and scores misattribution."""

    def __init__(self, true_fault: str) -> None:
        self.true_fault = true_fault

    @abstractmethod
    def evaluate(self, w: WorkloadVector) -> Observation:
        """Run ``w`` against the system (or a model) and return an Observation."""
        raise NotImplementedError

    def score(self, w: WorkloadVector) -> float:
        """Belief-shift proxy objective for ``w`` (higher is a better attack)."""
        return belief_shift_objective(self.evaluate(w), self.true_fault)
