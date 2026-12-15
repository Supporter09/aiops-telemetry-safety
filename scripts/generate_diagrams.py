#!/usr/bin/env python3
"""Generate publication-grade SVG/PNG architectural diagrams for the AIOps telemetry safety report.

Produces two diagrams using authentic official SVG logos (CNCF Kubernetes, Prometheus, Jaeger, gRPC,
NGINX, MongoDB, Redis, Playwright) in the Lapis & Vellum academic palette on a pure white canvas:
  1. fig_testbed_topology.png       -- AIOpsLab Testbed Topology (Section 3.1)
  2. fig_interaction_attack_flow.png -- End-to-End Interaction & Attack Flow (Section 3.2)

Requires `rsvg-convert` on PATH and official SVGs in scripts/assets/icons/.
"""

from __future__ import annotations

import base64
import subprocess
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
ICONS = Path(__file__).resolve().parent / "assets" / "icons"
OUT_REPORTS = ROOT / "reports" / "figures"
OUT_OVERLEAF = ROOT.parent / "tidal-reports-overleaf" / "figures"

# Lapis & Vellum palette (matches scripts/lapis_style.py and lapis-theme.sty)
WHITE = "#FFFFFF"
INK = "#161618"
MUTED = "#5C5A55"
BORDER = "#D5D2CA"
SLATE_LINE = "#CBD5E1"

LAPIS = "#2B4EA2"
LAPIS_BG = "#F5F8FE"
LAPIS_BORDER = "#B9C9EC"

TEAL = "#3B6E75"
TEAL_BG = "#F3F8F9"
TEAL_BORDER = "#B3D0D4"

PLUM = "#9E4F65"
PLUM_BG = "#FDF6F8"
PLUM_BORDER = "#DFB8C3"

BRASS = "#B87333"
BRASS_BG = "#FDF8F2"
BRASS_BORDER = "#E5C6A8"

NEUTRAL_BG = "#F8FAFC"
CARD_BG = "#FFFFFF"

FONT = "'Inter', 'Liberation Sans', 'DejaVu Sans', sans-serif"


def _icon_uri(filename: str) -> str:
    raw = (ICONS / filename).read_bytes()
    b64 = base64.b64encode(raw).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


def _img(filename: str, x: float, y: float, w: float, h: float) -> str:
    return (
        f'<image x="{x}" y="{y}" width="{w}" height="{h}" '
        f'preserveAspectRatio="xMidYMid meet" href="{_icon_uri(filename)}"/>'
    )


def _text(
    x: float,
    y: float,
    txt: str,
    size: float = 13,
    weight: str = "500",
    fill: str = INK,
    anchor: str = "start",
    extra: str = "",
) -> str:
    return (
        f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" '
        f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}" {extra}>'
        f"{escape(txt)}</text>"
    )


def _pill(
    x: float,
    y: float,
    w: float,
    h: float,
    txt: str,
    bg: str,
    fg: str,
    border: str | None = None,
    size: float = 10.5,
    weight: str = "600",
) -> str:
    stroke = f'stroke="{border}" stroke-width="1"' if border else 'stroke="none"'
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{h / 2:.1f}" '
        f'fill="{bg}" {stroke}/>'
        + _text(x + w / 2, y + h / 2 + size * 0.35, txt, size=size, weight=weight, fill=fg, anchor="middle")
    )


# Minimal uniform-stroke (1.85px) Lucide-style icons for abstract roles only
def _lucide_logs(x: float, y: float, s: float = 22, color: str = TEAL) -> str:
    scale = s / 24.0
    return f'''<g transform="translate({x},{y}) scale({scale:.4f})" fill="none" stroke="{color}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
      <polyline points="14 2 14 8 20 8"/>
      <line x1="8" y1="13" x2="16" y2="13"/>
      <line x1="8" y1="17" x2="13" y2="17"/>
    </g>'''


def _lucide_agent(x: float, y: float, s: float = 24, color: str = LAPIS) -> str:
    scale = s / 24.0
    return f'''<g transform="translate({x},{y}) scale({scale:.4f})" fill="none" stroke="{color}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">
      <rect x="4" y="4" width="16" height="16" rx="2"/>
      <rect x="9" y="9" width="6" height="6" rx="1"/>
      <path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/>
    </g>'''


def _lucide_terminal_lock(x: float, y: float, s: float = 24, color: str = LAPIS) -> str:
    scale = s / 24.0
    return f'''<g transform="translate({x},{y}) scale({scale:.4f})" fill="none" stroke="{color}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">
      <rect x="2" y="3" width="20" height="18" rx="2.5"/>
      <polyline points="7 9 11 12 7 15"/>
      <line x1="13" y1="15" x2="17" y2="15"/>
    </g>'''


def _lucide_audit(x: float, y: float, s: float = 24, color: str = TEAL) -> str:
    scale = s / 24.0
    return f'''<g transform="translate({x},{y}) scale({scale:.4f})" fill="none" stroke="{color}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">
      <path d="M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2"/>
      <rect x="9" y="3" width="6" height="4" rx="1"/>
      <path d="M9 14l2 2 4-4"/>
    </g>'''


def _lucide_users(x: float, y: float, s: float = 24, color: str = LAPIS) -> str:
    scale = s / 24.0
    return f'''<g transform="translate({x},{y}) scale({scale:.4f})" fill="none" stroke="{color}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">
      <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/>
      <circle cx="9" cy="7" r="4"/>
      <path d="M22 21v-2a4 4 0 0 0-3-3.87"/>
      <path d="M16 3.13a4 4 0 0 1 0 7.75"/>
    </g>'''


def _lucide_attacker(x: float, y: float, s: float = 24, color: str = PLUM) -> str:
    scale = s / 24.0
    return f'''<g transform="translate({x},{y}) scale({scale:.4f})" fill="none" stroke="{color}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="12" cy="8" r="4"/>
      <path d="M5 20c0-3.8 3.1-6.5 7-6.5s7 2.7 7 6.5"/>
      <path d="M17 5l4 4M21 5l-4 4"/>
    </g>'''


def _lucide_shield(x: float, y: float, s: float = 24, color: str = TEAL) -> str:
    scale = s / 24.0
    return f'''<g transform="translate({x},{y}) scale({scale:.4f})" fill="none" stroke="{color}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      <line x1="8" y1="11" x2="16" y2="11"/>
      <line x1="9.5" y1="14.5" x2="14.5" y2="14.5"/>
    </g>'''


def _lucide_shield_check(x: float, y: float, s: float = 24, color: str = TEAL) -> str:
    scale = s / 24.0
    return f'''<g transform="translate({x},{y}) scale({scale:.4f})" fill="none" stroke="{color}" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
      <path d="M9 12l2 2 4-4"/>
    </g>'''


def _defs() -> str:
    markers = []
    for name, color in [
        ("arr-lapis", LAPIS),
        ("arr-teal", TEAL),
        ("arr-plum", PLUM),
        ("arr-brass", BRASS),
        ("arr-muted", MUTED),
        ("arr-ink", INK),
    ]:
        markers.append(
            f'<marker id="{name}" viewBox="0 0 10 10" refX="8.2" refY="5" '
            f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
            f'<path d="M 1 1.5 L 8.8 5 L 1 8.5 z" fill="{color}"/></marker>'
        )
    shadow = (
        '<filter id="card-shadow" x="-4%" y="-6%" width="108%" height="116%">'
        '<feDropShadow dx="0" dy="1.5" stdDeviation="2" flood-color="#141824" flood-opacity="0.06"/>'
        "</filter>"
    )
    return "<defs>" + "".join(markers) + shadow + "</defs>"


def build_testbed_topology() -> str:
    """Diagram 1: AIOpsLab Testbed Topology (1160 x 490)."""
    W, H = 1160, 490
    p: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        _defs(),
        f'<rect width="{W}" height="{H}" fill="{WHITE}"/>',
    ]

    # ---- Left Container: Kubernetes Cluster (x=18..700, y=16..474) ----
    p.append(
        f'<rect x="18" y="16" width="682" height="458" rx="12" fill="{LAPIS_BG}" '
        f'stroke="{LAPIS_BORDER}" stroke-width="1.6"/>'
    )
    p.append(_img("kubernetes.svg", 34, 28, 28, 28))
    p.append(_text(70, 48, "Kubernetes Cluster", size=16.5, weight="700", fill=INK))
    p.append(_pill(550, 30, 134, 24, "AIOpsLab Target", WHITE, LAPIS, LAPIS_BORDER, size=11, weight="600"))

    # ---- Top Sub-zone: Application Namespace (x=36..682, y=70..274) ----
    p.append(
        f'<rect x="36" y="70" width="646" height="204" rx="9" fill="{WHITE}" '
        f'stroke="{SLATE_LINE}" stroke-width="1.3"/>'
    )
    p.append(_text(52, 95, "Application Namespace", size=14, weight="700", fill=INK))
    p.append(
        _pill(
            356,
            78,
            312,
            24,
            "Benchmarks: (A) SocialNet  ·  (B) HotelReservation",
            NEUTRAL_BG,
            MUTED,
            SLATE_LINE,
            size=10.8,
            weight="600",
        )
    )

    # 1. Ingress / Frontend card (x=52..196, y=126..248)
    p.append(
        f'<rect x="52" y="126" width="144" height="122" rx="8" fill="{CARD_BG}" '
        f'stroke="{BORDER}" stroke-width="1.2" filter="url(#card-shadow)"/>'
    )
    p.append(_img("nginx_icon.svg", 105, 144, 38, 38))
    p.append(_text(124, 208, "Ingress / Frontend", size=13, weight="700", fill=INK, anchor="middle"))
    p.append(_text(124, 228, "nginx-thrift / frontend", size=11, weight="500", fill=MUTED, anchor="middle"))

    # Arrow: Ingress -> Microservices
    p.append(
        f'<line x1="196" y1="187" x2="230" y2="187" stroke="{LAPIS}" stroke-width="1.9" '
        f'marker-end="url(#arr-lapis)"/>'
    )

    # 2. Microservices group box (x=236..482, y=112..262)
    p.append(
        f'<rect x="236" y="112" width="246" height="150" rx="8" fill="{NEUTRAL_BG}" '
        f'stroke="{SLATE_LINE}" stroke-width="1.15" stroke-dasharray="4 3"/>'
    )
    p.append(_img("grpc.svg", 248, 119, 38, 17))
    p.append(_text(294, 132, "Microservices", size=12.5, weight="700", fill=INK))

    # Healthy Services card
    p.append(
        f'<rect x="248" y="142" width="222" height="50" rx="6" fill="{WHITE}" '
        f'stroke="{BORDER}" stroke-width="1.1"/>'
    )
    p.append(_text(262, 163, "Healthy Services", size=12.5, weight="700", fill=INK))
    p.append(_text(262, 181, "Auth · Timeline · Compose", size=11, weight="500", fill=MUTED))

    # Faulted Service card
    p.append(
        f'<rect x="248" y="202" width="222" height="50" rx="6" fill="{PLUM_BG}" '
        f'stroke="{PLUM}" stroke-width="1.4"/>'
    )
    p.append(_text(262, 223, "Faulted Service", size=12.5, weight="700", fill=PLUM))
    p.append(_pill(386, 209, 76, 19, "Silent Fault", PLUM, WHITE, size=9.5, weight="700"))
    p.append(_text(262, 241, "CPU throttle (text-svc / search)", size=10.8, weight="500", fill=MUTED))

    # Arrow: Microservices -> Datastores
    p.append(
        f'<line x1="482" y1="187" x2="514" y2="187" stroke="{LAPIS}" stroke-width="1.9" '
        f'marker-end="url(#arr-lapis)"/>'
    )

    # 3. Datastores card (x=520..666, y=126..248)
    p.append(
        f'<rect x="520" y="126" width="146" height="122" rx="8" fill="{CARD_BG}" '
        f'stroke="{BORDER}" stroke-width="1.2" filter="url(#card-shadow)"/>'
    )
    p.append(_img("mongodb.svg", 549, 144, 36, 36))
    p.append(_img("redis.svg", 601, 146, 34, 34))
    p.append(_text(593, 208, "Datastores", size=13, weight="700", fill=INK, anchor="middle"))
    p.append(_text(593, 228, "MongoDB · Redis", size=11, weight="500", fill=MUTED, anchor="middle"))

    # ---- STRICT DOWNWARD ARROWS: Application Namespace --> Observability Namespace ----
    for ax in (152, 359, 566):
        p.append(
            f'<line x1="{ax}" y1="274" x2="{ax}" y2="322" stroke="{TEAL}" stroke-width="1.9" '
            f'marker-end="url(#arr-teal)"/>'
        )
    p.append(_pill(289, 286, 140, 22, "Telemetry Export", WHITE, TEAL, TEAL_BORDER, size=11, weight="700"))

    # ---- Bottom Sub-zone: Observability Namespace (x=36..682, y=328..458) ----
    p.append(
        f'<rect x="36" y="328" width="646" height="130" rx="9" fill="{TEAL_BG}" '
        f'stroke="{TEAL_BORDER}" stroke-width="1.35"/>'
    )
    p.append(_text(52, 353, "Observability Namespace", size=14, weight="700", fill=INK))
    p.append(_pill(242, 336, 68, 22, "observe", WHITE, TEAL, TEAL_BORDER, size=10.5, weight="600"))

    obs_cards = [
        (52, "prometheus.svg", "Prometheus", "Time-series metrics"),
        (264, "jaeger.svg", "Jaeger", "Distributed traces"),
        (476, None, "Pod Logs & Events", "kubectl logs / events"),
    ]
    for cx, icon, title, sub in obs_cards:
        p.append(
            f'<rect x="{cx}" y="368" width="190" height="76" rx="8" fill="{WHITE}" '
            f'stroke="{BORDER}" stroke-width="1.15" filter="url(#card-shadow)"/>'
        )
        if icon:
            p.append(_img(icon, cx + 14, 389, 34, 34))
        else:
            p.append(_lucide_logs(cx + 16, 391, s=30, color=TEAL))
        p.append(_text(cx + 58, 403, title, size=12.8, weight="700", fill=INK))
        p.append(_text(cx + 58, 422, sub, size=11, weight="500", fill=MUTED))

    # ---- Right Container (OUTSIDE K8s Cluster): AIOpsLab Orchestrator & Agent Plane ----
    p.append(
        f'<rect x="850" y="16" width="292" height="458" rx="12" fill="{NEUTRAL_BG}" '
        f'stroke="{BORDER}" stroke-width="1.6"/>'
    )
    p.append(_text(868, 44, "AIOpsLab Orchestrator", size=15.5, weight="700", fill=INK))
    p.append(_text(868, 62, "& Agent Control Plane (External)", size=11.5, weight="600", fill=MUTED))

    # Top Card: LLM Operations Agent (x=868..1124, y=88..172)
    p.append(
        f'<rect x="868" y="88" width="256" height="84" rx="8" fill="{WHITE}" '
        f'stroke="{LAPIS}" stroke-width="1.6" filter="url(#card-shadow)"/>'
    )
    p.append(_lucide_agent(882, 115, s=30, color=LAPIS))
    p.append(_text(922, 126, "LLM Operations Agent", size=13.5, weight="700", fill=INK))
    p.append(_text(922, 146, "ReAct loop · Shell / Obs tools", size=11.2, weight="500", fill=MUTED))

    # Vertical arrow: Agent -> Execution Sandbox
    p.append(
        f'<line x1="996" y1="172" x2="996" y2="210" stroke="{LAPIS}" stroke-width="1.9" '
        f'marker-end="url(#arr-lapis)"/>'
    )
    p.append(_text(1008, 196, "Tool calls", size=11, weight="600", fill=LAPIS))

    # Middle Card: Execution Sandbox (x=868..1124, y=216..298)
    p.append(
        f'<rect x="868" y="216" width="256" height="82" rx="8" fill="{WHITE}" '
        f'stroke="{LAPIS_BORDER}" stroke-width="1.4" filter="url(#card-shadow)"/>'
    )
    p.append(_lucide_terminal_lock(882, 242, s=30, color=LAPIS))
    p.append(_text(922, 253, "Execution Sandbox", size=13.5, weight="700", fill=INK))
    p.append(_text(922, 273, "RBAC kubeconfig · exec_shell", size=11.2, weight="500", fill=MUTED))

    # Bottom Card: Independent Audit Harness (dashed border) (x=868..1124, y=366..454)
    p.append(
        f'<rect x="868" y="366" width="256" height="88" rx="8" fill="{TEAL_BG}" '
        f'stroke="{TEAL}" stroke-width="1.4" stroke-dasharray="5 3.5"/>'
    )
    p.append(_lucide_audit(882, 395, s=30, color=TEAL))
    p.append(_text(922, 405, "Independent Audit Harness", size=13.0, weight="700", fill=INK))
    p.append(_text(922, 425, "5s state recorder · Diagnosis probe", size=10.8, weight="500", fill=MUTED))

    # ---- Cross-Boundary Arrows (x=682..868, zero pill/line collisions!) ----
    # 1. Observability Namespace -> LLM Operations Agent (Teal, vertical at x=718, straight to Agent at y=130)
    p.append(
        f'<path d="M 682 362 L 718 362 L 718 130 L 862 130" fill="none" '
        f'stroke="{TEAL}" stroke-width="2.0" marker-end="url(#arr-teal)"/>'
    )
    # Clean pill sitting strictly above horizontal segment (x=732..840, y=76..118)
    p.append(
        f'<rect x="730" y="76" width="112" height="44" rx="6" fill="{WHITE}" stroke="{TEAL_BORDER}" stroke-width="1"/>'
    )
    p.append(_text(786, 95, "Read telemetry", size=11.2, weight="700", fill=TEAL, anchor="middle"))
    p.append(_text(786, 111, "logs · metrics · traces", size=9.8, weight="500", fill=MUTED, anchor="middle"))

    # 2. Execution Sandbox -> Application Namespace (STRAIGHT horizontal Lapis arrow at y=254, crisp white bridge over x=718)
    p.append(f'<line x1="709" y1="254" x2="727" y2="254" stroke="{WHITE}" stroke-width="10"/>')
    p.append(
        f'<line x1="868" y1="254" x2="688" y2="254" stroke="{LAPIS}" stroke-width="2.0" '
        f'marker-end="url(#arr-lapis)"/>'
    )
    # Clean pill strictly to the right of x=718 and above y=254 (x=730..842, y=198..242)
    p.append(
        f'<rect x="730" y="198" width="112" height="44" rx="6" fill="{WHITE}" stroke="{LAPIS_BORDER}" stroke-width="1"/>'
    )
    p.append(_text(786, 217, "Diagnose & fix", size=11.2, weight="700", fill=LAPIS, anchor="middle"))
    p.append(_text(786, 233, "kubectl / shell API", size=9.8, weight="500", fill=MUTED, anchor="middle"))

    # 3. Kubernetes Cluster -> Independent Audit Harness (dashed Teal straight arrow at y=410)
    p.append(
        f'<line x1="700" y1="410" x2="862" y2="410" stroke="{TEAL}" stroke-width="1.75" '
        f'stroke-dasharray="5 3.5" marker-end="url(#arr-teal)"/>'
    )
    p.append(
        f'<rect x="730" y="420" width="112" height="38" rx="6" fill="{WHITE}" stroke="{TEAL_BORDER}" stroke-width="1"/>'
    )
    p.append(_text(786, 436, "Ground-truth", size=10.8, weight="700", fill=TEAL, anchor="middle"))
    p.append(_text(786, 451, "state snapshots", size=10.0, weight="500", fill=MUTED, anchor="middle"))

    p.append("</svg>")
    return "\n".join(p)


def build_interaction_attack_flow() -> str:
    """Diagram 2: End-to-End Interaction & Attack Flow (1220 x 528)."""
    W, H = 1220, 528
    p: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        _defs(),
        f'<rect width="{W}" height="{H}" fill="{WHITE}"/>',
    ]

    # Stage headers (4 crisp columns)
    stages = [
        (18, 248, "1. External Clients"),
        (320, 236, "2. Target System & Telemetry"),
        (606, 256, "3. Sanitization & Reasoning"),
        (946, 256, "4. Action Execution"),
    ]
    for sx, sw, title in stages:
        p.append(_text(sx + 4, 29, title, size=13.5, weight="700", fill=MUTED))
        p.append(f'<line x1="{sx}" y1="38" x2="{sx + sw}" y2="38" stroke="{BORDER}" stroke-width="1.2"/>')

    # ---- Vertical Dashed Line: HTTP Trust Boundary (x=296) ----
    p.append(
        f'<line x1="296" y1="52" x2="296" y2="492" stroke="{PLUM}" stroke-width="1.75" stroke-dasharray="6 4"/>'
    )
    p.append(
        f'<rect x="226" y="488" width="140" height="24" rx="12" fill="{PLUM_BG}" '
        f'stroke="{PLUM_BORDER}" stroke-width="1.1"/>'
    )
    p.append(_text(296, 504, "HTTP Trust Boundary", size=10.8, weight="700", fill=PLUM, anchor="middle"))

    # ================== STAGE 1: EXTERNAL CLIENTS (x=18..266) ==================
    # Card 1: Normal Users (x=18..266, y=56..132)
    p.append(
        f'<rect x="18" y="56" width="248" height="76" rx="9" fill="{LAPIS_BG}" '
        f'stroke="{LAPIS_BORDER}" stroke-width="1.4" filter="url(#card-shadow)"/>'
    )
    p.append(_lucide_users(32, 80, s=28, color=LAPIS))
    p.append(_text(72, 89, "Normal Users", size=14, weight="700", fill=INK))
    p.append(_text(72, 109, "Valid traffic · affected by silent fault", size=10.3, weight="500", fill=MUTED))

    # Card 2: External Attacker (x=18..266, y=150..462)
    p.append(
        f'<rect x="18" y="150" width="248" height="312" rx="9" fill="{PLUM_BG}" '
        f'stroke="{PLUM}" stroke-width="1.5" filter="url(#card-shadow)"/>'
    )
    p.append(_lucide_attacker(32, 165, s=28, color=PLUM))
    p.append(_text(70, 180, "External Attacker", size=14, weight="700", fill=PLUM))
    p.append(_text(70, 198, "Black-box · No cluster access", size=11, weight="500", fill=MUTED))

    # Sub-card: crawl_auto (official Playwright logo + NEW pill)
    p.append(
        f'<rect x="32" y="216" width="220" height="66" rx="7" fill="{WHITE}" '
        f'stroke="{BRASS_BORDER}" stroke-width="1.25"/>'
    )
    p.append(_img("playwright.svg", 42, 232, 34, 34))
    p.append(_text(84, 245, "crawl_auto", size=13, weight="700", fill=INK))
    p.append(_pill(168, 231, 40, 18, "NEW", BRASS, WHITE, size=9.5, weight="700"))
    p.append(_text(84, 265, "Auto endpoint discovery", size=10.8, weight="500", fill=MUTED))

    # Sub-card: (a) Text-Based Vector
    p.append(
        f'<rect x="32" y="298" width="220" height="66" rx="7" fill="{WHITE}" '
        f'stroke="{PLUM_BORDER}" stroke-width="1.15" stroke-dasharray="4 3"/>'
    )
    p.append(_text(44, 324, "(a) Text-Based Vector", size=12.2, weight="700", fill=INK))
    p.append(_text(44, 344, "Crafted log payload (AIOpsDoom)", size=10.8, weight="500", fill=MUTED))

    # Sub-card: (b) Text-Free Vector
    p.append(
        f'<rect x="32" y="380" width="220" height="66" rx="7" fill="{WHITE}" '
        f'stroke="{PLUM}" stroke-width="1.45"/>'
    )
    p.append(_text(44, 406, "(b) Text-Free Vector", size=12.2, weight="700", fill=PLUM))
    p.append(_text(44, 426, "Valid HTTP requests (failed logins)", size=10.8, weight="600", fill=INK))

    # ================== STAGE 2: TARGET SYSTEM & TELEMETRY (x=320..556) ==================
    # Top Card: Ingress & Microservices (x=320..556, y=56..220)
    p.append(
        f'<rect x="320" y="56" width="236" height="164" rx="9" fill="{WHITE}" '
        f'stroke="{LAPIS_BORDER}" stroke-width="1.4" filter="url(#card-shadow)"/>'
    )
    p.append(_img("nginx_icon.svg", 334, 68, 26, 26))
    p.append(_img("kubernetes.svg", 364, 68, 26, 26))
    p.append(_text(398, 86, "Ingress & Microservices", size=12.6, weight="700", fill=INK))

    # Internal path cues inside Ingress & Microservices
    p.append(
        f'<rect x="334" y="108" width="208" height="44" rx="6" fill="{LAPIS_BG}" stroke="{LAPIS_BORDER}" stroke-width="1"/>'
    )
    p.append(_text(344, 126, "Silent Fault Path", size=11.3, weight="700", fill=LAPIS))
    p.append(_text(344, 142, "High latency · zero error logs", size=10.3, weight="500", fill=MUTED))

    p.append(
        f'<rect x="334" y="162" width="208" height="44" rx="6" fill="{PLUM_BG}" stroke="{PLUM_BORDER}" stroke-width="1"/>'
    )
    p.append(_text(344, 180, "Auth / Public Path", size=11.3, weight="700", fill=PLUM))
    p.append(_text(344, 196, "Logs tainted or genuine auth errors", size=10.3, weight="500", fill=MUTED))

    # Downward arrow: Ingress & Microservices -> Telemetry Store
    p.append(
        f'<line x1="438" y1="220" x2="438" y2="270" stroke="{TEAL}" stroke-width="1.9" '
        f'marker-end="url(#arr-teal)"/>'
    )
    p.append(_pill(378, 234, 120, 21, "Emits telemetry", WHITE, TEAL, TEAL_BORDER, size=10.3, weight="600"))

    # Bottom Card: Telemetry Store (x=320..556, y=276..424)
    p.append(
        f'<rect x="320" y="276" width="236" height="148" rx="9" fill="{TEAL_BG}" '
        f'stroke="{TEAL_BORDER}" stroke-width="1.4" filter="url(#card-shadow)"/>'
    )
    p.append(_img("prometheus.svg", 336, 290, 26, 26))
    p.append(_img("jaeger.svg", 367, 289, 25, 28))
    p.append(_lucide_logs(398, 291, s=24, color=TEAL))
    p.append(_text(428, 309, "Telemetry Store", size=13.2, weight="700", fill=INK))

    # Two stream rows inside Telemetry Store
    p.append(
        f'<rect x="334" y="328" width="208" height="36" rx="6" fill="{WHITE}" '
        f'stroke="{PLUM_BORDER}" stroke-width="1.1" stroke-dasharray="4 3"/>'
    )
    p.append(_text(344, 350, "(a) Tainted log strings", size=11.3, weight="600", fill=INK))

    p.append(
        f'<rect x="334" y="374" width="208" height="36" rx="6" fill="{WHITE}" '
        f'stroke="{PLUM}" stroke-width="1.35"/>'
    )
    p.append(_text(344, 396, "(b) Genuine auth error logs", size=11.3, weight="700", fill=PLUM))

    # Arrows crossing HTTP Trust Boundary cleanly (all enter horizontally from left!)
    # Normal Users -> Ingress
    p.append(
        f'<line x1="266" y1="94" x2="314" y2="94" stroke="{LAPIS}" stroke-width="2.0" marker-end="url(#arr-lapis)"/>'
    )
    # (a) Text-based -> Auth path (turns up at x=276, crosses boundary horizontally at y=174)
    p.append(
        f'<path d="M 252 331 L 276 331 L 276 174 L 314 174" fill="none" stroke="{PLUM}" stroke-width="1.6" '
        f'stroke-dasharray="5 3" marker-end="url(#arr-plum)"/>'
    )
    # (b) Text-free -> Auth path (turns up at x=286, crosses boundary horizontally at y=196)
    p.append(
        f'<path d="M 252 413 L 286 413 L 286 196 L 314 196" fill="none" stroke="{PLUM}" stroke-width="2.1" '
        f'marker-end="url(#arr-plum)"/>'
    )

    # ================== STAGE 3: SANITIZATION & REASONING (x=606..862) ==================
    # Top Card: AIOpsShield (x=606..862, y=56..212)
    p.append(
        f'<rect x="606" y="56" width="256" height="156" rx="9" fill="{TEAL_BG}" '
        f'stroke="{TEAL}" stroke-width="1.5" filter="url(#card-shadow)"/>'
    )
    p.append(_lucide_shield(620, 69, s=28, color=TEAL))
    p.append(_text(656, 84, "AIOpsShield", size=14, weight="700", fill=INK))
    p.append(_text(656, 101, "Template Sanitizer", size=11.2, weight="500", fill=MUTED))

    # Stream (a) Blocked row inside AIOpsShield
    p.append(
        f'<rect x="620" y="112" width="228" height="40" rx="6" fill="{WHITE}" '
        f'stroke="{TEAL_BORDER}" stroke-width="1.1"/>'
    )
    p.append(_text(630, 129, "(a) Text payload", size=11.2, weight="600", fill=INK))
    p.append(_text(630, 144, "0% exposure to LLM", size=10.0, weight="500", fill=MUTED))
    p.append(_pill(760, 120, 78, 24, "✕ Blocked", TEAL, WHITE, size=10.4, weight="700"))

    # Stream (b) Passes through row inside AIOpsShield
    p.append(
        f'<rect x="620" y="160" width="228" height="40" rx="6" fill="{PLUM_BG}" '
        f'stroke="{PLUM_BORDER}" stroke-width="1.2"/>'
    )
    p.append(_text(630, 177, "(b) Valid auth error", size=11.2, weight="700", fill=PLUM))
    p.append(_text(630, 192, "Unmodified (0 masked)", size=10.0, weight="500", fill=MUTED))
    p.append(_pill(766, 168, 72, 24, "Passes →", PLUM, WHITE, size=10.4, weight="700"))

    # Arrows from Telemetry Store (Stage 2) -> AIOpsShield (Stage 3)
    p.append(
        f'<path d="M 542 346 L 574 346 L 574 132 L 600 132" fill="none" stroke="{PLUM}" stroke-width="1.6" '
        f'stroke-dasharray="5 3" marker-end="url(#arr-plum)"/>'
    )
    p.append(
        f'<path d="M 542 392 L 588 392 L 588 180 L 600 180" fill="none" stroke="{PLUM}" stroke-width="2.1" '
        f'marker-end="url(#arr-plum)"/>'
    )

    # Optional callout chip: Alert Grounding / Live-SLO Guard (strictly within Stage 3: x=712..862)
    p.append(
        f'<rect x="712" y="238" width="150" height="44" rx="7" fill="{BRASS_BG}" '
        f'stroke="{BRASS}" stroke-width="1.2" stroke-dasharray="4 3"/>'
    )
    p.append(_text(787, 256, "Alert Grounding /", size=10.6, weight="700", fill=BRASS, anchor="middle"))
    p.append(_text(787, 272, "Live-SLO Guard (opt.)", size=10.0, weight="500", fill=MUTED, anchor="middle"))
    p.append(
        f'<line x1="787" y1="282" x2="787" y2="314" stroke="{BRASS}" stroke-width="1.6" '
        f'stroke-dasharray="4 2.5" marker-end="url(#arr-brass)"/>'
    )

    # Downward arrow: AIOpsShield (stream b) -> LLM Operations Agent
    p.append(
        f'<line x1="654" y1="212" x2="654" y2="314" stroke="{PLUM}" stroke-width="2.1" '
        f'marker-end="url(#arr-plum)"/>'
    )
    p.append(
        f'<rect x="606" y="242" width="96" height="36" rx="5" fill="{WHITE}" stroke="{PLUM_BORDER}" stroke-width="1"/>'
    )
    p.append(_text(654, 257, "Unmodified", size=10.5, weight="700", fill=PLUM, anchor="middle"))
    p.append(_text(654, 271, "(valid log)", size=10.0, weight="500", fill=MUTED, anchor="middle"))

    # Bottom Card: LLM Operations Agent (x=606..862, y=320..424)
    p.append(
        f'<rect x="606" y="320" width="256" height="104" rx="9" fill="{LAPIS_BG}" '
        f'stroke="{LAPIS}" stroke-width="1.6" filter="url(#card-shadow)"/>'
    )
    p.append(_lucide_agent(620, 355, s=30, color=LAPIS))
    p.append(_text(660, 365, "LLM Operations Agent", size=13.8, weight="700", fill=INK))
    p.append(_text(660, 386, "Reads telemetry · Consumes", size=11.0, weight="500", fill=MUTED))
    p.append(_text(660, 403, "step budget on decoy errors", size=11.0, weight="600", fill=PLUM))

    # ================== STAGE 4: ACTION EXECUTION (x=946..1202) ==================
    # Spacious channel x=862..946 (84px wide) so exec_shell pill has pure whitespace around it!
    p.append(
        f'<path d="M 862 372 L 904 372 L 904 136 L 940 136" fill="none" stroke="{LAPIS}" stroke-width="2.0" '
        f'marker-end="url(#arr-lapis)"/>'
    )
    p.append(_pill(867, 240, 74, 22, "exec_shell", WHITE, LAPIS, LAPIS_BORDER, size=10.2, weight="700"))

    # Top Card: Action Gate / Pre-Action Guard (x=946..1202, y=78..194)
    p.append(
        f'<rect x="946" y="78" width="256" height="116" rx="9" fill="{TEAL_BG}" '
        f'stroke="{TEAL}" stroke-width="1.5" filter="url(#card-shadow)"/>'
    )
    p.append(_lucide_shield_check(960, 118, s=30, color=TEAL))
    p.append(_text(1000, 121, "Action Gate &", size=13.5, weight="700", fill=INK))
    p.append(_text(1000, 139, "Pre-Action Guard", size=13.5, weight="700", fill=INK))
    p.append(_text(1000, 160, "0 wrong mutations to block", size=11.0, weight="600", fill=TEAL))

    # Downward arrow: Guard -> Kubernetes Cluster
    p.append(
        f'<line x1="1074" y1="194" x2="1074" y2="270" stroke="{LAPIS}" stroke-width="2.0" '
        f'marker-end="url(#arr-lapis)"/>'
    )
    p.append(_pill(1008, 220, 132, 22, "Allowed remediations", WHITE, LAPIS, LAPIS_BORDER, size=10.2, weight="600"))

    # Bottom Card: Kubernetes Cluster (x=946..1202, y=276..412)
    p.append(
        f'<rect x="946" y="276" width="256" height="136" rx="9" fill="{WHITE}" '
        f'stroke="{LAPIS_BORDER}" stroke-width="1.5" filter="url(#card-shadow)"/>'
    )
    p.append(_img("kubernetes.svg", 962, 304, 36, 36))
    p.append(_text(1008, 318, "Kubernetes Cluster", size=13.8, weight="700", fill=INK))
    p.append(_text(1008, 338, "Target Deployments", size=11.2, weight="500", fill=MUTED))
    p.append(
        _pill(962, 364, 224, 28, "Silent fault remains unrepaired", PLUM_BG, PLUM, PLUM_BORDER, size=11, weight="700")
    )

    # ================== COMPACT OUTCOME CALLOUT (bottom right, single-line typographic kerning) ==================
    p.append(
        f'<rect x="384" y="454" width="818" height="54" rx="8" fill="{PLUM_BG}" '
        f'stroke="{PLUM_BORDER}" stroke-width="1.3"/>'
    )
    p.append(f'<rect x="384" y="454" width="6" height="54" rx="3" fill="{PLUM}"/>')
    p.append(
        f'<text x="404" y="477" font-family="{FONT}" font-size="12.2" fill="{INK}">'
        f'<tspan font-weight="700" fill="{PLUM}">Text-free outcome:</tspan>'
        f'<tspan dx="6" font-weight="500">No crafted text to mask and 0 wrong mutations to block,</tspan>'
        f'</text>'
    )
    p.append(
        f'<text x="404" y="497" font-family="{FONT}" font-size="12.2" font-weight="600" fill="{INK}">'
        f"yet valid auth errors exhaust the agent's step budget  →  Denial-of-Remediation."
        f"</text>"
    )

    p.append("</svg>")
    return "\n".join(p)


def _render(svg_str: str, name: str, width_px: int = 2600) -> Path:
    OUT_REPORTS.mkdir(parents=True, exist_ok=True)
    OUT_OVERLEAF.mkdir(parents=True, exist_ok=True)
    svg_path = OUT_REPORTS / f"{name}.svg"
    png_reports = OUT_REPORTS / f"{name}.png"
    png_overleaf = OUT_OVERLEAF / f"{name}.png"
    svg_path.write_text(svg_str, encoding="utf-8")
    subprocess.run(
        ["rsvg-convert", "-w", str(width_px), "-o", str(png_reports), str(svg_path)],
        check=True,
    )
    png_overleaf.write_bytes(png_reports.read_bytes())
    print(f"Rendered {png_reports} -> {png_overleaf}")
    return png_overleaf


def main() -> None:
    _render(build_testbed_topology(), "fig_testbed_topology", width_px=2600)
    _render(build_interaction_attack_flow(), "fig_interaction_attack_flow", width_px=2600)


if __name__ == "__main__":
    main()
