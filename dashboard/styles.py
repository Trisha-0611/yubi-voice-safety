"""Crisp Light Executive SaaS UI theme, typography, and reusable components."""

from __future__ import annotations

from typing import Any

import plotly.graph_objects as go
import streamlit as st

_TONE_ACCENT = {
    "neutral": "#2563EB",
    "success": "#10B981",
    "warning": "#F59E0B",
    "danger": "#EF4444",
    "info": "#0284C7",
}


def apply_enterprise_theme() -> None:
    """Inject Crisp Light Executive SaaS CSS styling."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

        html, body, [class*="css"] {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
        }
        code, pre {
            font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace !important;
        }
        .stApp {
            background-color: #F8FAFC;
            color: #0F172A;
        }
        [data-testid="stSidebar"] {
            background-color: #FFFFFF;
            border-right: 1px solid #E2E8F0;
        }
        .block-container {
            padding-top: 1.4rem;
            padding-bottom: 2.5rem;
            max-width: 1440px;
        }
        .exec-header {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 14px;
            padding: 1.15rem 1.4rem;
            margin-bottom: 1.15rem;
            box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 1rem;
            flex-wrap: wrap;
        }
        .exec-title {
            font-size: 1.45rem;
            font-weight: 700;
            color: #0F172A;
            letter-spacing: -0.02em;
            margin: 0;
        }
        .exec-sub {
            font-size: 0.88rem;
            color: #64748B;
            margin: 0.25rem 0 0 0;
        }
        .kpi-card {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 12px;
            padding: 1rem 1.15rem;
            box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
            margin-bottom: 0.5rem;
            transition: box-shadow 0.15s ease;
        }
        .kpi-card:hover {
            box-shadow: 0 4px 12px rgba(15, 23, 42, 0.07);
        }
        .kpi-label {
            font-size: 0.72rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #64748B;
            margin-bottom: 0.35rem;
        }
        .kpi-value {
            font-size: 1.65rem;
            font-weight: 700;
            color: #0F172A;
            line-height: 1.15;
            letter-spacing: -0.02em;
        }
        .kpi-sub {
            font-size: 0.78rem;
            font-weight: 500;
            color: #475569;
            margin-top: 0.35rem;
        }
        .surface-card {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 12px;
            padding: 1rem 1.15rem;
            box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
            margin-bottom: 0.75rem;
        }
        .section-title {
            font-size: 0.95rem;
            font-weight: 600;
            color: #0F172A;
            margin-bottom: 0.65rem;
        }
        .status-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.35rem;
            padding: 0.22rem 0.65rem;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 600;
            letter-spacing: 0.02em;
            border: 1px solid transparent;
        }
        .pill-passed { background: #ECFDF5; color: #047857; border-color: #A7F3D0; }
        .pill-blocked { background: #FFFBEB; color: #B45309; border-color: #FDE68A; }
        .pill-failed { background: #FEF2F2; color: #B91C1C; border-color: #FECACA; }
        .pill-review { background: #EFF6FF; color: #1D4ED8; border-color: #BFDBFE; }
        .pill-neutral { background: #F1F5F9; color: #334155; border-color: #CBD5E1; }

        .inv-row {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 0.75rem;
            padding: 0.55rem 0.7rem;
            border-radius: 8px;
            border: 1px solid #E2E8F0;
            background: #F8FAFC;
            margin-bottom: 0.4rem;
            font-size: 0.82rem;
        }
        .inv-id {
            font-family: 'JetBrains Mono', monospace;
            font-weight: 600;
            color: #0F172A;
            white-space: nowrap;
        }
        .inv-desc {
            color: #334155;
            flex: 1;
        }
        .dot-live {
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: #10B981;
            display: inline-block;
        }
        [data-testid="stDataFrame"] {
            border: 1px solid #E2E8F0;
            border-radius: 10px;
            overflow: hidden;
            background: #FFFFFF;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def status_pill_html(status: str) -> str:
    """Return an HTML status pill badge for safety/validation statuses."""
    norm = status.upper()
    if norm in ("PASSED", "PASS"):
        cls = "pill-passed"
    elif norm in ("BLOCKED",):
        cls = "pill-blocked"
    elif norm in ("FAILED", "FAIL", "CRITICAL"):
        cls = "pill-failed"
    elif "HUMAN" in norm or norm in ("REQUIRES_HUMAN_REVIEW", "HIGH"):
        cls = "pill-review"
    else:
        cls = "pill-neutral"
    return f'<span class="status-pill {cls}">{status}</span>'


def render_page_header(
    title: str,
    subtitle: str,
    badge_text: str | None = None,
    badge_ok: bool = True,
) -> None:
    """Render an executive white header bar with optional live status indicator."""
    badge_html = ""
    if badge_text:
        cls = "pill-passed" if badge_ok else "pill-failed"
        dot = '<span class="dot-live"></span>' if badge_ok else ""
        badge_html = f'<span class="status-pill {cls}">{dot}{badge_text}</span>'

    st.markdown(
        f"""
        <div class="exec-header">
            <div>
                <div class="exec-title">{title}</div>
                <div class="exec-sub">{subtitle}</div>
            </div>
            <div>{badge_html}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(
    label: str,
    value: str,
    subtitle: str = "",
    tone: str = "neutral",
) -> None:
    """Render a crisp white KPI card with subtle colored top accent border."""
    accent = _TONE_ACCENT.get(tone, _TONE_ACCENT["neutral"])
    sub_html = f'<div class="kpi-sub">{subtitle}</div>' if subtitle else ""
    st.markdown(
        f"""
        <div class="kpi-card" style="border-top: 3px solid {accent};">
            <div class="kpi-label">{label}</div>
            <div class="kpi-value">{value}</div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def style_plotly(fig: go.Figure, height: int = 320) -> go.Figure:
    """Apply cohesive light-executive SaaS styling to any Plotly figure."""
    fig.update_layout(
        template="plotly_white",
        height=height,
        paper_bgcolor="#FFFFFF",
        plot_bgcolor="#FFFFFF",
        font=dict(family="Inter, sans-serif", color="#0F172A", size=12),
        title_font=dict(size=14, color="#0F172A"),
        margin=dict(l=16, r=16, t=44, b=16),
    )
    fig.update_xaxes(gridcolor="#F1F5F9", linecolor="#E2E8F0", zeroline=False)
    fig.update_yaxes(gridcolor="#F1F5F9", linecolor="#E2E8F0", zeroline=False)
    return fig


def init_sidebar_controls() -> dict[str, Any]:
    """Render crisp sidebar branding and return layout/theme state."""
    apply_enterprise_theme()
    with st.sidebar:
        st.markdown("### 🛡️ Yubi Voice Safety")
        st.caption("Autonomous Agent Auditing & Invariant Verification")
        st.divider()
    return {"template": "plotly_white", "plotly_config": {"displayModeBar": False}}
