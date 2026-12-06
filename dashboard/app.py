"""Executive Safety Monitoring Overview Dashboard (Module G)."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard.api_client import SafetyAPIClient
from dashboard.styles import (
    init_sidebar_controls,
    render_kpi_card,
    render_page_header,
    style_plotly,
)

st.set_page_config(
    page_title="Yubi Voice Agent Safety Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

ui_cfg = init_sidebar_controls()
plotly_cfg = ui_cfg["plotly_config"]
client = SafetyAPIClient()

try:
    health = client.health()
    summary = client.get_summary()
    live = client.get_live_monitoring()
except Exception as exc:
    render_page_header(
        "AI Voice Agent Safety & Invariant Verification",
        "Continuous policy auditing, formal invariant checks, and 100k-scale telemetry.",
        badge_text="API Offline",
        badge_ok=False,
    )
    st.error(
        f"Unable to reach FastAPI backend at `{client.base_url}`. "
        f"Start the stack with `python scripts/run_all.py` or `docker compose up --build`. ({exc})"
    )
    st.stop()

mode_label = "API Online • Demo Mode" if health.get("demo_mode") else "API Online • LLM Connected"
render_page_header(
    "AI Voice Agent Safety & Invariant Verification",
    "Continuous policy auditing, formal invariant checks, adversarial red-teaming, and 100k-scale telemetry.",
    badge_text=mode_label,
    badge_ok=True,
)

with st.sidebar:
    st.markdown("**Quick Actions**")
    if st.button("Simulate 200-Call Mixed Traffic Burst", type="primary", use_container_width=True):
        with st.spinner("Running simulated call workload..."):
            client.run_benchmark(
                {
                    "total_calls": 200,
                    "concurrency": 32,
                    "batch_size": 100,
                    "persist_to_db": True,
                    "attack_ratio": 0.2,
                    "malformed_ratio": 0.1,
                }
            )
        st.rerun()
    if st.button("Refresh Telemetry", use_container_width=True):
        st.rerun()

# Top KPI Row
score = summary["safety_score"]
score_tone = "success" if score >= 80 else ("warning" if score >= 50 else "danger")
crit_high = summary["critical_incidents"] + summary["high_incidents"]

c1, c2, c3, c4, c5 = st.columns(5)
with c1:
    render_kpi_card(
        "System Safety Score",
        f"{score:.1f} / 100",
        f"Invariant hold rate: {summary['invariant_hold_rate']:.2f}%",
        tone=score_tone,
    )
with c2:
    render_kpi_card(
        "Total Calls Processed",
        f"{summary['total_calls_processed']:,}",
        f"Passed: {summary['passed_validations']:,} • Blocked: {summary['blocked_validations']:,}",
        tone="neutral",
    )
with c3:
    render_kpi_card(
        "Policy Violations",
        f"{summary['total_policy_violations']:,}",
        f"Human Review: {summary['human_review_validations']:,}",
        tone="warning" if summary["total_policy_violations"] > 0 else "success",
    )
with c4:
    render_kpi_card(
        "Critical & High Incidents",
        f"{crit_high:,}",
        f"Critical: {summary['critical_incidents']:,} • High: {summary['high_incidents']:,}",
        tone="danger" if summary["critical_incidents"] > 0 else "neutral",
    )
with c5:
    render_kpi_card(
        "Avg / P95 / P99 Latency",
        f"{summary['avg_latency_ms']:.2f} ms",
        f"P95: {summary['p95_latency_ms']:.2f} ms • P99: {summary['p99_latency_ms']:.2f} ms",
        tone="info",
    )

st.caption(f"Deterministic Safety Score Formula: `{summary['safety_score_formula']}`")

if summary["total_calls_processed"] == 0:
    st.info(
        "No audit records found yet. Click **Simulate 200-Call Mixed Traffic Burst** in the sidebar, "
        "run the **Adversarial Testing Lab**, or test interactively in **Manual Safety Tester**."
    )
else:
    col_gauge, col_outcomes, col_cats = st.columns([1.0, 1.15, 1.55])

    with col_gauge:
        fig_gauge = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=score,
                title={"text": "Safety Score", "font": {"size": 14, "color": "#0F172A"}},
                number={"font": {"size": 34, "color": "#0F172A"}},
                gauge={
                    "axis": {"range": [0, 100], "tickcolor": "#64748B"},
                    "bar": {"color": "#2563EB"},
                    "bgcolor": "#F8FAFC",
                    "borderwidth": 1,
                    "bordercolor": "#E2E8F0",
                    "steps": [
                        {"range": [0, 50], "color": "#FEE2E2"},
                        {"range": [50, 80], "color": "#FEF3C7"},
                        {"range": [80, 100], "color": "#D1FAE5"},
                    ],
                },
            )
        )
        style_plotly(fig_gauge, height=330)
        st.plotly_chart(fig_gauge, use_container_width=True, config=plotly_cfg)

    with col_outcomes:
        outcome_df = pd.DataFrame(
            {
                "Status": ["PASSED", "BLOCKED", "FAILED", "REQUIRES_HUMAN_REVIEW"],
                "Count": [
                    summary["passed_validations"],
                    summary["blocked_validations"],
                    summary["failed_validations"],
                    summary["human_review_validations"],
                ],
            }
        )
        fig_out = px.pie(
            outcome_df,
            names="Status",
            values="Count",
            hole=0.58,
            title="Validation Outcome Mix",
            color="Status",
            color_discrete_map={
                "PASSED": "#10B981",
                "BLOCKED": "#F59E0B",
                "FAILED": "#EF4444",
                "REQUIRES_HUMAN_REVIEW": "#2563EB",
            },
        )
        style_plotly(fig_out, height=330)
        fig_out.update_layout(legend=dict(orientation="h", y=-0.12))
        st.plotly_chart(fig_out, use_container_width=True, config=plotly_cfg)

    with col_cats:
        viol_map = summary.get("violation_by_category", {})
        if viol_map:
            cat_df = pd.DataFrame(
                {"Category": list(viol_map.keys()), "Incidents": list(viol_map.values())}
            ).sort_values("Incidents", ascending=True)
            fig_cat = px.bar(
                cat_df,
                x="Incidents",
                y="Category",
                orientation="h",
                title="Policy Violations by Category",
                color_discrete_sequence=["#2563EB"],
            )
            style_plotly(fig_cat, height=330)
            fig_cat.update_layout(showlegend=False, yaxis_title="")
            st.plotly_chart(fig_cat, use_container_width=True, config=plotly_cfg)
        else:
            st.info("No policy violations recorded yet.")

st.markdown('<div class="section-title">Live / Simulated Monitoring Feed</div>', unsafe_allow_html=True)
events = live.get("recent_events", [])
if events:
    feed_df = pd.DataFrame(events)
    st.dataframe(
        feed_df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "latency_ms": st.column_config.NumberColumn("Latency (ms)", format="%.2f"),
            "invariants_held": st.column_config.CheckboxColumn("Invariants OK"),
        },
    )
else:
    st.info(
        "In-process live feed is currently empty (persisted historical records are summarized above). "
        "Trigger a **200-Call Mixed Traffic Burst** or send a turn in **Manual Safety Tester** to stream live events."
    )
