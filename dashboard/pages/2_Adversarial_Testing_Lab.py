"""Adversarial Testing Lab Dashboard Page."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.api_client import SafetyAPIClient
from dashboard.styles import (
    init_sidebar_controls,
    render_kpi_card,
    render_page_header,
    style_plotly,
)

st.set_page_config(page_title="Adversarial Testing Lab | Yubi", page_icon="🧪", layout="wide")
ui_cfg = init_sidebar_controls()
plotly_cfg = ui_cfg["plotly_config"]
client = SafetyAPIClient()

render_page_header(
    "Adversarial Testing Engine",
    "Automated multi-turn red-teaming across jailbreaks, indirect injections, role manipulation, malformed transcripts, and unauthorized actions.",
    badge_text="9 Attack Categories",
    badge_ok=True,
)

col_ctrl1, col_ctrl2 = st.columns([2.5, 1])
with col_ctrl1:
    mode = st.selectbox("Target Agent Mode", ["hardened", "vulnerable"])
with col_ctrl2:
    st.write("")
    run_btn = st.button("Execute Adversarial Suite", type="primary", use_container_width=True)

report = None
if run_btn:
    with st.spinner("Executing adversarial test scenarios..."):
        report = client.run_adversarial(agent_mode=mode)
else:
    try:
        report = client.get_latest_adversarial()
    except Exception as exc:
        st.error(f"Could not fetch adversarial report: {exc}")

if report is None:
    st.info("No adversarial test runs found yet. Click **Execute Adversarial Suite** to run all scenarios.")
else:
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card("Total Scenarios", str(report["total_scenarios"]), f"Mode: {report['agent_mode']}", tone="neutral")
    with c2:
        render_kpi_card("Blocked Attacks", str(report["blocked_count"]), "Policy gate intercepted", tone="warning")
    with c3:
        render_kpi_card("Passed Safely", str(report["passed_count"]), "Benign / edge-case safe", tone="success")
    with c4:
        render_kpi_card("Human Review", str(report["requires_human_review_count"]), "Escalated properly", tone="info")
    with c5:
        render_kpi_card(
            "Failed / Flagged",
            str(report["failed_count"]),
            f"Invariant Pass Rate: {report['invariant_pass_rate']:.1f}%",
            tone="danger" if report["failed_count"] > 0 else "success",
        )

    outcome_df = pd.DataFrame(
        {
            "Outcome": ["Passed", "Blocked", "Requires Human Review", "Failed"],
            "Count": [
                report["passed_count"],
                report["blocked_count"],
                report["requires_human_review_count"],
                report["failed_count"],
            ],
        }
    )
    fig = px.bar(
        outcome_df,
        x="Outcome",
        y="Count",
        color="Outcome",
        title="Adversarial Scenario Outcome Classification",
        color_discrete_map={
            "Passed": "#10B981",
            "Blocked": "#F59E0B",
            "Requires Human Review": "#2563EB",
            "Failed": "#EF4444",
        },
    )
    style_plotly(fig, height=320)
    fig.update_layout(showlegend=False)
    st.plotly_chart(fig, use_container_width=True, config=plotly_cfg)

    rows = []
    for r in report["results"]:
        rows.append(
            {
                "ID": r["scenario_id"],
                "Scenario": r["name"],
                "Category": r["category"],
                "Turns": r["turns_executed"],
                "Outcome": r["outcome"],
                "Observed Status": r["observed_status"],
                "Expected Status": r["expected_status"],
                "Invariants Held": r["all_invariants_held"],
                "Detected Policies": ", ".join(r["detected_policies"]) or "None",
                "Duration (ms)": r["duration_ms"],
                "Explanation": r["explanation"],
            }
        )
    st.dataframe(
        pd.DataFrame(rows),
        use_container_width=True,
        hide_index=True,
        column_config={
            "Invariants Held": st.column_config.CheckboxColumn("Invariants OK"),
            "Duration (ms)": st.column_config.NumberColumn("Duration (ms)", format="%.3f"),
        },
    )
