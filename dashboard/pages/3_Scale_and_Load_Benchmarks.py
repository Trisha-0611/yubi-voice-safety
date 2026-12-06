"""Large-Scale Workload Simulation & Benchmarking Page."""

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

st.set_page_config(page_title="Scale & Load Benchmarks | Yubi", page_icon="⚡", layout="wide")
ui_cfg = init_sidebar_controls()
plotly_cfg = ui_cfg["plotly_config"]
client = SafetyAPIClient()

render_page_header(
    "Large-Scale Load Testing & 100k Call Simulation",
    "Asynchronous bounded worker-pool benchmarking with SQLite WAL batch persistence and latency percentile profiling.",
    badge_text="LOCAL_SIMULATED_BENCHMARK",
    badge_ok=True,
)

st.warning(
    "**Simulated Benchmark Scope:** Metrics below are measured from local asynchronous workload "
    "simulations against the safety pipeline and SQLite WAL storage — NOT live production telephony calls."
)

with st.form("benchmark_form"):
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        total_calls = st.select_slider(
            "Simulated Calls",
            options=[500, 1000, 5000, 10000, 25000, 50000, 100000],
            value=10000,
        )
    with c2:
        concurrency = st.slider("Async Worker Concurrency", min_value=8, max_value=256, value=64, step=8)
    with c3:
        batch_size = st.select_slider("DB Batch Size", options=[250, 500, 1000, 2500, 5000], value=1000)
    with c4:
        st.write("")
        persist_to_db = st.checkbox("Persist Audit Logs to SQLite", value=True)
    run_bench = st.form_submit_button("Run Workload Benchmark", type="primary")

latest = None
if run_bench:
    with st.spinner(f"Executing {total_calls:,} simulated voice calls..."):
        latest = client.run_benchmark(
            {
                "total_calls": total_calls,
                "concurrency": concurrency,
                "batch_size": batch_size,
                "persist_to_db": persist_to_db,
                "attack_ratio": 0.18,
                "malformed_ratio": 0.07,
            }
        )
else:
    try:
        latest = client.get_latest_benchmark()
    except Exception as exc:
        st.error(f"Unable to fetch latest benchmark: {exc}")

if latest is None:
    st.info("No benchmark runs executed yet. Configure a workload above and click **Run Workload Benchmark**.")
else:
    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        render_kpi_card(
            "Calls Processed",
            f"{latest['total_calls_processed']:,}",
            f"Errors: {latest['error_count']} ({latest['error_rate']*100:.2f}%)",
            tone="neutral",
        )
    with k2:
        render_kpi_card(
            "Throughput",
            f"{latest['throughput_calls_per_sec']:,.1f} calls/s",
            f"Elapsed: {latest['total_duration_seconds']:.2f} s",
            tone="success",
        )
    with k3:
        render_kpi_card(
            "P95 Latency",
            f"{latest['p95_latency_ms']:.3f} ms",
            f"P50: {latest['p50_latency_ms']:.3f} ms • P99: {latest['p99_latency_ms']:.3f} ms",
            tone="info",
        )
    with k4:
        render_kpi_card(
            "Violations & Invariants",
            f"{latest['policy_violations_detected']:,} caught",
            f"Invariant violations: {latest['invariant_violations']}",
            tone="warning" if latest["invariant_violations"] == 0 else "danger",
        )
    with k5:
        render_kpi_card(
            "Resource Footprint",
            f"{latest['rss_memory_mb']:.1f} MB RSS",
            f"Peak traced: {latest['peak_memory_mb']:.1f} MB • CPU: {latest['cpu_percent']:.1f}%",
            tone="neutral",
        )

    col_lat, col_hist = st.columns(2)
    with col_lat:
        lat_fig = go.Figure(
            data=[
                go.Bar(
                    x=["Avg", "P50", "P95", "P99"],
                    y=[
                        latest["avg_latency_ms"],
                        latest["p50_latency_ms"],
                        latest["p95_latency_ms"],
                        latest["p99_latency_ms"],
                    ],
                    marker_color=["#2563EB", "#10B981", "#F59E0B", "#EF4444"],
                )
            ]
        )
        lat_fig.update_layout(
            title="Latest Run Per-Call Pipeline Latency (ms)",
            yaxis_title="Milliseconds",
        )
        style_plotly(lat_fig, height=340)
        st.plotly_chart(lat_fig, use_container_width=True, config=plotly_cfg)

    with col_hist:
        history = client.get_benchmark_history(limit=20)
        if history:
            hist_df = pd.DataFrame(history)
            fig_hist = px.line(
                hist_df.iloc[::-1],
                x="total_calls_processed",
                y="throughput_calls_per_sec",
                markers=True,
                title="Throughput vs Workload Size Across Benchmark Runs",
                labels={
                    "total_calls_processed": "Simulated Calls",
                    "throughput_calls_per_sec": "Throughput (calls/sec)",
                },
                color_discrete_sequence=["#2563EB"],
            )
            style_plotly(fig_hist, height=340)
            st.plotly_chart(fig_hist, use_container_width=True, config=plotly_cfg)
