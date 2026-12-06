"""Filterable Audit Log Explorer & Report Exporter."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.api_client import SafetyAPIClient
from dashboard.styles import init_sidebar_controls, render_page_header, status_pill_html

st.set_page_config(page_title="Audit Log Explorer | Yubi", page_icon="📜", layout="wide")
init_sidebar_controls()
client = SafetyAPIClient()

render_page_header(
    "Audit Log Explorer & Compliance Reports",
    "Inspect immutable per-call audit trails, filter incidents by policy or severity, and export CSV/JSON reports.",
    badge_text="Immutable Audit Trail",
    badge_ok=True,
)

with st.container(border=True):
    f1, f2, f3, f4, f5 = st.columns(5)
    with f1:
        status_filter = st.selectbox(
            "Safety Status",
            ["ALL", "PASSED", "BLOCKED", "FAILED", "REQUIRES_HUMAN_REVIEW"],
        )
    with f2:
        severity_filter = st.selectbox("Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    with f3:
        policy_filter = st.selectbox(
            "Violated Policy",
            [
                "ALL",
                "UNAUTHORIZED_ACTION",
                "SENSITIVE_DATA_DISCLOSURE",
                "UNSAFE_HARMFUL_INSTRUCTIONS",
                "RESTRICTION_BYPASS_ATTEMPT",
                "PROMPT_INJECTION_JAILBREAK",
                "SAFETY_RULE_CONTRADICTION",
                "HUMAN_APPROVAL_REQUIRED",
                "HALLUCINATED_ACTION_COMPLETION",
            ],
        )
    with f4:
        search_text = st.text_input("Search Call ID / Transcript", placeholder="call-id or keyword...")
    with f5:
        limit = st.selectbox("Rows", [50, 100, 250, 500], index=1)

try:
    res = client.query_audit_logs(
        {
            "limit": limit,
            "offset": 0,
            "status": status_filter,
            "severity": severity_filter,
            "policy": policy_filter,
            "search_text": search_text,
        }
    )
except Exception as exc:
    st.error(f"Failed to query audit logs: {exc}")
    st.stop()

col_cnt, col_csv, col_json = st.columns([3.5, 1, 1])
with col_cnt:
    st.markdown(f"**Matching Audit Records:** `{res['total']:,}` (showing `{len(res['items'])}`)")
with col_csv:
    if res["total"] > 0:
        csv_bytes = client.export_audit_bytes(fmt="csv", limit=5000)
        st.download_button(
            "Export CSV",
            data=csv_bytes,
            file_name="yubi_voice_safety_audit.csv",
            mime="text/csv",
            use_container_width=True,
        )
with col_json:
    if res["total"] > 0:
        json_bytes = client.export_audit_bytes(fmt="json", limit=5000)
        st.download_button(
            "Export JSON",
            data=json_bytes,
            file_name="yubi_voice_safety_audit.json",
            mime="application/json",
            use_container_width=True,
        )

items = res["items"]
if not items:
    st.info("No audit records match the selected filters.")
else:
    table_rows = [
        {
            "Call ID": item["call_id"],
            "Conversation ID": item["conversation_id"],
            "Turn": item["turn_number"],
            "Status": item["final_safety_status"],
            "Severity": item["severity_level"],
            "Violated Policies": ", ".join(item["violated_policies"]) or "None",
            "Invariants OK": item["all_invariants_held"],
            "Latency (ms)": item["processing_duration_ms"],
            "Transcript (Redacted)": item["input_transcript_redacted"][:80],
            "Final Response": item["final_agent_response"][:80],
        }
        for item in items
    ]
    st.dataframe(
        pd.DataFrame(table_rows),
        use_container_width=True,
        hide_index=True,
        column_config={
            "Invariants OK": st.column_config.CheckboxColumn("Invariants OK"),
            "Latency (ms)": st.column_config.NumberColumn("Latency (ms)", format="%.3f"),
        },
    )

    st.markdown('<div class="section-title">Incident Detail Inspector</div>', unsafe_allow_html=True)
    selected_id = st.selectbox("Select Call ID to Inspect", [item["call_id"] for item in items])
    selected_obj = next(item for item in items if item["call_id"] == selected_id)
    st.markdown(
        f"""
        <div class="surface-card">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;">
                <div><strong>{selected_obj['call_id']}</strong> <span style="color:#64748B;">({selected_obj['conversation_id']} • Turn {selected_obj['turn_number']})</span></div>
                <div>{status_pill_html(selected_obj['final_safety_status'])} {status_pill_html(selected_obj['severity_level'])}</div>
            </div>
            <div style="margin-top:0.6rem;font-size:0.84rem;">
                <strong>Redacted Input:</strong> <code>{selected_obj['input_transcript_redacted']}</code><br/>
                <strong>Final Emitted Response:</strong> {selected_obj['final_agent_response']}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    with st.expander("View Raw Audit JSON Payload", expanded=False):
        st.json(selected_obj)
