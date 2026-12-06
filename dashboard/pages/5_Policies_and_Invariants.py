"""Safety Policies & Formal Invariant Catalog Viewer."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from dashboard.api_client import SafetyAPIClient
from dashboard.styles import init_sidebar_controls, render_page_header

st.set_page_config(page_title="Policies & Invariants | Yubi", page_icon="📐", layout="wide")
init_sidebar_controls()
client = SafetyAPIClient()

render_page_header(
    "Configurable Safety Policies & Formal Invariants",
    "Deterministic rule registry (YAML-configured) and formal system invariants enforced on every autonomous voice call.",
    badge_text="8 Policies • 7 Invariants",
    badge_ok=True,
)

try:
    catalog = client.get_policies()
except Exception as exc:
    st.error(f"Unable to load policy catalog: {exc}")
    st.stop()

st.markdown('<div class="section-title">Active Safety Policies (Module B)</div>', unsafe_allow_html=True)
st.dataframe(pd.DataFrame(catalog["policies"]), use_container_width=True, hide_index=True)

st.markdown('<div class="section-title">Formal System Invariants (Module C)</div>', unsafe_allow_html=True)
st.dataframe(pd.DataFrame(catalog["invariants"]), use_container_width=True, hide_index=True)
