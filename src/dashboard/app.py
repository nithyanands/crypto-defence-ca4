"""
Live evidence dashboard — reads evidence/cracklab.db, auto-refreshes.
Run with: streamlit run src/dashboard/app.py

Deliberately simple (proportionate to what Task 4 needs): summary tables
and a couple of bar charts, a clear real-vs-designed split (never blended),
and a manual refresh button as the live-demo fallback if auto-refresh
misbehaves on the day.
"""

import sqlite3
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

try:
    from streamlit_autorefresh import st_autorefresh
    AUTOREFRESH_AVAILABLE = True
except ImportError:
    AUTOREFRESH_AVAILABLE = False


DB_PATH = "evidence/cracklab.db"

st.set_page_config(page_title="Crypto Defence CA4 — Evidence Dashboard", layout="wide")
st.title("Cryptographic Defence Analysis — Live Evidence Dashboard")
st.caption("B9AI106 CA ONE, Task 4 — Dictionary and Brute-Force Attack Simulation")

col1, col2 = st.columns([3, 1])
with col2:
    if st.button("🔄 Refresh now"):
        st.rerun()
    if AUTOREFRESH_AVAILABLE:
        st_autorefresh(interval=5000, key="auto_refresh")
    else:
        st.caption("Install `streamlit-autorefresh` for auto-refresh; manual button above works regardless.")

if not Path(DB_PATH).exists():
    st.warning(f"No evidence database found yet at `{DB_PATH}`. Run the pipeline first.")
    st.stop()

conn = sqlite3.connect(DB_PATH)
runs = pd.read_sql_query("SELECT * FROM runs ORDER BY id DESC", conn)
patterns = pd.read_sql_query("SELECT * FROM pattern_analysis", conn)
conn.close()

if runs.empty:
    st.info("Evidence database exists but has no runs logged yet.")
    st.stop()

# --- Top-line summary ---
st.subheader("Summary")
summary_cols = st.columns(4)
summary_cols[0].metric("Total attempts logged", len(runs))
summary_cols[1].metric("Cracked", int((runs["outcome"] == "cracked").sum()))
summary_cols[2].metric("Exhausted (not cracked)", int((runs["outcome"] == "exhausted").sum()))
summary_cols[3].metric("Errors", int((runs["outcome"] == "error").sum()))

# --- Real vs designed — kept visually separate, never blended ---
st.subheader("Real (Assessment 3) vs. Designed Dataset")
rd_tabs = st.tabs(["Real", "Designed"])
for tab, tag in zip(rd_tabs, ["real", "designed"]):
    with tab:
        subset = runs[runs["real_or_designed"] == tag]
        if subset.empty:
            st.caption(f"No {tag} hash entries logged yet.")
        else:
            st.dataframe(
                subset[["username", "algorithm", "tool", "outcome", "cracked_plaintext",
                        "throughput", "elapsed_seconds"]],
                use_container_width=True,
            )

# --- Per-algorithm / per-tool comparison ---
st.subheader("Cracking success by algorithm and tool")
if not runs.empty:
    pivot = runs.pivot_table(
        index="algorithm", columns="tool", values="outcome",
        aggfunc=lambda s: (s == "cracked").sum(), fill_value=0,
    )
    st.bar_chart(pivot)

    avg_throughput = runs.dropna(subset=["throughput"]).groupby("algorithm")["throughput"].mean()
    if not avg_throughput.empty:
        st.subheader("Average throughput by algorithm (candidates/sec)")
        st.bar_chart(avg_throughput)

# --- Cracked credentials bubble view ---
st.subheader("Cracked credentials - bubble view")
cracked = runs[runs["outcome"] == "cracked"].copy()
if cracked.empty:
    st.caption("No cracked credentials yet.")
else:
    cracked["password_length"] = cracked["cracked_plaintext"].astype(str).str.len()
    cracked["elapsed_seconds_plot"] = cracked["elapsed_seconds"].clip(lower=0.01)
    fig = px.scatter(
        cracked,
        x="elapsed_seconds_plot",
        y="algorithm",
        size="password_length",
        color="algorithm",
        hover_data={
            "username": True,
            "cracked_plaintext": True,
            "tool": True,
            "elapsed_seconds": ":.2f",
            "password_length": True,
            "elapsed_seconds_plot": False,
        },
        log_x=True,
        size_max=40,
        title="Cracked passwords: time-to-crack (easy to hard, log scale) by algorithm",
    )
    fig.update_layout(
        xaxis_title="Time to crack (seconds, log scale) - easier on the left",
        yaxis_title="Algorithm",
    )
    st.plotly_chart(fig, use_container_width=True)

# --- Pattern analysis (forensic correlation) ---
st.subheader("Password pattern analysis (cracked plaintexts only)")
if patterns.empty:
    st.caption("No pattern analysis logged yet — run `analysis.analyze_all_runs()` after cracking.")
else:
    merged = patterns.merge(runs[["id", "username", "algorithm"]], left_on="run_id", right_on="id")
    pc1, pc2 = st.columns(2)
    with pc1:
        st.caption("Password length distribution")
        st.bar_chart(merged["length"].value_counts().sort_index())
    with pc2:
        st.caption("Composition")
        comp = pd.DataFrame({
            "has_upper": [merged["has_upper"].sum()],
            "has_digit": [merged["has_digit"].sum()],
            "has_symbol": [merged["has_symbol"].sum()],
            "is_dictionary_word": [merged["is_dictionary_word"].sum()],
            "reused": [merged["reused_across_accounts"].sum()],
        }).T
        comp.columns = ["count"]
        st.bar_chart(comp)

    st.dataframe(
        merged[["username", "algorithm", "length", "is_dictionary_word",
                "substitution_pattern", "reused_across_accounts"]],
        use_container_width=True,
    )

# --- Raw evidence table (full detail, for the report/appendix) ---
with st.expander("Full raw evidence log"):
    st.dataframe(runs, use_container_width=True)
