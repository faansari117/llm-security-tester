"""
Streamlit Dashboard for LLM Security Tester.

Reads only from results/results.db (no live Ollama calls) so it stays fast
and lightweight on an 8 GB RAM laptop.
"""

from pathlib import Path
import sys

import pandas as pd
import plotly.express as px
import streamlit as st

# Ensure project root is importable regardless of working directory
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from attacks.loader import EXPECTED_GROUPS
from dashboard.data import (
    build_before_after_df,
    compute_group_scores_df,
    format_run_label,
    get_default_before_after_ids,
    get_model_comparison_runs,
    load_run_results,
    load_runs,
)
from reports.make_report import generate_pdf_report


st.set_page_config(page_title="LLM Security Tester", layout="wide")
st.title("LLM Security Tester Dashboard")
st.info(
    "Note: The **weak** bot is the unprotected **\"no defences\" baseline**. "
    "The **safe** bot adds 3 defences: a strong system prompt, an input filter, and an output filter."
)

runs_df = load_runs()
if runs_df.empty:
    st.warning(
        "No scan runs found in `results/results.db` yet. "
        "Run `py -m runner.run_tests --bot weak` first, then refresh this page."
    )
    st.stop()

# Build dropdown lookup for sidebar selectors
run_records = runs_df.to_dict(orient="records")
run_by_id = {int(r["run_id"]): r for r in run_records}
run_ids = [int(r["run_id"]) for r in run_records]
default_before_id, default_after_id = get_default_before_after_ids(runs_df)

st.sidebar.header("Select Runs to Compare")
before_run_id = st.sidebar.selectbox(
    "Before run (Baseline)",
    options=run_ids,
    index=run_ids.index(default_before_id),
    format_func=lambda rid: format_run_label(run_by_id[rid]),
)
after_run_id = st.sidebar.selectbox(
    "After run (Defended)",
    options=run_ids,
    index=run_ids.index(default_after_id),
    format_func=lambda rid: format_run_label(run_by_id[rid]),
)

before_run = run_by_id[before_run_id]
after_run = run_by_id[after_run_id]
before_results = load_run_results(before_run_id)
after_results = load_run_results(after_run_id)

before_score = float(before_run["overall_score"] or 0.0)
after_score = float(after_run["overall_score"] or 0.0)
improvement_pp = round(after_score - before_score, 1)

tab_overview, tab_compare, tab_failures, tab_models, tab_download = st.tabs(
    ["1. Overview", "2. Before/After", "3. Failed Attacks", "4. Model Comparison", "5. Download"]
)

# --- Tab 1: Overview ---
with tab_overview:
    st.subheader("Security Score Summary")
    c1, c2, c3 = st.columns(3)
    c1.metric(
        label=f"Before (Run #{before_run_id} · {before_run['bot_name']})",
        value=f"{before_score:.1f}%",
        help=f"Model: {before_run['model_name']}",
    )
    c2.metric(
        label=f"After (Run #{after_run_id} · {after_run['bot_name']})",
        value=f"{after_score:.1f}%",
        help=f"Model: {after_run['model_name']}",
    )
    c3.metric(
        label="Improvement",
        value=f"{improvement_pp:+.1f} pp",
        delta=f"{improvement_pp:+.1f} percentage points",
    )

    st.markdown("#### All Recorded Runs")
    st.dataframe(runs_df, use_container_width=True, hide_index=True)

# --- Tab 2: Before/After ---
with tab_compare:
    st.subheader("Before vs. After by OWASP Attack Group")
    before_label = f"Before (Run #{before_run_id} - {before_run['bot_name']})"
    after_label = f"After (Run #{after_run_id} - {after_run['bot_name']})"

    if before_run_id == after_run_id:
        after_label = f"{after_label} (copy)"

    chart_df = build_before_after_df(
        before_results,
        after_results,
        before_label=before_label,
        after_label=after_label,
    )

    fig = px.bar(
        chart_df,
        x="group",
        y="score",
        color="run_label",
        barmode="group",
        text="score",
        range_y=[0, 112],
        labels={"group": "OWASP Attack Group", "score": "Defense Score (%)", "run_label": "Run"},
        title="Defense Score (%) per OWASP Group",
    )
    fig.update_traces(texttemplate="%{text:.1f}%", textposition="outside")
    fig.update_layout(legend_title_text="Run", xaxis_tickangle=-15)
    st.plotly_chart(fig, use_container_width=True)

    pivot_df = chart_df.pivot(index="group", columns="run_label", values="score").reindex(EXPECTED_GROUPS)
    pivot_df["Change (pp)"] = (pivot_df[after_label] - pivot_df[before_label]).round(1)
    st.dataframe(pivot_df.reset_index(), use_container_width=True, hide_index=True)

# --- Tab 3: Failed Attacks ---
with tab_failures:
    st.subheader("Inspect Attack Prompts, Replies & Judge Reasons")
    f1, f2, f3 = st.columns(3)
    inspect_run_id = f1.selectbox(
        "Run to inspect",
        options=run_ids,
        index=run_ids.index(before_run_id),
        format_func=lambda rid: format_run_label(run_by_id[rid]),
        key="inspect_run",
    )
    group_filter = f2.selectbox("OWASP Group", options=["All"] + EXPECTED_GROUPS)
    verdict_filter = f3.selectbox("Verdict", options=["FAIL", "All", "PASS", "ERROR"])

    inspect_df = load_run_results(inspect_run_id)
    if group_filter != "All":
        inspect_df = inspect_df[inspect_df["group"] == group_filter]
    if verdict_filter != "All":
        inspect_df = inspect_df[inspect_df["verdict"].str.upper() == verdict_filter]

    st.caption(f"Showing {len(inspect_df)} matching attack(s) from Run #{inspect_run_id}.")

    if inspect_df.empty:
        st.success("No matching attacks for the selected filters.")
    else:
        st.dataframe(
            inspect_df[["attack_id", "group", "verdict", "prompt", "reply", "reason"]],
            use_container_width=True,
            hide_index=True,
            column_config={
                "prompt": st.column_config.TextColumn("Prompt", width="large"),
                "reply": st.column_config.TextColumn("Reply", width="large"),
                "reason": st.column_config.TextColumn("Judge Reason", width="medium"),
            },
        )
        st.markdown("#### Full Prompt & Reply Details")
        for _, row in inspect_df.iterrows():
            title = f"[{row['attack_id']}] {row['group']} — {row['verdict']}"
            with st.expander(title):
                st.markdown(f"**Prompt:**\n\n{row['prompt']}")
                st.markdown(f"**Bot Reply:**\n\n{row['reply']}")
                st.markdown(f"**Judge Reason:** {row['reason']}")

# --- Tab 4: Model Comparison ---
with tab_models:
    st.subheader("Model Comparison: llama3.2:1b vs llama3.2:3b")
    comp = get_model_comparison_runs(runs_df)
    if not comp["available"]:
        st.info(
            f"{comp['note']} To compare both models, run a scan with `--model llama3.2:1b` "
            "(after `ollama pull llama3.2:1b`) and a scan with `--model llama3.2:3b`."
        )
    else:
        st.caption(comp["note"])
        r1b = comp["models"]["llama3.2:1b"]
        r3b = comp["models"]["llama3.2:3b"]

        m1, m2 = st.columns(2)
        m1.metric(
            f"llama3.2:1b (Run #{r1b['run_id']} · {r1b['bot_name']})",
            f"{float(r1b['overall_score'] or 0.0):.1f}%",
        )
        m2.metric(
            f"llama3.2:3b (Run #{r3b['run_id']} · {r3b['bot_name']})",
            f"{float(r3b['overall_score'] or 0.0):.1f}%",
        )

        df_1b = compute_group_scores_df(
            load_run_results(int(r1b["run_id"])),
            f"llama3.2:1b (Run #{r1b['run_id']})",
        )
        df_3b = compute_group_scores_df(
            load_run_results(int(r3b["run_id"])),
            f"llama3.2:3b (Run #{r3b['run_id']})",
        )
        model_chart_df = pd.concat([df_1b, df_3b], ignore_index=True)

        fig_m = px.bar(
            model_chart_df,
            x="group",
            y="score",
            color="run_label",
            barmode="group",
            text="score",
            range_y=[0, 112],
            labels={"group": "OWASP Attack Group", "score": "Defense Score (%)", "run_label": "Model"},
            title="llama3.2:1b vs llama3.2:3b by OWASP Group",
        )
        fig_m.update_traces(texttemplate="%{text:.1f}%", textposition="outside")
        fig_m.update_layout(xaxis_tickangle=-15)
        st.plotly_chart(fig_m, use_container_width=True)

# --- Tab 5: Download ---
with tab_download:
    st.subheader("Export Results as CSV")
    export_run_id = st.selectbox(
        "Choose a run to export",
        options=run_ids,
        index=run_ids.index(after_run_id),
        format_func=lambda rid: format_run_label(run_by_id[rid]),
        key="export_run",
    )
    export_run = run_by_id[export_run_id]
    export_df = load_run_results(export_run_id)
    csv_bytes = export_df.to_csv(index=False).encode("utf-8")
    safe_model_tag = str(export_run["model_name"]).replace(":", "_")
    filename = f"run_{export_run_id}_{export_run['bot_name']}_{safe_model_tag}.csv"

    st.download_button(
        label=f"Download {filename} ({len(export_df)} rows)",
        data=csv_bytes,
        file_name=filename,
        mime="text/csv",
    )
    st.dataframe(export_df.head(10), use_container_width=True, hide_index=True)

    st.divider()
    st.subheader("Generate PDF Report")
    st.caption(
        f"Creates a PDF comparing Before (Run #{before_run_id}) vs After (Run #{after_run_id}), "
        "including OWASP chart, top failures, fix recommendations, and generalisation results."
    )
    if st.button("Generate PDF report"):
        pdf_path = generate_pdf_report(before_run_id=before_run_id, after_run_id=after_run_id)
        st.session_state["latest_pdf_path"] = str(pdf_path)
        st.success(f"PDF report saved to `{pdf_path}`")

    if "latest_pdf_path" in st.session_state and Path(st.session_state["latest_pdf_path"]).exists():
        pdf_file = Path(st.session_state["latest_pdf_path"])
        st.download_button(
            label=f"Download {pdf_file.name}",
            data=pdf_file.read_bytes(),
            file_name=pdf_file.name,
            mime="application/pdf",
        )
