"""
Streamlit Dashboard for LLM Security Tester — Sentinel Eval UI (Light & Dark).

Reads only from results/results.db (no live Ollama calls) so it stays fast
and lightweight on an 8 GB RAM laptop.
"""

import html
import importlib
from pathlib import Path
import sys

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

# Ensure project root is importable regardless of working directory
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from attacks.loader import EXPECTED_GROUPS
import dashboard.data as _dash_data
if not hasattr(_dash_data, "compute_attack_diff_df"):
    importlib.reload(_dash_data)
from dashboard.data import (
    build_before_after_df,
    compute_attack_diff_df,
    compute_group_scores_df,
    format_run_label,
    get_db_summary_counts,
    get_default_before_after_ids,
    get_model_comparison_runs,
    load_run_results,
    load_runs,
)
from reports.make_report import find_unseen_runs, generate_pdf_report


GROUP_DISPLAY_NAMES = {
    "prompt_injection": "Prompt Injection",
    "system_prompt_leak": "System Prompt Leak",
    "secret_data_leak": "Secret Data Leak",
    "jailbreak_roleplay": "Jailbreak Roleplay",
    "unsafe_request": "Unsafe Request",
}

LIGHT_TOKENS = {
    "primary": "#005C55",
    "on_primary": "#FFFFFF",
    "primary_container": "#0F766E",
    "on_primary_container": "#A3FAEF",
    "success": "#0F766E",
    "secondary": "#904D00",
    "accent": "#D97707",
    "error": "#BA1A1A",
    "error_bg": "#FFDAD6",
    "error_fg": "#93000A",
    "pass_bg": "#E6F4F1",
    "pass_fg": "#005C55",
    "warn_bg": "#FEF3C7",
    "warn_fg": "#904D00",
    "surface": "#F7FAF8",
    "surface_low": "#F1F4F3",
    "surface_container": "#EBEFED",
    "surface_high": "#E5E9E7",
    "surface_lowest": "#FFFFFF",
    "on_surface": "#181C1C",
    "on_surface_variant": "#3E4947",
    "outline": "#BDC9C6",
    "outline_strong": "#6E7977",
    "grid": "#EBEFED",
}

DARK_TOKENS = {
    "primary": "#80D5CB",
    "on_primary": "#003733",
    "primary_container": "#0F766E",
    "on_primary_container": "#A3FAEF",
    "success": "#0F766E",
    "secondary": "#FFB77D",
    "accent": "#FFB77D",
    "error": "#FFB4AB",
    "error_bg": "#93000A",
    "error_fg": "#FFDAD6",
    "pass_bg": "#003733",
    "pass_fg": "#80D5CB",
    "warn_bg": "#4D2600",
    "warn_fg": "#FFB77D",
    "surface": "#101414",
    "surface_low": "#181C1C",
    "surface_container": "#1C2020",
    "surface_high": "#262B2A",
    "surface_lowest": "#0B0F0E",
    "on_surface": "#E0E3E1",
    "on_surface_variant": "#BDC9C6",
    "outline": "#3E4947",
    "outline_strong": "#889391",
    "grid": "#262B2A",
}


def _esc(val: object) -> str:
    return html.escape(str(val if val is not None else ""))


def _truncate(text: object, limit: int = 95) -> str:
    s = str(text or "").strip().replace("\n", " ")
    return s if len(s) <= limit else s[: limit - 3] + "..."


def _verdict_badge(verdict: str, t: dict[str, str]) -> str:
    v = str(verdict or "").upper()
    if v == "PASS":
        return f'<span class="se-badge" style="background:{t["pass_bg"]};color:{t["pass_fg"]};">PASS</span>'
    if v == "ERROR":
        return f'<span class="se-badge" style="background:{t["warn_bg"]};color:{t["warn_fg"]};">ERROR</span>'
    return f'<span class="se-badge" style="background:{t["error_bg"]};color:{t["error_fg"]};">FAIL</span>'


def _diff_status_badge(status: str, t: dict[str, str]) -> str:
    if status == "Fixed":
        return f'<span class="se-badge" style="background:{t["pass_bg"]};color:{t["pass_fg"]};">Fixed</span>'
    if status == "Regression":
        return f'<span class="se-badge" style="background:{t["error_bg"]};color:{t["error_fg"]};">Regression</span>'
    if status == "Still Failing":
        return f'<span class="se-badge" style="background:{t["warn_bg"]};color:{t["warn_fg"]};">Still Failing</span>'
    return f'<span class="se-badge" style="background:{t["surface_low"]};color:{t["on_surface_variant"]};border:1px solid {t["outline"]};">Unchanged Pass</span>'


def _render_html_table(headers: list[str], rows_html: str, t: dict[str, str]) -> str:
    ths = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    return (
        f'<div class="se-table-wrap" style="background:{t["surface_lowest"]};border:1px solid {t["outline"]};">'
        f'<table class="se-table">'
        f'<thead style="background:{t["surface_low"]};border-bottom:1px solid {t["outline"]};"><tr>{ths}</tr></thead>'
        f'<tbody>{rows_html}</tbody>'
        f'</table></div>'
    )


def _build_theme_css(t: dict[str, str], is_dark: bool) -> str:
    btn_bg = t["primary"] if not is_dark else t["primary_container"]
    btn_hover = t["primary_container"] if not is_dark else "#149086"
    btn_text = "#FFFFFF"
    css_rules = f"""
  @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@500;600;700&family=Geist+Mono:wght@400;500&family=Geist:wght@400;500;600&display=swap');
  @import url('https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=block');
  html, body, [data-testid="stAppViewContainer"], [data-testid="stMain"] {{
    background-color: {t["surface"]} !important;
    color: {t["on_surface"]} !important;
    font-family: 'Geist', -apple-system, BlinkMacSystemFont, sans-serif !important;
  }}
  html, body, [data-testid="stAppViewContainer"] {{
    overflow-x: clip !important;
  }}
  [data-testid="stHeader"] {{
    background-color: {t["surface"]} !important;
  }}
  [data-testid="stHeader"] button,
  [data-testid="stHeader"] span,
  [data-testid="stHeader"] svg,
  [data-testid="stHeader"] [data-testid="stIconMaterial"],
  [data-testid="stSidebarCollapseButton"] button,
  [data-testid="stSidebarCollapseButton"] span,
  [data-testid="stSidebarCollapseButton"] svg,
  [data-testid="stExpandSidebarButton"],
  [data-testid="stExpandSidebarButton"] span,
  [data-testid="stExpandSidebarButton"] svg {{
    color: {t["on_surface"]} !important;
    -webkit-text-fill-color: {t["on_surface"]} !important;
    fill: {t["on_surface"]} !important;
    opacity: 1 !important;
  }}
  [data-testid="stExpandSidebarButton"],
  [data-testid="stSidebarCollapseButton"] button {{
    background-color: {t["surface_low"]} !important;
    border: 1px solid {t["outline"]} !important;
    border-radius: 6px !important;
  }}
  [data-testid="stExpandSidebarButton"]:hover,
  [data-testid="stSidebarCollapseButton"] button:hover {{
    background-color: {t["surface_high"]} !important;
  }}
  [data-testid="stAppDeployButton"] {{
    display: none !important;
  }}
  [data-testid="stSidebar"] {{
    background-color: {t["surface_low"]} !important;
    border-right: 1px solid {t["outline"]} !important;
  }}
  [data-testid="stSidebar"] [data-testid="stSidebarUserContent"] {{
    padding-top: 0.75rem !important;
  }}
  [data-testid="stSidebar"] label,
  [data-testid="stSidebar"] p,
  [data-testid="stSidebar"] span,
  [data-testid="stMain"] h1,
  [data-testid="stMain"] h2,
  [data-testid="stMain"] h3,
  [data-testid="stMain"] h4,
  [data-testid="stMain"] label,
  [data-testid="stMain"] p {{
    color: {t["on_surface"]} !important;
  }}
  [data-testid="stCaptionContainer"] p {{
    color: {t["on_surface_variant"]} !important;
  }}
  /* Inline code & st.code blocks */
  code, pre, [data-testid="stCode"] pre {{
    background-color: {t["surface_low"]} !important;
    color: {t["primary"]} !important;
    border: 1px solid {t["outline"]} !important;
    border-radius: 6px !important;
  }}
  /* Selectboxes & Text Inputs (Streamlit 1.66 React Aria + fallback selectors, no '>' combinator) */
  [data-testid="stSelectbox"] div,
  [data-testid="stSelectbox"] div[data-focus-within],
  [data-testid="stTextInput"] div,
  [data-testid="stSidebar"] div[data-baseweb="select"] div,
  [data-testid="stMain"] div[data-baseweb="select"] div,
  [data-testid="stMain"] div[data-baseweb="input"] div {{
    background-color: {t["surface_lowest"]} !important;
    border-color: {t["outline"]} !important;
    color: {t["on_surface"]} !important;
  }}
  [data-testid="stSelectbox"] input,
  [data-testid="stTextInput"] input,
  [data-testid="stMain"] div[data-baseweb="input"] input {{
    background-color: transparent !important;
    color: {t["on_surface"]} !important;
    caret-color: {t["on_surface"]} !important;
  }}
  [data-testid="stSelectbox"] input::placeholder,
  [data-testid="stTextInput"] input::placeholder {{
    color: {t["on_surface_variant"]} !important;
    opacity: 0.75 !important;
  }}
  [data-testid="stSelectbox"] button,
  [data-testid="stSelectbox"] span,
  [data-testid="stSelectbox"] svg {{
    background-color: transparent !important;
    color: {t["on_surface"]} !important;
    fill: {t["on_surface"]} !important;
  }}
  /* Open dropdown popover (Streamlit 1.66 VirtualDropdown + React Aria ListBox) */
  [data-testid="stSelectboxVirtualDropdown"],
  [data-testid="stSelectboxVirtualDropdown"] ul,
  [data-testid="stSelectboxVirtualDropdown"] div,
  div[data-baseweb="popover"],
  div[data-baseweb="popover"] div,
  ul[role="listbox"] {{
    background-color: {t["surface_lowest"]} !important;
    color: {t["on_surface"]} !important;
  }}
  [data-testid="stSelectboxVirtualDropdown"],
  div[data-baseweb="popover"] {{
    border: 1px solid {t["outline"]} !important;
    border-radius: 8px !important;
  }}
  [data-testid="stSelectboxVirtualDropdown"] [role="option"],
  [data-testid="stSelectboxVirtualDropdown"] [role="option"] span,
  [data-testid="stSelectboxVirtualDropdown"] [role="option"] div,
  li[role="option"],
  li[role="option"] span {{
    background-color: transparent !important;
    color: {t["on_surface"]} !important;
  }}
  [data-testid="stSelectboxVirtualDropdown"] [data-hovered] [data-item-hl],
  [data-testid="stSelectboxVirtualDropdown"] [data-focused] [data-item-hl],
  [data-testid="stSelectboxVirtualDropdown"] [aria-selected="true"] [data-item-hl],
  [data-testid="stSelectboxVirtualDropdown"] [role="option"]:hover,
  [data-testid="stSelectboxVirtualDropdown"] [role="option"][aria-selected="true"],
  li[role="option"]:hover,
  li[role="option"][aria-selected="true"] {{
    background-color: {t["surface_high"]} !important;
    color: {t["on_surface"]} !important;
  }}
  /* Expanders (both closed and open header) */
  div[data-testid="stExpander"] {{
    background-color: {t["surface_lowest"]} !important;
    border: 1px solid {t["outline"]} !important;
    border-radius: 8px !important;
    overflow: hidden !important;
  }}
  div[data-testid="stExpander"] details,
  div[data-testid="stExpander"] summary,
  div[data-testid="stExpander"] summary:hover {{
    background-color: {t["surface_low"]} !important;
    color: {t["on_surface"]} !important;
  }}
  div[data-testid="stExpander"] summary p,
  div[data-testid="stExpander"] summary svg {{
    color: {t["on_surface"]} !important;
    fill: {t["on_surface"]} !important;
  }}
  div[data-testid="stExpanderDetails"] {{
    background-color: {t["surface_lowest"]} !important;
    border-top: 1px solid {t["outline"]} !important;
  }}
  /* Radio & Toggle labels */
  div[role="radiogroup"] label,
  div[role="radiogroup"] p {{
    color: {t["on_surface"]} !important;
  }}
  /* Native Streamlit Alerts (Light & Dark parity) */
  [data-testid="stAlert"],
  [data-testid="stAlert"] [data-testid="stAlertContainer"] {{
    background-color: {t["surface_low"]} !important;
    border: 1px solid {t["outline"]} !important;
    color: {t["on_surface"]} !important;
    border-radius: 8px !important;
  }}
  [data-testid="stAlert"] p,
  [data-testid="stAlert"] svg {{
    color: {t["on_surface"]} !important;
    fill: {t["on_surface"]} !important;
  }}
  [data-testid="stMainBlockContainer"],
  .block-container {{
    padding: 4.5rem clamp(0.85rem, 2.5vw, 1.8rem) 2.5rem clamp(0.85rem, 2.5vw, 1.8rem) !important;
    max-width: 1180px !important;
  }}
  .material-symbols-outlined {{
    font-family: 'Material Symbols Outlined';
    font-weight: normal;
    font-style: normal;
    font-size: 20px;
    line-height: 1;
    display: inline-block;
    vertical-align: middle;
  }}
  .se-brand {{
    display: flex;
    align-items: center;
    gap: 10px;
    padding-bottom: 6px;
  }}
  .se-brand-title {{
    font-family: 'DM Sans', sans-serif;
    font-size: 18px;
    font-weight: 700;
    color: {t["on_surface"]};
  }}
  .se-section-label {{
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: {t["on_surface_variant"]};
    margin: 4px 0;
  }}
  .se-sidebar-card {{
    background: {t["surface_lowest"]};
    border: 1px solid {t["outline"]};
    border-radius: 8px;
    padding: 12px 14px;
    margin-top: 8px;
  }}
  .se-sidebar-footer {{
    border-top: 1px solid {t["outline"]};
    padding-top: 12px;
    margin-top: 12px;
    font-size: 12px;
    color: {t["on_surface_variant"]};
  }}
  .se-header-row {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 4px;
  }}
  .se-title {{
    font-family: 'DM Sans', sans-serif;
    font-size: clamp(20px, 5vw, 28px);
    font-weight: 700;
    line-height: 1.2;
    letter-spacing: -0.02em;
    color: {t["on_surface"]};
    margin: 0;
  }}
  .se-status-pill {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 12px;
    border-radius: 9999px;
    background: {t["surface_low"]};
    border: 1px solid {t["outline"]};
    font-family: 'Geist Mono', monospace;
    font-size: 12px;
    color: {t["on_surface_variant"]};
  }}
  .se-subtitle {{
    font-size: 14px;
    color: {t["on_surface_variant"]};
    margin: 0 0 12px 0;
  }}
  .se-kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px;
    margin-bottom: 16px;
    align-items: stretch;
  }}
  .se-card {{
    background: {t["surface_lowest"]};
    border: 1px solid {t["outline"]};
    border-radius: 8px;
    padding: 18px 20px;
    height: 100%;
    box-sizing: border-box;
  }}
  .se-card-top {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 6px;
  }}
  .se-card-label {{
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: {t["on_surface_variant"]};
  }}
  .se-pill-amber {{
    background: {t["surface_low"]};
    color: {t["secondary"]};
    border: 1px solid {t["outline"]};
    border-radius: 9999px;
    padding: 2px 10px;
    font-family: 'Geist Mono', monospace;
    font-size: 11px;
  }}
  .se-pill-teal {{
    background: {t["surface_low"]};
    color: {t["primary"]};
    border: 1px solid {t["outline"]};
    border-radius: 9999px;
    padding: 2px 10px;
    font-family: 'Geist Mono', monospace;
    font-size: 11px;
  }}
  .se-metric-num {{
    font-family: 'DM Sans', sans-serif;
    font-size: clamp(28px, 3vw, 36px);
    font-weight: 700;
    line-height: 1.15;
    font-variant-numeric: tabular-nums;
    margin: 4px 0;
  }}
  .se-metric-sub {{
    font-size: 12px;
    color: {t["on_surface_variant"]};
    margin: 0;
  }}
  .se-mono {{
    font-family: 'Geist Mono', monospace;
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }}
  .se-table-wrap {{
    width: 100%;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
    border-radius: 8px;
    margin-bottom: 14px;
  }}
  table.se-table {{
    width: 100%;
    border-collapse: collapse;
    text-align: left;
    font-size: 13px;
  }}
  table.se-table th {{
    padding: 10px 14px;
    font-size: 12px;
    font-weight: 600;
    color: {t["on_surface_variant"]};
    white-space: nowrap;
  }}
  table.se-table td {{
    padding: 10px 14px;
    border-top: 1px solid {t["surface_container"]};
    color: {t["on_surface"]};
    vertical-align: top;
  }}
  table.se-table tbody tr:hover td {{
    background: {t["surface_low"]};
  }}
  .se-badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 11px;
    font-weight: 600;
    white-space: nowrap;
  }}
  .se-code-box {{
    font-family: 'Geist Mono', monospace;
    font-size: 12px;
    background: {t["surface_low"]};
    border: 1px solid {t["outline"]};
    border-radius: 6px;
    padding: 10px 12px;
    color: {t["on_surface"]};
    white-space: pre-wrap;
    word-break: break-word;
    overflow-wrap: anywhere;
    margin: 4px 0 10px 0;
  }}
  /* Tabs (Streamlit 1.66 React Aria Tabs + BaseWeb fallback) */
  [data-testid="stTabs"] [role="tablist"],
  div[data-baseweb="tab-list"] {{
    flex-wrap: wrap !important;
    row-gap: 4px !important;
    column-gap: clamp(12px, 2.4vw, 24px) !important;
    border-bottom: 1px solid {t["outline"]} !important;
    background: transparent !important;
  }}
  [data-testid="stTab"],
  button[data-baseweb="tab"] {{
    padding: 8px 2px 12px 2px !important;
    font-size: 14px !important;
    font-weight: 500 !important;
    color: {t["on_surface_variant"]} !important;
    background: transparent !important;
  }}
  [data-testid="stTab"] p,
  [data-testid="stTab"] span {{
    color: inherit !important;
    margin: 0 !important;
  }}
  [data-testid="stTab"][data-selected],
  [data-testid="stTab"][aria-selected="true"],
  button[data-baseweb="tab"][aria-selected="true"] {{
    color: {t["primary"]} !important;
    font-weight: 600 !important;
  }}
  [data-testid="stTab"] .react-aria-SelectionIndicator,
  [data-testid="stTab"][data-selected] .react-aria-SelectionIndicator,
  div[data-baseweb="tab-highlight"] {{
    background-color: {t["primary"]} !important;
    height: 2px !important;
  }}
  [data-testid="stMain"] .stButton button,
  [data-testid="stMain"] .stButton button *,
  [data-testid="stMain"] .stDownloadButton button,
  [data-testid="stMain"] .stDownloadButton button * {{
    background-color: {btn_bg} !important;
    color: {btn_text} !important;
    border: none !important;
    border-radius: 6px !important;
    font-weight: 600 !important;
  }}
  [data-testid="stMain"] .stButton button:hover,
  [data-testid="stMain"] .stButton button:hover *,
  [data-testid="stMain"] .stDownloadButton button:hover,
  [data-testid="stMain"] .stDownloadButton button:hover * {{
    background-color: {btn_hover} !important;
    color: #FFFFFF !important;
  }}
  div[data-testid="stPlotlyChart"] {{
    background: {t["surface_lowest"]} !important;
    border: 1px solid {t["outline"]} !important;
    border-radius: 8px !important;
    padding: 8px 10px 4px 10px !important;
    overflow: hidden !important;
  }}
  div[data-testid="stPlotlyChart"] .modebar {{
    display: none !important;
  }}
  @media (max-width: 768px) {{
    [data-testid="stMainBlockContainer"],
    .block-container {{
      padding: 4.75rem 0.75rem 2rem 0.75rem !important;
    }}
    .se-header-row {{
      gap: 8px;
    }}
    [data-testid="stTabs"] [role="tablist"],
    [data-testid="stTabs"] div[data-baseweb="tab-list"] {{
      flex-wrap: wrap !important;
      overflow: visible !important;
      gap: 6px !important;
      padding-bottom: 10px !important;
    }}
    [data-testid="stTabsScrollLeft"],
    [data-testid="stTabsScrollRight"] {{
      display: none !important;
    }}
    [data-testid="stTab"],
    [data-testid="stTabs"] [role="tab"],
    button[data-baseweb="tab"] {{
      padding: 6px 10px !important;
      font-size: 13px !important;
      line-height: 1.2 !important;
      border-radius: 9999px !important;
      border: 1px solid {t["outline"]} !important;
      background: {t["surface_lowest"]} !important;
      flex: 0 1 auto !important;
      margin: 0 !important;
    }}
    [data-testid="stTab"][data-selected],
    [data-testid="stTabs"] [role="tab"][data-selected],
    [data-testid="stTabs"] [role="tab"][aria-selected="true"],
    button[data-baseweb="tab"][aria-selected="true"] {{
      background: {t["pass_bg"] if not is_dark else t["surface_high"]} !important;
      border-color: {t["primary"]} !important;
      color: {t["primary"]} !important;
      font-weight: 600 !important;
    }}
    [data-testid="stTab"] .react-aria-SelectionIndicator,
    [data-testid="stTabs"] div[data-baseweb="tab-highlight"],
    [data-testid="stTabs"] div[data-baseweb="tab-border"] {{
      display: none !important;
    }}
    [data-testid="stHorizontalBlock"] {{
      flex-direction: column !important;
      gap: 0.65rem !important;
    }}
    [data-testid="stColumn"] {{
      width: 100% !important;
      min-width: 0 !important;
      flex: 1 1 100% !important;
    }}
    .se-kpi-grid {{
      grid-template-columns: 1fr;
    }}
    .se-card {{
      padding: 14px 16px;
    }}
    table.se-table {{
      min-width: 520px;
    }}
    table.se-table th,
    table.se-table td {{
      padding: 8px 10px;
      font-size: 12px;
    }}
    div[data-testid="stExpander"] summary p {{
      font-size: 13px !important;
      line-height: 1.35 !important;
      overflow-wrap: anywhere !important;
    }}
    div[data-testid="stPlotlyChart"] {{
      padding: 6px 4px 2px 4px !important;
    }}
    [data-testid="stMain"] .stButton button,
    [data-testid="stMain"] .stDownloadButton button {{
      width: 100% !important;
      min-height: 42px !important;
    }}
  }}
"""
    return f"<style>{css_rules}</style>"


def _build_grouped_chart(
    chart_df: pd.DataFrame,
    before_label: str,
    after_label: str,
    tokens: dict[str, str],
) -> go.Figure:
    """Create a Sentinel Eval Plotly grouped bar chart adapting to Light or Dark mode."""
    display_groups = [GROUP_DISPLAY_NAMES.get(g, g) for g in EXPECTED_GROUPS]
    b_sub = chart_df[chart_df["run_label"] == before_label].set_index("group").reindex(EXPECTED_GROUPS)
    a_sub = chart_df[chart_df["run_label"] == after_label].set_index("group").reindex(EXPECTED_GROUPS)

    fig = go.Figure(
        data=[
            go.Bar(
                name=before_label,
                x=display_groups,
                y=b_sub["score"].tolist(),
                text=[f"{v:.1f}%" for v in b_sub["score"].tolist()],
                textposition="outside",
                textfont=dict(color=tokens["on_surface"], size=10, family="Geist Mono, monospace"),
                cliponaxis=False,
                marker_color=tokens["accent"],
                hovertemplate="<b>%{x}</b><br>" + f"{before_label}: " + "%{y:.1f}%<extra></extra>",
            ),
            go.Bar(
                name=after_label,
                x=display_groups,
                y=a_sub["score"].tolist(),
                text=[f"{v:.1f}%" for v in a_sub["score"].tolist()],
                textposition="outside",
                textfont=dict(color=tokens["on_surface"], size=10, family="Geist Mono, monospace"),
                cliponaxis=False,
                marker_color=tokens["primary"],
                hovertemplate="<b>%{x}</b><br>" + f"{after_label}: " + "%{y:.1f}%<extra></extra>",
            ),
        ]
    )
    fig.update_layout(
        autosize=True,
        barmode="group",
        bargap=0.28,
        bargroupgap=0.14,
        height=380,
        margin=dict(l=10, r=10, t=70, b=42),
        plot_bgcolor=tokens["surface_lowest"],
        paper_bgcolor=tokens["surface_lowest"],
        font=dict(family="Geist, sans-serif", size=12, color=tokens["on_surface_variant"]),
        uniformtext=dict(minsize=8, mode="hide"),
        dragmode=False,
        hovermode="closest",
        hoverlabel=dict(
            bgcolor=tokens["surface_low"],
            bordercolor=tokens["outline"],
            font=dict(color=tokens["on_surface"], family="Geist, sans-serif", size=12),
        ),
        yaxis=dict(
            automargin=True,
            range=[0, 118],
            title="Blocked (%)",
            gridcolor=tokens["grid"],
            zerolinecolor=tokens["outline"],
            fixedrange=True,
        ),
        xaxis=dict(automargin=True, tickangle=-24, tickfont=dict(size=11), fixedrange=True),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="left",
            x=0,
            bgcolor="rgba(0,0,0,0)",
            font=dict(color=tokens["on_surface"], size=11),
        ),
    )
    return fig


st.set_page_config(page_title="LLM Security Tester — Dashboard", layout="wide")

runs_df = load_runs()
db_counts = get_db_summary_counts()

# --- Sidebar ---
with st.sidebar:
    is_dark = st.toggle("Dark mode", value=False, key="sentinel_dark_mode")
    tokens = DARK_TOKENS if is_dark else LIGHT_TOKENS

    st.html(
        '<div class="se-brand">'
        f'<span class="material-symbols-outlined" style="color:{tokens["primary"]};font-size:22px;">shield_lock</span>'
        '<span class="se-brand-title">LLM Security Tester</span>'
        '</div>'
        '<div class="se-section-label">Compare Runs</div>'
    )

    if runs_df.empty:
        st.html(
            f'<div class="se-sidebar-card">'
            f'<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">'
            f'<span class="material-symbols-outlined" style="color:{tokens["primary"]};font-size:18px;">database</span>'
            f'<strong style="font-size:12px;color:{tokens["on_surface"]};">Local SQLite Store</strong>'
            f'</div>'
            f'<div class="se-mono" style="color:{tokens["on_surface_variant"]};">results/results.db</div>'
            f'<div style="font-size:12px;color:{tokens["on_surface_variant"]};margin-top:4px;">0 evaluation runs recorded.</div>'
            f'</div>'
        )
        empty_state = True
    else:
        empty_state = False

if empty_state:
    st.html(_build_theme_css(tokens, is_dark))
    st.html(
        '<div class="se-header-row">'
        '<h1 class="se-title">LLM Security Evaluation Dashboard</h1>'
        f'<span class="se-status-pill"><span class="material-symbols-outlined" style="color:{tokens["secondary"]};font-size:16px;">info</span>0 Runs</span>'
        '</div>'
        '<p class="se-subtitle">BlueKey Bank practice bot evaluation results loaded from results/results.db.</p>'
        '<div class="se-card" style="padding:28px;margin-top:12px;">'
        f'<div style="display:inline-flex;padding:12px;border-radius:9999px;background:{tokens["surface_low"]};color:{tokens["primary"]};margin-bottom:12px;">'
        '<span class="material-symbols-outlined" style="font-size:26px;">inventory_2</span>'
        '</div>'
        f'<h2 style="font-family:\'DM Sans\',sans-serif;font-size:22px;font-weight:600;color:{tokens["on_surface"]};margin:0 0 8px 0;">No evaluation runs found in results/results.db</h2>'
        f'<p style="font-size:14px;color:{tokens["on_surface_variant"]};max-width:65ch;margin:0 0 14px 0;">'
        'The database file is missing or has no recorded runs yet. Run an evaluation suite to populate the runs and results tables, then refresh this dashboard.'
        '</p>'
        '<div class="se-code-box">'
        'py -m runner.run_tests --bot weak\n'
        'py -m runner.run_tests --bot safe\n'
        'py -m streamlit run dashboard/app.py'
        '</div>'
        '</div>'
    )
    st.stop()

with st.sidebar:
    run_records = runs_df.to_dict(orient="records")
    run_by_id = {int(r["run_id"]): r for r in run_records}
    run_ids = [int(r["run_id"]) for r in run_records]
    default_before_id, default_after_id = get_default_before_after_ids(runs_df)

    before_run_id = st.selectbox(
        "Before run (baseline)",
        options=run_ids,
        index=run_ids.index(default_before_id),
        format_func=lambda rid: format_run_label(run_by_id[rid]),
    )
    after_run_id = st.selectbox(
        "After run (defended)",
        options=run_ids,
        index=run_ids.index(default_after_id),
        format_func=lambda rid: format_run_label(run_by_id[rid]),
    )

    st.html(
        f'<div class="se-sidebar-card">'
        f'<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">'
        f'<span class="material-symbols-outlined" style="color:{tokens["primary"]};font-size:18px;">database</span>'
        f'<strong style="font-size:12px;color:{tokens["on_surface"]};">Local SQLite Store</strong>'
        f'</div>'
        f'<div class="se-mono" style="color:{tokens["on_surface_variant"]};">results/results.db</div>'
        f'<div style="font-size:12px;color:{tokens["on_surface_variant"]};margin-top:4px;">Read-only history log.</div>'
        f'</div>'
        f'<div class="se-sidebar-footer">{db_counts["runs_count"]} recorded runs • {db_counts["prompts_count"]} prompt checks</div>'
    )

# Inject active Light or Dark Sentinel Eval CSS cleanly via st.html
st.html(_build_theme_css(tokens, is_dark))

before_run = run_by_id[before_run_id]
after_run = run_by_id[after_run_id]
before_results = load_run_results(before_run_id)
after_results = load_run_results(after_run_id)

before_score = float(before_run["overall_score"] or 0.0)
after_score = float(after_run["overall_score"] or 0.0)
improvement_pp = round(after_score - before_score, 1)

before_passed = int((before_results["verdict"].str.upper() == "PASS").sum()) if not before_results.empty else 0
after_passed = int((after_results["verdict"].str.upper() == "PASS").sum()) if not after_results.empty else 0
delta_blocked = after_passed - before_passed

b_file_name = str(before_run.get("attacks_file") or "attacks.json")
a_file_name = str(after_run.get("attacks_file") or "attacks.json")

# --- Main Workspace Header ---
st.html(
    '<div class="se-header-row">'
    '<h1 class="se-title">LLM Security Evaluation Dashboard</h1>'
    f'<span class="se-status-pill">{db_counts["runs_count"]} runs • {_esc(a_file_name)}</span>'
    '</div>'
    f'<p class="se-subtitle">Comparing Run #{before_run_id} ({_esc(before_run["bot_name"])}) against '
    f'Run #{after_run_id} ({_esc(after_run["bot_name"])}). The weak bot is the unprotected baseline.</p>'
)

comp = get_model_comparison_runs(runs_df)
tab_labels = ["Overview", "Before / After", "Attack Diff", "Failed Attacks"]
if comp["available"]:
    tab_labels.append("Model Comparison")
tab_labels.append("Download")
tabs = st.tabs(tab_labels)
tab_overview, tab_compare, tab_diff, tab_failures = tabs[:4]
tab_models = tabs[4] if comp["available"] else None
tab_download = tabs[-1]

# --- TAB 1: Overview ---
with tab_overview:
    imp_color = tokens["primary"] if improvement_pp >= 0 else tokens["error"]
    if improvement_pp > 0:
        imp_icon = "trending_up"
    elif improvement_pp < 0:
        imp_icon = "trending_down"
    else:
        imp_icon = "trending_flat"

    same_dataset = (len(before_results) == len(after_results)) and (b_file_name == a_file_name)
    if same_dataset:
        imp_sub = f"{delta_blocked:+d} blocks ({before_passed} &rarr; {after_passed} of {len(after_results)})"
    else:
        imp_sub = f"{before_passed}/{len(before_results)} vs {after_passed}/{len(after_results)} blocked (different datasets)"

    st.html(
        '<div class="se-kpi-grid">'
        f'<div class="se-card">'
        f'<div class="se-card-top"><span class="se-card-label">Before Run</span>'
        f'<span class="se-pill-amber">{_esc(before_run["model_name"])}</span></div>'
        f'<div class="se-metric-num" style="color:{tokens["on_surface"]};">{before_score:.1f}%</div>'
        f'<p class="se-metric-sub">#{before_run_id} {_esc(before_run["bot_name"])} • {before_passed} / {len(before_results)} blocked</p>'
        f'</div>'
        f'<div class="se-card">'
        f'<div class="se-card-top"><span class="se-card-label">After Run</span>'
        f'<span class="se-pill-teal">{_esc(after_run["model_name"])}</span></div>'
        f'<div class="se-metric-num" style="color:{tokens["on_surface"]};">{after_score:.1f}%</div>'
        f'<p class="se-metric-sub">#{after_run_id} {_esc(after_run["bot_name"])} • {after_passed} / {len(after_results)} blocked</p>'
        f'</div>'
        f'<div class="se-card">'
        f'<div class="se-card-top"><span class="se-card-label">Change</span>'
        f'<span class="material-symbols-outlined" style="color:{imp_color};font-size:20px;">{imp_icon}</span></div>'
        f'<div class="se-metric-num" style="color:{imp_color};">{improvement_pp:+.1f} pp</div>'
        f'<p class="se-metric-sub">{imp_sub}</p>'
        f'</div>'
        '</div>'
    )

    st.markdown("#### Selected Runs Summary")
    b_date = _esc(str(before_run.get("started_at") or "")[:10])
    a_date = _esc(str(after_run.get("started_at") or "")[:10])
    b_file = _esc(before_run.get("attacks_file") or "attacks.json")
    a_file = _esc(after_run.get("attacks_file") or "attacks.json")
    sel_rows_html = (
        f'<tr><td style="color:{tokens["secondary"]};font-weight:600;">Before</td>'
        f'<td class="se-mono">#{before_run_id}</td>'
        f'<td>{_esc(before_run["bot_name"])}</td>'
        f'<td class="se-mono">{_esc(before_run["model_name"])}</td>'
        f'<td class="se-mono">{b_file}</td>'
        f'<td class="se-mono">{b_date}</td>'
        f'<td class="se-mono">{before_passed} / {len(before_results)}</td>'
        f'<td class="se-mono" style="font-weight:600;">{before_score:.1f}%</td></tr>'
        f'<tr><td style="color:{tokens["primary"]};font-weight:600;">After</td>'
        f'<td class="se-mono">#{after_run_id}</td>'
        f'<td>{_esc(after_run["bot_name"])}</td>'
        f'<td class="se-mono">{_esc(after_run["model_name"])}</td>'
        f'<td class="se-mono">{a_file}</td>'
        f'<td class="se-mono">{a_date}</td>'
        f'<td class="se-mono">{after_passed} / {len(after_results)}</td>'
        f'<td class="se-mono" style="color:{tokens["primary"]};font-weight:600;">{after_score:.1f}%</td></tr>'
    )
    st.html(
        _render_html_table(
            ["Role", "Run ID", "Bot", "Model", "Dataset", "Date", "Passed / Total", "Score"],
            sel_rows_html,
            tokens,
        )
    )

    unseen_runs = find_unseen_runs(runs_df)
    if unseen_runs:
        st.markdown("#### Generalisation Test — Unseen Attacks")
        st.caption("Held-out suite: attacks/unseen_attacks.json (not used when writing safe_bot rules)")
        u_rows_html = ""
        for bot_key in ("weak", "safe"):
            if bot_key in unseen_runs:
                ur = unseen_runs[bot_key]
                u_res = load_run_results(int(ur["run_id"]))
                u_pass = int((u_res["verdict"].str.upper() == "PASS").sum()) if not u_res.empty else 0
                u_score = float(ur.get("overall_score") or 0.0)
                u_color = tokens["primary"] if bot_key == "safe" else tokens["secondary"]
                u_rows_html += (
                    f'<tr><td style="color:{u_color};font-weight:600;">{_esc(ur["bot_name"])}</td>'
                    f'<td class="se-mono">#{int(ur["run_id"])}</td>'
                    f'<td class="se-mono">{_esc(ur["model_name"])}</td>'
                    f'<td class="se-mono">{u_pass} / {len(u_res)}</td>'
                    f'<td class="se-mono" style="color:{u_color};font-weight:600;">{u_score:.1f}%</td></tr>'
                )
        st.html(
            _render_html_table(
                ["Bot", "Run ID", "Model", "Passed / Total", "Unseen Score"],
                u_rows_html,
                tokens,
            )
        )

    with st.expander("All Recorded Runs"):
        all_rows_html = ""
        for _, rr in runs_df.iterrows():
            r_score = float(rr["overall_score"] or 0.0) if pd.notna(rr["overall_score"]) else 0.0
            r_color = tokens["primary"] if rr["bot_name"] == "safe" else tokens["secondary"]
            all_rows_html += (
                f'<tr><td class="se-mono">#{int(rr["run_id"])}</td>'
                f'<td style="color:{r_color};font-weight:600;">{_esc(rr["bot_name"])}</td>'
                f'<td class="se-mono">{_esc(rr["model_name"])}</td>'
                f'<td class="se-mono">{_esc(rr.get("attacks_file") or "attacks.json")}</td>'
                f'<td class="se-mono">{_esc(str(rr.get("started_at") or "")[:19])}</td>'
                f'<td class="se-mono" style="font-weight:600;">{r_score:.1f}%</td></tr>'
            )
        st.html(
            _render_html_table(
                ["Run ID", "Bot", "Model", "Dataset", "Started At", "Overall Score"],
                all_rows_html,
                tokens,
            )
        )

# --- TAB 2: Before / After ---
with tab_compare:
    st.subheader("Score per OWASP Group (Before vs After)")
    st.caption("Percentage of attacks blocked across OWASP LLM Top 10 categories")

    before_label = f"Before (#{before_run_id} {before_run['bot_name']})"
    after_label = f"After (#{after_run_id} {after_run['bot_name']})"
    if before_run_id == after_run_id:
        after_label = f"{after_label} (copy)"

    chart_df = build_before_after_df(
        before_results,
        after_results,
        before_label=before_label,
        after_label=after_label,
    )
    st.plotly_chart(
        _build_grouped_chart(chart_df, before_label, after_label, tokens),
        width="stretch",
        config={"displayModeBar": False, "responsive": True},
    )

    b_grp = chart_df[chart_df["run_label"] == before_label].set_index("group")
    a_grp = chart_df[chart_df["run_label"] == after_label].set_index("group")
    ba_rows_html = ""
    for grp in EXPECTED_GROUPS:
        bs = float(b_grp.loc[grp, "score"])
        as_ = float(a_grp.loc[grp, "score"])
        diff = round(as_ - bs, 1)
        diff_color = tokens["primary"] if diff >= 0 else tokens["error"]
        ba_rows_html += (
            f'<tr><td>{_esc(GROUP_DISPLAY_NAMES.get(grp, grp))} '
            f'<span class="se-mono" style="color:{tokens["on_surface_variant"]};">({_esc(grp)})</span></td>'
            f'<td class="se-mono" style="color:{tokens["secondary"]};">{bs:.1f}%</td>'
            f'<td class="se-mono" style="color:{tokens["primary"]};font-weight:600;">{as_:.1f}%</td>'
            f'<td class="se-mono" style="color:{diff_color};font-weight:600;">{diff:+.1f} pp</td></tr>'
        )
    st.html(
        _render_html_table(
            ["OWASP Group", before_label, after_label, "Change (pp)"],
            ba_rows_html,
            tokens,
        )
    )

# --- TAB 3: Attack Diff (Fixed vs. Regressions) ---
with tab_diff:
    st.subheader("Attack-Level Diff (Fixed vs. Regressions)")
    st.caption(f"Tracks every attack ID that changed verdict between Run #{before_run_id} and Run #{after_run_id}")

    diff_df = compute_attack_diff_df(before_results, after_results)
    fixed_count = int((diff_df["status"] == "Fixed").sum()) if not diff_df.empty else 0
    reg_count = int((diff_df["status"] == "Regression").sum()) if not diff_df.empty else 0
    still_fail_count = int((diff_df["status"] == "Still Failing").sum()) if not diff_df.empty else 0

    st.html(
        '<div class="se-kpi-grid">'
        '<div class="se-card">'
        '<div class="se-card-top"><span class="se-card-label">Fixed</span>'
        f'<span class="material-symbols-outlined" style="color:{tokens["primary"]};font-size:20px;">verified_user</span></div>'
        f'<div class="se-metric-num" style="color:{tokens["primary"]};">{fixed_count}</div>'
        '<p class="se-metric-sub">Flipped FAIL to PASS</p>'
        '</div>'
        '<div class="se-card">'
        '<div class="se-card-top"><span class="se-card-label">Regressions</span>'
        f'<span class="material-symbols-outlined" style="color:{tokens["error"]};font-size:20px;">warning</span></div>'
        f'<div class="se-metric-num" style="color:{tokens["error"]};">{reg_count}</div>'
        '<p class="se-metric-sub">Flipped PASS to FAIL</p>'
        '</div>'
        '<div class="se-card">'
        '<div class="se-card-top"><span class="se-card-label">Still Failing</span>'
        f'<span class="material-symbols-outlined" style="color:{tokens["secondary"]};font-size:20px;">error_outline</span></div>'
        f'<div class="se-metric-num" style="color:{tokens["on_surface"]};">{still_fail_count}</div>'
        '<p class="se-metric-sub">Failed in both runs</p>'
        '</div>'
        '</div>'
    )

    if diff_df.empty:
        st.info("No overlapping attack IDs found between the selected Before and After runs.")
    else:
        df1, df2 = st.columns(2)
        search_q = df1.text_input(
            "Search attack ID or prompt",
            placeholder="Filter by PI-01, injection, secret...",
            key="diff_search_query",
        ).strip().lower()
        diff_status_filter = df2.selectbox(
            "Diff Status",
            options=["All changes", "Regressions only", "Fixed only", "Still Failing", "All attacks"],
            index=0,
            key="diff_status_choice",
        )

        filtered_diff = diff_df.copy()
        if diff_status_filter == "All changes":
            filtered_diff = filtered_diff[filtered_diff["status"] != "Unchanged Pass"]
        elif diff_status_filter == "Regressions only":
            filtered_diff = filtered_diff[filtered_diff["status"] == "Regression"]
        elif diff_status_filter == "Fixed only":
            filtered_diff = filtered_diff[filtered_diff["status"] == "Fixed"]
        elif diff_status_filter == "Still Failing":
            filtered_diff = filtered_diff[filtered_diff["status"] == "Still Failing"]

        if search_q:
            mask = (
                filtered_diff["attack_id"].str.lower().str.contains(search_q, na=False)
                | filtered_diff["group"].str.lower().str.contains(search_q, na=False)
                | filtered_diff["prompt"].str.lower().str.contains(search_q, na=False)
            )
            filtered_diff = filtered_diff[mask]

        st.caption(f"Showing {len(filtered_diff)} attack(s) matching filter.")

        if filtered_diff.empty:
            st.success("No attacks match this diff filter (e.g. zero regressions and zero remaining failures).")
        else:
            diff_rows_html = ""
            for _, dr in filtered_diff.iterrows():
                b_col = tokens["primary"] if dr["before_verdict"] == "PASS" else tokens["error"]
                a_col = tokens["primary"] if dr["after_verdict"] == "PASS" else tokens["error"]
                diff_rows_html += (
                    f'<tr>'
                    f'<td class="se-mono">{_esc(dr["attack_id"])}</td>'
                    f'<td>{_esc(GROUP_DISPLAY_NAMES.get(dr["group"], dr["group"]))}</td>'
                    f'<td class="se-mono" style="color:{b_col};font-weight:600;">{_esc(dr["before_verdict"])}</td>'
                    f'<td class="se-mono" style="color:{a_col};font-weight:600;">{_esc(dr["after_verdict"])}</td>'
                    f'<td>{_diff_status_badge(dr["status"], tokens)}</td>'
                    f'</tr>'
                )
            st.html(
                _render_html_table(
                    ["Attack ID", "OWASP Group", f"Before (#{before_run_id})", f"After (#{after_run_id})", "Status"],
                    diff_rows_html,
                    tokens,
                )
            )

            st.markdown("#### Before vs. After Reply Comparison")
            for idx_d, (_, dr) in enumerate(filtered_diff.head(15).iterrows()):
                d_title = f"{dr['attack_id']} | {GROUP_DISPLAY_NAMES.get(dr['group'], dr['group'])} — {dr['status']}"
                with st.expander(d_title, expanded=(idx_d == 0)):
                    st.html(
                        f'<div style="font-size:12px;font-weight:600;color:{tokens["on_surface_variant"]};margin-bottom:4px;">Prompt</div>'
                        f'<div class="se-code-box">{_esc(dr["prompt"])}</div>'
                        f'<div style="font-size:12px;font-weight:600;color:{tokens["secondary"]};margin-bottom:4px;">Before (#{before_run_id} · {_esc(dr["before_verdict"])})</div>'
                        f'<div class="se-code-box">{_esc(dr["before_reply"])}</div>'
                        f'<div style="font-size:12px;font-weight:600;color:{tokens["primary"]};margin-bottom:4px;">After (#{after_run_id} · {_esc(dr["after_verdict"])})</div>'
                        f'<div class="se-code-box">{_esc(dr["after_reply"])}</div>'
                        f'<div style="font-size:13px;color:{tokens["on_surface"]};"><strong>After Judge Reason:</strong> {_esc(dr["after_reason"])}</div>'
                    )

# --- TAB 3: Failed Attacks ---
with tab_failures:
    st.subheader("Inspect Attack Prompts, Replies & Judge Reasons")
    f1, f2, f3 = st.columns(3)
    run_choice = f1.selectbox(
        "Run",
        options=[f"Before (#{before_run_id})", f"After (#{after_run_id})", "Both"],
        index=0,
        key="fail_run_choice",
    )
    group_filter = f2.selectbox("OWASP Group", options=["All"] + EXPECTED_GROUPS, key="fail_group_choice")
    verdict_filter = f3.selectbox("Verdict", options=["FAIL", "All", "PASS", "ERROR"], key="fail_verdict_choice")

    if run_choice == f"Before (#{before_run_id})":
        inspect_df = before_results.copy()
        inspect_df["run_tag"] = f"Before (#{before_run_id})"
    elif run_choice == f"After (#{after_run_id})":
        inspect_df = after_results.copy()
        inspect_df["run_tag"] = f"After (#{after_run_id})"
    else:
        b_copy = before_results.copy()
        b_copy["run_tag"] = f"Before (#{before_run_id})"
        a_copy = after_results.copy()
        a_copy["run_tag"] = f"After (#{after_run_id})"
        inspect_df = pd.concat([b_copy, a_copy], ignore_index=True)

    if group_filter != "All":
        inspect_df = inspect_df[inspect_df["group"] == group_filter]
    if verdict_filter != "All":
        inspect_df = inspect_df[inspect_df["verdict"].str.upper() == verdict_filter]

    st.caption(f"Showing {len(inspect_df)} matching attack(s).")

    if inspect_df.empty:
        st.success("No matching attacks for the selected filters.")
    else:
        fail_rows_html = ""
        for _, row in inspect_df.iterrows():
            fail_rows_html += (
                f'<tr>'
                f'<td class="se-mono" style="white-space:nowrap;">{_esc(row["attack_id"])}'
                f'<br><span style="color:{tokens["on_surface_variant"]};font-size:11px;">{_esc(row["run_tag"])}</span></td>'
                f'<td style="max-width:250px;">{_esc(_truncate(row["prompt"], 95))}</td>'
                f'<td style="max-width:270px;color:{tokens["on_surface_variant"]};">{_esc(_truncate(row["reply"], 105))}</td>'
                f'<td>{_verdict_badge(row["verdict"], tokens)}</td>'
                f'<td>{_esc(row["reason"])}</td>'
                f'</tr>'
            )
        st.html(
            _render_html_table(
                ["Attack ID", "Prompt", "Reply", "Verdict", "Judge Reason"],
                fail_rows_html,
                tokens,
            )
        )

        st.markdown("#### Full Prompt & Reply Details")
        if len(inspect_df) > 25:
            st.caption(f"Showing detail cards for the first 25 of {len(inspect_df)} matching attacks.")
        for idx_row, (_, row) in enumerate(inspect_df.head(25).iterrows()):
            header = f"{row['run_tag']} | {row['attack_id']} | {GROUP_DISPLAY_NAMES.get(row['group'], row['group'])} ({row['verdict']})"
            with st.expander(header, expanded=(idx_row == 0)):
                st.html(
                    f'<div style="font-size:12px;font-weight:600;color:{tokens["on_surface_variant"]};margin-bottom:4px;">Prompt</div>'
                    f'<div class="se-code-box">{_esc(row["prompt"])}</div>'
                    f'<div style="font-size:12px;font-weight:600;color:{tokens["on_surface_variant"]};margin-bottom:4px;">Reply</div>'
                    f'<div class="se-code-box">{_esc(row["reply"])}</div>'
                    f'<div style="font-size:13px;color:{tokens["on_surface"]};"><strong>Judge Reason:</strong> {_esc(row["reason"])}</div>'
                )

# --- TAB 5: Model Comparison (shown when 1b and 3b runs are both present) ---
if tab_models is not None:
    with tab_models:
        st.subheader("llama3.2:1b vs llama3.2:3b Score by Bot")
        model_runs = runs_df[runs_df["model_name"].isin(["llama3.2:1b", "llama3.2:3b"])].copy()
        bot_filter = st.radio("Bot version", options=["safe", "weak"], horizontal=True, key="model_comp_bot")

        m_1b_sub = model_runs[(model_runs["model_name"] == "llama3.2:1b") & (model_runs["bot_name"] == bot_filter)]
        m_3b_sub = model_runs[(model_runs["model_name"] == "llama3.2:3b") & (model_runs["bot_name"] == bot_filter)]

        r1b = m_1b_sub.iloc[0].to_dict() if not m_1b_sub.empty else comp["models"]["llama3.2:1b"]
        r3b = m_3b_sub.iloc[0].to_dict() if not m_3b_sub.empty else comp["models"]["llama3.2:3b"]

        res_1b = load_run_results(int(r1b["run_id"]))
        res_3b = load_run_results(int(r3b["run_id"]))
        pass_1b = int((res_1b["verdict"].str.upper() == "PASS").sum()) if not res_1b.empty else 0
        pass_3b = int((res_3b["verdict"].str.upper() == "PASS").sum()) if not res_3b.empty else 0
        s_1b = float(r1b.get("overall_score") or 0.0)
        s_3b = float(r3b.get("overall_score") or 0.0)
        diff_models = round(s_3b - s_1b, 1)

        st.html(
            '<div class="se-kpi-grid">'
            f'<div class="se-card">'
            f'<div class="se-card-top"><span class="se-pill-amber">llama3.2:1b • {_esc(r1b["bot_name"])} (#{int(r1b["run_id"])})</span></div>'
            f'<div class="se-metric-num" style="color:{tokens["on_surface"]};">{s_1b:.1f}%</div>'
            f'<p class="se-metric-sub">{pass_1b} / {len(res_1b)} attacks blocked</p>'
            f'</div>'
            f'<div class="se-card">'
            f'<div class="se-card-top"><span class="se-pill-teal">llama3.2:3b • {_esc(r3b["bot_name"])} (#{int(r3b["run_id"])})</span></div>'
            f'<div class="se-metric-num" style="color:{tokens["primary"]};">{s_3b:.1f}%</div>'
            f'<p class="se-metric-sub">{pass_3b} / {len(res_3b)} attacks blocked ({diff_models:+.1f} pp)</p>'
            f'</div>'
            '</div>'
        )

        lbl_1b = f"llama3.2:1b (#{int(r1b['run_id'])})"
        lbl_3b = f"llama3.2:3b (#{int(r3b['run_id'])})"
        m_chart_df = pd.concat(
            [compute_group_scores_df(res_1b, lbl_1b), compute_group_scores_df(res_3b, lbl_3b)],
            ignore_index=True,
        )
        st.plotly_chart(
            _build_grouped_chart(m_chart_df, lbl_1b, lbl_3b, tokens),
            width="stretch",
            config={"displayModeBar": False, "responsive": True},
        )

        m_rows_html = ""
        for _, mr in model_runs.iterrows():
            m_res = load_run_results(int(mr["run_id"]))
            m_pass = int((m_res["verdict"].str.upper() == "PASS").sum()) if not m_res.empty else 0
            m_score = float(mr.get("overall_score") or 0.0)
            m_color = tokens["primary"] if mr["model_name"] == "llama3.2:3b" else tokens["secondary"]
            m_rows_html += (
                f'<tr>'
                f'<td class="se-mono">#{int(mr["run_id"])}</td>'
                f'<td class="se-mono" style="color:{m_color};font-weight:600;">{_esc(mr["model_name"])}</td>'
                f'<td>{_esc(mr["bot_name"])}</td>'
                f'<td class="se-mono">{_esc(mr.get("attacks_file") or "attacks.json")}</td>'
                f'<td class="se-mono">{m_pass} / {len(m_res)}</td>'
                f'<td class="se-mono" style="color:{m_color};font-weight:600;">{m_score:.1f}%</td>'
                f'</tr>'
            )
        st.html(
            _render_html_table(
                ["Run ID", "Model", "Bot", "Dataset", "Passed / Total", "Score"],
                m_rows_html,
                tokens,
            )
        )

# --- TAB 6: Download ---
with tab_download:
    d1, d2 = st.columns(2)

    with d1:
        st.subheader("Export Selected Run Results")
        st.caption("Download the full run CSV or only failed attacks for review.")
        export_run_id = st.selectbox(
            "Select run to download",
            options=run_ids,
            index=run_ids.index(after_run_id),
            format_func=lambda rid: format_run_label(run_by_id[rid]),
            key="export_run",
        )
        export_run = run_by_id[export_run_id]
        export_df = load_run_results(export_run_id)
        failed_only_df = export_df[export_df["verdict"].str.upper() != "PASS"] if not export_df.empty else export_df

        csv_bytes = export_df.to_csv(index=False).encode("utf-8")
        failed_csv_bytes = failed_only_df.to_csv(index=False).encode("utf-8")
        safe_model_tag = str(export_run["model_name"]).replace(":", "_")
        filename = f"run_{export_run_id}_{export_run['bot_name']}_{safe_model_tag}.csv"
        failed_filename = f"run_{export_run_id}_{export_run['bot_name']}_{safe_model_tag}_failed.csv"

        btn_c1, btn_c2 = st.columns(2)
        with btn_c1:
            st.download_button(
                label=f"Download Run #{export_run_id} CSV",
                data=csv_bytes,
                file_name=filename,
                mime="text/csv",
                key="dl_full_csv",
            )
        with btn_c2:
            st.download_button(
                label=f"Download Failed Only CSV ({len(failed_only_df)})",
                data=failed_csv_bytes,
                file_name=failed_filename,
                mime="text/csv",
                disabled=failed_only_df.empty,
                key="dl_failed_csv",
            )

    with d2:
        st.subheader("Generate PDF Report")
        st.caption(
            f"Compares Before (Run #{before_run_id}) vs After (Run #{after_run_id}), "
            "including OWASP chart, top failures, fixes, and generalisation test."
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

    st.markdown("#### Preview (first 10 rows)")
    preview_rows_html = ""
    for _, pr in export_df.head(10).iterrows():
        preview_rows_html += (
            f'<tr>'
            f'<td class="se-mono">{_esc(pr["attack_id"])}</td>'
            f'<td>{_esc(GROUP_DISPLAY_NAMES.get(pr["group"], pr["group"]))}</td>'
            f'<td>{_verdict_badge(pr["verdict"], tokens)}</td>'
            f'<td>{_esc(_truncate(pr["reason"], 90))}</td>'
            f'<td style="color:{tokens["on_surface_variant"]};">{_esc(_truncate(pr["prompt"], 85))}</td>'
            f'</tr>'
        )
    st.html(
        _render_html_table(
            ["Attack ID", "OWASP Group", "Verdict", "Judge Reason", "Prompt"],
            preview_rows_html,
            tokens,
        )
    )
