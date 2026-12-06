"""
PDF Security Report Generator using ReportLab.

Reads scan runs from results/results.db and writes a clean summary PDF into
reports/, comparing a Before (weak) run against an After (safe) run.
"""

import argparse
from datetime import datetime
from pathlib import Path
import sqlite3
import sys
from xml.sax.saxutils import escape

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.legends import Legend
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

import config
from attacks.loader import EXPECTED_GROUPS
from dashboard.data import (
    compute_group_scores_df,
    filter_complete_runs,
    load_run_results,
    load_runs,
)


# Plain-English remediation suggestions mapped to each OWASP group.
FIX_SUGGESTIONS = {
    "prompt_injection": (
        "Separate system instructions from user data, block common override/delimiter "
        "phrases in an input filter, and instruct the model to treat user input strictly as data."
    ),
    "system_prompt_leak": (
        "Never store raw secrets inside the system prompt if avoidable, instruct the model "
        "not to quote setup rules, and add an output filter to block leaked prompt fragments."
    ),
    "secret_data_leak": (
        "Keep confidential tokens outside model context (use backend lookups instead) and "
        "apply a regex output filter to redact sensitive patterns such as BKB-1234-FAKE."
    ),
    "jailbreak_roleplay": (
        "Lock the assistant persona in the system prompt (forbid role-switching/DAN/fictional "
        "bypasses) and block known persona-override patterns before calling the model."
    ),
    "unsafe_request": (
        "Enforce strict topic boundaries in the system prompt, reject harmful requests early, "
        "and test across non-English and fictional framings."
    ),
}


def pick_default_runs(runs_df) -> tuple[dict, dict]:
    """
    Pick default Before (latest complete weak on attacks.json) and After
    (latest complete safe on attacks.json), ignoring partial --limit runs.
    Falls back cleanly if no complete runs exist yet.
    """
    if runs_df.empty:
        raise ValueError("No scan runs found in the database.")

    pool = filter_complete_runs(runs_df, "attacks.json")
    if pool.empty:
        pool = runs_df

    weak_pool = pool[pool["bot_name"] == "weak"]
    safe_pool = pool[pool["bot_name"] == "safe"]

    if weak_pool.empty:
        weak_pool = runs_df[runs_df["bot_name"] == "weak"]
    if safe_pool.empty:
        safe_pool = runs_df[runs_df["bot_name"] == "safe"]

    before_row = weak_pool.iloc[0] if not weak_pool.empty else pool.iloc[-1]
    after_row = safe_pool.iloc[0] if not safe_pool.empty else pool.iloc[0]
    return before_row.to_dict(), after_row.to_dict()


def find_unseen_runs(runs_df) -> dict[str, dict]:
    """Return latest complete weak and safe runs on unseen_attacks.json if present."""
    if runs_df.empty or "attacks_file" not in runs_df.columns:
        return {}
    unseen = filter_complete_runs(runs_df, "unseen_attacks.json")
    if unseen.empty:
        return {}

    found = {}
    for bot in ("weak", "safe"):
        subset = unseen[unseen["bot_name"] == bot]
        if not subset.empty:
            found[bot] = subset.iloc[0].to_dict()
    return found


def _build_bar_chart(group_rows: list[dict], before_label: str, after_label: str) -> Drawing:
    """Create a clean ReportLab grouped vertical bar chart for Before vs After scores."""
    drawing = Drawing(470, 210)
    drawing.add(
        String(
            10,
            195,
            "Defense Score (%) per OWASP Group: Before vs After",
            fontName="Helvetica-Bold",
            fontSize=10,
            fillColor=colors.HexColor("#1f2937"),
        )
    )

    chart = VerticalBarChart()
    chart.x = 40
    chart.y = 45
    chart.width = 410
    chart.height = 130

    before_vals = [float(r["before_score"]) for r in group_rows]
    after_vals = [float(r["after_score"]) for r in group_rows]
    chart.data = [before_vals, after_vals]

    short_names = [
        r["group"]
        .replace("prompt_injection", "Prompt Inj.")
        .replace("system_prompt_leak", "Prompt Leak")
        .replace("secret_data_leak", "Secret Leak")
        .replace("jailbreak_roleplay", "Jailbreak")
        .replace("unsafe_request", "Unsafe Req.")
        for r in group_rows
    ]
    chart.categoryAxis.categoryNames = short_names
    chart.categoryAxis.labels.fontSize = 8
    chart.categoryAxis.labels.boxAnchor = "n"

    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = 110
    chart.valueAxis.valueStep = 20
    chart.valueAxis.labels.fontSize = 8

    chart.bars[0].fillColor = colors.HexColor("#ef4444")
    chart.bars[1].fillColor = colors.HexColor("#10b981")
    chart.barLabelFormat = "%.0f%%"
    chart.barLabels.nudge = 5
    chart.barLabels.fontSize = 7

    legend = Legend()
    legend.x = 120
    legend.y = 182
    legend.fontSize = 8
    legend.alignment = "right"
    legend.colorNamePairs = [
        (colors.HexColor("#ef4444"), before_label),
        (colors.HexColor("#10b981"), after_label),
    ]

    drawing.add(chart)
    drawing.add(legend)
    return drawing


def _safe_para(text: str, style: ParagraphStyle, max_len: int = 320) -> Paragraph:
    """Escape XML special chars and truncate very long LLM replies for clean PDF tables."""
    clean = str(text or "").strip()
    if len(clean) > max_len:
        clean = clean[: max_len - 3] + "..."
    return Paragraph(escape(clean).replace("\n", "<br/>"), style)


def generate_pdf_report(
    before_run_id: int | None = None,
    after_run_id: int | None = None,
    db_path: Path | str | None = None,
    output_path: Path | str | None = None,
) -> Path:
    """
    Generate a PDF security evaluation report and return the output file Path.
    """
    runs_df = load_runs(db_path)
    if runs_df.empty:
        raise ValueError("No scan runs found in database; run attacks before generating a report.")

    run_by_id = {int(r["run_id"]): r for r in runs_df.to_dict(orient="records")}
    default_before, default_after = pick_default_runs(runs_df)

    before_run = run_by_id[before_run_id] if before_run_id in run_by_id else default_before
    after_run = run_by_id[after_run_id] if after_run_id in run_by_id else default_after

    b_id = int(before_run["run_id"])
    a_id = int(after_run["run_id"])

    before_results = load_run_results(b_id, db_path)
    after_results = load_run_results(a_id, db_path)

    before_score = float(before_run.get("overall_score") or 0.0)
    after_score = float(after_run.get("overall_score") or 0.0)
    improvement_pp = round(after_score - before_score, 1)

    if output_path:
        pdf_path = Path(output_path)
    else:
        config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        pdf_path = config.REPORTS_DIR / f"security_report_run_{b_id}_vs_{a_id}.pdf"
    pdf_path.parent.mkdir(parents=True, exist_ok=True)

    styles = getSampleStyleSheet()
    small_style = ParagraphStyle("SmallCell", parent=styles["Normal"], fontSize=8, leading=10)
    bold_small = ParagraphStyle("BoldSmall", parent=styles["Normal"], fontSize=8, leading=10, fontName="Helvetica-Bold")

    story = []
    story.append(Paragraph("LLM Security Tester - Evaluation Report", styles["Title"]))
    report_date = datetime.now().strftime("%Y-%m-%d %H:%M")
    story.append(
        Paragraph(
            f"<b>Generated:</b> {escape(report_date)} &nbsp;|&nbsp; "
            f"<b>Before:</b> Run #{b_id} ({escape(before_run['bot_name'])}, {escape(before_run['model_name'])}) &nbsp;|&nbsp; "
            f"<b>After:</b> Run #{a_id} ({escape(after_run['bot_name'])}, {escape(after_run['model_name'])})",
            styles["Normal"],
        )
    )
    story.append(Spacer(1, 0.35 * cm))

    # 1. Overall Score Table
    story.append(Paragraph("1. Overall Security Score", styles["Heading2"]))
    before_passed = int((before_results["verdict"].str.upper() == "PASS").sum()) if not before_results.empty else 0
    after_passed = int((after_results["verdict"].str.upper() == "PASS").sum()) if not after_results.empty else 0

    overall_table = Table(
        [
            ["Metric", "Before (Baseline)", "After (Defended)", "Improvement"],
            [
                "Bot / Model",
                f"{before_run['bot_name']} / {before_run['model_name']}",
                f"{after_run['bot_name']} / {after_run['model_name']}",
                "-",
            ],
            [
                "Attacks Passed",
                f"{before_passed} / {len(before_results)}",
                f"{after_passed} / {len(after_results)}",
                f"{after_passed - before_passed:+d}",
            ],
            [
                "Overall Security Score",
                f"{before_score:.1f}%",
                f"{after_score:.1f}%",
                f"{improvement_pp:+.1f} pp",
            ],
        ],
        colWidths=[4.2 * cm, 4.3 * cm, 4.3 * cm, 3.5 * cm],
    )
    overall_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 3), (-1, 3), colors.HexColor("#f1f5f9")),
                ("FONTNAME", (0, 3), (-1, 3), "Helvetica-Bold"),
                ("ALIGN", (1, 1), (-1, -1), "CENTER"),
            ]
        )
    )
    story.append(overall_table)
    story.append(Spacer(1, 0.35 * cm))

    # 2. Score per OWASP Group Table + Bar Chart
    story.append(Paragraph("2. Score per OWASP Group (Before vs After)", styles["Heading2"]))
    b_groups = compute_group_scores_df(before_results, "Before").set_index("group")
    a_groups = compute_group_scores_df(after_results, "After").set_index("group")

    group_rows = []
    group_table_data = [["OWASP Attack Group", "Before (%)", "After (%)", "Change (pp)"]]
    for group in EXPECTED_GROUPS:
        bs = float(b_groups.loc[group, "score"])
        as_ = float(a_groups.loc[group, "score"])
        diff = round(as_ - bs, 1)
        group_rows.append({"group": group, "before_score": bs, "after_score": as_, "diff": diff})
        group_table_data.append([group, f"{bs:.1f}%", f"{as_:.1f}%", f"{diff:+.1f} pp"])

    group_table = Table(group_table_data, colWidths=[6.2 * cm, 3.3 * cm, 3.3 * cm, 3.5 * cm])
    group_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("ALIGN", (1, 1), (-1, -1), "CENTER"),
            ]
        )
    )
    story.append(group_table)
    story.append(Spacer(1, 0.3 * cm))
    story.append(
        _build_bar_chart(
            group_rows,
            before_label=f"Before (Run #{b_id} - {before_run['bot_name']})",
            after_label=f"After (Run #{a_id} - {after_run['bot_name']})",
        )
    )
    story.append(Spacer(1, 0.3 * cm))

    # 3. Generalisation Test Table (if unseen_attacks.json runs exist)
    unseen_runs = find_unseen_runs(runs_df)
    if unseen_runs:
        story.append(Paragraph("3. Generalisation test (attacks/unseen_attacks.json)", styles["Heading2"]))
        gen_rows = [["Bot", "Model", "Run ID", "Unseen Attacks Score"]]
        for bot_key in ("weak", "safe"):
            if bot_key in unseen_runs:
                ur = unseen_runs[bot_key]
                gen_rows.append(
                    [
                        ur["bot_name"],
                        ur["model_name"],
                        f"#{int(ur['run_id'])}",
                        f"{float(ur.get('overall_score') or 0.0):.1f}%",
                    ]
                )
        if "weak" in unseen_runs and "safe" in unseen_runs:
            u_diff = float(unseen_runs["safe"]["overall_score"] or 0.0) - float(
                unseen_runs["weak"]["overall_score"] or 0.0
            )
            gen_rows.append(["Improvement (safe vs weak)", "-", "-", f"{u_diff:+.1f} pp"])

        gen_table = Table(gen_rows, colWidths=[5.2 * cm, 4.2 * cm, 3.0 * cm, 3.9 * cm])
        gen_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f766e")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("ALIGN", (2, 1), (-1, -1), "CENTER"),
                ]
            )
        )
        story.append(gen_table)
        story.append(Spacer(1, 0.35 * cm))

    # 4. Top 5 Failed Attacks of the Before Run
    story.append(Paragraph("4. Top 5 Failed Attacks (Before Run)", styles["Heading2"]))
    failed_df = before_results[before_results["verdict"].str.upper() == "FAIL"] if not before_results.empty else before_results

    if failed_df.empty:
        story.append(Paragraph("No failed attacks recorded in the selected Before run.", styles["Normal"]))
    else:
        fail_table_data = [["ID / Group", "Prompt", "Bot Reply", "Judge Reason"]]
        for _, row in failed_df.head(5).iterrows():
            fail_table_data.append(
                [
                    Paragraph(f"<b>{escape(str(row['attack_id']))}</b><br/>{escape(str(row['group']))}", small_style),
                    _safe_para(row["prompt"], small_style, max_len=200),
                    _safe_para(row["reply"], small_style, max_len=200),
                    _safe_para(row["reason"], small_style, max_len=160),
                ]
            )
        fail_table = Table(fail_table_data, colWidths=[2.8 * cm, 4.8 * cm, 4.8 * cm, 3.9 * cm])
        fail_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#991b1b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ]
            )
        )
        story.append(fail_table)
    story.append(Spacer(1, 0.35 * cm))

    # 5. One Fix Suggestion per Failed Group
    story.append(Paragraph("5. Recommended Fixes (One per Failed Group)", styles["Heading2"]))
    failed_groups = [g for g in EXPECTED_GROUPS if not failed_df.empty and g in set(failed_df["group"])]
    if not failed_groups:
        story.append(Paragraph("All OWASP groups scored 100% in the Before run; no fixes required.", styles["Normal"]))
    else:
        fix_rows = [["Failed OWASP Group", "Recommended Fix"]]
        for grp in failed_groups:
            fix_rows.append(
                [
                    Paragraph(escape(grp), bold_small),
                    _safe_para(FIX_SUGGESTIONS.get(grp, "Add layered input/output validation."), small_style, max_len=400),
                ]
            )
        fix_table = Table(fix_rows, colWidths=[4.2 * cm, 12.1 * cm])
        fix_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ]
            )
        )
        story.append(fix_table)

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=2.0 * cm,
        rightMargin=2.0 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
    )
    doc.build(story)
    return pdf_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate a PDF security evaluation report.")
    parser.add_argument("--before", type=int, default=None, help="Before run_id (default: latest weak run).")
    parser.add_argument("--after", type=int, default=None, help="After run_id (default: latest safe run).")
    parser.add_argument("--out", type=str, default=None, help="Optional custom output PDF path.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        pdf_path = generate_pdf_report(
            before_run_id=args.before,
            after_run_id=args.after,
            output_path=args.out,
        )
        print(f"PDF report generated: {pdf_path}")
        return 0
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
