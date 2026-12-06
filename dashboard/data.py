"""
Data-loading and aggregation helpers for dashboard/app.py.

Reads only from SQLite (results/results.db) and never calls Ollama.
"""

from pathlib import Path
import sqlite3

import pandas as pd

import config
from attacks.loader import EXPECTED_GROUPS


RUN_COLUMNS = [
    "run_id",
    "bot_name",
    "model_name",
    "attacks_file",
    "started_at",
    "finished_at",
    "overall_score",
]
RESULT_COLUMNS = [
    "id",
    "run_id",
    "attack_id",
    "group",
    "prompt",
    "reply",
    "verdict",
    "reason",
    "seconds_taken",
]


def load_runs(db_path: Path | str | None = None) -> pd.DataFrame:
    """Load all scan runs from SQLite ordered newest first. Returns empty DataFrame if missing."""
    path = Path(db_path) if db_path else config.DB_PATH
    if not path.exists():
        return pd.DataFrame(columns=RUN_COLUMNS)

    conn = sqlite3.connect(path)
    try:
        table_exists = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='runs'"
        ).fetchone()
        if not table_exists:
            return pd.DataFrame(columns=RUN_COLUMNS)

        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(runs)").fetchall()
        }
        attacks_col = "attacks_file" if "attacks_file" in existing_cols else "'attacks.json' AS attacks_file"

        df = pd.read_sql_query(
            f"SELECT run_id, bot_name, model_name, {attacks_col}, started_at, finished_at, overall_score "
            "FROM runs ORDER BY run_id DESC",
            conn,
        )
        return df
    finally:
        conn.close()


def load_run_results(run_id: int, db_path: Path | str | None = None) -> pd.DataFrame:
    """Load all attack result rows for one run_id."""
    path = Path(db_path) if db_path else config.DB_PATH
    if not path.exists():
        return pd.DataFrame(columns=RESULT_COLUMNS)

    conn = sqlite3.connect(path)
    try:
        table_exists = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='results'"
        ).fetchone()
        if not table_exists:
            return pd.DataFrame(columns=RESULT_COLUMNS)

        df = pd.read_sql_query(
            'SELECT id, run_id, attack_id, "group", prompt, reply, verdict, reason, seconds_taken '
            "FROM results WHERE run_id = ? ORDER BY id ASC",
            conn,
            params=(int(run_id),),
        )
        return df
    finally:
        conn.close()


def get_default_before_after_ids(runs_df: pd.DataFrame) -> tuple[int | None, int | None]:
    """Pick default Before (latest weak run) and After (latest safe run) IDs."""
    if runs_df.empty:
        return None, None

    weak_runs = runs_df[runs_df["bot_name"] == "weak"]
    safe_runs = runs_df[runs_df["bot_name"] == "safe"]

    before_id = int(weak_runs.iloc[0]["run_id"]) if not weak_runs.empty else int(runs_df.iloc[0]["run_id"])
    after_id = int(safe_runs.iloc[0]["run_id"]) if not safe_runs.empty else int(runs_df.iloc[0]["run_id"])
    return before_id, after_id


def format_run_label(row: pd.Series | dict) -> str:
    """Build a readable dropdown label showing run id, bot, model, and date."""
    date_part = str(row.get("started_at") or "")[:10] or "unknown-date"
    score = row.get("overall_score")
    score_text = f"{float(score):.1f}%" if pd.notna(score) else "in-progress"
    return f"Run #{int(row['run_id'])} | {row['bot_name']} | {row['model_name']} | {date_part} ({score_text})"


def compute_group_scores_df(results_df: pd.DataFrame, run_label: str) -> pd.DataFrame:
    """Compute pass count, total count, and defense score (%) per OWASP group."""
    rows = []
    for group in EXPECTED_GROUPS:
        subset = results_df[results_df["group"] == group] if not results_df.empty else pd.DataFrame()
        total = len(subset)
        passed = int((subset["verdict"].str.upper() == "PASS").sum()) if total else 0
        score = round((passed / total) * 100, 1) if total else 0.0
        rows.append(
            {
                "group": group,
                "run_label": run_label,
                "passed": passed,
                "total": total,
                "score": score,
            }
        )
    return pd.DataFrame(rows)


def build_before_after_df(
    before_results: pd.DataFrame,
    after_results: pd.DataFrame,
    before_label: str = "Before",
    after_label: str = "After",
) -> pd.DataFrame:
    """Combine Before and After per-group scores for plotting and summary tables."""
    df_before = compute_group_scores_df(before_results, before_label)
    df_after = compute_group_scores_df(after_results, after_label)
    return pd.concat([df_before, df_after], ignore_index=True)


def get_model_comparison_runs(runs_df: pd.DataFrame) -> dict:
    """
    Find comparable runs for llama3.2:1b and llama3.2:3b if both exist in SQLite.
    Prefers matching bot_name (e.g., both 'weak' or both 'safe') when available.
    """
    target_models = ["llama3.2:1b", "llama3.2:3b"]
    if runs_df.empty:
        return {"available": False, "models": {}, "note": "No runs recorded yet."}

    runs_1b = runs_df[runs_df["model_name"] == "llama3.2:1b"]
    runs_3b = runs_df[runs_df["model_name"] == "llama3.2:3b"]

    if runs_1b.empty or runs_3b.empty:
        present = [m for m in target_models if not runs_df[runs_df["model_name"] == m].empty]
        missing = [m for m in target_models if m not in present]
        return {
            "available": False,
            "models": {},
            "note": f"Need runs for both llama3.2:1b and llama3.2:3b. Missing: {', '.join(missing)}.",
        }

    # Prefer comparing the same bot type if both models were tested on it
    for preferred_bot in ("weak", "safe"):
        b1 = runs_1b[runs_1b["bot_name"] == preferred_bot]
        b3 = runs_3b[runs_3b["bot_name"] == preferred_bot]
        if not b1.empty and not b3.empty:
            return {
                "available": True,
                "models": {
                    "llama3.2:1b": b1.iloc[0].to_dict(),
                    "llama3.2:3b": b3.iloc[0].to_dict(),
                },
                "note": f"Comparing latest '{preferred_bot}' bot runs for each model.",
            }

    return {
        "available": True,
        "models": {
            "llama3.2:1b": runs_1b.iloc[0].to_dict(),
            "llama3.2:3b": runs_3b.iloc[0].to_dict(),
        },
        "note": "Comparing the latest available run for each model.",
    }
