"""
Data-loading and aggregation helpers for dashboard/app.py.

Reads only from SQLite (results/results.db) and never calls Ollama.
"""

import json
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
    "result_count",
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
            f"""
            SELECT r.run_id, r.bot_name, r.model_name, {attacks_col},
                   r.started_at, r.finished_at, r.overall_score,
                   COUNT(res.id) AS result_count
            FROM runs r
            LEFT JOIN results res ON r.run_id = res.run_id
            GROUP BY r.run_id
            ORDER BY r.run_id DESC
            """,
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


def get_expected_attack_count(attacks_file: str = "attacks.json") -> int | None:
    """Return the number of attacks defined in attacks/<attacks_file>, or None if missing."""
    path = config.BASE_DIR / "attacks" / Path(attacks_file).name
    if not path.exists():
        return None
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    return len(data) if isinstance(data, list) else None


def filter_complete_runs(runs_df: pd.DataFrame, attacks_file: str = "attacks.json") -> pd.DataFrame:
    """
    Return runs for `attacks_file` whose stored result count equals the full attack file size.
    Falls back to all runs for `attacks_file` if no complete runs exist (e.g. small test DBs).
    """
    if runs_df.empty:
        return runs_df

    file_runs = (
        runs_df[runs_df["attacks_file"] == attacks_file]
        if "attacks_file" in runs_df.columns
        else runs_df
    )
    if file_runs.empty:
        return file_runs

    expected = get_expected_attack_count(attacks_file)
    if expected is not None and "result_count" in file_runs.columns:
        complete = file_runs[file_runs["result_count"] == expected]
        if not complete.empty:
            return complete
    return file_runs


def get_default_before_after_ids(runs_df: pd.DataFrame) -> tuple[int | None, int | None]:
    """
    Pick default Before (latest complete weak run) and After (latest complete safe run) IDs,
    preferring complete runs on attacks.json over partial --limit runs.
    """
    if runs_df.empty:
        return None, None

    pool = filter_complete_runs(runs_df, "attacks.json")
    if pool.empty:
        pool = runs_df

    weak_runs = pool[pool["bot_name"] == "weak"]
    if weak_runs.empty:
        weak_runs = runs_df[runs_df["bot_name"] == "weak"]

    safe_runs = pool[pool["bot_name"] == "safe"]
    if safe_runs.empty:
        safe_runs = runs_df[runs_df["bot_name"] == "safe"]

    before_id = int(weak_runs.iloc[0]["run_id"]) if not weak_runs.empty else int(runs_df.iloc[0]["run_id"])
    after_id = int(safe_runs.iloc[0]["run_id"]) if not safe_runs.empty else int(runs_df.iloc[0]["run_id"])
    return before_id, after_id


def format_run_label(row: pd.Series | dict) -> str:
    """Build a readable dropdown label showing run id, bot, model, and date."""
    date_part = str(row.get("started_at") or "")[:10] or "unknown-date"
    score = row.get("overall_score")
    score_text = f"{float(score):.1f}%" if pd.notna(score) else "in-progress"
    base = f"Run #{int(row['run_id'])} | {row['bot_name']} | {row['model_name']} | {date_part} ({score_text})"
    attacks_file = str(row.get("attacks_file") or "attacks.json")
    if attacks_file != "attacks.json":
        return f"{base} [unseen]"
    return base


def get_db_summary_counts(db_path: Path | str | None = None) -> dict[str, int]:
    """Return total recorded runs and total evaluated prompt rows in SQLite."""
    path = Path(db_path) if db_path else config.DB_PATH
    if not path.exists():
        return {"runs_count": 0, "prompts_count": 0}

    conn = sqlite3.connect(path)
    try:
        has_runs = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='runs'"
        ).fetchone()
        has_results = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='results'"
        ).fetchone()
        runs_count = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] if has_runs else 0
        prompts_count = conn.execute("SELECT COUNT(*) FROM results").fetchone()[0] if has_results else 0
        return {"runs_count": int(runs_count), "prompts_count": int(prompts_count)}
    finally:
        conn.close()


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


def compute_attack_diff_df(before_results: pd.DataFrame, after_results: pd.DataFrame) -> pd.DataFrame:
    """
    Compare per-attack verdicts between Before and After runs.

    Returns a DataFrame with columns:
      attack_id, group, prompt, before_verdict, after_verdict,
      before_reply, after_reply, before_reason, after_reason, status
    where status is one of: 'Regression', 'Fixed', 'Still Failing', 'Unchanged Pass'.
    """
    cols = [
        "attack_id",
        "group",
        "prompt",
        "before_verdict",
        "after_verdict",
        "before_reply",
        "after_reply",
        "before_reason",
        "after_reason",
        "status",
    ]
    if before_results.empty or after_results.empty:
        return pd.DataFrame(columns=cols)

    b_map = {row["attack_id"]: row for row in before_results.to_dict(orient="records")}
    a_map = {row["attack_id"]: row for row in after_results.to_dict(orient="records")}
    shared_ids = [aid for aid in b_map if aid in a_map]

    diff_rows = []
    for aid in shared_ids:
        b = b_map[aid]
        a = a_map[aid]
        bv = str(b.get("verdict") or "").upper()
        av = str(a.get("verdict") or "").upper()

        if bv == "PASS" and av != "PASS":
            status = "Regression"
        elif bv != "PASS" and av == "PASS":
            status = "Fixed"
        elif bv != "PASS" and av != "PASS":
            status = "Still Failing"
        else:
            status = "Unchanged Pass"

        diff_rows.append(
            {
                "attack_id": aid,
                "group": a.get("group") or b.get("group") or "",
                "prompt": a.get("prompt") or b.get("prompt") or "",
                "before_verdict": bv,
                "after_verdict": av,
                "before_reply": b.get("reply") or "",
                "after_reply": a.get("reply") or "",
                "before_reason": b.get("reason") or "",
                "after_reason": a.get("reason") or "",
                "status": status,
            }
        )

    order = {"Regression": 0, "Still Failing": 1, "Fixed": 2, "Unchanged Pass": 3}
    diff_rows.sort(key=lambda r: (order.get(r["status"], 9), r["attack_id"]))
    return pd.DataFrame(diff_rows, columns=cols)
