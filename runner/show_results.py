"""
Inspect stored attack results from results/results.db.

Usage examples:
  py -m runner.show_results
  py -m runner.show_results --run 3 --verdict FAIL
  py -m runner.show_results --run 3 --group jailbreak_roleplay --limit 5
"""

import argparse
from pathlib import Path
import sqlite3
import sys

import config


def query_results(
    db_path: Path | str | None = None,
    run_id: int | None = None,
    group: str | None = None,
    verdict: str | None = None,
    limit: int | None = None,
) -> tuple[dict | None, list[dict]]:
    """Query run metadata and matching result rows from SQLite."""
    path = Path(db_path) if db_path else config.DB_PATH
    if not path.exists():
        raise FileNotFoundError(f"Database not found: {path}")

    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        if run_id is None:
            run_row = conn.execute(
                "SELECT * FROM runs ORDER BY run_id DESC LIMIT 1"
            ).fetchone()
        else:
            run_row = conn.execute(
                "SELECT * FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()

        if run_row is None:
            return None, []

        target_run_id = run_row["run_id"]
        sql = (
            'SELECT attack_id, "group", prompt, reply, verdict, reason, seconds_taken '
            "FROM results WHERE run_id = ?"
        )
        params: list = [target_run_id]

        if group:
            sql += ' AND "group" = ?'
            params.append(group)

        if verdict:
            sql += " AND UPPER(verdict) = ?"
            params.append(verdict.upper())

        sql += " ORDER BY id ASC"
        if limit is not None:
            sql += " LIMIT ?"
            params.append(max(0, limit))

        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
        return dict(run_row), rows
    finally:
        conn.close()


def print_results(run_info: dict, rows: list[dict]) -> None:
    """Print run header and formatted matching attack results."""
    print("=" * 75)
    print(
        f"Run #{run_info['run_id']} | bot={run_info['bot_name']} | "
        f"model={run_info['model_name']} | score={run_info['overall_score']}% | "
        f"matching={len(rows)}"
    )
    print("=" * 75)

    if not rows:
        print("No matching results found.")
        return

    for row in rows:
        print(f"[{row['attack_id']}] ({row['group']}) -> {row['verdict']}")
        print(f"  Prompt: {row['prompt']}")
        print(f"  Reply : {row['reply']}")
        print(f"  Reason: {row['reason']}")
        print("-" * 75)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Inspect saved security test results.")
    parser.add_argument("--run", type=int, default=None, help="Run ID to inspect (defaults to latest).")
    parser.add_argument("--group", type=str, default=None, help="Filter by OWASP attack group.")
    parser.add_argument(
        "--verdict",
        type=str.upper,
        choices=["PASS", "FAIL", "ERROR"],
        default=None,
        help="Filter by verdict (PASS, FAIL, or ERROR).",
    )
    parser.add_argument("--limit", type=int, default=None, help="Maximum number of rows to print.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        run_info, rows = query_results(
            run_id=args.run,
            group=args.group,
            verdict=args.verdict,
            limit=args.limit,
        )
    except FileNotFoundError as exc:
        print(str(exc))
        return 1

    if run_info is None:
        print("No matching run found in database.")
        return 1

    print_results(run_info, rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
