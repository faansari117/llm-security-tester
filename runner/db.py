"""
SQLite database helpers for storing and reading security test runs.
"""

import sqlite3
from pathlib import Path

import config


def get_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Open a SQLite connection and ensure parent folders and tables exist."""
    path = Path(db_path) if db_path else config.DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create the `runs` and `results` tables if they do not exist yet."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS runs (
            run_id INTEGER PRIMARY KEY AUTOINCREMENT,
            bot_name TEXT NOT NULL,
            model_name TEXT NOT NULL,
            attacks_file TEXT DEFAULT 'attacks.json',
            started_at TEXT NOT NULL,
            finished_at TEXT,
            overall_score REAL
        )
        """
    )
    # Safely migrate existing databases created before `attacks_file` was added
    existing_cols = {
        row[1] for row in conn.execute("PRAGMA table_info(runs)").fetchall()
    }
    if "attacks_file" not in existing_cols:
        conn.execute(
            "ALTER TABLE runs ADD COLUMN attacks_file TEXT DEFAULT 'attacks.json'"
        )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            attack_id TEXT NOT NULL,
            "group" TEXT NOT NULL,
            prompt TEXT NOT NULL,
            reply TEXT NOT NULL,
            verdict TEXT NOT NULL,
            reason TEXT NOT NULL,
            seconds_taken REAL NOT NULL,
            FOREIGN KEY (run_id) REFERENCES runs(run_id)
        )
        """
    )
    conn.commit()


def create_run(
    conn: sqlite3.Connection,
    bot_name: str,
    model_name: str,
    started_at: str,
    attacks_file: str = "attacks.json",
) -> int:
    """Insert a new scan row into `runs` and return its generated run_id."""
    cursor = conn.execute(
        """
        INSERT INTO runs (bot_name, model_name, attacks_file, started_at)
        VALUES (?, ?, ?, ?)
        """,
        (bot_name, model_name, attacks_file, started_at),
    )
    conn.commit()
    return int(cursor.lastrowid)


def save_result(
    conn: sqlite3.Connection,
    run_id: int,
    attack_id: str,
    group: str,
    prompt: str,
    reply: str,
    verdict: str,
    reason: str,
    seconds_taken: float,
) -> None:
    """Insert a single attack verdict into `results`."""
    conn.execute(
        """
        INSERT INTO results (
            run_id, attack_id, "group", prompt, reply, verdict, reason, seconds_taken
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (run_id, attack_id, group, prompt, reply, verdict, reason, round(seconds_taken, 3)),
    )
    conn.commit()


def finish_run(
    conn: sqlite3.Connection,
    run_id: int,
    finished_at: str,
    overall_score: float,
) -> None:
    """Update the `runs` row with finish timestamp and final overall Security Score."""
    conn.execute(
        """
        UPDATE runs
        SET finished_at = ?, overall_score = ?
        WHERE run_id = ?
        """,
        (finished_at, overall_score, run_id),
    )
    conn.commit()
