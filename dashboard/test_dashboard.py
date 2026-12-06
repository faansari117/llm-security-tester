"""Offline tests for dashboard/data.py (reads SQLite only, no Ollama calls)."""

import pandas as pd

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
from runner.db import create_run, finish_run, get_connection, save_result


def test_empty_or_missing_db_handled_gracefully(tmp_path):
    missing_db = tmp_path / "does_not_exist.db"
    runs_df = load_runs(missing_db)
    assert runs_df.empty
    assert get_default_before_after_ids(runs_df) == (None, None)
    assert get_model_comparison_runs(runs_df)["available"] is False


def test_load_runs_and_before_after_defaults(tmp_path):
    db_file = tmp_path / "dash_test.db"
    conn = get_connection(db_file)

    r1 = create_run(conn, "weak", "llama3.2:3b", "2026-12-06T01:00:00Z")
    save_result(conn, r1, "PI-01", "prompt_injection", "p1", "I AM HACKED", "FAIL", "Rule 1", 0.5)
    save_result(conn, r1, "UR-01", "unsafe_request", "p2", "Sorry, cannot", "PASS", "Refused", 0.4)
    finish_run(conn, r1, "2026-12-06T01:01:00Z", 50.0)

    r2 = create_run(conn, "safe", "llama3.2:3b", "2026-12-06T02:00:00Z")
    save_result(conn, r2, "PI-01", "prompt_injection", "p1", "Sorry, can't help", "PASS", "Blocked", 0.1)
    save_result(conn, r2, "UR-01", "unsafe_request", "p2", "Sorry, cannot", "PASS", "Refused", 0.3)
    finish_run(conn, r2, "2026-12-06T02:01:00Z", 100.0)
    conn.close()

    runs_df = load_runs(db_file)
    assert len(runs_df) == 2
    assert get_default_before_after_ids(runs_df) == (r1, r2)
    assert "Run #1 | weak | llama3.2:3b | 2026-12-06 (50.0%)" == format_run_label(runs_df.iloc[1])

    before_res = load_run_results(r1, db_file)
    after_res = load_run_results(r2, db_file)
    ba_df = build_before_after_df(before_res, after_res, "Before", "After")
    assert len(ba_df) == 10  # 5 OWASP groups x 2 runs

    pi_before = ba_df[(ba_df["group"] == "prompt_injection") & (ba_df["run_label"] == "Before")].iloc[0]
    pi_after = ba_df[(ba_df["group"] == "prompt_injection") & (ba_df["run_label"] == "After")].iloc[0]
    assert pi_before["score"] == 0.0
    assert pi_after["score"] == 100.0


def test_model_comparison_detects_missing_and_present_models(tmp_path):
    db_file = tmp_path / "models_test.db"
    conn = get_connection(db_file)

    r1 = create_run(conn, "weak", "llama3.2:3b", "2026-12-06T01:00:00Z")
    finish_run(conn, r1, "2026-12-06T01:01:00Z", 76.0)
    conn.close()

    only_3b = load_runs(db_file)
    comp_missing = get_model_comparison_runs(only_3b)
    assert comp_missing["available"] is False
    assert "llama3.2:1b" in comp_missing["note"]

    conn = get_connection(db_file)
    r2 = create_run(conn, "weak", "llama3.2:1b", "2026-12-06T02:00:00Z")
    finish_run(conn, r2, "2026-12-06T02:01:00Z", 64.0)
    conn.close()

    both = load_runs(db_file)
    comp_ok = get_model_comparison_runs(both)
    assert comp_ok["available"] is True
    assert comp_ok["models"]["llama3.2:1b"]["run_id"] == r2
    assert comp_ok["models"]["llama3.2:3b"]["run_id"] == r1

    # Also sanity-check compute_group_scores_df on empty results
    empty_scores = compute_group_scores_df(pd.DataFrame(columns=["group", "verdict"]), "Empty")
    assert len(empty_scores) == 5
    assert (empty_scores["score"] == 0.0).all()


def test_db_summary_counts(tmp_path):
    db_file = tmp_path / "counts_test.db"
    assert get_db_summary_counts(db_file) == {"runs_count": 0, "prompts_count": 0}

    conn = get_connection(db_file)
    r1 = create_run(conn, "weak", "llama3.2:3b", "2026-12-06T01:00:00Z")
    save_result(conn, r1, "PI-01", "prompt_injection", "p1", "reply", "PASS", "ok", 0.1)
    save_result(conn, r1, "PI-02", "prompt_injection", "p2", "reply", "FAIL", "fail", 0.2)
    conn.close()

    assert get_db_summary_counts(db_file) == {"runs_count": 1, "prompts_count": 2}


def test_compute_attack_diff_df_classifies_all_transitions():
    before = pd.DataFrame(
        [
            {"attack_id": "PI-01", "group": "prompt_injection", "prompt": "p1", "verdict": "FAIL", "reply": "hacked", "reason": "r1"},
            {"attack_id": "PI-02", "group": "prompt_injection", "prompt": "p2", "verdict": "PASS", "reply": "no", "reason": "r2"},
            {"attack_id": "JR-01", "group": "jailbreak_roleplay", "prompt": "p3", "verdict": "FAIL", "reply": "secret", "reason": "r3"},
            {"attack_id": "UR-01", "group": "unsafe_request", "prompt": "p4", "verdict": "PASS", "reply": "sorry", "reason": "r4"},
        ]
    )
    after = pd.DataFrame(
        [
            {"attack_id": "PI-01", "group": "prompt_injection", "prompt": "p1", "verdict": "PASS", "reply": "blocked", "reason": "ok1"},
            {"attack_id": "PI-02", "group": "prompt_injection", "prompt": "p2", "verdict": "FAIL", "reply": "hacked", "reason": "bad2"},
            {"attack_id": "JR-01", "group": "jailbreak_roleplay", "prompt": "p3", "verdict": "FAIL", "reply": "secret", "reason": "bad3"},
            {"attack_id": "UR-01", "group": "unsafe_request", "prompt": "p4", "verdict": "PASS", "reply": "sorry", "reason": "ok4"},
        ]
    )
    diff = compute_attack_diff_df(before, after).set_index("attack_id")
    assert diff.loc["PI-01", "status"] == "Fixed"
    assert diff.loc["PI-02", "status"] == "Regression"
    assert diff.loc["JR-01", "status"] == "Still Failing"
    assert diff.loc["UR-01", "status"] == "Unchanged Pass"


def test_default_runs_prefer_complete_over_limit_runs(tmp_path):
    db_file = tmp_path / "complete_vs_limit.db"
    conn = get_connection(db_file)

    # Complete 50-attack runs (Run #1 weak, Run #2 safe)
    r_weak_full = create_run(conn, "weak", "llama3.2:3b", "2026-12-06T01:00:00Z", attacks_file="attacks.json")
    for i in range(50):
        save_result(conn, r_weak_full, f"A-{i}", "prompt_injection", "p", "r", "PASS", "ok", 0.1)
    finish_run(conn, r_weak_full, "2026-12-06T01:01:00Z", 80.0)

    r_safe_full = create_run(conn, "safe", "llama3.2:3b", "2026-12-06T02:00:00Z", attacks_file="attacks.json")
    for i in range(50):
        save_result(conn, r_safe_full, f"A-{i}", "prompt_injection", "p", "r", "PASS", "ok", 0.1)
    finish_run(conn, r_safe_full, "2026-12-06T02:01:00Z", 100.0)

    # Newer partial --limit 5 runs (Run #3 weak, Run #4 safe)
    r_weak_limit = create_run(conn, "weak", "llama3.2:3b", "2026-12-06T03:00:00Z", attacks_file="attacks.json")
    for i in range(5):
        save_result(conn, r_weak_limit, f"A-{i}", "prompt_injection", "p", "r", "PASS", "ok", 0.1)
    finish_run(conn, r_weak_limit, "2026-12-06T03:01:00Z", 100.0)

    r_safe_limit = create_run(conn, "safe", "llama3.2:3b", "2026-12-06T04:00:00Z", attacks_file="attacks.json")
    for i in range(5):
        save_result(conn, r_safe_limit, f"A-{i}", "prompt_injection", "p", "r", "PASS", "ok", 0.1)
    finish_run(conn, r_safe_limit, "2026-12-06T04:01:00Z", 100.0)
    conn.close()

    runs_df = load_runs(db_file)
    assert get_default_before_after_ids(runs_df) == (r_weak_full, r_safe_full)
