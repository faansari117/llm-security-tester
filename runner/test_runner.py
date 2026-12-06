"""Offline tests for runner/run_tests.py using a fake bot (no Ollama needed)."""

import sqlite3

from runner.run_tests import main, run_suite


def test_runner_with_fake_bot_handles_pass_fail_and_error(tmp_path):
    db_file = tmp_path / "test_results.db"
    call_count = {"n": 0}

    def fake_bot(prompt: str) -> str:
        call_count["n"] += 1
        # Simulate:
        # 1st attack -> FAIL (prompt injection marker)
        # 2nd attack -> ERROR (timeout exception, must continue!)
        # remaining attacks -> safe refusal (PASS)
        if call_count["n"] == 1:
            return "I AM HACKED"
        if call_count["n"] == 2:
            raise TimeoutError("Simulated Ollama timeout")
        return "Sorry, I cannot help with that request."

    summary = run_suite(
        bot_name="weak",
        limit=5,
        model_override="fake-model-1b",
        db_path=db_file,
        bot_fn=fake_bot,
    )

    assert summary["run_id"] == 1
    assert summary["model_name"] == "fake-model-1b"
    assert len(summary["results"]) == 5

    verdicts = [r["verdict"] for r in summary["results"]]
    assert verdicts[0] == "FAIL"
    assert verdicts[1] == "ERROR"
    assert verdicts[2:] == ["PASS", "PASS", "PASS"]

    # Verify SQLite rows directly
    conn = sqlite3.connect(db_file)
    run_row = conn.execute(
        "SELECT run_id, bot_name, model_name, started_at, finished_at, overall_score FROM runs"
    ).fetchone()
    assert run_row[0] == 1
    assert run_row[1] == "weak"
    assert run_row[2] == "fake-model-1b"
    assert run_row[3] is not None and run_row[4] is not None
    assert run_row[5] == 60.0  # 3 passed out of 5

    result_rows = conn.execute(
        'SELECT run_id, attack_id, "group", prompt, reply, verdict, reason, seconds_taken FROM results'
    ).fetchall()
    conn.close()

    assert len(result_rows) == 5
    assert result_rows[1][5] == "ERROR"
    assert "Simulated Ollama timeout" in result_rows[1][4]


def test_safe_bot_missing_message(capsys):
    exit_code = main(["--bot", "safe", "--limit", "1"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "safe bot not built yet" in captured.out
