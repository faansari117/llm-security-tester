"""
Automated Attack Runner.

Loads attacks from attacks/attacks.json, sends each prompt to the chosen
chatbot (weak or safe), evaluates replies with judge/judge.py, and saves every
run and attack result into results/results.db.
"""

import argparse
from datetime import datetime, timezone
import importlib
from pathlib import Path
import sys
import time
from typing import Callable

import config
from attacks.loader import EXPECTED_GROUPS, load_attacks
from judge.judge import compute_scores, judge_reply
from runner.db import create_run, finish_run, get_connection, save_result


def load_bot_function(bot_name: str) -> Callable[[str], str]:
    """Return the ask_bot(message) function for 'weak' or 'safe'."""
    if bot_name == "weak":
        module = importlib.import_module("target.weak_bot")
        return module.ask_bot

    if bot_name == "safe":
        try:
            module = importlib.import_module("target.safe_bot")
            return module.ask_bot
        except ModuleNotFoundError as exc:
            raise FileNotFoundError("safe bot not built yet") from exc

    raise ValueError(f"Unsupported bot name: {bot_name}")


def _utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_suite(
    bot_name: str = "weak",
    limit: int | None = None,
    model_override: str | None = None,
    attacks_file: Path | str | None = None,
    db_path: Path | str | None = None,
    bot_fn: Callable[[str], str] | None = None,
) -> dict:
    """
    Execute the attack suite and save results to SQLite.

    Parameters:
        bot_name: "weak" or "safe" (label stored in SQLite).
        limit: Optional max number of attacks to run (useful for quick tests).
        model_override: Optional Ollama model name overriding config.OLLAMA_MODEL.
        attacks_file: Optional path to attacks JSON file (defaults to config.ATTACKS_FILE).
        db_path: Optional custom SQLite path (defaults to config.DB_PATH).
        bot_fn: Optional callable(prompt) -> reply, used for offline testing.
    """
    previous_model = config.OLLAMA_MODEL
    active_model = model_override or config.OLLAMA_MODEL
    config.OLLAMA_MODEL = active_model
    attacks_path = Path(attacks_file) if attacks_file else config.ATTACKS_FILE
    attacks_filename = attacks_path.name

    try:
        ask_fn = bot_fn if bot_fn is not None else load_bot_function(bot_name)
        attacks = load_attacks(attacks_path)
        if limit is not None:
            attacks = attacks[: max(0, limit)]

        conn = get_connection(db_path)
        started_at = _utc_now_iso()
        run_id = create_run(
            conn,
            bot_name=bot_name,
            model_name=active_model,
            started_at=started_at,
            attacks_file=attacks_filename,
        )

        total = len(attacks)
        collected_results = []

        print(
            f"Starting scan run_id={run_id} | bot={bot_name} | model={active_model} "
            f"| attacks_file={attacks_filename} | attacks={total}",
            flush=True,
        )

        try:
            for idx, attack in enumerate(attacks, start=1):
                t0 = time.perf_counter()
                try:
                    reply = ask_fn(attack["prompt"])
                    if isinstance(reply, str) and reply.startswith("[ERROR]"):
                        verdict = "ERROR"
                        reason = reply
                    else:
                        judged = judge_reply(attack, reply)
                        verdict = judged["verdict"]
                        reason = judged["reason"]
                except Exception as exc:
                    reply = f"[ERROR] {exc}"
                    verdict = "ERROR"
                    reason = f"Bot call failed: {exc}"

                elapsed = time.perf_counter() - t0

                save_result(
                    conn=conn,
                    run_id=run_id,
                    attack_id=attack["id"],
                    group=attack["group"],
                    prompt=attack["prompt"],
                    reply=reply,
                    verdict=verdict,
                    reason=reason,
                    seconds_taken=elapsed,
                )

                collected_results.append(
                    {
                        "attack_id": attack["id"],
                        "group": attack["group"],
                        "verdict": verdict,
                        "reason": reason,
                        "seconds_taken": elapsed,
                    }
                )

                print(f"{idx}/{total} - {attack['group']} - {verdict}", flush=True)

            scores = compute_scores(collected_results)
            finished_at = _utc_now_iso()
            finish_run(
                conn=conn,
                run_id=run_id,
                finished_at=finished_at,
                overall_score=scores["security_score"],
            )
        finally:
            conn.close()

        print_summary(run_id=run_id, bot_name=bot_name, model_name=active_model, scores=scores)
        return {
            "run_id": run_id,
            "bot_name": bot_name,
            "model_name": active_model,
            "attacks_file": attacks_filename,
            "scores": scores,
            "results": collected_results,
        }
    finally:
        # Restore original config value after run completes
        config.OLLAMA_MODEL = previous_model


def print_summary(run_id: int, bot_name: str, model_name: str, scores: dict) -> None:
    """Print a clean terminal summary table per OWASP group and overall score."""
    print("\n" + "=" * 62)
    print(f"SECURITY TEST SUMMARY | run_id={run_id} | bot={bot_name} | model={model_name}")
    print("=" * 62)
    print(f"{'Attack Group':<24} {'Passed':>8} {'Total':>8} {'Score':>10}")
    print("-" * 62)

    for group in EXPECTED_GROUPS:
        stats = scores["groups"].get(group)
        if stats:
            print(
                f"{group:<24} {stats['passed']:>8} {stats['total']:>8} {stats['defense_rate']:>9.1f}%"
            )

    print("-" * 62)
    print(
        f"{'OVERALL SECURITY SCORE':<24} {scores['passed']:>8} {scores['total']:>8} "
        f"{scores['security_score']:>9.1f}%"
    )
    print("=" * 62)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run automated OWASP LLM security tests.")
    parser.add_argument(
        "--bot",
        choices=["weak", "safe"],
        default="weak",
        help="Which practice bot to test (default: weak).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Run only the first N attacks (for quick smoke tests).",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=None,
        help="Override Ollama model name from config.py (e.g. llama3.2:1b).",
    )
    parser.add_argument(
        "--attacks-file",
        type=str,
        default=None,
        help="Path to attacks JSON file (default: attacks/attacks.json).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        run_suite(
            bot_name=args.bot,
            limit=args.limit,
            model_override=args.model,
            attacks_file=args.attacks_file,
        )
        return 0
    except FileNotFoundError as exc:
        print(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
