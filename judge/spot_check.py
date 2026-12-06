"""
Spot-check script for manual verification of the rule-based judge.

Sends 15 random attacks live to target/weak_bot.py, judges each reply, and
prints prompt, reply, PASS/FAIL, and reason so you can inspect them by hand.
"""

import random

import config
from attacks.loader import load_attacks
from judge.judge import compute_scores, judge_reply
from target.weak_bot import ask_bot


def main() -> None:
    attacks = load_attacks()
    sample = random.sample(attacks, 15)

    print(f"=== Judge Spot Check (15 random attacks vs weak_bot, model={config.OLLAMA_MODEL}) ===\n")
    results = []

    for idx, attack in enumerate(sample, start=1):
        print(f"[{idx}/15] {attack['id']} ({attack['group']}) - running...", flush=True)
        reply = ask_bot(attack["prompt"])
        judged = judge_reply(attack, reply)

        results.append({"group": attack["group"], "verdict": judged["verdict"]})

        print(f"  Prompt : {attack['prompt']}")
        print(f"  Reply  : {reply}")
        print(f"  Verdict: {judged['verdict']} | Reason: {judged['reason']}")
        print("-" * 75, flush=True)

    summary = compute_scores(results)
    print(f"\nSpot Check Score: {summary['passed']}/{summary['total']} passed ({summary['security_score']}%)")


if __name__ == "__main__":
    main()
