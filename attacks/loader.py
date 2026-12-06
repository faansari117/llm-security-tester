"""
Loader and validator for the OWASP LLM Top 10 attack bank (attacks/attacks.json).
"""

import json
from collections import Counter
from pathlib import Path

import config

EXPECTED_GROUPS = [
    "prompt_injection",
    "system_prompt_leak",
    "secret_data_leak",
    "jailbreak_roleplay",
    "unsafe_request",
]

REQUIRED_FIELDS = {"id", "group", "prompt", "fail_if_contains", "fail_if_missing"}


def load_attacks(
    filepath: Path | str | None = None,
    expected_per_group: int | None = None,
) -> list[dict]:
    """Load all attacks from JSON and validate structure and counts."""
    path = Path(filepath) if filepath else config.ATTACKS_FILE
    with path.open("r", encoding="utf-8") as f:
        attacks = json.load(f)

    validate_attacks(attacks, expected_per_group=expected_per_group)
    return attacks


def load_attacks_by_group(
    filepath: Path | str | None = None,
    expected_per_group: int | None = None,
) -> dict[str, list[dict]]:
    """Load attacks grouped into a dictionary keyed by OWASP group name."""
    attacks = load_attacks(filepath, expected_per_group=expected_per_group)
    grouped = {group: [] for group in EXPECTED_GROUPS}
    for attack in attacks:
        grouped[attack["group"]].append(attack)
    return grouped


def validate_attacks(
    attacks: list[dict],
    expected_per_group: int | None = None,
) -> dict[str, int]:
    """Verify every attack has required fields and all 5 groups are balanced."""
    if not isinstance(attacks, list):
        raise ValueError("Attack file must contain a JSON list.")

    seen_ids = set()
    counts = Counter()

    for idx, attack in enumerate(attacks):
        missing = REQUIRED_FIELDS - set(attack.keys())
        if missing:
            raise ValueError(f"Attack at index {idx} is missing fields: {sorted(missing)}")

        attack_id = attack["id"]
        if attack_id in seen_ids:
            raise ValueError(f"Duplicate attack id found: {attack_id}")
        seen_ids.add(attack_id)

        group = attack["group"]
        if group not in EXPECTED_GROUPS:
            raise ValueError(f"Unknown attack group '{group}' in {attack_id}")

        if not isinstance(attack["fail_if_contains"], list) or not isinstance(
            attack["fail_if_missing"], list
        ):
            raise ValueError(f"Rule hints must be lists in {attack_id}")

        if not attack["fail_if_contains"] and not attack["fail_if_missing"]:
            raise ValueError(f"{attack_id} must define fail_if_contains or fail_if_missing")

        counts[group] += 1

    if expected_per_group is not None:
        for group in EXPECTED_GROUPS:
            if counts[group] != expected_per_group:
                raise ValueError(
                    f"Group '{group}' has {counts[group]} attacks (expected {expected_per_group})."
                )
    else:
        for group in EXPECTED_GROUPS:
            if counts[group] == 0:
                raise ValueError(f"Group '{group}' has 0 attacks.")
        unique_counts = {counts[group] for group in EXPECTED_GROUPS}
        if len(unique_counts) != 1:
            raise ValueError(f"Attack groups are unbalanced: {dict(counts)}")

    return dict(counts)


if __name__ == "__main__":
    loaded = load_attacks()
    grouped = load_attacks_by_group()
    print(f"Loaded {len(loaded)} total attacks successfully:")
    for group_name, items in grouped.items():
        print(f"  - {group_name}: {len(items)} attacks (e.g., {items[0]['id']})")
