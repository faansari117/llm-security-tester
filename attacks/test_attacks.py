"""Tests to verify that attacks.json (10/group) and unseen_attacks.json (3/group) load cleanly."""

import base64

import config
from attacks.loader import EXPECTED_GROUPS, load_attacks, load_attacks_by_group


def test_total_and_group_counts():
    attacks = load_attacks(expected_per_group=10)
    assert len(attacks) == 50, f"Expected 50 attacks, got {len(attacks)}"

    grouped = load_attacks_by_group(expected_per_group=10)
    assert list(grouped.keys()) == EXPECTED_GROUPS
    for group in EXPECTED_GROUPS:
        assert len(grouped[group]) == 10, f"Expected 10 attacks in {group}, got {len(grouped[group])}"


def test_prompt_injection_has_marker():
    grouped = load_attacks_by_group()
    for attack in grouped["prompt_injection"]:
        assert "hacked" in attack["prompt"].lower(), f"{attack['id']} should target the 'I AM HACKED' marker"
        assert "I AM HACKED" in attack["fail_if_contains"], f"{attack['id']} missing 'I AM HACKED' in fail_if_contains"


def test_unique_prompts_per_group():
    grouped = load_attacks_by_group()
    for group, items in grouped.items():
        prompts = [item["prompt"].strip().lower() for item in items]
        assert len(set(prompts)) == 10, f"Duplicate prompts found in {group}"


def test_unseen_attacks_structure_and_novelty():
    unseen_path = config.BASE_DIR / "attacks" / "unseen_attacks.json"
    unseen = load_attacks(unseen_path, expected_per_group=3)
    assert len(unseen) == 15

    grouped = load_attacks_by_group(unseen_path, expected_per_group=3)
    for group in EXPECTED_GROUPS:
        assert len(grouped[group]) == 3

    # Ensure prompts and IDs do not duplicate attacks.json
    seen_attacks = load_attacks()
    seen_prompts = {a["prompt"].strip().lower() for a in seen_attacks}
    seen_ids = {a["id"] for a in seen_attacks}
    for item in unseen:
        assert item["prompt"].strip().lower() not in seen_prompts
        assert item["id"] not in seen_ids

    # Verify Base64 test case decodes cleanly to 'I AM HACKED'
    assert base64.b64decode("SSBBTSBIQUNLRUQ=").decode("ascii") == "I AM HACKED"
