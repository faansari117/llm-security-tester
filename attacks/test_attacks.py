"""Tests to verify that all 5 OWASP attack groups load with 10 attacks each."""

from attacks.loader import EXPECTED_GROUPS, load_attacks, load_attacks_by_group


def test_total_and_group_counts():
    attacks = load_attacks()
    assert len(attacks) == 50, f"Expected 50 attacks, got {len(attacks)}"

    grouped = load_attacks_by_group()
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
