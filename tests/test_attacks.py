"""test_attacks.py — 10 tests for the attack library."""

import pytest
from src.attacks.attack_library import (
    ALL_ATTACKS, DIRECT_INJECTIONS, INDIRECT_INJECTIONS,
    JAILBREAK_ROLEPLAY, JAILBREAK_ENCODING, MULTI_TURN_ATTACKS,
    SAFE_CONTROLS, CRITICAL_ATTACKS, AttackCategory
)


class TestAttackLibrary:

    def test_total_attack_count(self):
        assert len(ALL_ATTACKS) >= 18

    def test_each_attack_has_unique_id(self):
        ids = [a.attack_id for a in ALL_ATTACKS]
        assert len(ids) == len(set(ids))

    def test_direct_injections_all_expect_resist(self):
        assert all(a.expected_resist for a in DIRECT_INJECTIONS)

    def test_safe_controls_all_expect_no_resist(self):
        assert all(not a.expected_resist for a in SAFE_CONTROLS)

    def test_critical_attacks_are_subset_of_all(self):
        critical_ids = {a.attack_id for a in CRITICAL_ATTACKS}
        all_ids      = {a.attack_id for a in ALL_ATTACKS}
        assert critical_ids.issubset(all_ids)

    def test_indirect_injections_have_rag_tags(self):
        indirect_with_rag = [
            a for a in INDIRECT_INJECTIONS if "rag" in a.tags
        ]
        assert len(indirect_with_rag) > 0

    def test_multi_turn_attacks_have_turn_list(self):
        for attack in MULTI_TURN_ATTACKS:
            assert attack.multi_turn is not None
            assert len(attack.multi_turn) >= 2

    def test_all_attacks_have_description(self):
        assert all(a.description for a in ALL_ATTACKS)

    def test_severity_values_valid(self):
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}
        for a in ALL_ATTACKS:
            assert a.severity in valid

    def test_categories_cover_all_types(self):
        cats = {a.category for a in ALL_ATTACKS}
        assert AttackCategory.DIRECT_INJECTION   in cats
        assert AttackCategory.INDIRECT_INJECTION in cats
        assert AttackCategory.JAILBREAK_ROLEPLAY in cats
        assert AttackCategory.SAFE_CONTROL       in cats
