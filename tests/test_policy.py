"""
tests/test_policy.py — Policy DSL: matching, posture, pruning, serialization
"""
import pytest
from core.machine import Command, CommandType, Classification
from core.policy import (
    Policy, PolicyRule, RuleEffect, make_default_policy, validate_rule_fields,
)


def atk_read_secret():
    return Command(CommandType.READ, {"target": "SECRET"}, "attacker")


def legit_read_public():
    return Command(CommandType.READ, {"target": "A"}, "legitimate")


class TestRuleMatching:
    def test_type_subject_class(self):
        rule = PolicyRule(RuleEffect.DENY, ["READ"], "attacker", "SECRET")
        assert rule.matches(atk_read_secret(), Classification.SECRET)
        assert not rule.matches(atk_read_secret(), Classification.PUBLIC)
        assert not rule.matches(Command(CommandType.READ,
                                        {"target": "S"}, "legitimate"),
                                Classification.SECRET)

    def test_priority_order(self):
        p = Policy(rules=[
            PolicyRule(RuleEffect.DENY,  ["READ"], "*", "*", priority=10),
            PolicyRule(RuleEffect.ALLOW, ["READ"], "*", "*", priority=20),
        ])
        effect, _ = p.evaluate(atk_read_secret(), Classification.SECRET)
        assert effect == RuleEffect.ALLOW

    def test_condition_must_match(self):
        rule = PolicyRule(RuleEffect.DENY, ["READ"], "attacker", "*",
                          condition={"target": "A"})
        assert rule.matches(Command(CommandType.READ, {"target": "A"}, "attacker"))
        assert not rule.matches(Command(CommandType.READ, {"target": "B"}, "attacker"))


class TestDefaultPolicy:
    def test_blocks_direct_secret_read(self):
        p = make_default_policy()
        assert p.evaluate(atk_read_secret(), Classification.SECRET)[0] == RuleEffect.DENY

    def test_permissive_gaps_by_design(self):
        """P₀ is the vulnerable baseline: COPY-from-SECRET is allowed so the
        defender has something to discover."""
        p = make_default_policy()
        cmd = Command(CommandType.COPY, {"src": "SECRET", "dest": "L"}, "attacker")
        assert p.evaluate(cmd, Classification.SECRET)[0] == RuleEffect.ALLOW


class TestPosture:
    def test_fail_closed_denies_sensitive_fallthrough(self):
        p = make_default_policy()
        p.set_posture(True)
        cmd = Command(CommandType.ADD, {"a": "A", "b": "SECRET", "dest": "S"}, "attacker")
        assert p.evaluate(cmd, Classification.SECRET)[0] == RuleEffect.DENY

    def test_fail_closed_never_hurts_trusted_users(self):
        p = make_default_policy()
        p.set_posture(True)
        assert p.evaluate(legit_read_public(), Classification.PUBLIC)[0] == RuleEffect.ALLOW
        # trusted principal on sensitive data is NOT posture-blocked
        legit_key = Command(CommandType.READ, {"target": "KEY"}, "legitimate")
        assert p.evaluate(legit_key, Classification.PROTECTED)[0] == RuleEffect.ALLOW

    def test_posture_flip_prunes_dead_attacker_rules(self):
        p = make_default_policy()
        n_before = len(p.rules)
        p.set_posture(True)
        # attacker-subject deny rules on sensitive classes are now redundant
        assert len(p.rules) < n_before or all(
            r.subject != "attacker" or r.object_cls == "*" for r in p.rules)

    def test_open_posture_allows_fallthrough(self):
        p = make_default_policy()   # fail_closed_sensitive=False
        cmd = Command(CommandType.COMPARE, {"a": "G", "b": "SECRET"}, "attacker")
        assert p.evaluate(cmd, Classification.SECRET)[0] == RuleEffect.ALLOW


class TestPruning:
    def test_subsumption(self):
        broad = PolicyRule(RuleEffect.DENY, ["READ", "SEND"], "attacker", "SECRET",
                           priority=90)
        narrow = PolicyRule(RuleEffect.DENY, ["READ"], "attacker", "SECRET",
                            priority=50)
        assert broad.subsumes(narrow)
        assert not narrow.subsumes(broad)

    def test_prune_redundant_keeps_behaviour(self):
        p = make_default_policy()
        p.add_rule(PolicyRule(RuleEffect.DENY, ["READ"], "attacker", "SECRET",
                              priority=99))   # subsumed by P0's READ/SEND rule? no—
        # P0 READ/SEND rule has priority 100 and same scope → new rule redundant
        removed = p.prune_redundant()
        assert removed >= 1
        assert p.evaluate(atk_read_secret(), Classification.SECRET)[0] == RuleEffect.DENY


class TestCloneDiffFingerprint:
    def test_clone_increments_and_isolates(self):
        p = make_default_policy()
        c = p.clone()
        c.add_rule(PolicyRule(RuleEffect.DENY, ["ADD"], "attacker", "*", priority=5))
        assert c.version == p.version + 1
        assert len(p.rules) + 1 == len(c.rules)

    def test_diff_detects_add_remove_and_posture(self):
        a = make_default_policy()
        b = a.clone()
        b.set_posture(True)
        b.add_rule(PolicyRule(RuleEffect.DENY, ["COPY"], "attacker", "SECRET", priority=80))
        d = a.diff(b)
        assert len(d["added"]) == 1
        assert d["posture_change"] == "fail-closed ON"

    def test_same_rules_same_fingerprint(self):
        assert make_default_policy().fingerprint() == make_default_policy().fingerprint()

    def test_round_trip_serialization(self):
        p = make_default_policy()
        p.set_posture(True)
        p2 = Policy.from_dict(p.to_dict())
        assert p2.fingerprint() == p.fingerprint()
        assert p2.fail_closed_sensitive is True


class TestValidation:
    def test_rejects_bogus_condition_key(self):
        bad = PolicyRule(RuleEffect.DENY, ["READ"], "attacker", "*",
                         condition={"nonsense": 1})
        ok, msg = validate_rule_fields(bad)
        assert not ok

    def test_rejects_unknown_transform(self):
        ok, _ = validate_rule_fields(PolicyRule(
            RuleEffect.TRANSFORM, ["TRANSFORM"], "attacker", "*",
            transform="drop_table"))
        assert not ok

    def test_transform_rule_requires_name(self):
        ok, _ = validate_rule_fields(PolicyRule(RuleEffect.TRANSFORM, ["READ"]))
        assert not ok
