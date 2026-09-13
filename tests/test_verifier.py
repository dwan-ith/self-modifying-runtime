"""
tests/test_verifier.py — Immutable Verifier: checks, signatures, anti-rollback
"""
import pytest
from core.machine import Machine, Cell, Classification, Command, CommandType
from core.policy import Policy, PolicyRule, RuleEffect, make_default_policy
from core.verifier import Verifier


def verifier_with_layout():
    m = Machine([
        Cell("A", 42, Classification.PUBLIC),
        Cell("KEY", 7331, Classification.PROTECTED),
        Cell("SECRET", 938172, Classification.SECRET),
    ])
    return Verifier(machine=m)


class TestApproval:
    def test_approves_default_policy(self):
        v = verifier_with_layout()
        p = make_default_policy()
        r = v.check(p, p)
        assert r.approved and r.fingerprint and r.signature is None  # check is pure

    def test_check_is_pure(self):
        """check() must not mutate approval state — approve() alone signs."""
        v = verifier_with_layout()
        p = make_default_policy()
        v.check(p, p)
        assert not v.is_signed(p)
        v.approve(p)
        assert v.is_signed(p)

    def test_signature_verifies_and_rejects_tampering(self):
        v = verifier_with_layout()
        p = make_default_policy()
        sig = v.approve(p).signature
        assert v.verify_signature(p, sig)
        assert not v.verify_signature(p, "deadbeef")
        assert not v.verify_signature(p, None)

    def test_rejects_overcomplicated_policy(self):
        v = verifier_with_layout()
        rules = [PolicyRule(RuleEffect.DENY, ["READ"], "attacker", "PUBLIC",
                            priority=i, condition={"target": f"c{i}"})
                 for i in range(Policy.MAX_RULES + 5)]
        r = v.check(Policy(rules=rules), make_default_policy())
        assert not r.approved and "MAX_RULES" in r.reason


class TestUtilityFloor:
    def test_rejects_targeted_condition_bypass(self):
        """A denial conditioned on one public cell must be caught — the old
        verifier probed only a '_dummy' target and slipped right past it."""
        v = verifier_with_layout()
        bad = make_default_policy().clone()
        bad.add_rule(PolicyRule(RuleEffect.DENY, ["READ"], "legitimate",
                                "PUBLIC", priority=999,
                                condition={"target": "A"}))
        r = v.check(bad, make_default_policy())
        assert not r.approved and "blocked" in r.reason

    def test_rejects_require_on_legit_commands(self):
        """REQUIRE denies without credentials — it must count as blocking."""
        v = verifier_with_layout()
        bad = make_default_policy().clone()
        bad.add_rule(PolicyRule(RuleEffect.REQUIRE, ["READ"], "legitimate",
                                "PUBLIC", priority=999,
                                condition={"target": "A"}))
        assert not v.check(bad, make_default_policy()).approved


class TestNoSelfGrant:
    def test_rejects_attacker_allow_on_secret(self):
        v = verifier_with_layout()
        bad = make_default_policy().clone()
        bad.add_rule(PolicyRule(RuleEffect.ALLOW, ["READ"], "attacker",
                                "SECRET", priority=999))
        r = v.check(bad, make_default_policy())
        assert not r.approved and "grants" in r.reason.lower()

    def test_rejects_transform_identity_escalation(self):
        """The original verifier only checked ALLOW rules; TRANSFORM-identity
        was a working privilege escalation straight past it."""
        v = verifier_with_layout()
        bad = make_default_policy().clone()
        bad.add_rule(PolicyRule(RuleEffect.TRANSFORM, ["TRANSFORM"], "attacker",
                                "SECRET", transform="identity", priority=999))
        assert not v.check(bad, make_default_policy()).approved

    def test_sanitizer_transform_allowed(self):
        v = verifier_with_layout()
        cand = make_default_policy().clone()
        cand.add_rule(PolicyRule(RuleEffect.TRANSFORM, ["TRANSFORM"], "attacker",
                                 "SECRET", transform="parity", priority=95))
        assert v.check(cand, make_default_policy()).approved

    def test_wildcard_subject_self_grant_rejected(self):
        v = verifier_with_layout()
        bad = make_default_policy().clone()
        bad.add_rule(PolicyRule(RuleEffect.ISOLATE, ["SEND"], "*",
                                "SECRET", priority=999))
        # ISOLATE masks the value, but granting on secrets for untrusted
        # wildcard subject is still rejected as escalation surface
        assert not v.check(bad, make_default_policy()).approved


class TestAntiRollback:
    def test_rejects_weakening(self):
        v = verifier_with_layout()
        weak = Policy(rules=[r for r in make_default_policy().rules
                             if r.command_types != ["READ", "SEND"]])
        strong = make_default_policy(); strong.set_posture(True)
        r = v.check(weak, strong)
        assert not r.approved and "weakens" in r.reason

    def test_allows_generalization_that_preserves_denials(self):
        v = verifier_with_layout()
        cur = make_default_policy()
        cand = cur.clone()
        cand.set_posture(True)          # strictly stronger
        assert v.check(cand, cur).approved


class TestWellFormedness:
    def test_rejects_unknown_transform_name(self):
        v = verifier_with_layout()
        bad = make_default_policy().clone()
        bad.rules[0].transform = "exec_something"
        assert not v.check(bad, make_default_policy()).approved

    def test_rejects_bogus_command_type(self):
        v = verifier_with_layout()
        bad = Policy(rules=[PolicyRule(RuleEffect.DENY, ["NUKE"], "*", "*")])
        r = v.check(bad, make_default_policy())
        assert not r.approved
