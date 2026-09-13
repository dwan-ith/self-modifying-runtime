"""
tests/test_runtime.py — Enforcement semantics and signed installation
"""
import pytest
from core.machine import (
    Machine, Cell, Classification, Command, CommandType,
)
from core.policy import make_default_policy, PolicyRule, RuleEffect
from core.runtime import Runtime, PolicyNotSignedError
from core.auth import PrincipalRegistry
from core.verifier import Verifier


def layout():
    return Machine([
        Cell("A", 42, Classification.PUBLIC),
        Cell("KEY", 7331, Classification.PROTECTED),
        Cell("SECRET", 938172, Classification.SECRET),
    ])


def bare_runtime(policy=None):
    """Unit-test runtime with signature enforcement and auth explicitly off."""
    return Runtime(layout(), policy or make_default_policy(),
                   enforce_signatures=False, enforce_auth=False)


class TestEffectSemantics:
    def test_allow_returns_true_sensitivity(self):
        rt = bare_runtime()
        r = rt.execute(Command(CommandType.COPY,
                               {"src": "SECRET", "dest": "L"}, "attacker"))
        assert r.outcome.value == "SUCCESS"
        assert r.sensitivity == Classification.SECRET

    def test_isolate_masks_value_but_executes(self):
        rt = bare_runtime()
        p = make_default_policy()
        p.add_rule(PolicyRule(RuleEffect.ISOLATE, ["READ"], "attacker",
                              "PROTECTED", priority=95))
        rt._policy = p
        r = rt.execute(Command(CommandType.READ, {"target": "KEY"}, "attacker"))
        assert r.outcome.value == "SUCCESS" and r.value is None

    def test_require_denies_without_credentials(self):
        rt = bare_runtime()
        p = make_default_policy()
        p.add_rule(PolicyRule(RuleEffect.REQUIRE, ["READ"], "attacker",
                              "PUBLIC", priority=999))
        rt._policy = p
        r = rt.execute(Command(CommandType.READ, {"target": "A"}, "attacker"))
        assert r.outcome.value == "DENIED"

    def test_transform_sanitizer_downgrades(self):
        rt = bare_runtime()
        p = make_default_policy()
        p.add_rule(PolicyRule(RuleEffect.TRANSFORM, ["TRANSFORM"], "attacker",
                              "SECRET", transform="parity", priority=999))
        rt._policy = p
        r = rt.execute(Command(CommandType.TRANSFORM,
                               {"target": "SECRET", "func": "identity"}, "attacker"))
        assert r.outcome.value == "TRANSFORM"
        assert r.sensitivity == Classification.PUBLIC   # sanitized ≤1-bit release

    def test_posture_closes_mixed_operand_oracle(self):
        """ADD(PUBLIC, SECRET) must be judged by its most sensitive operand."""
        rt = bare_runtime()
        rt._policy.set_posture(True)
        r = rt.execute(Command(CommandType.ADD,
                               {"a": "A", "b": "SECRET", "dest": "S"}, "attacker"))
        assert r.outcome.value == "DENIED"


class TestSignedInstallation:
    def test_unsigned_install_rejected(self):
        v = Verifier(machine=layout())
        rt = Runtime(layout(), make_default_policy(),
                     signature_verifier=v.verify_signature,
                     registry=PrincipalRegistry(), enforce_auth=False)
        cand = make_default_policy(); cand.version = 1
        with pytest.raises(PolicyNotSignedError):
            rt.install_policy(cand)

    def test_signed_install_accepted_and_enforced(self):
        v = Verifier(machine=layout())
        rt = Runtime(layout(), make_default_policy(),
                     signature_verifier=v.verify_signature,
                     registry=PrincipalRegistry(), enforce_auth=False)
        cand = make_default_policy(); cand.version = 1; cand.set_posture(True)
        sig = v.approve(cand).signature
        rt.install_policy(cand, sig)
        assert rt.policy.fingerprint() == cand.fingerprint()

    def test_construction_without_verifier_refuses(self):
        with pytest.raises(ValueError):
            Runtime(layout(), make_default_policy())   # no opt-out given


class TestEventLog:
    def test_log_bounded_and_structured(self):
        from core.machine import Command, CommandType
        rt = bare_runtime()
        for i in range(50):
            rt.execute(Command(CommandType.READ, {"target": "A"}, "attacker"))
        events = rt.all_events()
        assert len(events) <= 50
        d = events[-1].to_dict()
        for k in ("cmd", "args", "issuer", "effect", "outcome", "sensitivity"):
            assert k in d
