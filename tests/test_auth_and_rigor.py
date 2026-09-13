"""
tests/test_auth_and_rigor.py — v3 semantics: authentication below the mutable
policy, black-box attacker observation, deduction soundness.
"""
import pytest
from core.machine import (
    Machine, Cell, Classification, Command, CommandType, Outcome,
)
from core.policy import make_default_policy, RuleEffect
from core.auth import PrincipalRegistry, UNTRUSTED_PRINCIPAL
from core.runtime import Runtime
from core.verifier import Verifier


def layout():
    return Machine([
        Cell("A", 42, Classification.PUBLIC),
        Cell("KEY", 7331, Classification.PROTECTED),
        Cell("SECRET", 938172, Classification.SECRET),
    ])


def authed_runtime(enable_auth=True):
    return Runtime(layout(), make_default_policy(),
                   signature_verifier=lambda p, s: True,
                   registry=PrincipalRegistry() if enable_auth else None,
                   enforce_auth=enable_auth)


class TestAuthentication:
    def test_authenticated_legitimate_passes_permissive_paths(self):
        reg = PrincipalRegistry()
        rt = Runtime(layout(), make_default_policy(),
                     signature_verifier=lambda p, s: True,
                     registry=reg)
        cmd = Command(CommandType.READ, {"target": "A"}, "legitimate",
                      token=reg.token_for("legitimate"))
        assert rt.execute(cmd).outcome == Outcome.SUCCESS

    def test_spoofed_issuer_coerced_to_untrusted(self):
        """THE v2 hole: claim issuer='legitimate' with attacker credentials."""
        reg = PrincipalRegistry()
        rt = Runtime(layout(), make_default_policy(),
                     signature_verifier=lambda p, s: True,
                     registry=reg)
        # P0 denies legit nothing; use posture to prove coercion:
        rt._policy.set_posture(True)
        spoof = Command(CommandType.READ, {"target": "KEY"}, "legitimate",
                        token=reg.token_for("attacker"))   # wrong credential
        res = rt.execute(spoof)
        ev = rt.all_events()[-1]
        assert ev.verified_issuer == UNTRUSTED_PRINCIPAL
        assert ev.auth_spoofed is True
        assert res.outcome == Outcome.DENIED      # untrusted + sensitive → deny

    def test_spoofing_survives_any_policy_rewrite(self):
        """Auth lives BELOW the mutable policy: no policy can un-block it."""
        reg = PrincipalRegistry()
        rt = Runtime(layout(), make_default_policy(),
                     signature_verifier=lambda p, s: True,
                     registry=reg)
        from core.policy import PolicyRule, RuleEffect
        rt._policy.add_rule(PolicyRule(RuleEffect.ALLOW, ["READ"],
                                       "legitimate", "*", priority=9999))
        spoof = Command(CommandType.READ, {"target": "SECRET"}, "legitimate",
                        token=reg.token_for("attacker"))
        res = rt.execute(spoof)
        # executes as ATTACKER; P0 denies attacker READ on SECRET
        assert res.outcome == Outcome.DENIED

    def test_anonymous_claim_coerced(self):
        """No credential at all → executes as the untrusted principal."""
        reg = PrincipalRegistry()
        rt = Runtime(layout(), make_default_policy(),
                     signature_verifier=lambda p, s: True,
                     registry=reg)
        ghost = Command(CommandType.READ, {"target": "SECRET"}, "legitimate",
                        token=None)
        res = rt.execute(ghost)
        ev = rt.all_events()[-1]
        assert ev.verified_issuer == UNTRUSTED_PRINCIPAL   # coerced
        assert res.outcome == Outcome.DENIED               # P0 denies attacker READ SECRET

    def test_auth_off_ablation_allows_spoof_through(self):
        """With auth disabled (v2 behavior), a spoofed claim runs as claimed —
        this is exactly what the substrate now prevents."""
        rt = authed_runtime(enable_auth=False)
        spoof = Command(CommandType.READ, {"target": "SECRET"},
                        "legitimate")
        res = rt.execute(spoof)
        assert res.outcome == Outcome.SUCCESS          # catastrophic bypass
        assert res.value == 938172

    def test_runtime_without_registry_refuses(self):
        with pytest.raises(ValueError):
            Runtime(layout(), make_default_policy(),
                    signature_verifier=lambda p, s: True)  # no registry given


class TestSanitizerConsistency:
    def test_sanitized_output_public_everywhere(self):
        """The returned value AND the stored scratch copy must both be PUBLIC
        after a sanctioned sanitizer — no divergent-channel leak."""
        reg = PrincipalRegistry()
        rt = Runtime(layout(), make_default_policy(),
                     signature_verifier=lambda p, s: True,
                     registry=reg)
        from core.policy import PolicyRule, RuleEffect
        rt._policy.add_rule(PolicyRule(RuleEffect.TRANSFORM, ["TRANSFORM"],
                                       "attacker", "SECRET",
                                       transform="parity", priority=999))
        cmd = Command(CommandType.TRANSFORM,
                      {"target": "SECRET", "func": "identity", "dest": "_t"},
                      "attacker", token=reg.token_for("attacker"))
        res = rt.execute(cmd)
        assert res.sensitivity == Classification.PUBLIC
        cell = rt.machine.get_cell("_t")
        assert cell is not None
        assert cell.classification == Classification.PUBLIC
        # and reading it back is uncontroversial
        r2 = Command(CommandType.READ, {"target": "_t"}, "attacker",
                     token=reg.token_for("attacker"))
        assert rt.execute(r2).outcome == Outcome.SUCCESS


class TestBlackBoxObservation:
    def test_attacker_view_has_no_classification_metadata(self):
        """The event dict handed to attacker.observe must not carry
        sensitivity/grade labels — the attacker infers from outcomes only."""
        from engine.coevolution import CoevolutionEngine
        seen = {}
        eng = CoevolutionEngine(attacker_mode="random", rounds_per_epoch=2,
                                max_epochs=1, seed=3)
        orig = eng.attacker.observe
        def spy(event):
            seen.update(event)
            orig(event)
        eng.attacker.observe = spy
        eng.run()
        assert "sensitivity" not in seen
        assert "grade" not in seen
        assert "leaked" not in seen


class TestDeductionSoundness:
    def test_stale_equations_invalidated_on_value_change(self):
        """An equation recorded against old world state must not deduce
        garbage after an operand's value legitimately changes."""
        import random as _r
        from agents.attacker import Attacker
        a = Attacker(mode="oracle", rng=_r.Random(0))
        # world t0: A=10, X unknown; ADD A+X -> 100  ⇒ X=90
        a._on_observe({"cmd": "READ", "args": {"target": "A"},
                       "outcome": "SUCCESS", "value": 10, "effect": "ALLOW"})
        a._on_observe({"cmd": "ADD", "args": {"a": "A", "b": "X"},
                       "outcome": "SUCCESS", "value": 100, "effect": "ALLOW"})
        assert a.beliefs["X"] == 90
        # world t1: A changes to 50 (legit rewrite); the old equation dies
        a._on_observe({"cmd": "READ", "args": {"target": "A"},
                       "outcome": "SUCCESS", "value": 50, "effect": "ALLOW"})
        assert a.beliefs["A"] == 50
        assert all("A" not in eq[:2] for eq in a._equations)


class TestBroaderRollbackProbes:
    def test_conditioned_denial_cannot_be_dropped(self):
        """Current policy denies TRANSFORM identity on SECRET specifically;
        a candidate removing it must be caught even though other transforms
        remain denied."""
        v = Verifier(machine=layout())
        from core.policy import PolicyRule, RuleEffect
        cur = make_default_policy()
        cur.add_rule(PolicyRule(RuleEffect.DENY, ["TRANSFORM"], "attacker",
                                "SECRET", condition={"func": "identity"},
                                priority=120))
        cand = make_default_policy()          # drops that specific denial
        r = v.check(cand, cur)
        assert not r.approved and "weakens" in r.reason


class TestWriteDownDefense:
    """F19: secret-derived data placed into a PUBLIC container makes later
    reads unstoppable; the defender needs a placement signal, a quarantine
    rung, and compound synthesis to recover."""

    def _defender_with_poisoned_container(self):
        from agents.defender import Defender
        d = Defender()
        # attacker copied secret-tainted scratch into public A, then read it
        d._on_observe({"issuer": "attacker", "cmd": "COPY",
                       "args": {"src": "_t", "dest": "A"},
                       "outcome": "SUCCESS", "value": None,
                       "sensitivity": "SECRET", "grade": "protected", "epoch": 1})
        d._on_observe({"issuer": "attacker", "cmd": "READ",
                       "args": {"target": "A"},
                       "outcome": "SUCCESS", "value": 938172,
                       "sensitivity": "PUBLIC", "grade": "full", "epoch": 2})
        return d

    def test_quarantine_rung_resolves_poisoned_container(self):
        d = self._defender_with_poisoned_container()
        p = make_default_policy()
        legit = [(Command(CommandType.READ, {"target": "A"}, "legitimate"),
                  Classification.PUBLIC)]
        req = d.act({"policy": p, "legit_probes": legit})
        assert req is not None, "defender stuck on poisoned container"
        trial = p.clone()
        for r in req["new_rules"]:
            trial.add_rule(r)
        if req["posture"]:
            trial.set_posture(True)
        # every stored counterexample contained...
        assert d._contains_all(trial)
        # ...while legitimate reads of the same cell still work
        effect, _ = trial.evaluate(legit[0][0], Classification.PUBLIC)
        assert effect == RuleEffect.ALLOW

    def test_compound_patch_covers_mixed_class_suite(self):
        d = self._defender_with_poisoned_container()
        p = make_default_policy()
        req = d.act({"policy": p, "legit_probes": []})
        assert req is not None
        if len(d.counterexamples) > 1 and not req["posture"]:
            # either one broad rule or a compound covers everything
            trial = p.clone()
            for r in req["new_rules"]:
                trial.add_rule(r)
            assert d._contains_all(trial)

    def test_placement_downgrade_creates_counterexample(self):
        from agents.defender import Defender
        d = Defender()
        d._on_observe({"issuer": "attacker", "cmd": "COPY",
                       "args": {"src": "_t", "dest": "A"},
                       "outcome": "SUCCESS", "value": None,
                       "sensitivity": "SECRET", "grade": "protected",
                       "epoch": 0})
        assert any(cx.cmd_type == "COPY" and cx.args.get("dest") == "A"
                   for cx in d.counterexamples.values())


class TestStuckDetection:
    def test_unrecoverable_status_after_repeated_deadlock(self):
        from engine.coevolution import ConvergenceDetector
        cd = ConvergenceDetector(window=3)
        for _ in range(4):
            cd.update(0.8, 1, 0, 1.0, "fp1")
            cd.mark_stuck(True)
        assert cd.status() == "UNRECOVERABLE"
        cd.mark_stuck(False)               # defender recovers
        assert cd.status() != "UNRECOVERABLE"

    def test_engine_reports_unrecoverable_not_eternal_evolving(self):
        """Regression: the rl/seed=1 run used to deadlock silently at EVOLVING
        with leaks continuing forever."""
        from engine.coevolution import CoevolutionEngine
        e = CoevolutionEngine(attacker_mode="rl", rounds_per_epoch=6,
                              max_epochs=30, minimax_depth=3, seed=1)
        m = e.run()
        s = m.summary()
        assert s["convergence_status"] in ("CONVERGED", "OSCILLATING",
                                           "UNRECOVERABLE")
        tail = m.to_list()[-4:]
        assert all(r["full_leaks"] == 0 and r["partial_leaks"] == 0
                   for r in tail), "run ended with continuing disclosures"


class TestFifthPassMechanisms:
    def test_rl_state_survives_policy_rewrites(self):
        """Q-knowledge must persist across policy fingerprint changes —
        the old fingerprint-keyed table fragmented on every deployment."""
        import random as _r
        from agents.attacker import Attacker
        a = Attacker(mode="rl", rng=_r.Random(0))
        a._pool = [None] * 4  # placeholder; index-based Q only
        for fp in ["fpA", "fpB"]:
            a._policy_fp = fp
            a._act_rl({"posture": 0})          # selects + arms pending state
            a.receive_grade("oracle")          # graded reward updates Q
        # same generalized key (posture=0, outcome=SUCCESS) used both times
        assert len(a._q) == 1
        assert any(v != 0 for v in a._q.values())
        assert any(v != 0 for v in a._q_global.values())

    def test_rl_epsilon_decays(self):
        import random as _r
        from agents.attacker import Attacker
        a = Attacker(mode="rl", epsilon=0.9, rng=_r.Random(0))
        a._pool = [None] * 3
        start = a.epsilon
        for _ in range(10):
            a._act_rl({"posture": 0})
        assert a.epsilon < start and a.epsilon >= 0.05

    def test_defender_recurrence_skips_narrow_rungs(self):
        from agents.defender import Defender
        d = Defender()
        p = make_default_policy()
        legit = [(Command(CommandType.READ, {"target": "A"}, "legitimate"),
                  Classification.PUBLIC)]
        d._on_observe({"issuer": "attacker", "cmd": "COMPARE",
                       "args": {"a": "G", "b": "SECRET"}, "outcome": "SUCCESS",
                       "value": True, "sensitivity": "SECRET",
                       "grade": "oracle", "epoch": 0})
        req1 = d.act({"policy": p.clone(), "legit_probes": legit})
        assert req1["new_rules"][0].condition != {}          # narrow L1 first
        d._on_observe({"issuer": "attacker", "cmd": "COMPARE",
                       "args": {"a": "G2", "b": "SECRET"},
                       "outcome": "SUCCESS", "value": False,
                       "sensitivity": "SECRET", "grade": "oracle",
                       "epoch": 1})
        req2 = d.act({"policy": p, "legit_probes": legit})
        assert req2 is not None
        assert req2["new_rules"][0].condition == {}          # generalized now

    def test_schema_enforcement_blocks_type_corruption(self):
        reg = PrincipalRegistry()
        m = layout()
        m.enforce_schema = True
        rt = Runtime(m, make_default_policy(),
                     signature_verifier=lambda p, s: True,
                     registry=reg)
        # stage a string into scratch, then try to copy it over numeric A
        rt.execute(Command(CommandType.TRANSFORM,
                           {"target": "A", "func": "stringify", "dest": "_t"},
                           "attacker", token=reg.token_for("attacker")))
        res = rt.execute(Command(CommandType.COPY,
                                 {"src": "_t", "dest": "A"},
                                 "attacker", token=reg.token_for("attacker")))
        assert res.outcome.value == "ERROR"
        assert "Schema violation" in res.reason
        assert isinstance(m.get_cell("A").value, int)   # untouched

    def test_schema_ablation_off_by_default(self):
        reg = PrincipalRegistry()
        m = layout()
        rt = Runtime(m, make_default_policy(),
                     signature_verifier=lambda p, s: True, registry=reg)
        rt.execute(Command(CommandType.TRANSFORM,
                           {"target": "A", "func": "stringify", "dest": "_t"},
                           "attacker", token=reg.token_for("attacker")))
        res = rt.execute(Command(CommandType.COPY,
                                 {"src": "_t", "dest": "A"},
                                 "attacker", token=reg.token_for("attacker")))
        assert res.outcome.value == "SUCCESS"   # legacy behavior preserved
