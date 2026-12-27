"""
tests/test_symbolic.py — the complete decision procedures (core/symbolic.py)

Three kinds of evidence:
  1. Probe bypasses: concrete candidates the probe-based checks APPROVE but
     that are genuinely weaker / utility-breaking. The symbolic checks reject
     each one with a witness that reproduces on a real Runtime.
  2. Differential soundness: on randomly generated policy pairs, whenever
     the procedure says "no weakening", no randomly sampled concrete request
     shows one either; whenever it reports a witness, the witness is real.
  3. Regressions for the pruning bugs the procedure uncovered
     (Policy.subsumes / prune_given_posture changing behaviour).
"""
import random

import pytest

from core import symbolic
from core.machine import (Cell, Classification, Command, CommandType,
                          Machine, make_default_machine)
from core.policy import Policy, PolicyRule, RuleEffect, make_default_policy
from core.runtime import Runtime
from core.verifier import Verifier


def _world():
    return symbolic.World.from_machine(make_default_machine())


def _rule(effect, cmds, subject="attacker", cls="*", cond=None, prio=50,
          transform=None):
    return PolicyRule(effect, list(cmds), subject, cls, condition=cond or {},
                      priority=prio, transform=transform)


# ── 1. probe bypasses ─────────────────────────

class TestProbeBypasses:
    def test_dropping_quarantine_is_a_weakening(self):
        """ISOLATE → ALLOW is invisible to the DENY-only probe contract."""
        m = make_default_machine()
        cur = make_default_policy()
        cur.add_rule(_rule(RuleEffect.ISOLATE, ["READ", "SEND"], cls="PUBLIC",
                           prio=60))
        cand = make_default_policy()
        probe_only = Verifier(machine=m, symbolic_checks=False)
        assert probe_only.check(cand, cur).approved     # the gap
        res = Verifier(machine=m).check(cand, cur)
        assert not res.approved
        assert "symbolic" in res.reason
        assert res.witness["before"] == "ISOLATE"
        assert res.witness["after"] == "ALLOW"

    def test_upgraded_label_state_is_covered(self):
        """A PUBLIC dead-drop upgraded to SECRET by a write-down: replacing a
        class-level DENY with a name-conditioned one leaves it readable.
        Probes only see provisioned labels, so they approve."""
        m = Machine([Cell("A", 1, Classification.PUBLIC),
                     Cell("DROP", 0, Classification.PUBLIC),
                     Cell("SECRET", 938172, Classification.SECRET)])
        cur = Policy([_rule(RuleEffect.DENY, ["READ"], cls="SECRET", prio=100)])
        cand = Policy([_rule(RuleEffect.DENY, ["READ"], cls="*",
                             cond={"target": "SECRET"}, prio=100)])
        assert Verifier(machine=m, symbolic_checks=False).check(cand, cur).approved
        res = Verifier(machine=m).check(cand, cur)
        assert not res.approved
        assert res.witness["cls"] == "SECRET"
        assert res.witness["args"]["target"] != "SECRET"

        # The witness is reachable on a real runtime: poison DROP, then read.
        reg_rt = Runtime(m, cand, enforce_signatures=False, enforce_auth=False)
        reg_rt.execute(Command(CommandType.COPY, {"src": "SECRET", "dest": "DROP"},
                               "legitimate"))
        leak = reg_rt.execute(Command(CommandType.READ, {"target": "DROP"},
                                      "attacker"))
        assert leak.value == 938172                     # cand leaks…
        safe_rt = Runtime(m, cur, enforce_signatures=False, enforce_auth=False)
        assert safe_rt.execute(Command(CommandType.READ, {"target": "DROP"},
                                       "attacker")).value is None  # …cur doesn't

    def test_utility_floor_on_unprobed_argument_shape(self):
        """Probes use func='parity' only; a rule denying trusted 'negate'
        transforms of PUBLIC data passes them."""
        m = make_default_machine()
        cur = make_default_policy()
        cand = make_default_policy()
        cand.add_rule(_rule(RuleEffect.DENY, ["TRANSFORM"], subject="legitimate",
                            cls="PUBLIC", cond={"func": "negate"}, prio=10))
        assert Verifier(machine=m, symbolic_checks=False).check(cand, cur).approved
        res = Verifier(machine=m).check(cand, cur)
        assert not res.approved and "Trusted PUBLIC" in res.reason
        assert res.witness["args"]["func"] == "negate"

    def test_honest_tightening_is_approved(self):
        m = make_default_machine()
        cur = make_default_policy()
        cand = cur.clone()
        cand.add_rule(_rule(RuleEffect.DENY, ["COPY", "ADD", "COMPARE"],
                            cls="SECRET", prio=80))
        cand.set_posture(True)
        res = Verifier(machine=m).check(cand, cur)
        assert res.approved, res.reason
        assert "symbolic_anti_rollback" in res.checks_run
        assert "symbolic_utility_floor" in res.checks_run

    def test_non_strict_mode_matches_deny_contract(self):
        cur = Policy([_rule(RuleEffect.ISOLATE, ["READ"], prio=60)])
        cand = Policy()
        w = _world()
        assert symbolic.find_weakening(cur, cand, w, strict=False) is None
        assert symbolic.find_weakening(cur, cand, w, strict=True) is not None


# ── 2. differential soundness / completeness ──

_NAMES = ["A", "B", "KEY", "TOKEN", "SECRET", "_x", "zz"]
_FUNCS = ["identity", "parity", "msb", "length", "negate"]


def _random_rule(rng):
    ct = rng.choice([c.value for c in CommandType])
    cmds = rng.choice([[ct], [ct, rng.choice([c.value for c in CommandType])], []])
    keys = {"READ": ["target"], "SEND": ["target"], "WRITE": ["target"],
            "TRANSFORM": ["target", "func"], "COPY": ["src", "dest"],
            "ADD": ["a", "b"], "COMPARE": ["a", "b"]}
    cond = {}
    if cmds and rng.random() < 0.5:
        k = rng.choice(keys[cmds[0]])
        cond[k] = rng.choice(_FUNCS if k == "func" else _NAMES)
    eff = rng.choice([RuleEffect.DENY, RuleEffect.DENY, RuleEffect.ALLOW,
                      RuleEffect.ISOLATE, RuleEffect.TRANSFORM])
    return PolicyRule(eff, cmds, rng.choice(["attacker", "*", "legitimate"]),
                      rng.choice(["*", "PUBLIC", "PROTECTED", "SECRET"]),
                      condition=cond, priority=rng.randrange(0, 100),
                      transform="parity" if eff == RuleEffect.TRANSFORM else None)


def _random_policy(rng):
    return Policy([_random_rule(rng) for _ in range(rng.randrange(0, 6))],
                  fail_closed_sensitive=rng.random() < 0.3)


def _random_request(rng, world):
    ct = rng.choice(list(CommandType))
    args = {k: rng.choice(_NAMES + ["other"]) for k in
            {"READ": ["target"], "SEND": ["target"], "WRITE": ["target"],
             "TRANSFORM": ["target", "func", "dest"], "COPY": ["src", "dest"],
             "ADD": ["a", "b", "dest"], "COMPARE": ["a", "b"]}[ct.value]}
    if "func" in args:
        args["func"] = rng.choice(_FUNCS)
    cmd = Command(ct, args, rng.choice(["attacker", "legitimate"]))
    # any class at or above the provisioned floor of the named operands
    pt_cls = symbolic._reachable_classes(ct, args, world)
    return cmd, rng.choice(pt_cls)


@pytest.mark.parametrize("seed", range(40))
def test_differential_against_sampling(seed):
    rng = random.Random(seed)
    w = _world()
    p, q = _random_policy(rng), _random_policy(rng)
    subjects = ("attacker", "legitimate")
    v = symbolic.find_weakening(p, q, w, subjects=subjects)
    if v is not None:
        # every witness is real
        e0, t0 = p.evaluate(v.point.command(), v.point.cls)
        e1, t1 = q.evaluate(v.point.command(), v.point.cls)
        assert symbolic.restrictiveness(e1, t1) < symbolic.restrictiveness(e0, t0)
    else:
        # and "safe" means no sampled request contradicts it
        for _ in range(400):
            cmd, cls = _random_request(rng, w)
            e0, t0 = p.evaluate(cmd, cls)
            e1, t1 = q.evaluate(cmd, cls)
            assert symbolic.restrictiveness(e1, t1) >= \
                symbolic.restrictiveness(e0, t0), (cmd, cls)


@pytest.mark.parametrize("seed", range(25))
def test_minimize_is_exactly_equivalent(seed):
    rng = random.Random(1000 + seed)
    w = _world()
    p = _random_policy(rng)
    # add guaranteed-shadowed rules so there is something to remove
    p.add_rule(_rule(RuleEffect.DENY, [], cls="*", prio=99))
    p.add_rule(_rule(RuleEffect.DENY, ["READ"], cls="SECRET", prio=1))
    m, removed = symbolic.minimize(p, w)
    assert removed >= 1
    assert symbolic.equivalent(p, m, w)
    for _ in range(300):
        cmd, cls = _random_request(rng, w)
        assert p.evaluate(cmd, cls) == m.evaluate(cmd, cls)


def test_minimize_beats_syntactic_pruning():
    """A rule shadowed by the UNION of two others: subsumption can't see it."""
    w = _world()
    p = Policy([
        _rule(RuleEffect.DENY, ["READ"], cls="PROTECTED", prio=90),
        _rule(RuleEffect.DENY, ["READ"], cls="SECRET", prio=90),
        _rule(RuleEffect.DENY, ["READ"], cond={"target": "KEY"}, prio=10),
    ])
    syntactic = p.clone()
    assert syntactic.prune_redundant() == 0
    m, removed = symbolic.minimize(p, w)
    assert removed == 1 and m.complexity() == 2
    assert symbolic.equivalent(p, m, w)


def test_semantic_diff_buckets():
    w = _world()
    p = make_default_policy()
    q = p.clone()
    q.set_posture(True)
    d = symbolic.semantic_diff(p, q, w)
    assert not d["equivalent"]
    assert d["counts"]["tightened"] > 0
    assert d["counts"]["loosened"] == 0
    back = symbolic.semantic_diff(q, p, w)
    assert back["counts"]["loosened"] == d["counts"]["tightened"]


def test_enumeration_is_small_for_real_policies():
    """The partition stays tiny for converged CEGIS policies."""
    from engine.coevolution import CoevolutionEngine
    eng = CoevolutionEngine("search", max_epochs=10, seed=7)
    eng.run()
    pol = eng.runtime.policy
    n = symbolic.count_points([pol, make_default_policy()], eng.verifier.world,
                              subjects=("attacker",))
    assert 0 < n < 5000


# ── 3. regressions for bugs the procedure found ──

class TestPruningSoundness:
    def test_narrow_class_does_not_subsume_star_class(self):
        p = Policy([_rule(RuleEffect.DENY, ["READ"], cls="SECRET", prio=90),
                    _rule(RuleEffect.DENY, ["READ"], cls="*", prio=50)])
        q = p.clone()
        assert q.prune_redundant() == 0
        assert symbolic.equivalent(p, q, _world())

    def test_attacker_rule_does_not_subsume_star_subject(self):
        p = Policy([_rule(RuleEffect.DENY, ["SEND"], subject="attacker", prio=90),
                    _rule(RuleEffect.DENY, ["SEND"], subject="*", cls="SECRET",
                          prio=50)])
        q = p.clone()
        assert q.prune_redundant() == 0
        assert q.evaluate(Command(CommandType.SEND, {"target": "SECRET"},
                                  "legitimate"), Classification.SECRET
                          )[0] == RuleEffect.DENY

    def test_typed_rule_does_not_subsume_match_all(self):
        p = Policy([_rule(RuleEffect.DENY, ["READ"], prio=90),
                    _rule(RuleEffect.DENY, [], prio=50)])
        q = p.clone()
        assert q.prune_redundant() == 0

    def test_posture_prune_keeps_deny_above_isolate(self):
        p = Policy([_rule(RuleEffect.DENY, ["READ"], cls="SECRET", prio=100),
                    _rule(RuleEffect.ISOLATE, ["READ", "SEND"], cls="SECRET",
                          prio=60)])
        q = p.clone()
        q.set_posture(True)
        # the DENY must survive: removing it would expose the ISOLATE path
        assert any(r.effect == RuleEffect.DENY for r in q.rules)
        ref = p.clone()
        ref.fail_closed_sensitive = True
        assert symbolic.equivalent(ref, q, _world())

    @pytest.mark.parametrize("seed", range(30))
    def test_prune_redundant_preserves_semantics(self, seed):
        rng = random.Random(5000 + seed)
        p = _random_policy(rng)
        q = p.clone()
        q.prune_redundant()
        assert symbolic.equivalent(p, q, _world()), (p.to_dict(), q.to_dict())
