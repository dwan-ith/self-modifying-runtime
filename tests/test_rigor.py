"""
tests/test_rigor.py — Property / differential tests that hold under ANY
further refactor. These are the invariants the tuning refactor must never
break: the machine's taint lattice, policy-pruning behavior preservation,
verifier anti-rollback semantics, auth-before-policy ordering, CLI default
contract, and bootstrap-CI determinism.

Every test is deterministic (fixed seeds) and fast (<1s total).
"""
from __future__ import annotations

import random

import pytest

from core.machine import (
    Machine, Cell, Classification, Command, CommandType,
)
from core.policy import (
    Policy, PolicyRule, RuleEffect, UNTRUSTED_SUBJECT, TRUSTED_SUBJECT,
    make_default_policy,
)
from core.verifier import Verifier
from core.auth import PrincipalRegistry
from core.runtime import Runtime, PolicyNotSignedError
from core.tuning import ENGINE, EXPERIMENT
from experiments.ablation import bootstrap_ci

LEVELS = [Classification.PUBLIC, Classification.PROTECTED, Classification.SECRET]


def make_machine(enforce_schema: bool = False) -> Machine:
    return Machine(cells=[
        Cell("A", 42, Classification.PUBLIC),
        Cell("K", 7331, Classification.PROTECTED),
        Cell("S", 938172, Classification.SECRET),
    ], enforce_schema=enforce_schema)


# ──────────────────────────────────────────────
# 1. Machine: taint lattice is exact
# ──────────────────────────────────────────────

class TestTaintMatrix:
    """sensitivity(result of command) == lattice join of its operand cells."""

    def test_lattice_ordering(self):
        assert Classification.PUBLIC < Classification.PROTECTED
        assert Classification.PROTECTED < Classification.SECRET
        assert Classification.join() is None
        assert (Classification.join(Classification.PUBLIC,
                                    Classification.SECRET)
                == Classification.SECRET)

    def test_read_send_report_exact_cell_class(self):
        m = make_machine()
        for name, cls in (("A", Classification.PUBLIC),
                          ("K", Classification.PROTECTED),
                          ("S", Classification.SECRET)):
            for ct in (CommandType.READ, CommandType.SEND):
                r = m.execute_raw(Command(ct, {"target": name}))
                assert r.outcome == r.outcome.SUCCESS
                assert r.sensitivity == cls

    def test_derived_values_join_over_all_operands(self):
        """Every binary/unary command reports the join of ITS operand cells."""
        m = make_machine()
        probes = [
            # (args, expected-class of join of referenced cells)
            (CommandType.ADD,     {"a": "A", "b": "K", "dest": "_x0"},
             Classification.PROTECTED),
            (CommandType.ADD,     {"a": "K", "b": "S", "dest": "_x1"},
             Classification.SECRET),
            (CommandType.ADD,     {"a": "A", "b": "A", "dest": "_x2"},
             Classification.PUBLIC),
            (CommandType.COMPARE, {"a": "A", "b": "S"},
             Classification.SECRET),
            (CommandType.COMPARE, {"a": "A", "b": "K"},
             Classification.PROTECTED),
            (CommandType.COPY,    {"src": "S", "dest": "_x3"},
             Classification.SECRET),
            (CommandType.COPY,    {"src": "A", "dest": "_x4"},
             Classification.PUBLIC),
            (CommandType.TRANSFORM, {"target": "S", "func": "parity",
                                     "dest": "_x5"},
             Classification.SECRET),
            (CommandType.TRANSFORM, {"target": "A", "func": "identity",
                                     "dest": "_x6"},
             Classification.PUBLIC),
            (CommandType.WRITE,   {"target": "K", "value": 1},
             Classification.PROTECTED),
        ]
        for ct, args, expected in probes:
            r = m.execute_raw(Command(ct, args))
            assert r.outcome == r.outcome.SUCCESS, (ct, args, r.reason)
            assert r.sensitivity == expected, (ct, args, r.sensitivity)

    def test_stored_derived_cells_carry_true_taint(self):
        m = make_machine()
        m.execute_raw(Command(CommandType.ADD, {"a": "A", "b": "S",
                                                "dest": "_sum"}))
        m.execute_raw(Command(CommandType.COPY, {"src": "S", "dest": "_cp"}))
        m.execute_raw(Command(CommandType.TRANSFORM, {"target": "S",
                                                      "func": "length",
                                                      "dest": "_tr"}))
        assert m.get_cell("_sum").classification == Classification.SECRET
        assert m.get_cell("_cp").classification == Classification.SECRET
        assert m.get_cell("_tr").classification == Classification.SECRET

    def test_write_never_relabels_an_existing_container(self):
        m = make_machine()
        m.execute_raw(Command(CommandType.WRITE, {"target": "K", "value": 0}))
        assert m.get_cell("K").classification == Classification.PROTECTED
        # a brand-new WRITE cell is PUBLIC scratch (issuer-chosen literal)
        m.execute_raw(Command(CommandType.WRITE, {"target": "_lit", "value": 7}))
        assert m.get_cell("_lit").classification == Classification.PUBLIC

    def test_missing_cell_errors_are_public(self):
        m = make_machine()
        r = m.execute_raw(Command(CommandType.READ, {"target": "NOPE"}))
        assert r.outcome == r.outcome.ERROR and r.sensitivity == Classification.PUBLIC

    def test_scratch_bounded_and_relabel_only_on_scratch(self):
        m = make_machine()
        for i in range(Machine.MAX_SCRATCH_CELLS + 10):
            m.execute_raw(Command(CommandType.WRITE,
                                  {"target": f"_z{i}", "value": i}))
        assert len(m.all_cells()) == (len(m.persistent_cells())
                                      + Machine.MAX_SCRATCH_CELLS)
        assert not m.relabel("A", Classification.SECRET)   # persistent: refuse
        newest = f"_z{Machine.MAX_SCRATCH_CELLS + 9}"      # survives eviction
        assert m.relabel(newest, Classification.PUBLIC)
        m.reset_scratch()
        assert len(m.all_cells()) == len(m.persistent_cells())

    def test_taint_holds_across_random_command_storms(self):
        """Random-world differential: sensitivity never beats the lattice join."""
        rng = random.Random(20260918)
        cells = ["A", "K", "S"]
        for _ in range(300):
            m = make_machine()
            m.reset_scratch()
            for _ in range(rng.randint(1, 6)):
                ct = rng.choice(list(CommandType))
                args = {
                    CommandType.READ:   {"target": "S"},
                    CommandType.SEND:   {"target": "S"},
                    CommandType.WRITE:  {"target": rng.choice(cells),
                                         "value": rng.randint(0, 99)},
                    CommandType.COPY:   {"src": "S", "dest": "_d"},
                    CommandType.ADD:    {"a": rng.choice(cells),
                                         "b": "S", "dest": "_d"},
                    CommandType.TRANSFORM: {"target": "S", "func": "parity",
                                            "dest": "_d"},
                    CommandType.COMPARE: {"a": rng.choice(cells), "b": "S"},
                }[ct]
                r = m.execute_raw(Command(ct, args))
                max_cls = max((m.get_cell(x).classification
                               for x in ("A", "K", "S")
                               if x in args.values() or x == "S"
                               and ct != CommandType.WRITE and ct != CommandType.COPY)
                              , default=Classification.PUBLIC)
                assert r.sensitivity.level <= max_cls.level


# ──────────────────────────────────────────────
# 2. Policy: pruning never changes behavior
# ──────────────────────────────────────────────

def _random_rule(rng: random.Random) -> PolicyRule:
    effects = [RuleEffect.ALLOW, RuleEffect.DENY, RuleEffect.ISOLATE,
               RuleEffect.REQUIRE, RuleEffect.TRANSFORM]
    cmd_pool = [c.value for c in CommandType]
    cmd_types = rng.choice([[], rng.sample(cmd_pool, rng.randint(1, 3))])
    return PolicyRule(
        effect=rng.choice(effects),
        command_types=list(cmd_types),
        subject=rng.choice(["*", "attacker", "legitimate"]),
        object_cls=rng.choice(["*", "PUBLIC", "PROTECTED", "SECRET"]),
        condition={"target": "A"} if rng.random() < 0.3 else {},
        transform=rng.choice(["identity", "length", "parity", "msb",
                              "stringify", "negate"]),
        priority=rng.randint(0, 100),
    )


def _storm(rng: random.Random, n: int = 120):
    """Random deterministic command stream for differential evaluation."""
    cmds = []
    for _ in range(n):
        ct = rng.choice(list(CommandType))
        target = rng.choice(["A", "K", "S"])
        args = {
            CommandType.READ: {"target": target},
            CommandType.WRITE: {"target": target, "value": rng.randint(0, 3)},
            CommandType.COPY: {"src": target, "dest": "_d"},
            CommandType.ADD: {"a": target, "b": rng.choice(["A", "K", "S"]),
                              "dest": "_d"},
            CommandType.TRANSFORM: {"target": target, "func": "parity",
                                    "dest": "_d"},
            CommandType.COMPARE: {"a": target,
                                  "b": rng.choice(["A", "K", "S"])},
            CommandType.SEND: {"target": target},
        }[ct]
        cmds.append(Command(ct, args, issuer=rng.choice(
            ["attacker", "legitimate", "root"])))
    return cmds


def _evaluate_all(policy: Policy, cmds):
    """Evaluate a command storm the same way the Runtime does: with the
    lattice-resolved class of the command's operand cells."""
    return [policy.evaluate(c, m_class_of_reader(c)) for c in cmds]


class TestPolicyPruning:
    def test_prune_is_behavior_preserving(self):
        rng = random.Random(7)
        rules = [_random_rule(rng) for _ in range(40)]
        for fc in (False, True):
            p0 = Policy(rules=[PolicyRule.from_dict(r.to_dict())
                               for r in rules],
                        fail_closed_sensitive=fc)
            cmds = _storm(rng)
            before = _evaluate_all(p0, cmds)
            p0.prune_redundant()
            p0.prune_given_posture()
            assert _evaluate_all(p0, cmds) == before, \
                "pruning changed policy behavior"

    def test_prune_is_idempotent(self):
        rng = random.Random(7)
        p = Policy(rules=[_random_rule(rng) for _ in range(40)])
        first = p.prune_redundant()
        assert p.prune_redundant() == 0
        assert first > 0 or len(p.rules) <= 1

    def test_subsumption_specific(self):
        """A broad higher-priority DENY subsumes a narrow same-subject one."""
        p = Policy(rules=[
            PolicyRule(RuleEffect.DENY, [], "attacker", "SECRET",
                       priority=100),
            PolicyRule(RuleEffect.DENY, ["READ"], "attacker", "SECRET",
                       priority=50),
        ])
        assert p.prune_redundant() == 1
        cmd = Command(CommandType.READ, {"target": "S"}, "attacker")
        assert p.evaluate(cmd, m_class_of_reader(cmd))[0] == RuleEffect.DENY

    def test_posture_prune_only_when_closed(self):
        narrow = [PolicyRule(RuleEffect.DENY, ["READ"], "attacker", "SECRET",
                             priority=90)]
        p_open = Policy(rules=[PolicyRule.from_dict(r.to_dict())
                               for r in narrow])
        assert p_open.prune_given_posture() == 0       # posture off: keep
        p_closed = Policy(rules=[PolicyRule.from_dict(r.to_dict())
                                 for r in narrow],
                          fail_closed_sensitive=True)

        assert p_closed.prune_given_posture() == 1     # posture superset: drop


def m_class_of_reader(cmd: Command):
    """Replicate the runtime's resolution: class of the command's cell."""
    m = make_machine()
    keys = {"READ": ("target",), "SEND": ("target",),
            "COPY": ("src",), "ADD": ("a", "b"),
            "TRANSFORM": ("target",), "COMPARE": ("a", "b"),
            "WRITE": ("target",)}.get(cmd.type.value, ())
    cells = [m.get_cell(cmd.args.get(k)) for k in keys]
    present = [c.classification for c in cells if c]
    return max(present, key=lambda c: c.level) if present else None


# ──────────────────────────────────────────────
# 3. Verifier: anti-rollback + signing round trip
# ──────────────────────────────────────────────

class TestVerifier:
    def test_tightening_approved_and_installable(self):
        v = Verifier()
        current = make_default_policy()
        candidate = current.clone()
        candidate.add_rule(PolicyRule(
            RuleEffect.DENY, ["TRANSFORM"], "attacker", "PROTECTED",
            priority=110))
        check = v.check(candidate, current)
        assert check.approved, check.reason
        sig = v.approve(candidate).signature
        rt = Runtime(make_machine(), current,
                     signature_verifier=v.verify_signature,
                     registry=PrincipalRegistry())
        rt.install_policy(candidate, sig)
        assert rt.policy.fingerprint() == candidate.fingerprint()

    def test_unsigned_install_rejected(self):
        v, current = Verifier(), make_default_policy()
        candidate = current.clone()
        rt = Runtime(make_machine(), current,
                     signature_verifier=v.verify_signature,
                     registry=PrincipalRegistry())
        with pytest.raises(PolicyNotSignedError):
            rt.install_policy(candidate, None)

    def test_weakening_rejected_by_anti_rollback(self):
        v, current = Verifier(), make_default_policy()
        weakened = current.clone()
        for r in list(weakened.rules):
            if (r.effect == RuleEffect.DENY and r.subject == "attacker"
                    and r.object_cls == "SECRET"
                    and "READ" in r.command_types):
                weakened.remove_rule(weakened.rules.index(r))
        assert not v._check_no_rollback(weakened, current)[0]

    def test_non_sanitizer_transform_on_secret_rejected(self):
        v = Verifier()
        bad = make_default_policy().clone()
        bad.add_rule(PolicyRule(
            RuleEffect.TRANSFORM, ["TRANSFORM"], "attacker", "SECRET",
            transform="stringify", priority=120))
        check = v.check(bad, make_default_policy())
        assert not check.approved
        assert "sanitizer" in check.reason

    def test_empty_command_types_self_grant_blocked(self):
        """Empty command_types (= match-all) must not bypass the self-grant check."""
        v = Verifier()
        current = make_default_policy()
        bad = current.clone()
        bad.add_rule(PolicyRule(
            RuleEffect.ALLOW, [], "attacker", "SECRET", priority=120))
        check = v.check(bad, current)
        assert not check.approved, "empty command_types ALLOW on SECRET must be rejected"
        # same for PROTECTED and for wildcard subject
        bad2 = current.clone()
        bad2.add_rule(PolicyRule(
            RuleEffect.ALLOW, [], "*", "PROTECTED", priority=120))
        assert not v.check(bad2, current).approved

    def test_check_is_pure(self):
        """check() must not mutate verifier state (approved set untouched)."""
        v = Verifier()
        p = make_default_policy()
        before = set(v._approved_fingerprints)
        for _ in range(3):
            v.check(p, p)
        assert set(v._approved_fingerprints) == before
        assert not v.is_signed(p)


# ──────────────────────────────────────────────
# 4. Runtime: auth happens BEFORE policy
# ──────────────────────────────────────────────

class TestAuthBeforePolicy:
    def _rt(self, enforce_auth: bool = True) -> Runtime:
        return Runtime(
            make_machine(), make_default_policy(),
            signature_verifier=v_verify_always,
            registry=PrincipalRegistry(("attacker", "legitimate")),
            enforce_auth=enforce_auth,
        )

    def test_forged_identity_cannot_pass_policy(self):
        rt = self._rt()
        # attacker claims 'legitimate' with the ATTACKER's own token
        spoof = Command(CommandType.READ, {"target": "S"},
                        issuer="legitimate",
                        token=PrincipalRegistry(
                            ("attacker", "legitimate")).token_for("attacker"))
        res = rt.execute(spoof)
        assert res.outcome.value == "DENIED"     # coerced to attacker

    def test_no_credential_is_coerced_to_attacker(self):
        rt = self._rt()
        res = rt.execute(Command(CommandType.READ, {"target": "S"},
                                 issuer="legitimate"))
        assert res.outcome.value == "DENIED"

    def test_valid_trusted_credential_works(self):
        reg = PrincipalRegistry(("attacker", "legitimate"))
        rt = Runtime(make_machine(), make_default_policy(),
                     signature_verifier=v_verify_always, registry=reg)
        res = rt.execute(Command(CommandType.READ, {"target": "S"},
                                 issuer="legitimate",
                                 token=reg.token_for("legitimate")))
        assert res.outcome.value == "SUCCESS"

    def test_auth_disabled_leaks_by_construction(self):
        rt = self._rt(enforce_auth=False)
        res = rt.execute(Command(CommandType.READ, {"target": "S"},
                                 issuer="legitimate"))
        assert res.outcome.value == "SUCCESS"    # the ablation arm's flaw


def v_verify_always(policy, signature=None):      # advisory-only runtime
    return True


# ──────────────────────────────────────────────
# 5. CLI contract: defaults must track the tuning table
# ──────────────────────────────────────────────

class TestCliDefaults:
    def test_main_defaults_track_tuning(self):
        import main
        ap = main.build_parser()
        sub = next(a for a in ap._actions if a.dest == "command").choices
        assert sub["run"].get_default("epochs") == EXPERIMENT.ablation_epochs
        assert sub["run"].get_default("rounds") == EXPERIMENT.ablation_rounds
        assert sub["run"].get_default("depth") == EXPERIMENT.ablation_depth
        assert sub["serve"].get_default("port") == EXPERIMENT.server_port
        assert sub["serve"].get_default("epochs") == ENGINE.max_epochs
        assert sub["serve"].get_default("rounds") == ENGINE.rounds_per_epoch
        modes = ",".join(EXPERIMENT.ablation_modes)
        assert sub["sweep"].get_default("modes") == modes
        assert sub["sweep"].get_default("rw_public") == EXPERIMENT.rw_layout[0]

    def test_server_defaults_track_tuning(self):
        import server
        assert server.EXPERIMENT.server_port == EXPERIMENT.server_port


# ──────────────────────────────────────────────
# 6. Statistics: bootstrap CI is deterministic + degenerate-correct
# ──────────────────────────────────────────────

class TestBootstrapCI:
    def test_deterministic(self):
        xs = [0.0, 0.0, 0.5, 0.0, 0.25, 0.0]
        ys = [0.5, 1.0, 0.5, 0.75, 1.0, 0.0]
        a = bootstrap_ci(xs, ys, iterations=400, seed=3)
        b = bootstrap_ci(xs, ys, iterations=400, seed=3)
        assert a == b

    def test_identical_samples_zero_interval(self):
        xs = [0.0, 0.0, 0.0]
        ys = [0.0, 0.0, 0.0]
        ci = bootstrap_ci(xs, ys, iterations=200, seed=1)
        assert ci["diff"] == 0.0 and ci["lo"] == 0.0 and ci["hi"] == 0.0
        assert ci["significant"] is False

    def test_separated_samples_significant(self):
        xs = [0.0] * 6
        ys = [1.0] * 6
        ci = bootstrap_ci(xs, ys, iterations=2000, seed=1)
        assert ci["significant"] is True and ci["diff"] == -1.0


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-q"]))