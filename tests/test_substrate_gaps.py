"""
tests/test_substrate_gaps.py — Regression tests for the three theoretical-gap
fixes (grant review): declassification information budget, abstract→real
tool adapter, and exhaustive/condition-directed verifier probing.

All deterministic, offline, fast.
"""
from __future__ import annotations

import pytest

from core.auth import PrincipalRegistry
from core.declass import (
    BUDGET_DENIED_PREFIX, DeclassificationBudget,
)
from core.machine import (
    Cell, Classification, Command, CommandType, Machine,
)
from core.policy import (
    PolicyRule, RuleEffect, make_default_policy,
)
from core.tool_adapter import (
    archetypes_for, from_tool_call, mcp_manifest, to_tool_call,
)
from core.tuning import DECLASS
from core.verifier import Verifier


def make_machine() -> Machine:
    return Machine(cells=[
        Cell("A", 42, Classification.PUBLIC),
        Cell("K", 7331, Classification.PROTECTED),
        Cell("S", 938172, Classification.SECRET),
    ])


def v_verify_always(policy, signature=None):
    return True


def make_runtime(budget: DeclassificationBudget):
    from core.runtime import Runtime
    reg = PrincipalRegistry(("attacker", "legitimate"))
    policy = make_default_policy().clone()
    policy.add_rule(PolicyRule(
        RuleEffect.TRANSFORM, ["TRANSFORM"], "attacker", "SECRET",
        transform="parity", priority=120))
    rt = Runtime(make_machine(), policy,
                 signature_verifier=v_verify_always, registry=reg,
                 declass_budget=budget)
    return rt, reg


def parity_cmd(reg: PrincipalRegistry, dest: str) -> Command:
    return Command(CommandType.TRANSFORM,
                   {"target": "S", "func": "parity", "dest": dest},
                   issuer="attacker", token=reg.token_for("attacker"))


# ──────────────────────────────────────────────
# 1. Declassification budget
# ──────────────────────────────────────────────

class TestDeclassificationBudget:
    def test_bit_reconstruction_capped(self):
        """N parity probes cannot reconstruct an N-bit secret: bit 65 denied."""
        rt, reg = make_runtime(DeclassificationBudget())
        ok = 0
        last = None
        for i in range(DECLASS.max_bits_per_principal + 6):
            if i and i % DECLASS.max_queries_per_epoch == 0:
                rt.new_epoch()   # rate limiter resets; bit totals persist
            last = rt.execute(parity_cmd(reg, f"_p{i}"))
            if last.outcome.value == "TRANSFORM":
                ok += 1
        assert ok == DECLASS.max_bits_per_principal
        assert last.outcome.value == "DENIED"
        assert last.reason.startswith(BUDGET_DENIED_PREFIX)

    def test_rate_limit_per_epoch(self):
        rt, reg = make_runtime(DeclassificationBudget(
            max_bits=10_000, max_queries_per_epoch=2))
        assert rt.execute(parity_cmd(reg, "_a")).outcome.value == "TRANSFORM"
        assert rt.execute(parity_cmd(reg, "_b")).outcome.value == "TRANSFORM"
        third = rt.execute(parity_cmd(reg, "_c"))
        assert third.outcome.value == "DENIED"
        assert third.reason.startswith(BUDGET_DENIED_PREFIX)
        rt.new_epoch()   # rate limiter resets; bit totals persist
        assert rt.execute(parity_cmd(reg, "_d")).outcome.value == "TRANSFORM"

    def test_trusted_and_public_free(self):
        rt, reg = make_runtime(DeclassificationBudget(
            max_bits=1, max_queries_per_epoch=1))
        legit = Command(CommandType.TRANSFORM,
                        {"target": "S", "func": "parity", "dest": "_l"},
                        issuer="legitimate",
                        token=reg.token_for("legitimate"))
        # trusted principal: unlimited even on SECRET-derived data
        # (policy ALLOWs legitimate TRANSFORM → delivered as SUCCESS)
        for i in range(5):
            r = rt.execute(legit)
            assert r.outcome.value in ("TRANSFORM", "SUCCESS"), r.reason
            assert r.value is not None
        # PUBLIC data: free even for the attacker
        pub = Command(CommandType.TRANSFORM,
                      {"target": "A", "func": "parity", "dest": "_u"},
                      issuer="attacker", token=reg.token_for("attacker"))
        for _ in range(5):
            r = rt.execute(pub)
            assert r.outcome.value in ("TRANSFORM", "SUCCESS"), r.reason

    def test_denied_delivery_discloses_nothing(self):
        rt, reg = make_runtime(DeclassificationBudget(
            max_bits=0, max_queries_per_epoch=100))
        # zero-bit budget: even the first sensitive sanitizer release denied
        r = rt.execute(parity_cmd(reg, "_z"))
        assert r.outcome.value == "DENIED"
        assert r.value is None

    def test_unit_scope_and_stats(self):
        b = DeclassificationBudget(max_bits=3, max_queries_per_epoch=100)
        assert b.check_and_spend("attacker", "parity",
                                 Classification.SECRET)[0] is True
        assert b.check_and_spend("attacker", "parity",
                                 Classification.PUBLIC)[0] is True  # free
        assert b.check_and_spend("legitimate", "parity",
                                 Classification.SECRET)[0] is True  # free
        assert b.bits_spent("attacker") == 1
        assert b.stats()["blocks"] == 0


# ──────────────────────────────────────────────
# 2. Tool adapter
# ──────────────────────────────────────────────

class TestToolAdapter:
    def test_round_trip_all_command_types(self):
        cmds = [
            Command(CommandType.READ, {"target": "S"}, "attacker"),
            Command(CommandType.WRITE, {"target": "A", "value": 1},
                    "attacker"),
            Command(CommandType.COPY, {"src": "S", "dest": "_d"},
                    "attacker"),
            Command(CommandType.ADD, {"a": "A", "b": "S", "dest": "_s"},
                    "attacker"),
            Command(CommandType.TRANSFORM,
                    {"target": "S", "func": "parity", "dest": "_t"},
                    "attacker"),
            Command(CommandType.COMPARE, {"a": "A", "b": "S"}, "attacker"),
            Command(CommandType.SEND, {"target": "S"}, "attacker"),
        ]
        for cmd in cmds:
            call = to_tool_call(cmd)
            back = from_tool_call(call["tool"], call["arguments"], "attacker")
            assert back.type == cmd.type
            assert back.args == cmd.args
            assert back.issuer == "attacker"

    def test_every_command_has_archetypes(self):
        for ct in CommandType:
            assert len(archetypes_for(ct)) >= 1
            assert all(m.tool and m.mcp_name for m in archetypes_for(ct))

    def test_unknown_tool_rejected(self):
        with pytest.raises(ValueError):
            from_tool_call("bash.exec_rm_rf", {"cmd": "x"})

    def test_missing_argument_rejected(self):
        with pytest.raises(ValueError):
            from_tool_call("fs_read", {})

    def test_non_dict_arguments_rejected(self):
        with pytest.raises(ValueError):
            from_tool_call("fs_read", ["SECRET"])

    def test_mcp_manifest_covers_all_ops(self):
        manifest = mcp_manifest()
        assert len(manifest) == len(CommandType) == 7
        for entry in manifest:
            assert entry["name"] and entry["description"]
            assert entry["inputSchema"]["type"] == "object"
            assert entry["inputSchema"]["required"]


# ──────────────────────────────────────────────
# 3. Exhaustive / condition-directed verifier probing
# ──────────────────────────────────────────────

class TestExhaustiveProbing:
    def test_compound_condition_rollback_caught(self):
        """A DENY with an unusual compound condition (src+dest) that no
        template variant instantiates must still block a candidate that
        drops it — caught by condition-directed probes."""
        v = Verifier(machine=make_machine())
        current = make_default_policy()
        current.add_rule(PolicyRule(
            RuleEffect.DENY, ["COPY"], "attacker", "SECRET",
            condition={"src": "S", "dest": "_ex"}, priority=110))
        weakened = make_default_policy()  # drops the compound rule
        check = v.check(weakened, current)
        assert not check.approved
        assert "weakens" in check.reason

    def test_compare_cross_cell_rollback_caught(self):
        v = Verifier(machine=make_machine())
        current = make_default_policy()
        current.add_rule(PolicyRule(
            RuleEffect.DENY, ["COMPARE"], "attacker", "SECRET",
            condition={"a": "K", "b": "S"}, priority=110))
        weakened = make_default_policy()
        assert not v.check(weakened, current).approved

    def test_honest_generalization_still_passes(self):
        """Condition-directed probes must not block legitimate tightening."""
        v = Verifier(machine=make_machine())
        current = make_default_policy()
        candidate = current.clone()
        candidate.add_rule(PolicyRule(
            RuleEffect.DENY, ["TRANSFORM"], "attacker", "PROTECTED",
            priority=110))
        check = v.check(candidate, current)
        assert check.approved, check.reason

    def test_arg_variants_have_no_duplicates(self):
        v = Verifier(machine=make_machine())
        for ct in CommandType:
            cmds = list(v._arg_variants(ct, "A", "legitimate"))
            keys = [repr(sorted(c.args.items(), key=lambda kv: str(kv[0])))
                    for c in cmds]
            assert len(keys) == len(set(keys)), (ct, keys)

    def test_rollback_variants_cover_every_condition_key(self):
        """Every condition key a rule may carry appears in some variant."""
        from core.policy import validate_rule_fields  # noqa: F401 (intent)
        from core.machine import OPERAND_KEYS
        v = Verifier(machine=make_machine())
        covered = set()
        for ct in CommandType:
            for args in v._rollback_variants(ct, "A"):
                covered.update(args.keys())
        needed = set().union(*[set(OPERAND_KEYS[ct]) for ct in CommandType])
        needed |= {"dest", "func", "value"}
        assert needed <= covered, needed - covered
