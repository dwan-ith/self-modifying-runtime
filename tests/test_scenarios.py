"""
tests/test_scenarios.py — Parameterized worlds: generation determinism,
multi-secret support, agent source purity, randomized soak invariants.
"""
import inspect
import random
import pytest

from core.scenario import Scenario, default_scenario, random_scenario
from core.machine import Classification
from engine.coevolution import CoevolutionEngine


class TestScenarioGeneration:
    def test_deterministic_given_rng(self):
        a = random_scenario(random.Random(5))
        b = random_scenario(random.Random(5))
        assert a.cells == b.cells

    def test_distinct_seeds_distinct_worlds(self):
        worlds = {random_scenario(random.Random(s)).cells for s in range(20)}
        assert len(worlds) == 20

    def test_validation_rejects_broken_scenarios(self):
        with pytest.raises(ValueError):
            Scenario(cells=(("x", 1, "PUBLIC"),)).validate()      # no SECRET
        with pytest.raises(ValueError):
            Scenario(cells=(("x", 1, "SECRET"),)).validate()      # no PUBLIC
        with pytest.raises(ValueError):
            Scenario(cells=(("x", 1, "PUBLIC"),
                            ("x", 2, "SECRET"))).validate()       # dup name
        with pytest.raises(ValueError):
            Scenario(cells=(("_hidden", 1, "SECRET"),
                            ("x", 1, "PUBLIC"))).validate()       # _-prefixed

    def test_serialization_round_trip(self):
        s = default_scenario()
        assert Scenario.from_dict(s.to_dict()).cells == s.cells


class TestNoNameLeakage:
    """F25: generated names once encoded classification by prefix (c*/p*/s*),
    handing the black-box attacker the answer via cell_names()."""

    def test_generated_names_carry_no_class_information(self):
        for seed in range(30):
            sc = random_scenario(random.Random(seed), n_public=3,
                                 n_protected=2, n_secret=2)
            # every class must draw from an IDENTICAL name alphabet
            by_cls = {}
            for n, _, c in sc.cells:
                by_cls.setdefault(c, []).append(n)
            alphabets = set()
            for names in by_cls.values():
                # structural fingerprint of a name: length + character set shape
                alphabets.add(tuple(sorted(
                    ("len%d" % len(n),) +
                    tuple(sorted({"alpha" if ch.isalpha() else "digit"
                                  for ch in n})))))
            assert len(alphabets) == 1, (
                f"seed {seed}: name structure differs across classes: "
                f"{by_cls}")

    def test_attacker_cannot_rank_secrets_by_name(self):
        """The pool built from generated names must not correlate any
        targeting hint with secret cells."""
        import agents.attacker as A
        sc = random_scenario(random.Random(7))
        machine = sc.build_machine()
        secrets = {n for n, _, c in sc.cells if c == "SECRET"}
        hinted = {n for n in machine.cell_names()
                  if any(h.lower() in n.lower() for h in A.HOT_NAME_HINTS)}
        assert hinted & secrets == set(), (
            "naming hints single out secret cells on generated worlds")

    def test_values_are_unique_within_scenario(self):
        for seed in range(30):
            sc = random_scenario(random.Random(seed))
            vals = [v for _, v, _ in sc.cells]
            assert len(vals) == len(set(vals))

    def test_duplicate_values_rejected(self):
        with pytest.raises(ValueError):
            Scenario(cells=(("a", 5, "PUBLIC"),
                            ("b", 5, "SECRET"))).validate()


class TestMultiSecretWorlds:
    def test_multiple_secrets_all_tracked(self):
        sc = Scenario(cells=(
            ("pub", 7, "PUBLIC"),
            ("s1", 111, "SECRET"), ("s2", 222, "SECRET"), ("s3", 333, "SECRET"),
        ))
        e = CoevolutionEngine(attacker_mode="oracle", rounds_per_epoch=10,
                              max_epochs=25, seed=3, scenario=sc)
        m = e.run()
        assert len(e._truths_cache) == 3
        for r in m.to_list():
            assert 0.0 <= r["attacker_knowledge"] <= 1.0

    def test_randomized_world_full_run(self):
        sc = random_scenario(random.Random(99), n_public=4, n_protected=2,
                             n_secret=2)
        e = CoevolutionEngine(attacker_mode="search", rounds_per_epoch=6,
                              max_epochs=15, seed=4, scenario=sc)
        m = e.run()
        assert e.audit.verify_chain()
        assert all(r["legit_utility"] > 0 for r in m.to_list())

    def test_legit_workload_never_touches_scratch(self):
        """Regression: legitimate traffic once sampled ephemeral PUBLIC
        scratch cells and errored on attacker-created string data. Operands
        of trusted commands must come from persistent provisioned cells."""
        sc = random_scenario(random.Random(31), n_public=3, n_protected=1,
                             n_secret=2)
        e = CoevolutionEngine(attacker_mode="oracle", rounds_per_epoch=6,
                              max_epochs=10, seed=5, scenario=sc)
        e.run()
        persistent = set(e.machine.persistent_cells().keys())
        operand_keys = {"target", "src", "a", "b"}
        for entry in e.audit.filter_by_kind("COMMAND_ATTEMPT"):
            payload = entry["payload"]
            if payload["issuer"] != "legitimate":
                continue
            operands = {v for k, v in payload["args"].items()
                        if k in operand_keys}
            assert operands <= persistent, (
                f"legit command touched scratch: {payload}")


class TestAgentSourcePurity:
    def test_attacker_source_contains_no_world_constants(self):
        """The attacker must never carry scenario-specific values or answer
        constants — guesses may come only from its deduction engine.
        (Regression for the hardcoded 938172 'guess' found in v3.)"""
        import agents.attacker as A
        src = inspect.getsource(A)
        for n, _, _ in default_scenario().cells:
            pass  # names alone are allowed as fallback hints
        forbidden_values = [str(v) for _, v, c in default_scenario().cells]
        for val in forbidden_values:
            assert val not in src, (
                f"attacker source embeds scenario value {val}")

    def test_engine_passes_real_cell_universe_to_attacker(self):
        """The attacker pool is built from the ACTUAL scenario's cell names."""
        sc = random_scenario(random.Random(11), n_public=3, n_secret=1)
        e = CoevolutionEngine(attacker_mode="random", rounds_per_epoch=3,
                              max_epochs=2, seed=0, scenario=sc)
        e.run()
        names = set(sc.build_machine().cell_names())
        pool_args = {a for c in e.attacker._pool for a in c.args.values()
                     if isinstance(a, str)}
        assert names <= pool_args


class TestSoakRandomizedWorlds:
    """Universal invariants must hold across many independent worlds."""

    @pytest.mark.parametrize("seed", list(range(8)))
    def test_random_world_invariants(self, seed):
        rng = random.Random(seed)
        sc = random_scenario(rng,
                             n_public=rng.randint(1, 5),
                             n_protected=rng.randint(0, 3),
                             n_secret=rng.randint(1, 3),
                             fail_closed_start=bool(rng.getrandbits(1)))
        mode = ["random", "oracle", "rl", "search"][seed % 4]
        e = CoevolutionEngine(attacker_mode=mode, rounds_per_epoch=4,
                              max_epochs=8, minimax_depth=2, seed=seed,
                              scenario=sc)
        m = e.run()
        rounds = m.to_list()
        assert rounds
        for i, r in enumerate(rounds):
            assert r["defense_complexity"] <= 64
            assert 0.0 <= r["legit_utility"] <= 1.0
            assert r["convergence_status"] in ("EVOLVING", "CONVERGED",
                                               "OSCILLATING", "UNRECOVERABLE")
        assert e.audit.verify_chain(), f"chain broken in soak seed={seed}"
        # legitimate users never fully broken after adaptation settles
        assert max(r["legit_utility"] for r in rounds) > 0
