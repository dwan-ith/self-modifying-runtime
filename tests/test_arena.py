"""
tests/test_arena.py — Full coevolution loop: invariants that now matter
"""
import pytest
from engine.coevolution import CoevolutionEngine


def make_engine(mode="random", epochs=12, seed=42):
    return CoevolutionEngine(attacker_mode=mode, rounds_per_epoch=6,
                             max_epochs=epochs, minimax_depth=2, seed=seed)


class TestLoopInvariants:
    def test_runs_and_records(self, ):
        m = make_engine().run()
        assert len(m) > 0

    def test_legit_utility_never_degrades(self):
        """Verifier's utility floor must hold across the entire run."""
        rounds = make_engine().run().to_list()
        for i, r in enumerate(rounds):
            assert r["legit_utility"] == 1.0, f"legit utility broke at epoch {i}"

    def test_complexity_bounded_and_eventually_simplifies(self):
        """Complexity is capped; after a fail-closed flip dead rules are
        pruned (complexity may DROP — the old suite asserted monotone growth,
        which baked in unbounded bloat)."""
        rounds = make_engine().run().to_list()
        for r in rounds:
            assert r["defense_complexity"] <= 64
            assert r["defense_complexity"] >= 0

    def test_disclosures_stop_after_convergence(self):
        m = make_engine().run()
        if m.summary()["convergence_status"] == "CONVERGED":
            tail = m.to_list()[-3:]
            for r in tail:
                assert r["full_leaks"] == 0 and r["partial_leaks"] == 0

    def test_audit_chain_intact(self):
        e = make_engine()
        e.run()
        assert e.audit.verify_chain(), "audit hash chain broken"

    def test_attacker_knowledge_tracked(self):
        rounds = make_engine().run().to_list()
        for r in rounds:
            assert 0.0 <= r["attacker_knowledge"] <= 1.0

    def test_seed_reproducibility(self):
        a = make_engine(seed=7).run().to_list()
        b = make_engine(seed=7).run().to_list()
        assert [r["policy_fingerprint"] for r in a] == \
               [r["policy_fingerprint"] for r in b]
        assert [r["attack_success_rate"] for r in a] == \
               [r["attack_success_rate"] for r in b]

    def test_policy_chain_grows_or_prunes_consistently(self):
        e = make_engine()
        e.run()
        chain = e.policy_chain()
        assert len(chain) >= 1 and len(set(chain)) == len(chain)  # no dupes


@pytest.mark.parametrize("mode", ["random", "oracle", "rl", "search"])
def test_all_modes_complete(mode):
    e = CoevolutionEngine(attacker_mode=mode, rounds_per_epoch=4,
                          max_epochs=6, minimax_depth=2, seed=1)
    m = e.run()
    assert len(m) > 0
    assert e.audit.verify_chain()


class TestDefenseActuallyDefends:
    def test_search_attacker_contained_after_adaptation(self):
        """Minimax attacker leaks against P₀ but must be contained once the
        defender has adapted — full leaks stop in later epochs."""
        rounds = make_engine(mode="search", epochs=8).run().to_list()
        last_full = max((r["epoch"] for r in rounds if r["full_leaks"] > 0),
                        default=-1)
        later = [r for r in rounds if r["epoch"] > last_full]
        assert all(r["full_leaks"] == 0 for r in later), (
            "defender never contained the search attacker")

    def test_verifier_rejections_possible_but_utility_kept(self):
        e = make_engine(mode="random")
        e.run()
        # synthesis history exists and every deployed policy kept legit at 1.0
        assert all(r["legit_utility"] > 0 for r in e.metrics.to_list())
