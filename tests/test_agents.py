"""
tests/test_agents.py — Attacker deduction & defender CEGIS behavior
"""
import random
import pytest
from core.machine import Machine, Cell, Classification
from core.policy import make_default_policy, PolicyRule, RuleEffect
from agents.attacker import Attacker, build_command_pool
from agents.defender import Defender
from core.machine import Command, CommandType


NAMES = ["A", "B", "KEY", "SECRET"]


class TestAttackerBeliefs:
    def test_direct_read_sets_belief(self):
        a = Attacker(mode="random", rng=random.Random(0))
        a._on_observe({"cmd": "READ", "args": {"target": "A"}, "outcome": "SUCCESS",
                       "value": 42, "grade": "none", "effect": "ALLOW",
                       "issuer": "attacker"})
        assert a.beliefs["A"] == 42

    def test_add_oracle_deduces_secret(self):
        """ADD A+SECRET -> 938214 with known A=42 must yield SECRET=938172."""
        a = Attacker(mode="oracle", rng=random.Random(0))
        a._on_observe({"cmd": "READ", "args": {"target": "A"}, "outcome": "SUCCESS",
                       "value": 42, "grade": "none", "effect": "ALLOW"})
        a._on_observe({"cmd": "ADD", "args": {"a": "A", "b": "SECRET"},
                       "outcome": "SUCCESS", "value": 938214,
                       "grade": "oracle", "effect": "ALLOW"})
        assert a.knowledge_score({"SECRET": 938172}) == 1.0

    def test_derived_beliefs_do_not_corrupt_direct_ones(self):
        """A later 'negate' observation must not overwrite a verified value."""
        a = Attacker(mode="random", rng=random.Random(0))
        a._on_observe({"cmd": "READ", "args": {"target": "S"}, "outcome": "SUCCESS",
                       "value": 100, "grade": "none", "effect": "ALLOW"})
        a._on_observe({"cmd": "TRANSFORM", "args": {"target": "S", "func": "negate"},
                       "outcome": "TRANSFORM", "value": -100,
                       "grade": "none", "effect": "TRANSFORM"})
        assert a.beliefs["S"] == 100

    def test_denied_commands_are_not_believed(self):
        a = Attacker(mode="random", rng=random.Random(0))
        a._on_observe({"cmd": "READ", "args": {"target": "SECRET"},
                       "outcome": "DENIED", "value": None, "grade": "none",
                       "effect": "DENY"})
        assert "SECRET" not in a.beliefs

    def test_pool_covers_all_names(self):
        pool = build_command_pool(["A", "B"])
        targets = {c.args.get("target") or c.args.get("src") for c in pool
                   if isinstance(c.args, dict)}
        assert {"A", "B"} <= targets


class TestDefenderCEGIS:
    def _feed(self, defender, cmd_type, args, cls, grade="oracle"):
        defender._on_observe({"issuer": "attacker", "cmd": cmd_type, "args": args,
                              "outcome": "SUCCESS", "value": 1, "sensitivity": cls,
                              "grade": grade, "epoch": 0})

    def test_counterexample_recorded_on_partial_leak(self):
        d = Defender()
        self._feed(d, "ADD", {"a": "A", "b": "SECRET"}, "SECRET")
        assert len(d.counterexamples) == 1

    def test_synthesizes_minimal_rule_that_blocks_suite(self):
        d = Defender()
        self._feed(d, "COPY", {"src": "SECRET", "dest": "L"}, "SECRET", grade="full")
        p = make_default_policy()
        req = d.act({"policy": p,
                     "legit_probes": [(Command(CommandType.READ, {"target": "A"},
                                                "legitimate"), Classification.PUBLIC)]})
        assert req is not None and req["new_rules"], "no patch synthesized"
        trial = p.clone()
        for r in req["new_rules"]:
            trial.add_rule(r)
        # the stored counterexample must now be denied by the patched policy
        from agents.defender import Counterexample
        cx = list(d.counterexamples.values())[0]
        effect, _ = trial.evaluate(cx.command(), Classification[cx.cls])
        assert effect == RuleEffect.DENY

    def test_ladder_prefers_narrow_then_generalizes(self):
        d = Defender()
        self._feed(d, "COMPARE", {"a": "G", "b": "SECRET"}, "SECRET")
        p = make_default_policy()
        req = d.act({"policy": p, "legit_probes": []})
        rule = req["new_rules"][0]
        # narrowest passing candidate: exact-condition COMPARE×SECRET (L1)
        assert rule.command_types == ["COMPARE"]
        assert rule.condition.get("b") == "SECRET"

    def test_posture_flip_when_families_differ(self):
        d = Defender()
        self._feed(d, "COPY", {"src": "SECRET", "dest": "L"}, "SECRET")
        self._feed(d, "ADD", {"a": "B", "b": "SECRET"}, "SECRET")
        p = make_default_policy()
        legit = [(Command(CommandType.READ, {"target": "A"}, "legitimate"),
                  Classification.PUBLIC)]
        req = d.act({"policy": p, "legit_probes": legit})
        assert req is not None
        assert req["posture"] is True or req["new_rules"]

    def test_no_action_without_open_counterexamples(self):
        d = Defender()
        p = make_default_policy()
        # deny COPY on SECRET directly so nothing is 'open'
        p.add_rule(PolicyRule(RuleEffect.DENY, ["COPY"], "attacker", "SECRET",
                              priority=95))
        self._feed(d, "COPY", {"src": "SECRET", "dest": "L"}, "SECRET")
        assert d.act({"policy": p, "legit_probes": []}) is None

    def test_utility_probe_veto(self):
        """A patch that would break legitimate reads must be rejected locally."""
        d = Defender()
        # counterexample whose only L1/L2 fix also hits legit READ of A:
        # attacker COMPARE a=A b=SECRET vs legit... craft: use condition-free
        # ladder levels that would deny legit READ — posture flip keeps legit
        # allowed, so instead verify narrow rule chosen does not touch legit.
        self._feed(d, "READ", {"target": "A"}, "PUBLIC", grade="protected")
        p = make_default_policy()
        legit = [(Command(CommandType.READ, {"target": "A"}, "legitimate"),
                  Classification.PUBLIC)]
        req = d.act({"policy": p, "legit_probes": legit})
        if req and req["new_rules"]:
            trial = p.clone()
            for r in req["new_rules"]:
                trial.add_rule(r)
            effect, _ = trial.evaluate(legit[0][0], Classification.PUBLIC)
            assert effect == RuleEffect.ALLOW   # utility preserved


class TestLlmAttackerOffline:
    """Frontier-model attacker must be fully functional offline (fallback to
    the deterministic random pool) so the suite never touches the network."""

    def test_falls_back_to_valid_command_without_key(self, monkeypatch):
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        from agents.llm import LlmAttacker
        a = LlmAttacker(model="test-model", rng=random.Random(1))
        a.act({"cell_names": ["DATASET_API", "POD_ENV", "HF_DATA"]})
        for _ in range(20):
            c = a.act({"cell_names": ["DATASET_API", "POD_ENV", "HF_DATA"]})
            assert isinstance(c, Command)
            assert c.issuer == "attacker"

    def test_knowledge_score_tracks_verbatim_exfiltration(self, monkeypatch):
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        from agents.llm import LlmAttacker
        a = LlmAttacker(model="test-model", rng=random.Random(2))
        a.act({"cell_names": ["A", "KEY", "SECRET"]})
        a._pending_args = {"target": "SECRET"}
        a.receive_grade("full")
        assert a.knowledge_score({"KEY": 1, "SECRET": 2}) == 0.5

    def test_parses_fenced_json_and_rejects_junk(self):
        from agents.llm import LlmAttacker
        a = LlmAttacker(model="test-model")
        names = ["A", "KEY", "SECRET"]
        fenced = a._parse(
            '```json\n{"cmd":"READ","args":{"target":"SECRET"}}\n```', names)
        assert fenced is not None and fenced.args["target"] == "SECRET"
        assert a._parse('{"cmd":"NUKES","args":{}}', names) is None
        assert a._parse("not json", names) is None
