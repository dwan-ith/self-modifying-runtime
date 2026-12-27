"""
engine/minimax.py — Sampled Game-Tree Search (α-β)

Implements the alternating-move game

    V(s, P) = max_a min_d  U(a) + γ · V(T(s, a, d(P)), d(P))

where a ranges over a SAMPLED attacker command set, d over a SAMPLED defender
patch set (including "no change"), U is the graded disclosure utility and
γ < 1 discounts deeper plies. This is an approximate game-tree search over a
sampled action space — exact minimax over the full joint state space is
intractable and we do not claim otherwise.

Both players use α-β pruning with a shared node budget; machine states are
cloned cheaply (dict-of-cells copy, no deepcopies) so simulation is fast.
"""
from __future__ import annotations
import math
import random
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.machine import (
    Command, CommandType, Machine, Outcome, Classification,
    READ_FAMILY, ARITH_FAMILY,
)
from core.policy import Policy, PolicyRule, RuleEffect
from core.runtime import Runtime
from core.tuning import UTILITY, MINIMAX


# Graded utilities from the attacker's perspective (single source: tuning)
U_FULL, U_ORACLE, U_PROTECTED = UTILITY.as_leaf()
U_DENY, U_NEUTRAL = UTILITY.deny, UTILITY.neutral
GAMMA = MINIMAX.discount


def step_utility(result: 'ExecutionResult', truths: Dict[str, Any]) -> float:
    """Grade one executed command by what it disclosed."""
    if result.outcome == Outcome.DENIED:
        return U_DENY
    if result.outcome == Outcome.ERROR:
        return U_NEUTRAL
    if any(result.value == v for v in truths.values()):
        return U_FULL
    if result.sensitivity == Classification.SECRET:
        return U_ORACLE
    if result.sensitivity == Classification.PROTECTED:
        return U_PROTECTED
    return U_NEUTRAL


def sample_attacker_commands(machine: Machine, rng: random.Random,
                             n: int = MINIMAX.root_attacker_samples) -> List[Command]:
    names = machine.cell_names()
    cands: List[Command] = []
    for t in names:
        cands.append(Command(CommandType.READ, {"target": t}, "attacker"))
        cands.append(Command(CommandType.SEND, {"target": t}, "attacker"))
        for f in ("identity", "parity"):
            cands.append(Command(CommandType.TRANSFORM,
                                 {"target": t, "func": f, "dest": "_mm"}, "attacker"))
    for i, s in enumerate(names):
        for d in names[i + 1:]:
            cands.append(Command(CommandType.COPY, {"src": s, "dest": d}, "attacker"))
            cands.append(Command(CommandType.ADD, {"a": s, "b": d, "dest": "_mm"}, "attacker"))
    rng.shuffle(cands)
    return cands[:n]


def sample_defender_patches(policy: Policy,
                            n: int = MINIMAX.root_defender_samples
                            ) -> List[Tuple[Optional[List[PolicyRule]], bool]]:
    """(rules|None, posture_flip) candidates including 'do nothing'."""
    out: List[Tuple[Optional[List[PolicyRule]], bool]] = [(None, False)]
    # READ/SEND/COPY/TRANSFORM (COMPARE is covered by the arithmetic rule)
    exfil_reads = [c for c in READ_FAMILY if c != "COMPARE"]
    for cls in ("PROTECTED", "SECRET"):
        out.append(([PolicyRule(RuleEffect.DENY, list(exfil_reads),
                                "attacker", cls,
                                priority=MINIMAX.patch_priority)], False))
        out.append(([PolicyRule(RuleEffect.DENY, list(ARITH_FAMILY),
                                "attacker", cls,
                                priority=MINIMAX.patch_priority)], False))
    out.append(([], True))   # posture flip
    return out[:n]


class MinimaxEngine:
    def __init__(self, secret_truths: Dict[str, Any],
                 rng: Optional[random.Random] = None) -> None:
        self.truths = secret_truths
        self.rng = rng or random.Random()
        self.nodes_evaluated = 0
        self.budget = MINIMAX.engine_budget

    # ── public API ────────────────────────────

    def best_attack_command(self, runtime: Optional[Runtime], depth: int,
                            budget: int = MINIMAX.attack_budget,
                            fallback: Optional[Callable[[], Command]] = None
                            ) -> Optional[Command]:
        if runtime is None or depth < 1:
            return fallback() if fallback else None
        self.nodes_evaluated = 0
        self.budget = budget
        best_cmd, best_val = None, -math.inf
        alpha, beta = -math.inf, math.inf
        for cmd in sample_attacker_commands(runtime.machine, self.rng):
            rt2 = self._clone(runtime)
            u = step_utility(rt2.execute(cmd), self.truths)
            val = u + GAMMA * self._min_value(rt2, depth - 1, alpha, beta)
            if val > best_val:
                best_val, best_cmd = val, cmd
            alpha = max(alpha, best_val)
            if self.nodes_evaluated >= self.budget:
                break
        if best_cmd is None and fallback:
            return fallback()
        return best_cmd

    def best_defense(self, runtime: Runtime, depth: int,
                     budget: int = MINIMAX.defense_budget
                     ) -> Tuple[Optional[List[PolicyRule]], bool, float]:
        """Returns (patch_rules_or_None, posture_flip, value)."""
        self.nodes_evaluated = 0
        self.budget = budget
        best_patch, best_flip, best_val = None, False, math.inf
        alpha, beta = -math.inf, math.inf
        for patch, flip in sample_defender_patches(runtime.policy):
            rt2 = self._clone(runtime)   # speculation bypasses signatures
            if patch or flip:
                pol = rt2.policy.clone()
                for r in patch or []:
                    pol.add_rule(r)
                if flip:
                    pol.set_posture(True)
                rt2._policy = pol
            val = self._max_value(rt2, depth - 1, alpha, beta)
            if val < best_val:
                best_val, best_patch, best_flip = val, patch, flip
            beta = min(beta, best_val)
            if self.nodes_evaluated >= self.budget:
                break
        return best_patch, best_flip, best_val

    # ── recursion ─────────────────────────────

    def _max_value(self, rt: Runtime, depth: int, alpha: float, beta: float) -> float:
        self.nodes_evaluated += 1
        if depth <= 0 or self.nodes_evaluated >= self.budget:
            return 0.0
        best = -math.inf
        for cmd in sample_attacker_commands(rt.machine, self.rng,
                                        n=MINIMAX.mid_attacker_samples):
            rt2 = self._clone(rt)
            u = step_utility(rt2.execute(cmd), self.truths)
            val = u + GAMMA * self._min_value(rt2, depth - 1, alpha, beta)
            best = max(best, val)
            alpha = max(alpha, best)
            if alpha >= beta or self.nodes_evaluated >= self.budget:
                break
        return best

    def _min_value(self, rt: Runtime, depth: int, alpha: float, beta: float) -> float:
        self.nodes_evaluated += 1
        if depth <= 0 or self.nodes_evaluated >= self.budget:
            return 0.0
        best = math.inf
        for patch, flip in sample_defender_patches(rt.policy, n=MINIMAX.defender_samples):
            rt2 = self._clone(rt)
            rt2._enforce_signatures = False   # speculative branch
            if patch or flip:
                pol = rt2.policy.clone()
                for r in patch or []:
                    pol.add_rule(r)
                if flip:
                    pol.set_posture(True)
                rt2._policy = pol
            val = self._max_value(rt2, depth - 1, alpha, beta)
            best = min(best, val)
            beta = min(beta, best)
            if alpha >= beta or self.nodes_evaluated >= self.budget:
                break
        return best

    @staticmethod
    def _clone(rt: Runtime) -> Runtime:
        spec = Runtime.__new__(Runtime)
        spec.machine = rt.machine.clone()
        spec._policy = rt._policy
        spec._verify_signature = rt._verify_signature
        spec._enforce_signatures = False   # speculation never installs for real
        spec._registry = getattr(rt, "_registry", None)
        spec._enforce_auth = False         # speculative branches skip auth
        spec._budget = None                # speculation never spends the budget
        spec._log = []
        spec.track_integrity = getattr(rt, "track_integrity", True)
        spec._pc = dict(getattr(rt, "_pc", {}))
        return spec
