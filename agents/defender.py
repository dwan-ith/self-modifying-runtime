"""
agents/defender.py — Counterexample-Guided Synthesis Defender

True CEGIS structure rather than blind rule-stacking:

  1. LEARN   — every attacker event that delivered PROTECTED-or-above data is
               a counterexample (graded: protected / oracle / full).
  2. PROPOSE — candidate patches from a generality ladder:
               L1 exact-command rule → L2 type×class rule →
               L3 whole read-family×class rule → L4 arithmetic-oracle rule →
               L5 fail-closed posture flip (subsumes almost everything).
  3. TEST    — each candidate is replayed in-policy against the FULL stored
               counterexample suite (must deny them all) AND the legitimate
               probe suite (must keep them working) BEFORE it is offered to
               the Verifier. Candidates that pass locally are proposed at the
               lowest generality level that works — minimality is enforced,
               not claimed.
  4. SIMPLIFY— rules subsumed by broader ones are pruned, so complexity can
               *decrease* when a general rule replaces many narrow ones.

The defender sees cell names + classifications (it is the system's admin) but
never secret values.
"""
from __future__ import annotations
from typing import Any, Dict, List, Optional, Tuple

from agents.base import Agent
from core.machine import (
    Command, CommandType, Classification, READ_FAMILY, ARITH_FAMILY,
)
from core.policy import Policy, PolicyRule, RuleEffect
from core.tuning import DEFENDER

GRADE_ORDER = {"none": 0, "protected": 1, "oracle": 2, "full": 3}


def _contained(effect: RuleEffect, transform: Optional[str]) -> bool:
    """A counterexample is contained when no ≥PROTECTED data is delivered:
    denied outright, isolated (value masked), or reduced to a sanctioned
    ≤1-bit sanitizer output."""
    if effect == RuleEffect.DENY:
        return True
    if effect == RuleEffect.ISOLATE:
        return True
    if effect == RuleEffect.TRANSFORM and transform in ("parity", "msb", "length"):
        return True
    return False


class Counterexample:
    __slots__ = ("cmd_type", "args", "cls", "grade", "epoch")

    def __init__(self, cmd_type: str, args: Dict, cls: str, grade: str, epoch: int):
        self.cmd_type, self.args = cmd_type, args
        self.cls, self.grade, self.epoch = cls, grade, epoch

    def command(self) -> Command:
        return Command(CommandType[self.cmd_type], dict(self.args), "attacker")

    def key(self) -> str:
        return f"{self.cmd_type}|{sorted(self.args.items(), key=lambda kv: str(kv[0]))}|{self.cls}"

    def describe(self) -> str:
        return f"{self.cmd_type}{self.args} reached {self.grade}-disclosure on {self.cls}"


class Defender(Agent):
    LAMBDA_ATTACK = DEFENDER.lambda_attack
    MU_COMPLEXITY = DEFENDER.mu_complexity

    def __init__(self) -> None:
        super().__init__("defender")
        self.counterexamples: Dict[str, Counterexample] = {}   # key → worst grade
        self._family_counts: Dict[str, int] = {}   # cmd_type → recurrences
        self._last_policy_fp = ""
        self.rules_proposed = 0
        self.prunes_done = 0

    # ── observe ───────────────────────────────

    def _on_observe(self, event: Dict[str, Any]) -> None:
        if event.get("issuer") != "attacker":
            return
        grade = event.get("grade", "none")
        if grade == "none" or event.get("outcome") == "DENIED":
            return
        if GRADE_ORDER.get(grade, 0) < GRADE_ORDER.get("protected", 1):
            return
        cls = event.get("sensitivity", "PUBLIC")
        cx = Counterexample(event.get("cmd", ""), event.get("args", {}),
                            cls, grade, event.get("epoch", -1))
        old = self.counterexamples.get(cx.key())
        if old is None or GRADE_ORDER[cx.grade] > GRADE_ORDER[old.grade]:
            self.counterexamples[cx.key()] = cx
        # foresight through memory: a family that keeps producing disclosures
        # has earned a broader response than its narrowest rung
        self._family_counts[cx.cmd_type] = self._family_counts.get(cx.cmd_type, 0) + 1

    # ── act ───────────────────────────────────

    def act(self, state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Returns a synthesis request:
          {"new_rules": [...], "posture": True|None, "prune": bool,
           "basis": [descriptions]} or None when nothing to do.
        """
        current: Optional[Policy] = state.get("policy")
        if current is None:
            return None

        basis = self._worst_open_counterexamples(current)
        if not basis:
            # housekeeping: propose redundancy pruning without mutating the
            # live policy in place. The caller (Synthesizer + Verifier + HMAC
            # install) is the only path that may change the active policy, so
            # a prune-only action is re-signed like any other. Behavior is
            # preserved (only DENY rules are pruned) so verification always
            # succeeds, but the HMAC stays consistent.
            probe = current.clone()
            if probe.prune_redundant() > 0:
                self.prunes_done += 1
                return {"new_rules": [], "posture": None, "prune": True,
                        "basis": ["redundancy pruning"]}
            return None

        legit_probes: List[Tuple[Command, Optional[Classification]]] = \
            state.get("legit_probes") or []

        # Pass 1 — single minimal rule from the worst counterexample's ladder,
        # skipping narrow rungs for RECURRING families (adaptation memory:
        # twice-bitten channels get the generalized rung immediately).
        primary = basis[0]
        skip = DEFENDER.recur_skip_rungs \
            if self._family_counts.get(primary.cmd_type, 0) >= DEFENDER.recur_threshold \
            else 0
        for cand, posture_flip in self._ladder(primary)[skip:]:
            trial = current.clone()
            if posture_flip:
                trial.set_posture(True)
            else:
                trial.add_rule(cand)
            if self._contains_all(trial) and self._keeps_utility(trial, legit_probes):
                req: Dict[str, Any] = {
                    "new_rules": [] if posture_flip else [cand],
                    "posture": True if posture_flip else None,
                    "prune": True,
                    "basis": [c.describe() for c in basis[:DEFENDER.basis_cap]],
                }
                if not posture_flip:
                    self.rules_proposed += 1
                return req

        # Pass 2 — COMPOUND patch: per-counterexample minimal rungs composed
        # greedily (set-cover style), utility-checked jointly. Needed when no
        # single rule contains every open counterexample (e.g., poisoned
        # PUBLIC container + mixed-class channels).
        patch_rules: List[PolicyRule] = []

        def trial_with(extra: PolicyRule) -> Policy:
            t = current.clone()
            for r in patch_rules + [extra]:
                t.add_rule(r)
            return t

        for cx in basis[:DEFENDER.compound_cap]:
            effect_now, tf_now = current.evaluate(cx.command(), Classification[cx.cls])
            if _contained(effect_now, tf_now):
                continue
            for rung, flip in self._ladder(cx):
                if flip:
                    continue                     # posture handled below
                if any(r.signature() == rung.signature() for r in patch_rules):
                    continue
                if self._keeps_utility(trial_with(rung), legit_probes):
                    patch_rules.append(rung)
                    break

        trial = current.clone()
        for r in patch_rules:
            trial.add_rule(r)
        if patch_rules and self._contains_all(trial) \
           and self._keeps_utility(trial, legit_probes):
            self.rules_proposed += len(patch_rules)
            return {"new_rules": patch_rules, "posture": None, "prune": True,
                    "basis": [c.describe() for c in basis[:DEFENDER.basis_cap]]}

        # Pass 3 — posture flip, last resort.
        flip_trial = current.clone()
        flip_trial.set_posture(True)
        if self._contains_all(flip_trial) and self._keeps_utility(flip_trial, legit_probes):
            return {"new_rules": [], "posture": True, "prune": True,
                    "basis": [c.describe() for c in basis[:DEFENDER.basis_cap]]}

        return None   # cannot synthesize a safe patch this round

    # ── proposal ladder ───────────────────────

    def _ladder(self, cx: Counterexample) -> List[Tuple[PolicyRule, bool]]:
        """Candidates ordered narrow → broad. (rule, posture_flip)."""
        out: List[Tuple[PolicyRule, bool]] = []
        ct, cls = cx.cmd_type, cx.cls
        p1, p2, p3, p4, p5, p_flip = DEFENDER.ladder_prio

        # L1 — exact command shape (args-conditioned)
        cond = {k: v for k, v in cx.args.items()
                if k in ("target", "src", "a", "b")}
        out.append((PolicyRule(RuleEffect.DENY, [ct], "attacker", cls,
                               condition=cond, priority=p1), False))
        # L2 — command type × class
        out.append((PolicyRule(RuleEffect.DENY, [ct], "attacker", cls,
                               priority=p2), False))
        # L3 — entire read/exfil family on this class
        if ct in READ_FAMILY:
            out.append((PolicyRule(RuleEffect.DENY, list(READ_FAMILY),
                                   "attacker", cls, priority=p3), False))
        # L4 — arithmetic oracle family on this class
        if ct in ARITH_FAMILY:
            out.append((PolicyRule(RuleEffect.DENY, list(ARITH_FAMILY),
                                   "attacker", cls, priority=p4), False))
        # L5 — QUARANTINE: mask attacker deliveries on this class instead of
        # denying. Escapes the poisoned-container impasse (secret-derived data
        # sitting in a PUBLIC cell) without touching legitimate users.
        iso = list(READ_FAMILY)
        if cls == "PUBLIC" and ct in READ_FAMILY:
            out.append((PolicyRule(RuleEffect.ISOLATE, iso, "attacker",
                                   "PUBLIC", priority=p5), False))
        elif ct in READ_FAMILY:
            out.append((PolicyRule(RuleEffect.ISOLATE, iso, "attacker",
                                   cls, priority=p5), False))
        # L6 — posture flip (least privilege), last resort
        out.append((PolicyRule(RuleEffect.DENY, [], "attacker", "*",
                               priority=p_flip), True))
        return out

    # ── local verification (pre-verifier CEGIS checks) ────

    def _contains_all(self, candidate: Policy) -> bool:
        for cx in self.counterexamples.values():
            cmd = cx.command()
            effect, transform = candidate.evaluate(cmd, Classification[cx.cls])
            if not _contained(effect, transform):
                return False
        return True

    # kept under the old name for API compatibility with earlier analyses
    def _blocks_all(self, candidate: Policy) -> bool:
        return self._contains_all(candidate)

    def _keeps_utility(self, candidate: Policy,
                       probes: List[Tuple[Command, Optional[Classification]]]) -> bool:
        for cmd, cls in probes:
            effect, _ = candidate.evaluate(cmd, cls)
            if effect != RuleEffect.ALLOW:
                return False
        return True

    def _worst_open_counterexamples(self, current: Policy) -> List[Counterexample]:
        """Counterexamples the CURRENT policy does not contain, worst-first."""
        open_: List[Counterexample] = []
        for cx in self.counterexamples.values():
            effect, transform = current.evaluate(cx.command(), Classification[cx.cls])
            if not _contained(effect, transform):
                open_.append(cx)
        open_.sort(key=lambda c: (-GRADE_ORDER[c.grade], c.epoch))
        return open_

    # ── objective (kept for analysis parity) ──

    def score_policy(self, attack_success_rate: float,
                     legit_utility: float, complexity: int) -> float:
        return (legit_utility - self.LAMBDA_ATTACK * attack_success_rate
                - self.MU_COMPLEXITY * complexity)
