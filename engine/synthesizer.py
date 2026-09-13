"""
engine/synthesizer.py — Counterexample-Guided Policy Synthesizer (CEGIS)

Turns a Defender synthesis request into a Verifier-approved candidate.

    candidate = P_t + defender patch
    while not verifier.check(candidate):
        refine (drop rules / revert posture flip)
        if nothing left to try: give up

check() on the Verifier is PURE (no state mutation); approval happens once,
at deploy time, via verifier.approve() which issues the HMAC that
Runtime.install_policy enforces.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from core.policy import Policy, PolicyRule
from core.verifier import Verifier, VerificationResult


@dataclass
class SynthesisOutcome:
    policy: Optional[Policy]
    result: Optional[VerificationResult]
    attempts: int = 0
    rejections: List[str] = field(default_factory=list)


class Synthesizer:
    MAX_ATTEMPTS = 8

    def __init__(self, verifier: Verifier) -> None:
        self._verifier = verifier
        self._history: List[Dict] = []
        self.total_rejections = 0

    def synthesize(self, current: Policy, request: Dict[str, Any]) -> SynthesisOutcome:
        new_rules: List[PolicyRule] = request.get("new_rules", [])
        posture_flip: bool = bool(request.get("posture"))
        prune: bool = bool(request.get("prune"))

        def build(rules: List[PolicyRule], flip: bool) -> Policy:
            cand = current.clone()
            for r in rules:
                cand.add_rule(r)
            if flip:
                cand.set_posture(True)
            if prune:
                cand.prune_redundant()
            return cand

        # Refinement schedule: full patch → rules-only → drop rules one by one
        schedules: List[Tuple[List[PolicyRule], bool]] = \
            [(new_rules, posture_flip)] + \
            [(new_rules[:-(i + 1)], False) for i in range(len(new_rules))]

        last_result: Optional[VerificationResult] = None
        attempts = 0
        for rules, flip in schedules[: self.MAX_ATTEMPTS]:
            candidate = build(rules, flip)
            result = self._verifier.check(candidate, current)
            attempts += 1
            self._history.append({
                "attempt":     attempts,
                "fingerprint": candidate.fingerprint(),
                "approved":    result.approved,
                "reason":      result.reason,
            })
            last_result = result
            if result.approved:
                return SynthesisOutcome(candidate, result, attempts)
            self.total_rejections += 1
            self._history[-1]["rejection"] = result.reason

        return SynthesisOutcome(None, last_result, attempts)

    def history(self) -> List[Dict]:
        return list(self._history)
