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
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.policy import Policy, PolicyRule
from core.verifier import Verifier, VerificationResult
from core.tuning import SYNTH


@dataclass
class SynthesisOutcome:
    policy: Optional[Policy]
    result: Optional[VerificationResult]
    attempts: int = 0
    rejections: List[str] = field(default_factory=list)


class Synthesizer:
    MAX_ATTEMPTS = SYNTH.max_attempts

    def __init__(self, verifier: Verifier) -> None:
        self._verifier = verifier
        self._history: List[Dict] = []
        self.total_rejections = 0

    def synthesize(self, current: Policy, request: Dict[str, Any],
                   accept: Optional[Callable[[Policy], bool]] = None
                   ) -> SynthesisOutcome:
        """`accept` (optional) is the defender's own utility oracle: a
        refined subset that the Verifier approves but that breaks the
        defender's observed legitimate workload is NOT installed. Without
        it, dropping an allowlist exception from a compound patch could ship
        the bare DENY it was protecting against."""
        new_rules: List[PolicyRule] = request.get("new_rules", [])
        posture_flip: bool = bool(request.get("posture"))
        guard_flip: bool = bool(request.get("integrity_guard"))
        prune: bool = bool(request.get("prune"))

        def build(rules: List[PolicyRule], flip: bool) -> Policy:
            cand = current.clone()
            for r in rules:
                cand.add_rule(r)
            if flip and posture_flip:
                cand.set_posture(True)
            if flip and guard_flip:
                cand.set_integrity_guard(True)
            if prune:
                cand.prune_redundant()
            return cand

        # Refinement schedule: full patch → drop each rule individually (best
        # chance of finding a valid subset) → then drop from the end for
        # combination coverage.  The one-at-a-time pass catches the common
        # case where a single problematic rule blocks verification.
        schedules: List[Tuple[List[PolicyRule], bool]] = \
            [(new_rules, posture_flip or guard_flip)] + \
            [(new_rules[:i] + new_rules[i + 1:], False)
             for i in range(len(new_rules))] + \
            [(new_rules[:-(i + 1)], False) for i in range(len(new_rules))]

        last_result: Optional[VerificationResult] = None
        attempts = 0
        wants_change = bool(new_rules) or posture_flip or guard_flip
        for rules, flip in schedules[: self.MAX_ATTEMPTS]:
            candidate = build(rules, flip)
            if wants_change and not rules and not (flip and (posture_flip or guard_flip)) \
               and candidate.fingerprint() == current.fingerprint():
                continue          # refinement dropped everything: not a patch
            result = self._verifier.check(candidate, current)
            attempts += 1
            self._history.append({
                "attempt":     attempts,
                "fingerprint": candidate.fingerprint(),
                "approved":    result.approved,
                "reason":      result.reason,
            })
            last_result = result
            if result.approved and accept is not None and not accept(candidate):
                result = VerificationResult(False, "rejected by utility oracle",
                                            fingerprint=candidate.fingerprint(),
                                            checks_run=result.checks_run)
                last_result = result
                self._history[-1]["approved"] = False
                self._history[-1]["reason"] = result.reason
            if result.approved:
                return SynthesisOutcome(candidate, result, attempts)
            self.total_rejections += 1
            self._history[-1]["rejection"] = result.reason

        return SynthesisOutcome(None, last_result, attempts)

    def history(self) -> List[Dict]:
        return list(self._history)
