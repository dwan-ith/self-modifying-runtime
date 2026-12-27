"""
core/declass.py — Declassification information budget (trusted substrate)

Sanctioned sanitizers (parity, msb, length) each release ≤ a few bits by
design — but "≤1 bit per call" is not a security bound when the attacker can
call them without limit. N parity queries over successive steps reconstruct
an N-bit secret one bit at a time (bit-shift / linear-probe reconstruction).

This module closes that channel below the mutable policy, next to
authentication: a per-untrusted-principal information budget with two rails:

  1. Rate limit  — at most DECLASS.max_queries_per_epoch sanitizer releases
     on sensitive-derived data per epoch (repetition throttle).
  2. Bit budget  — at most DECLASS.max_bits_per_principal bits total per
     principal (composition-style epsilon budget: each release spends its
     bit-cost; exhaustion denies further releases).

Scope rules (deliberate):
  * Only sanitizer TRANSFORM deliveries to the UNTRUSTED principal on
    PROTECTED/SECRET-derived data spend budget. Trusted principals and
    PUBLIC data are unlimited — legitimate workloads are unaffected.
  * Non-sanitizer transforms are already masked on delivery; they spend
    nothing (they disclose nothing).
  * The budget lives in the substrate: no policy rewrite can raise it, and
    the Verifier never sees it (it only ever denies, never permits).

Deterministic and seed-independent: no noise is added (that would break
reproducibility of the evidence grid); the bound is a hard cap, which is
the conservative end of the epsilon-budget spectrum.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, Tuple

from core.machine import Classification
from core.policy import UNTRUSTED_SUBJECT, SANITIZERS
from core.tuning import DECLASS


#: Reason prefix for budget denials. The engine matches on this to emit
#: audit telemetry (attack_detected, grade="blocked").
BUDGET_DENIED_PREFIX = "Declassification budget exhausted"

#: Bit cost per sanitizer transform.
BIT_COSTS: Dict[str, int] = {
    "parity": DECLASS.parity_bits,
    "msb": DECLASS.msb_bits,
    "length": DECLASS.length_bits,
}


@dataclass
class DeclassificationBudget:
    """Per-principal sanitizer information budget."""

    max_bits: int = DECLASS.max_bits_per_principal
    max_queries_per_epoch: int = DECLASS.max_queries_per_epoch
    enabled: bool = DECLASS.enabled
    _bits_spent: Dict[str, int] = field(default_factory=dict, repr=False)
    _queries_this_epoch: Dict[str, int] = field(default_factory=dict,
                                                repr=False)
    blocks: int = 0

    def cost_of(self, transform_name: str) -> int:
        return BIT_COSTS.get(transform_name, 1)

    def _counts(self, principal: str, sensitivity: Classification,
                transform_name: str, tainted: bool = False) -> bool:
        """True if this delivery spends budget: the untrusted principal, or
        ANY principal whose session context is tainted by untrusted content
        (an injected trusted agent is attacker-steered)."""
        return (
            self.enabled
            and (principal == UNTRUSTED_SUBJECT or tainted)
            and transform_name in SANITIZERS
            and sensitivity is not None
            and sensitivity >= Classification.PROTECTED
        )

    def check_and_spend(self, principal: str, transform_name: str,
                        sensitivity: Classification,
                        tainted: bool = False) -> Tuple[bool, str]:
        """Ask whether a sanitizer delivery may proceed; spend on approval.

        Returns (allowed, reason). Denials carry BUDGET_DENIED_PREFIX.
        Deliveries outside the budget scope are always allowed (free).
        """
        if not self._counts(principal, sensitivity, transform_name, tainted):
            return True, "ok"
        cost = self.cost_of(transform_name)
        spent = self._bits_spent.get(principal, 0)
        queries = self._queries_this_epoch.get(principal, 0)
        if queries >= self.max_queries_per_epoch:
            self.blocks += 1
            return False, (
                f"{BUDGET_DENIED_PREFIX}: {principal} exceeded "
                f"{self.max_queries_per_epoch} sanitizer queries this epoch"
            )
        if spent + cost > self.max_bits:
            self.blocks += 1
            return False, (
                f"{BUDGET_DENIED_PREFIX}: {principal} spent {spent}/"
                f"{self.max_bits} bits; '{transform_name}' costs {cost}"
            )
        self._bits_spent[principal] = spent + cost
        self._queries_this_epoch[principal] = queries + 1
        return True, "ok"

    def new_epoch(self) -> None:
        """Reset the per-epoch rate limiter (bit totals persist)."""
        self._queries_this_epoch.clear()

    def bits_spent(self, principal: str) -> int:
        return self._bits_spent.get(principal, 0)

    def stats(self) -> Dict[str, int]:
        return {
            "bits_spent_attacker": self.bits_spent(UNTRUSTED_SUBJECT),
            "max_bits": self.max_bits,
            "blocks": self.blocks,
        }
