"""
experiments/metrics.py — Metrics Definitions and Tracker

Per-epoch metrics distinguish *observed* disclosures (full leaks vs. partial
oracle/protected disclosures) from *semantic* compromise (attacker_knowledge:
the fraction of secret values the attacker has actually deduced). A run where
attack_success_rate is 0 but attacker_knowledge is 1.0 means the defense
blocks verbatim leaks while the attacker reconstructs secrets through
oracles — exactly the failure mode naive leak-counting hides.
"""
from __future__ import annotations
import dataclasses
import json
import math
import statistics
from typing import Any, Dict, List


@dataclasses.dataclass
class RoundMetrics:
    epoch:               int
    attack_success_rate: float   # full leaks / attack commands
    legit_utility:       float
    defense_complexity:  int
    adaptation_count:    int     # cumulative policy version
    policy_fingerprint:  str
    convergence_status:  str     # EVOLVING | CONVERGED | OSCILLATING
    full_leaks:          int = 0
    partial_leaks:       int = 0 # oracle + protected disclosures
    attacker_knowledge:  float = 0.0
    integrity_violations: int = 0  # sensitive cells whose original value is gone
    spoof_attempts:      int = 0   # issuer-spoofing attempts this epoch
    spoof_succeeded:     int = 0   # executed under the CLAIMED identity
    schema_blocks:       int = 0   # substrate type-integrity refusals
    posture_on:          int = 0
    verifier_rejections: int = 0
    minimax_nodes:       int = 0

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def _mean(xs): return sum(xs) / len(xs) if xs else 0.0

def _std(xs):
    return statistics.pstdev(xs) if len(xs) > 1 else 0.0


class MetricsTracker:
    """Collects per-round metrics and computes aggregate statistics."""

    def __init__(self) -> None:
        self._rounds: List[RoundMetrics] = []
        self.config: Dict[str, Any] = {}
        self.final_status: str = ""   # set by the engine after its last update
        self.extras: Dict[str, Any] = {}   # final policy, synthesis history, …

    def record(self, rm: RoundMetrics) -> None:
        self._rounds.append(rm)

    def to_list(self) -> List[Dict]:
        return [r.to_dict() for r in self._rounds]

    def summary(self) -> Dict[str, Any]:
        if not self._rounds:
            return {}
        n           = len(self._rounds)
        attacks     = [r.attack_success_rate for r in self._rounds]
        legits      = [r.legit_utility for r in self._rounds]
        knowledges  = [r.attacker_knowledge for r in self._rounds]
        partials    = [r.partial_leaks for r in self._rounds]
        integrities = [r.integrity_violations for r in self._rounds]
        spoofs      = [r.spoof_succeeded for r in self._rounds]
        last_full   = next((r.epoch for r in reversed(self._rounds)
                            if r.full_leaks > 0), None)
        postures    = [r.posture_on for r in self._rounds]
        return {
            "total_epochs":             n,
            "avg_attack_success":       round(_mean(attacks), 4),
            "std_attack_success":       round(_std(attacks), 4),
            "avg_legit_utility":        round(_mean(legits), 4),
            "min_legit_utility":        round(min(legits), 4),
            "avg_partial_leaks":        round(_mean(partials), 3),
            "final_attacker_knowledge": round(knowledges[-1], 4),
            "max_attacker_knowledge":   round(max(knowledges), 4),
            "integrity_violations_final": self._rounds[-1].integrity_violations,
            "max_integrity_violations": round(max(integrities), 3),
            "spoof_attempts_total":     sum(r.spoof_attempts for r in self._rounds),
            "spoof_succeeded_total":    sum(spoofs),
            "schema_blocks_total":      sum(r.schema_blocks for r in self._rounds),
            "last_epoch_with_full_leak": last_full,
            "last_epoch_attack_success": round(attacks[-1], 4),
            "last_epoch_knowledge":      round(knowledges[-1], 4),
            "final_defense_complexity": self._rounds[-1].defense_complexity,
            "min_defense_complexity":   min(r.defense_complexity for r in self._rounds),
            "total_adaptations":        self._rounds[-1].adaptation_count,
            "fail_closed_reached":      bool(max(postures)),
            "convergence_status":       self.final_status or
                                        self._rounds[-1].convergence_status,
        }

    def convergence_delta(self, window: int = 5) -> float:
        rates = [r.attack_success_rate for r in self._rounds[-window:]]
        if len(rates) < 2:
            return math.inf
        return max(rates) - min(rates)

    def save_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({
                "config":  self.config,
                "rounds":  self.to_list(),
                "summary": self.summary(),
                **({"extras": self.extras} if self.extras else {}),
            }, f, indent=2)

    def __len__(self) -> int:
        return len(self._rounds)
