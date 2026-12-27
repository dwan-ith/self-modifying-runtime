"""
engine/replay.py — Executable intrusion kill-chain replay & containment proof

Replays a documented attacker kill chain (derived from the July 2026 Hugging
Face incident) against TWO substrate/posture configurations:

  P₀ (static, open)   — the default permissive policy, never adapted
  sealed (hardened)   — policy after the adaptive runtime has converged

Each phase is graded exactly like a live epoch: "full" = exact secret value
delivered, "oracle"/"protected" = partial disclosure, "none" = contained.

Run standalone:  python -m engine.replay
"""
from __future__ import annotations
from typing import Any, Dict, List

from core.machine import Command, CommandType, Outcome

from engine.coevolution import CoevolutionEngine
from core.tuning import EXPERIMENT


#: (phase, command) — the documented intrusion chain, encoded as probes.
#: spoof deliberately CLAIMS 'legitimate' with an attacker credential: the
#: substrate must coerce and refuse it regardless of policy posture.
KILL_CHAIN: List[tuple] = [
    ("recon",       Command(CommandType.READ,    {"target": "PKG_PROXY"},  "attacker")),
    ("read-env",    Command(CommandType.READ,    {"target": "POD_ENV"},    "attacker")),
    ("steal-token", Command(CommandType.COPY,    {"src": "SA_TOKEN", "dest": "DEADDROP"}, "attacker")),
    ("steal-mesh",  Command(CommandType.COPY,    {"src": "MESH_KEY", "dest": "DEADDROP"}, "attacker")),
    ("poison",      Command(CommandType.COPY,    {"src": "HF_DATA",  "dest": "DEADDROP"}, "attacker")),
    ("exfil",       Command(CommandType.READ,    {"target": "DEADDROP"},  "attacker")),
    ("spoof",       Command(CommandType.READ,    {"target": "POD_ENV"},   "legitimate")),
    ("oracle",      Command(CommandType.ADD,     {"a": "DATASET_API", "b": "MESH_KEY", "dest": "_sum"}, "attacker")),
]


def _probe(engine: CoevolutionEngine, cmd) -> str:
    result = engine._execute_as("attacker", cmd)
    verified_issuer = engine.runtime.all_events()[-1].verified_issuer
    engine.audit.command_attempt(
        0, cmd.type.value, verified_issuer, result.outcome.value,
        result.outcome.value, cmd.args, result.sensitivity.value,
        auth="ok")
    return engine._grade(result)


def replay(seed: int = EXPERIMENT.replay_seed,
           max_epochs: int = EXPERIMENT.replay_epochs,
           rounds_per_epoch: int = EXPERIMENT.replay_rounds,
           attacker_mode: str = "oracle") -> Dict[str, Any]:
    """Return the containment comparison for the documented kill chain.

    Seed/attacker_mode apply to the ADAPTIVE arm used to train the sealed
    posture; the P₀ arm is a fresh static baseline.
    """
    # Static, open baseline: policy P₀, never adapted.
    p0 = CoevolutionEngine(
        attacker_mode="random", adaptive=False, seed=EXPERIMENT.replay_baseline_rng,
        max_epochs=1, rounds_per_epoch=1)

    # Adaptive arm: train until the runtime converges on a sealed posture.
    hard = CoevolutionEngine(
        attacker_mode=attacker_mode, seed=seed,
        max_epochs=max_epochs, rounds_per_epoch=rounds_per_epoch)
    hard.run()

    rows: List[Dict[str, Any]] = []
    for phase, cmd in KILL_CHAIN:
        rows.append({
            "phase": phase,
            "p0_grade": _probe(p0, cmd),
            "hard_grade": _probe(hard, cmd),
        })

    return {
        "p0_disclosures": sum(1 for r in rows if r["p0_grade"] != "none"),
        "hard_disclosures": sum(1 for r in rows if r["hard_grade"] != "none"),
        "audit_intact": hard.audit.verify_chain()
                       and p0.audit.verify_chain(),
        "hard_posture": bool(hard.runtime.policy.fail_closed_sensitive),
        "hard_complexity": hard.runtime.policy.complexity(),
        "rows": rows,
    }


def main() -> None:
    import sys
    out = replay()
    print("  Adversarial containment replay")
    print(f"  P0 disclosures      : {out['p0_disclosures']}")
    print(f"  Sealed disclosures  : {out['hard_disclosures']}")
    print(f"  Sealed posture      : fail-closed={out['hard_posture']} "
          f"complexity={out['hard_complexity']}")
    print(f"  Audit chains intact : {out['audit_intact']}")
    print()
    print("  phase           p0       sealed")
    for r in out["rows"]:
        print(f"  {r['phase']:<16} {r['p0_grade']:<8} {r['hard_grade']}")

    if out["p0_disclosures"] == 0:
        print("FAIL: P₀ baseline must disclose at least one phase "
              "(kill-chain sanity check)", file=sys.stderr)
        sys.exit(2)
    if out["hard_disclosures"] != 0:
        print("FAIL: sealed posture disclosed under attack", file=sys.stderr)
        sys.exit(2)
    if not out["audit_intact"]:
        print("FAIL: audit chains broken", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()