"""
run_checks.py — One-command verification gate for the grant deliverable.

Runs, in order, everything the reviewers should be able to reproduce with a
single command:

  1. Full unit/property suite   (pytest)
  2. Kill-chain replay          (sealed must contain the 5-disclosure P₀ blowup)
  2b. Live MCP guard demo       (real stdio MCP server; hold mode must deliver
                                 zero secrets across the kill chain)
  3. Ablation grid              (full 96-run evidence -> results/; `--fast`
                                 runs a tiny 2-arm smoke instead for CI)

Exit code 0 only when every gate passes. Fixed seeds throughout — the JSON
artifacts are byte-reproducible on any machine.
"""
from __future__ import annotations

import argparse
import subprocess
import sys

GATES = [
    ("Unit + property tests", ["-m", "pytest", "tests/", "-q"]),
    ("Kill-chain replay", ["-m", "engine.replay"]),
    ("Live MCP guard (hold mode, zero delivered secrets)",
     ["-m", "guard.demo", "--mode", "hold"]),
    ("Live confused-deputy guard (MCP subprocess, injection)",
     ["-m", "guard.demo", "--threat-model", "injection"]),
    ("Prompt-injection benchmark (smoke)",
     ["experiments/agent_bench.py", "--seeds", "1", "--epochs", "10",
      "--no-transfer", "--fatigue", "0", "--bootstrap-iters", "500",
      "--out-dir", "results-smoke"]),
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--full-ablation", action="store_true",
                    help="also run the full 96-run evidence grid "
                         "(default: fast 12-run smoke)")
    ap.add_argument("--ablation-args", type=str, default="",
                    help="extra args forwarded to experiments/ablation.py")
    args = ap.parse_args()

    python = sys.executable
    failed = False
    for name, argv in GATES:
        print(f"\n\033[1m=== {name} ===\033[0m", flush=True)
        rc = subprocess.call([python, *argv])
        if rc != 0:
            print(f"FAILED: {name}", file=sys.stderr)
            failed = True

    ab_args = [python, "experiments/ablation.py", "--out-dir",
               "results-smoke"]
    if not args.full_ablation:
        ab_args += ["--arms", "adaptive,static-p0",
                    "--modes", "random,search", "--seeds", "1",
                    "--bootstrap-iters", "2000"]
    if args.ablation_args:
        ab_args += args.ablation_args.split()
    print("\n\033[1m=== Ablation grid ===\033[0m", flush=True)
    rc = subprocess.call(ab_args)
    if rc != 0:
        print("FAILED: ablation grid", file=sys.stderr)
        failed = True

    if failed:
        print("\n\033[1mRESULT: FAILED\033[0m", file=sys.stderr)
        return 1
    print("\n\033[1mRESULT: ALL GATES PASSED\033[0m")
    return 0


if __name__ == "__main__":
    sys.exit(main())