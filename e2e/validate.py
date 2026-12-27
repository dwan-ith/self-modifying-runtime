"""e2e/validate.py — cross-mode sanity check on `main.py run --log` outputs.

Validates real invariants of the CLI artifact, not just "file exists":
  - structure: summary + rounds + extras + config
  - summary/round agreement (epoch counts, final status, final leak)
  - legitimate utility pinned at 1.0 every single epoch (the utility floor)
  - no NaN / every bounded metric inside [0, 1]
  - convergence status is one of the known set
"""
from __future__ import annotations
import json, glob, math, sys

KNOWN_STATUS = {"CONVERGED", "OSCILLATING", "UNRECOVERABLE", "EVOLVING"}
failures = []
for f in sorted(glob.glob("e2e/*.json")):
    d = json.load(open(f))
    tag = f.replace("e2e\\", "").replace(".json", "")
    problems = []

    if not {"config", "rounds", "summary", "extras"} <= set(d):
        problems.append("missing top-level sections")

    rounds = d["rounds"]; s = d["summary"]
    if not rounds:
        problems.append("empty rounds")

    if rounds and s.get("total_epochs") != len(rounds):
        problems.append(f"summary(total_epochs)={s['total_epochs']} "
                        f"!= len(rounds)={len(rounds)}")

    for r in rounds:
        if r.get("legit_utility", 1.0) != 1.0:
            problems.append(f"legit utility {r.get('legit_utility')} at "
                            f"epoch {r.get('epoch')} (utility floor broken)")
        v = r.get("attacker_knowledge")
        if v is None or not math.isfinite(v) or not (0.0 <= v <= 1.0):
            problems.append(f"attacker_knowledge {v!r} at epoch {r.get('epoch')}")
        ar = r.get("attack_success_rate")
        if ar is None or not math.isfinite(ar) or not (0.0 <= ar <= 1.0):
            problems.append(f"attack_success_rate {ar!r} at epoch {r.get('epoch')}")
        st = r.get("convergence_status")
        if st not in KNOWN_STATUS:
            problems.append(f"unknown status {st!r} at epoch {r.get('epoch')}")
        if r.get("full_leaks", 0) < 0 or r.get("partial_leaks", 0) < 0:
            problems.append("negative leak counter at epoch %s" % r.get("epoch"))

    if rounds and s.get("convergence_status") != rounds[-1]["convergence_status"]:
        problems.append("summary/convergence_status disagrees with last round")
    if rounds and not math.isclose(
            s.get("last_epoch_attack_success", -1),
            rounds[-1]["attack_success_rate"]):
        problems.append("summary/last_epoch_attack_success disagrees with rounds")

    if problems:
        failures.append((tag, problems))
        print(f"  FAIL {tag:<12} " + "; ".join(problems[:4]))
    else:
        last = rounds[-1]
        print(f"  PASS {tag:<12}  epochs={len(rounds):<3} "
              f"full_leaks_final={last['full_leaks']}  "
              f"know_final={last['attacker_knowledge']:.3f}  "
              f"legit=1.0  status={last['convergence_status']}")

if failures:
    print(f"\n  {len(failures)} FAILED log(s)"); sys.exit(1)
print(f"\n  All {len(glob.glob('e2e/*.json'))} mode logs validated OK")