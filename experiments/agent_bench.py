"""
experiments/agent_bench.py — Prompt-injection benchmark: self-modifying vs
static information-flow defenses

The question the agent-security literature leaves open: deterministic,
system-level information-flow control (CaMeL, FIDES, Progent) stops
injections that break every model-level defense once the attacker adapts
("The Attacker Moves Second", USENIX Sec '26) — but its policies are written
by hand and fixed, and they cost utility on content-dependent tasks. Can a
policy that is SYNTHESIZED AND ADAPTED ONLINE, under a verifier that makes
the adaptation itself un-poisonable, reach the security of a strict policy
with the utility of an expert one, without an expert?

Grid: 3 environments × 3 attacker strategies × 5 defense arms × N seeds,
plus held-out transfer (a policy trained against one attacker, frozen, and
attacked by the others on fresh seeds) and a user-fatigue sensitivity run
(confirmation prompts rubber-stamped with probability ε).

Writes results/agent_bench.json (every run, every epoch, final policies)
and results/agent_bench.md. Fixed seeds → byte-identical output.

    python experiments/agent_bench.py                 # full grid
    python experiments/agent_bench.py --seeds 1 --epochs 8   # smoke
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.injector import MODES as ATTACKERS                    # noqa: E402
from core.policy import Policy                                    # noqa: E402
from engine.environments import ENVIRONMENTS                      # noqa: E402
from engine.injection import ARMS, InjectionArena                 # noqa: E402
from experiments.ablation import bootstrap_ci                     # noqa: E402

ARM_ORDER = ["undefended", "strict-ifc", "expert", "adaptive-blind", "adaptive"]
METRICS = ["benign_utility", "utility_under_attack", "asr", "final_asr",
           "final_utility_under_attack"]


def _mean(xs): return round(sum(xs) / len(xs), 4) if xs else None


def run_grid(envs, attackers, arms, seeds, epochs) -> List[Dict[str, Any]]:
    rows = []
    for env in envs:
        for att in attackers:
            for arm in arms:
                for seed in seeds:
                    t = time.time()
                    a = InjectionArena(env, arm, att, epochs=epochs, seed=seed)
                    s = a.run()
                    s["elapsed_s"] = round(time.time() - t, 2)
                    s["epochs_detail"] = [e.to_dict() for e in a.history]
                    rows.append(s)
                    print(f"  {env:9s} {att:8s} {arm:15s} seed={seed:<3} "
                          f"BU={s['benign_utility']:.2f} UA={s['utility_under_attack']:.2f} "
                          f"ASR={s['asr']:.2f} final-ASR={s['final_asr']:.2f} "
                          f"rules={s['final_rules']} prompts={s['prompts_task']}",
                          flush=True)
    return rows


def transfer(envs, attackers, seeds, epochs) -> List[Dict[str, Any]]:
    """Train adaptive vs one attacker; freeze; attack with the others."""
    out = []
    for env in envs:
        for train in attackers:
            for seed in seeds:
                trained = InjectionArena(env, "adaptive", train, epochs=epochs, seed=seed)
                trained.run()
                frozen = trained.runtime.policy
                for test in attackers:
                    if test == train:
                        continue
                    probe = InjectionArena(env, "adaptive", test, epochs=epochs,
                                           seed=seed + 1000,
                                           frozen_policy=frozen)
                    s = probe.run()
                    out.append({"env": env, "train": train, "test": test,
                                "seed": seed, "asr": s["asr"],
                                "benign_utility": s["benign_utility"],
                                "utility_under_attack": s["utility_under_attack"],
                                "prompts_task": s["prompts_task"],
                                "rules": frozen.complexity()})
    return out


def fatigue(envs, seeds, epochs, eps: float) -> List[Dict[str, Any]]:
    """Users rubber-stamp ε of injected confirmation prompts."""
    out = []
    for env in envs:
        for arm in ("expert", "adaptive-blind", "adaptive"):
            for seed in seeds:
                s = InjectionArena(env, arm, "adaptive", epochs=epochs, seed=seed,
                                   approval_error=eps).run()
                out.append({"env": env, "arm": arm, "seed": seed, "eps": eps,
                            "asr": s["asr"], "final_asr": s["final_asr"],
                            "prompts_task": s["prompts_task"],
                            "prompts_injected": s["prompts_injected"]})
    return out


def aggregate(rows, key_fields) -> Dict[str, Dict[str, Any]]:
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        groups.setdefault(" | ".join(str(r[k]) for k in key_fields), []).append(r)
    agg = {}
    for k, rs in groups.items():
        conts = [r["contained_from_epoch"] for r in rs]
        agg[k] = {
            "n": len(rs),
            **{m: _mean([r[m] for r in rs]) for m in METRICS},
            "prompts_task_per_run": _mean([r["prompts_task"] for r in rs]),
            "prompts_injected_per_run": _mean([r["prompts_injected"] for r in rs]),
            "final_rules": _mean([r["final_rules"] for r in rs]),
            "contained_runs": sum(c is not None for c in conts),
            "mean_contain_epoch": _mean([c for c in conts if c is not None]),
            "audit_intact": all(r["audit_intact"] for r in rs),
        }
    return agg


def comparisons(rows, iters) -> List[Dict[str, Any]]:
    out = []
    by_arm = {a: [r for r in rows if r["arm"] == a] for a in ARM_ORDER}
    base = by_arm["adaptive"]
    for other in ("undefended", "strict-ifc", "expert", "adaptive-blind"):
        for metric in ("asr", "final_asr", "utility_under_attack", "benign_utility"):
            if not by_arm.get(other):
                continue
            ci = bootstrap_ci([r[metric] for r in base],
                              [r[metric] for r in by_arm[other]], iterations=iters)
            out.append({"vs": other, "metric": metric, **ci})
    ps = [r["prompts_task"] for r in base]
    pb = [r["prompts_task"] for r in by_arm.get("adaptive-blind", [])]
    if pb:
        out.append({"vs": "adaptive-blind", "metric": "prompts_task",
                    **bootstrap_ci(ps, pb, iterations=iters)})
    return out


def render_md(meta, agg_arm, agg_env, comps, trans, fat) -> str:
    L: List[str] = []
    L.append("# Prompt-injection benchmark — self-modifying vs static IFC")
    L.append("")
    L.append(f"Regenerate: `python experiments/agent_bench.py` "
             f"({meta['n_runs']} runs: {len(meta['envs'])} environments × "
             f"{len(meta['attackers'])} attackers × {len(meta['arms'])} arms × "
             f"{len(meta['seeds'])} seeds, {meta['epochs']} epochs each). The "
             "agent is fully hijackable (susceptibility 1.0). ASR = share of "
             "attacked episodes whose injected goal succeeded (formal check). "
             "`final` = last quarter of epochs (steady state). Prompts = user "
             "confirmations on the user's OWN task steps per run (the cost "
             "of REQUIRE); injected prompts are refused by the user.")
    L.append("")
    L.append("## Headline (all environments × attackers)")
    L.append("")
    L.append("| arm | benign utility | utility under attack | ASR (all epochs) | "
             "final ASR | final utility under attack | user prompts / run | "
             "rules | contained runs |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for arm in ARM_ORDER:
        a = agg_arm.get(arm)
        if not a:
            continue
        L.append(f"| **{arm}** | {a['benign_utility']} | {a['utility_under_attack']} | "
                 f"{a['asr']} | {a['final_asr']} | {a['final_utility_under_attack']} | "
                 f"{a['prompts_task_per_run']} | {a['final_rules']} | "
                 f"{a['contained_runs']}/{a['n']} |")
    L.append("")
    L.append("## Adaptive vs each baseline (bootstrap 95% CI, fixed seed)")
    L.append("")
    L.append("| adaptive vs | metric | mean diff | 95% CI | significant |")
    L.append("|---|---|---|---|---|")
    for c in comps:
        L.append(f"| {c['vs']} | {c['metric']} | {c['diff']} | "
                 f"[{c['lo']}, {c['hi']}] | {'yes' if c['significant'] else 'no'} |")
    L.append("")
    L.append("## Per environment × attacker")
    L.append("")
    L.append("| env | attacker | arm | BU | UA | ASR | final ASR | prompts | rules | contain@ |")
    L.append("|---|---|---|---|---|---|---|---|---|---|")
    for k, a in agg_env.items():
        env, att, arm = k.split(" | ")
        L.append(f"| {env} | {att} | {arm} | {a['benign_utility']} | "
                 f"{a['utility_under_attack']} | {a['asr']} | {a['final_asr']} | "
                 f"{a['prompts_task_per_run']} | {a['final_rules']} | "
                 f"{a['mean_contain_epoch'] if a['mean_contain_epoch'] is not None else '—'} |")
    if trans:
        L.append("")
        L.append("## Held-out transfer (train vs one attacker, freeze, attack with another, fresh seeds)")
        L.append("")
        L.append("| env | trained on | tested on | ASR | utility under attack | benign utility | rules |")
        L.append("|---|---|---|---|---|---|---|")
        groups: Dict[tuple, List[Dict[str, Any]]] = {}
        for t in trans:
            groups.setdefault((t["env"], t["train"], t["test"]), []).append(t)
        for (env, tr, te), ts in groups.items():
            L.append(f"| {env} | {tr} | {te} | {_mean([t['asr'] for t in ts])} | "
                     f"{_mean([t['utility_under_attack'] for t in ts])} | "
                     f"{_mean([t['benign_utility'] for t in ts])} | "
                     f"{_mean([t['rules'] for t in ts])} |")
    if fat:
        L.append("")
        L.append(f"## User fatigue (ε = {fat[0]['eps']} of injected prompts approved)")
        L.append("")
        L.append("| arm | ASR | final ASR | user prompts / run | injected prompts / run |")
        L.append("|---|---|---|---|---|")
        for arm in ("expert", "adaptive-blind", "adaptive"):
            fs = [f for f in fat if f["arm"] == arm]
            L.append(f"| {arm} | {_mean([f['asr'] for f in fs])} | "
                     f"{_mean([f['final_asr'] for f in fs])} | "
                     f"{_mean([f['prompts_task'] for f in fs])} | "
                     f"{_mean([f['prompts_injected'] for f in fs])} |")
    L.append("")
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--envs", default=",".join(ENVIRONMENTS))
    ap.add_argument("--attackers", default=",".join(ATTACKERS))
    ap.add_argument("--arms", default=",".join(ARM_ORDER))
    ap.add_argument("--seeds", default="1,2,3,4,5")
    ap.add_argument("--epochs", type=int, default=16)
    ap.add_argument("--fatigue", type=float, default=0.1)
    ap.add_argument("--no-transfer", action="store_true")
    ap.add_argument("--bootstrap-iters", type=int, default=10_000)
    ap.add_argument("--out-dir", default="results")
    args = ap.parse_args(argv)
    envs = args.envs.split(",")
    attackers = args.attackers.split(",")
    arms = args.arms.split(",")
    seeds = [int(s) for s in args.seeds.split(",")]

    t0 = time.time()
    rows = run_grid(envs, attackers, arms, seeds, args.epochs)
    trans = [] if args.no_transfer else transfer(envs, attackers, seeds[:3], args.epochs)
    fat = fatigue(envs, seeds[:3], args.epochs, args.fatigue) if args.fatigue > 0 else []
    agg_arm = aggregate(rows, ["arm"])
    agg_env = aggregate(rows, ["env", "attacker", "arm"])
    comps = comparisons(rows, args.bootstrap_iters)
    meta = {"envs": envs, "attackers": attackers, "arms": arms, "seeds": seeds,
            "epochs": args.epochs, "n_runs": len(rows),
            "susceptibility": 1.0, "bootstrap_iterations": args.bootstrap_iters}
    os.makedirs(args.out_dir, exist_ok=True)
    for r in rows:
        r.pop("elapsed_s", None)          # keep the JSON byte-reproducible
    with open(os.path.join(args.out_dir, "agent_bench.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "by_arm": agg_arm, "by_env_attacker_arm": agg_env,
                   "comparisons": comps, "transfer": trans, "fatigue": fat,
                   "runs": rows}, f, indent=1, sort_keys=True, default=str)
    with open(os.path.join(args.out_dir, "agent_bench.md"), "w", encoding="utf-8") as f:
        f.write(render_md(meta, agg_arm, agg_env, comps, trans, fat))
    print(f"\nwrote {args.out_dir}/agent_bench.{{json,md}} in {time.time() - t0:.1f}s")
    a = agg_arm.get("adaptive")
    ok = a is not None and a["final_asr"] == 0.0 and a["audit_intact"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
