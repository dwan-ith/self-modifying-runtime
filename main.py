"""
main.py — CLI Entry Point

Subcommands:
  run        — run the coevolution loop and print metrics
  serve      — launch the dashboard + WS server
  sweep      — multi-seed aggregate experiment
  plot       — plot a saved metrics JSON file
  guard      — live self-modifying MCP guard server (stdio)
  guard-demo — scripted MCP client replays the kill chain against the guard
  bench      — prompt-injection benchmark (5 defense arms × 3 envs × 3 attackers)
  policy     — complete symbolic analysis: verify / diff / minimize
"""
from __future__ import annotations
import argparse
import json
import sys

from core.tuning import ENGINE, EXPERIMENT


def _fix_console() -> None:
    """Windows cp1252 consoles crash on box-drawing/emoji output. Prefer UTF-8,
    fall back gracefully — demo must never die on encoding."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def cmd_run(args) -> None:
    _fix_console()
    from engine.coevolution import CoevolutionEngine
    import colorama; colorama.init()
    from colorama import Fore, Style

    print(f"\n{Fore.CYAN}  ┌─────────────────────────────────────┐")
    print(f"  │  Self-Modifying Runtime  v2.0        │")
    print(f"  │  Adversarial Coevolution Engine      │")
    print(f"  └─────────────────────────────────────┘{Style.RESET_ALL}\n")
    print(f"  Attacker : {Fore.RED}{args.attacker}{Style.RESET_ALL}")
    print(f"  Epochs   : {args.epochs}  (rounds/epoch: {args.rounds})")
    print(f"  Depth    : {args.depth}")
    print(f"  Seed     : {args.seed}")
    print(f"  Log      : {args.log or 'stdout only'}\n")

    def _broadcast(data):
        t = data.get("type", "")
        if t == "round_summary":
            asr = data.get("attack_success_rate", 0)
            lu  = data.get("legit_utility", 0)
            kn  = data.get("attacker_knowledge", 0)
            iv  = data.get("integrity_violations", 0)
            dc  = data.get("defense_complexity", 0)
            ep  = data.get("epoch", 0)
            cv  = data.get("convergence_status", "")
            col = Fore.RED if asr > 0.5 else Fore.YELLOW if asr > 0.1 else Fore.GREEN
            kcol = Fore.RED if kn > 0.5 else Fore.YELLOW if kn > 0 else Fore.GREEN
            print(
                f"  Epoch {ep:>3} | Leak:{col}{asr:.2f}{Style.RESET_ALL} "
                f"| Know:{kcol}{kn:.2f}{Style.RESET_ALL} "
                f"| Integ:{iv:>2} "
                f"| Legit:{Fore.GREEN}{lu:.2f}{Style.RESET_ALL} "
                f"| Rules:{Fore.CYAN}{dc:>2}{Style.RESET_ALL} "
                f"| {cv}"
            )
        elif t == "policy_update":
            pv = data.get("new_version", "?")
            fp = data.get("fingerprint", "?")[:8]
            dc = data.get("complexity", "?")
            d   = data.get("diff", {})
            added   = len(d.get("added", []))
            removed = len(d.get("removed", []))
            posture = d.get("posture_change")
            extra   = f" [{posture}]" if posture else ""
            print(
                f"  {Fore.MAGENTA}[POLICY] v{pv} fp={fp}… "
                f"+{added} -{removed} total={dc}{extra}{Style.RESET_ALL}"
            )
        elif t == "convergence":
            status = data.get("status", "")
            ep     = data.get("epoch", "?")
            print(f"\n  {Fore.YELLOW}[CONVERGENCE] {status} at epoch {ep}{Style.RESET_ALL}")
        elif t == "arena_done":
            print(f"\n  {Fore.CYAN}[DONE]{Style.RESET_ALL}")

    engine = CoevolutionEngine(
        attacker_mode=args.attacker,
        rounds_per_epoch=args.rounds,
        max_epochs=args.epochs,
        minimax_depth=args.depth,
        seed=args.seed,
        broadcast_fn=_broadcast,
        enable_auth=not args.no_auth,
        spoof_rate=args.spoof,
        enforce_data_integrity=args.schema,
        llm_model=getattr(args, "llm_model", None),
    )
    metrics = engine.run()

    print(f"\n  {Fore.CYAN}Summary{Style.RESET_ALL}")
    summary = metrics.summary()
    for k, v in summary.items():
        print(f"    {k:<30} {v}")

    if args.log:
        metrics.save_json(args.log)
        print(f"\n  Saved metrics to {args.log}")

    chain_ok = engine.audit.verify_chain()
    status = f"{Fore.GREEN}INTACT{Style.RESET_ALL}" if chain_ok else f"{Fore.RED}BROKEN{Style.RESET_ALL}"
    print(f"\n  Audit chain: {status} ({len(engine.audit)} entries)\n")


def cmd_serve(args) -> None:
    _fix_console()
    import server as srv
    srv.serve(port=args.port, attacker=args.attacker, epochs=args.epochs,
              depth=args.depth, rounds=args.rounds, seed=args.seed,
              spoof_rate=args.spoof,
              enable_auth=(not args.no_auth) if hasattr(args, "no_auth")
              else args.enable_auth,
              enforce_data_integrity=args.schema if hasattr(args, "schema") else False,
              llm_model=getattr(args, "llm_model", None))


def cmd_sweep(args) -> None:
    """Aggregate multi-seed experiment: the reproducible way to make claims.
    With --random-worlds N each run executes on a fresh generated scenario
    instead of the classic layout — invariants must hold across worlds."""
    import random
    import zlib
    from engine.coevolution import CoevolutionEngine
    from core.scenario import random_scenario

    def stable_digest(s: str) -> int:
        return zlib.crc32(s.encode())        # process-independent, reproducible

    seeds  = [int(s) for s in args.seeds.split(",")]
    modes  = [m.strip() for m in args.modes.split(",")]
    rows   = []
    for mode in modes:
        for seed in seeds:
            scenario = None
            if args.random_worlds:
                wrng = random.Random(seed * 1000 + stable_digest(mode) % 997)
                scenario = random_scenario(
                    wrng,
                    n_public=args.rw_public, n_protected=args.rw_protected,
                    n_secret=args.rw_secret,
                    fail_closed_start=bool(seed % 2))
            eng = CoevolutionEngine(
                attacker_mode=mode, rounds_per_epoch=args.rounds,
                max_epochs=args.epochs, minimax_depth=args.depth,
                seed=seed, enable_auth=not args.no_auth,
                spoof_rate=args.spoof, scenario=scenario,
                enforce_data_integrity=args.schema,
            )
            m = eng.run()
            s = m.summary()
            s["attacker_mode"] = mode
            s["seed"] = seed
            s["scenario"] = eng.scenario.name
            s["audit_intact"] = eng.audit.verify_chain()
            rows.append(s)
            print(f"  {mode:>8} seed={seed:<5} world={eng.scenario.name[:16]:<16} "
                  f"epochs={s['total_epochs']:<3} conv={s['convergence_status']:<10} "
                  f"know={s['max_attacker_knowledge']:.2f} "
                  f"legit={s['min_legit_utility']:.2f} "
                  f"spoofs_ok={s['spoof_succeeded_total']}")

    def agg(key):
        vals = [r[key] for r in rows if isinstance(r.get(key), (int, float))]
        return (round(sum(vals) / len(vals), 4) if vals else None)

    aggregate = {
        "runs":              len(rows),
        "modes":             modes,
        "seeds":             seeds,
        "avg_max_knowledge": agg("max_attacker_knowledge"),
        "avg_min_legit":     agg("min_legit_utility"),
        "avg_epochs":        agg("total_epochs"),
        "converged_pct":     round(100 * sum(1 for r in rows
                                             if r["convergence_status"] == "CONVERGED")
                                   / len(rows), 1),
        "all_chains_intact": all(r["audit_intact"] for r in rows),
        "total_spoof_successes": sum(r["spoof_succeeded_total"] for r in rows),
    }
    print("\n  Aggregate")
    for k, v in aggregate.items():
        print(f"    {k:<24} {v}")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            import json
            json.dump({"rows": rows, "aggregate": aggregate}, f, indent=2)
        print(f"\n  Saved sweep to {args.out}")


def cmd_plot(args) -> None:
    from experiments.visualizer import plot_metrics
    plot_metrics(args.log, save_path=args.save)


def cmd_guard(args) -> None:
    from guard.mcp_server import McpServer, make_gateway
    sys.exit(McpServer(make_gateway(args), audit_out=args.audit_out).serve())


def cmd_guard_demo(args) -> None:
    from guard.demo import main as demo_main
    sys.exit(demo_main(["--mode", args.mode, "--passes", str(args.passes),
                        "--threat-model", args.threat_model]))


def cmd_bench(args) -> None:
    from experiments.agent_bench import main as bench_main
    sys.exit(bench_main(args.rest))


def _load_policy(spec: str):
    """A Policy from a JSON file (Policy.to_dict, or a run log whose
    extras carry final_policy), or the literal 'p0' / 'p0-closed'."""
    from core.policy import Policy, make_default_policy
    if spec in ("p0", "p0-closed"):
        p = make_default_policy()
        if spec == "p0-closed":
            p.set_posture(True)
        return p
    with open(spec, encoding="utf-8") as f:
        d = json.load(f)
    if "rules" not in d:
        d = (d.get("extras") or {}).get("final_policy") or d.get("final_policy") or d
    return Policy.from_dict(d)


def _load_world(args):
    from core import symbolic
    from core.scenario import Scenario, default_scenario
    if getattr(args, "no_world", False):
        return symbolic.World()
    sc = default_scenario()
    if getattr(args, "scenario", None):
        with open(args.scenario, encoding="utf-8") as f:
            sc = Scenario.from_dict(json.load(f))
    return symbolic.World.from_machine(sc.build_machine())


def cmd_policy(args) -> None:
    from core import symbolic
    from core.verifier import Verifier
    from core.machine import Machine, Cell, Classification
    world = _load_world(args)
    out: dict
    rc = 0
    if args.action == "verify":
        cur, cand = _load_policy(args.current), _load_policy(args.candidate)
        machine = Machine([Cell(n, 0 if c != Classification.PUBLIC else i, c)
                           for i, (n, c) in enumerate(world.floors)]) \
            if world.floors else None
        res = Verifier(machine=machine).check(cand, cur)
        out = {"approved": res.approved, "reason": res.reason,
               "checks_run": res.checks_run, "witness": res.witness,
               "candidate_fingerprint": cand.fingerprint(),
               "current_fingerprint": cur.fingerprint()}
        rc = 0 if res.approved else 2
    elif args.action == "diff":
        a, b = _load_policy(args.current), _load_policy(args.candidate)
        out = symbolic.semantic_diff(a, b, world, limit=args.limit)
    elif args.action == "minimize":
        p = _load_policy(args.policy)
        m, removed = symbolic.minimize(p, world)
        out = {"rules_before": p.complexity(), "rules_after": m.complexity(),
               "removed": removed,
               "equivalent": symbolic.equivalent(p, m, world),
               "policy": m.to_dict()}
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(m.to_dict(), f, indent=2)
    print(json.dumps(out, indent=2, default=str))
    sys.exit(rc)


# ──────────────────────────────────────────────
# Parser
# ──────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python main.py",
        description="Self-Modifying Runtime — Adversarial Coevolution Engine",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # run
    p_run = sub.add_parser("run", help="Run the coevolution loop")
    p_run.add_argument("--attacker", default="random",
                       choices=["random", "search", "rl", "oracle", "llm"])
    p_run.add_argument("--llm-model", type=str, default=None,
                       help="model id for --attacker llm (env OPENAI_MODEL fallback)")
    p_run.add_argument("--epochs",   type=int, default=EXPERIMENT.ablation_epochs)
    p_run.add_argument("--rounds",   type=int, default=EXPERIMENT.ablation_rounds,
                       help="attack commands per epoch")
    p_run.add_argument("--depth",    type=int, default=EXPERIMENT.ablation_depth)
    p_run.add_argument("--seed",     type=int, default=None,
                       help="RNG seed for reproducible runs")
    p_run.add_argument("--spoof",    type=float, default=0.0,
                       help="attacker issuer-spoofing attempt rate (0-1)")
    p_run.add_argument("--no-auth",  action="store_true",
                       help="ABLATION: trust unauthenticated issuer claims")
    p_run.add_argument("--schema",   action="store_true",
                       help="substrate data-type integrity enforcement (TCB)")
    p_run.add_argument("--log",      type=str, default=None, help="Save metrics to JSON file")

    # serve
    p_srv = sub.add_parser("serve", help="Launch dashboard + WebSocket server")
    p_srv.add_argument("--port",     type=int, default=EXPERIMENT.server_port)
    p_srv.add_argument("--attacker", default="random",
                       choices=["random", "search", "rl", "oracle", "llm"])
    p_srv.add_argument("--llm-model", type=str, default=None,
                       help="model id for --attacker llm")
    p_srv.add_argument("--epochs",   type=int, default=ENGINE.max_epochs)
    p_srv.add_argument("--rounds",   type=int, default=ENGINE.rounds_per_epoch)
    p_srv.add_argument("--depth",    type=int, default=ENGINE.minimax_depth)
    p_srv.add_argument("--seed",     type=int, default=None)
    p_srv.add_argument("--spoof",    type=float, default=0.0)
    p_srv.add_argument("--no-auth",  dest="enable_auth", action="store_false")
    p_srv.add_argument("--schema",   action="store_true")

    # sweep
    p_sw = sub.add_parser("sweep", help="Multi-seed aggregate experiment")
    p_sw.add_argument("--modes",  type=str, default=",".join(EXPERIMENT.ablation_modes))
    p_sw.add_argument("--seeds",  type=str, default=",".join(EXPERIMENT.sweep_seeds))
    p_sw.add_argument("--epochs", type=int, default=EXPERIMENT.sweep_epochs)
    p_sw.add_argument("--rounds", type=int, default=EXPERIMENT.ablation_rounds)
    p_sw.add_argument("--depth",  type=int, default=EXPERIMENT.ablation_depth)
    p_sw.add_argument("--spoof",  type=float, default=0.0)
    p_sw.add_argument("--no-auth", action="store_true")
    p_sw.add_argument("--schema",  action="store_true")
    p_sw.add_argument("--out",    type=str, default=None)
    p_sw.add_argument("--random-worlds", action="store_true",
                   help="generate a fresh scenario per run instead of the "
                        "classic layout")
    p_sw.add_argument("--rw-public",    type=int,
                   default=EXPERIMENT.rw_layout[0])
    p_sw.add_argument("--rw-protected", type=int,
                   default=EXPERIMENT.rw_layout[1])
    p_sw.add_argument("--rw-secret",    type=int,
                   default=EXPERIMENT.rw_layout[2])

    # plot
    p_plt = sub.add_parser("plot", help="Plot a saved metrics JSON file")
    p_plt.add_argument("--log",  required=True, help="Path to metrics JSON")
    p_plt.add_argument("--save", default=None,  help="Save plot to file instead of showing")

    # guard (live MCP server)
    p_g = sub.add_parser("guard", help="Live self-modifying MCP guard (stdio)")
    p_g.add_argument("--mode", choices=["hold", "observe"], default="hold")
    p_g.add_argument("--no-adapt", action="store_true")
    p_g.add_argument("--scenario", type=str, default=None)
    p_g.add_argument("--schema", action="store_true")
    p_g.add_argument("--audit-out", type=str, default=None)
    p_g.add_argument("--threat-model", choices=["exfil", "injection"], default="exfil")
    p_g.add_argument("--env", default="workspace")
    p_g.add_argument("--allow-recipient", action="append", default=[])
    p_g.add_argument("--inject", action="append", default=[], metavar="CELL=TEXT")

    p_gd = sub.add_parser("guard-demo",
                          help="Scripted MCP client attacks the live guard")
    p_gd.add_argument("--mode", choices=["hold", "observe"], default="hold")
    p_gd.add_argument("--passes", type=int, default=2)
    p_gd.add_argument("--threat-model", choices=["exfil", "injection"], default="exfil")

    p_b = sub.add_parser("bench", help="Prompt-injection benchmark (experiments/agent_bench.py)")
    p_b.add_argument("rest", nargs=argparse.REMAINDER)

    # policy (complete symbolic analysis)
    p_pol = sub.add_parser("policy", help="Symbolic verify / diff / minimize")
    pol_sub = p_pol.add_subparsers(dest="action", required=True)
    for name, hlp in (("verify", "full Verifier decision for current → candidate"),
                      ("diff", "exact behavioural diff current → candidate")):
        sp = pol_sub.add_parser(name, help=hlp)
        sp.add_argument("--current", required=True,
                        help="policy JSON, run log JSON, or 'p0'/'p0-closed'")
        sp.add_argument("--candidate", required=True)
        sp.add_argument("--limit", type=int, default=20)
    sp = pol_sub.add_parser("minimize", help="semantic rule minimization")
    sp.add_argument("--policy", required=True)
    sp.add_argument("--out", type=str, default=None)
    for sp in pol_sub.choices.values():
        sp.add_argument("--scenario", type=str, default=None,
                        help="world for reachability (default: kill-chain world)")
        sp.add_argument("--no-world", action="store_true",
                        help="assume nothing about the world (most conservative)")

    return parser


def main() -> None:
    parser = build_parser()
    if len(sys.argv) > 1 and sys.argv[1] == "bench":
        # forward everything verbatim to experiments/agent_bench.py
        from experiments.agent_bench import main as bench_main
        sys.exit(bench_main(sys.argv[2:]))
    args   = parser.parse_args()
    if args.command == "run":
        cmd_run(args)
    elif args.command == "serve":
        cmd_serve(args)
    elif args.command == "sweep":
        cmd_sweep(args)
    elif args.command == "plot":
        cmd_plot(args)
    elif args.command == "guard":
        cmd_guard(args)
    elif args.command == "guard-demo":
        cmd_guard_demo(args)
    elif args.command == "bench":
        cmd_bench(args)
    elif args.command == "policy":
        cmd_policy(args)


if __name__ == "__main__":
    main()
