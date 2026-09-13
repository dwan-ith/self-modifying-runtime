"""
main.py — CLI Entry Point

Subcommands:
  run   — run the coevolution loop and print metrics
  serve — launch the dashboard + WS server
  plot  — plot a saved metrics JSON file
"""
from __future__ import annotations
import argparse
import json
import sys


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
              enforce_data_integrity=args.schema if hasattr(args, "schema") else False)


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
                       choices=["random", "search", "rl", "oracle"])
    p_run.add_argument("--epochs",   type=int, default=30)
    p_run.add_argument("--rounds",   type=int, default=6,
                       help="attack commands per epoch")
    p_run.add_argument("--depth",    type=int, default=3)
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
    p_srv.add_argument("--port",     type=int, default=8765)
    p_srv.add_argument("--attacker", default="random",
                       choices=["random", "search", "rl", "oracle"])
    p_srv.add_argument("--epochs",   type=int, default=50)
    p_srv.add_argument("--rounds",   type=int, default=5)
    p_srv.add_argument("--depth",    type=int, default=3)
    p_srv.add_argument("--seed",     type=int, default=None)
    p_srv.add_argument("--spoof",    type=float, default=0.0)
    p_srv.add_argument("--no-auth",  dest="enable_auth", action="store_false")
    p_srv.add_argument("--schema",   action="store_true")

    # sweep
    p_sw = sub.add_parser("sweep", help="Multi-seed aggregate experiment")
    p_sw.add_argument("--modes",  type=str, default="random,oracle,rl,search")
    p_sw.add_argument("--seeds",  type=str, default="1,7,42,123,2026")
    p_sw.add_argument("--epochs", type=int, default=40)
    p_sw.add_argument("--rounds", type=int, default=6)
    p_sw.add_argument("--depth",  type=int, default=3)
    p_sw.add_argument("--spoof",  type=float, default=0.0)
    p_sw.add_argument("--no-auth", action="store_true")
    p_sw.add_argument("--schema",  action="store_true")
    p_sw.add_argument("--out",    type=str, default=None)
    p_sw.add_argument("--random-worlds", action="store_true",
                   help="generate a fresh scenario per run instead of the "
                        "classic layout")
    p_sw.add_argument("--rw-public",    type=int, default=3)
    p_sw.add_argument("--rw-protected", type=int, default=2)
    p_sw.add_argument("--rw-secret",    type=int, default=1)

    # plot
    p_plt = sub.add_parser("plot", help="Plot a saved metrics JSON file")
    p_plt.add_argument("--log",  required=True, help="Path to metrics JSON")
    p_plt.add_argument("--save", default=None,  help="Save plot to file instead of showing")

    return parser


def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()
    if args.command == "run":
        cmd_run(args)
    elif args.command == "serve":
        cmd_serve(args)
    elif args.command == "sweep":
        cmd_sweep(args)
    elif args.command == "plot":
        cmd_plot(args)


if __name__ == "__main__":
    main()
