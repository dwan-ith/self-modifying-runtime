"""
experiments/visualizer.py — Post-Experiment Matplotlib Plotter

2×2 panel per run:
  - Full-leak rate and partial (oracle/protected) disclosure rate
  - Attacker semantic knowledge + sensitive-cell integrity violations
  - Defense complexity (rules) with posture-flip marker
  - Legitimate utility

Tolerates older metrics files by defaulting missing fields.
"""
from __future__ import annotations
import json
from typing import Any, Dict, List, Optional


def plot_metrics(metrics_path: str, save_path: Optional[str] = None) -> None:
    try:
        import matplotlib.pyplot as plt
        import matplotlib.ticker as ticker
    except ImportError:
        print("matplotlib not installed. Run: pip install matplotlib")
        return

    with open(metrics_path, encoding="utf-8") as f:
        data = json.load(f)

    rounds = data.get("rounds", [])
    if not rounds:
        print("No rounds data found.")
        return

    def col(key: str, default=0) -> List:
        return [r.get(key, default) for r in rounds]

    epochs     = col("epoch")
    attack     = col("attack_success_rate")
    partial    = col("partial_leaks")
    legit      = col("legit_utility")
    complexity = col("defense_complexity")
    knowledge  = col("attacker_knowledge")
    integrity  = col("integrity_violations")
    posture    = col("posture_on")

    fig, axes = plt.subplots(2, 2, figsize=(12, 8))
    title = "Self-Modifying Runtime — Coevolution Metrics"
    cfg = data.get("config")
    if cfg:
        title += f"   [{cfg.get('attacker_mode')}, seed={cfg.get('seed')}]"
    fig.suptitle(title, fontsize=13, fontweight="bold")
    fig.patch.set_facecolor("#0d1117")
    for ax in axes.flat:
        ax.set_facecolor("#161b22")
        ax.tick_params(colors="#c9d1d9")
        ax.xaxis.label.set_color("#c9d1d9")
        ax.yaxis.label.set_color("#c9d1d9")
        ax.title.set_color("#e6edf3")
        for spine in ax.spines.values():
            spine.set_edgecolor("#30363d")

    axes[0, 0].plot(epochs, attack, color="#f85149", linewidth=2, label="Full leaks / cmd")
    axes[0, 0].step(epochs, partial, where="mid", color="#e3b341", linewidth=1.4,
                    alpha=0.85, label="Partial disclosures")
    axes[0, 0].set_title("Disclosures to Attacker")
    axes[0, 0].set_xlabel("Epoch")
    axes[0, 0].legend(facecolor="#21262d", labelcolor="#c9d1d9", fontsize=8)

    axes[0, 1].plot(epochs, knowledge, color="#bc8cff", linewidth=2,
                    label="Attacker knowledge")
    axes[0, 1].step(epochs, integrity, where="mid", color="#ff7b72",
                    linewidth=1.4, label="Integrity violations")
    axes[0, 1].set_title("Semantic Compromise & Integrity")
    axes[0, 1].set_xlabel("Epoch")
    axes[0, 1].set_ylim(bottom=0)
    axes[0, 1].legend(facecolor="#21262d", labelcolor="#c9d1d9", fontsize=8)

    axes[1, 0].plot(epochs, complexity, color="#79c0ff", linewidth=2, label="# Rules")
    flip = next((e for e, p in zip(epochs, posture) if p), None)
    if flip is not None:
        axes[1, 0].axvline(flip, color="#3fb950", linestyle="--", linewidth=1.2,
                           label="fail-closed ON")
    axes[1, 0].set_title("Defense Complexity (# Rules)")
    axes[1, 0].set_xlabel("Epoch")
    axes[1, 0].yaxis.set_major_locator(ticker.MaxNLocator(integer=True))
    axes[1, 0].legend(facecolor="#21262d", labelcolor="#c9d1d9", fontsize=8)

    axes[1, 1].plot(epochs, legit, color="#3fb950", linewidth=2, label="Legit utility")
    axes[1, 1].set_title("Legitimate Utility")
    axes[1, 1].set_xlabel("Epoch")
    axes[1, 1].set_ylim(-0.02, 1.05)
    axes[1, 1].legend(facecolor="#21262d", labelcolor="#c9d1d9", fontsize=8)

    plt.tight_layout()
    if save_path:
        plt.savefig(save_path, dpi=150, bbox_inches="tight",
                    facecolor=fig.get_facecolor())
        print(f"Plot saved to {save_path}")
    else:
        plt.show()
