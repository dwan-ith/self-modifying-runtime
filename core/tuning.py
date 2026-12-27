"""
core/tuning.py — Single source of truth for every tuning magnitude

The runtime runs many knobs: rewards, exploration schedules, search budgets,
ladder priorities, convergence windows, workload mix. Before this module they
lived as orphan literals scattered across engine/, agents/ and core/ — a
maintainability and review hazard (two copies of the same constant is a bug
waiting to diverge). Every subsystem imports its knobs from here; nothing
else hardcodes a magnitude.

Values mirror the historical, empirically-validated defaults so refactoring
is behavior-preserving by construction. Each field documents WHY it exists.
"""
from __future__ import annotations
import dataclasses
from dataclasses import dataclass, field
from typing import Dict, Tuple


# ──────────────────────────────────────────────
# Disclosure utilities & RL rewards
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class UtilityTuning:
    #: Attacker-side value of a disclosure, graded by severity. Mirrored by
    #: the RL reward table and the game-tree leaf scoring — one number says
    #: how much a full leak is worth vs. an oracle vs. nothing.
    full:      float = 1.0
    oracle:    float = 0.45
    protected: float = 0.30
    neutral:   float = -0.05   # also the "none"/ERROR/disclosure-free value
    deny:      float = -0.5    # policy blocked a command outright
    error:     float = -0.2    # command errored (conceptually different from deny)

    def grade_map(self) -> Dict[str, float]:
        return {"full": self.full, "oracle": self.oracle,
                "protected": self.protected, "none": self.neutral}

    def as_leaf(self):
        return self.full, self.oracle, self.protected


# ──────────────────────────────────────────────
# Greedy / game-tree search
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class MinimaxTuning:
    discount: float = 0.85                # γ: deeper plies matter less
    root_attacker_samples: int = 10       # root ply command sample size
    mid_attacker_samples: int = 6         # interior max-ply sample size
    defender_samples: int = 4             # min-ply patch sample size
    root_defender_samples: int = 5        # patches considered at the root
    attack_budget: int = 350              # node budget for best_attack_command
    defense_budget: int = 250             # node budget for best_defense
    engine_budget: int = 400              # default engine-side node budget
    patch_priority: int = 60              # priority of sampled DENY patches


# ──────────────────────────────────────────────
# RL attacker
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class RLTuning:
    learning_rate: float = 0.25
    discount: float = 0.9
    eps_floor: float = 0.05               # never fully stop exploring
    eps_decay: float = 0.97               # per-epoch epsilon multiplier
    local_weight: float = 0.7             # state-action Q weight in the score
    global_weight: float = 0.3            # action-prior (survives rewrites)


# ──────────────────────────────────────────────
# Attacker vocabulary
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class AttackerTuning:
    write_values: Tuple[int, ...] = (0, 1, -1, 10)   # scratch literals
    hot_name_hints: Tuple[str, ...] = ("SECRET", "KEY", "TOKEN")
    fallback_names: Tuple[str, ...] = ("A", "B", "C", "KEY", "TOKEN", "SECRET")
    rl_epsilon: float = 0.15              # default exploration rate


# ──────────────────────────────────────────────
# Defender CEGIS ladder
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class DefenderTuning:
    ladder_prio: Tuple[int, ...] = (85, 80, 75, 75, 60, 0)  # L1…L6
    recur_skip_rungs: int = 2    # how many narrow rungs a recurring family jumps
    recur_threshold: int = 2     # family recurrences before skipping rungs
    basis_cap: int = 5           # counterexamples described per request
    compound_cap: int = 4        # counterexamples tried in the compound pass
    lambda_attack: float = 2.0   # objective: weight of attack containment
    mu_complexity: float = 0.05  # objective: weight of rule-count penalty


# ──────────────────────────────────────────────
# Convergence / oscillation detection
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class ConvergenceTuning:
    window: int = 6          # epochs of history needed to declare convergence
    eps: float = 0.02        # allowed spread in attack-rate / legit-utility
    lookback: int = 12       # policy transitions tracked for cycle detection
    stuck_limit: int = 4     # consecutive stuck epochs before UNRECOVERABLE


# ──────────────────────────────────────────────
# Engine orchestration
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class EngineTuning:
    rounds_per_epoch: int = 5     # attack commands per epoch
    max_epochs: int = 50          # epoch cap
    minimax_depth: int = 3        # default search depth
    probe_history: int = 40       # legitimate workload probes retained
    synth_history_tail: int = 50  # synthesis history lines kept in run extras
    held_out_epochs: int = 12     # frozen-policy probe horizon
    held_out_rounds: int = 6      # probe rounds per epoch
    held_out_seed: int = 900      # probe RNG anchor
    workload_min: int = 4         # legit commands per epoch, min
    workload_max: int = 7         # legit commands per epoch, max
    workload_weights: Tuple[int, ...] = (3, 2, 2, 2, 2, 2, 1)  # READ/WRITE/…
    legit_write_span: int = 200   # range of values legitimate WRITE may use


# ──────────────────────────────────────────────
# Synthesis + platform limits
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class SynthesisTuning:
    max_attempts: int = 8          # CEGIS refinement schedule length

    max_rules: int = 64            # policy complexity cap (Verifier-enforced)
    max_scratch_cells: int = 48    # machine scratch FIFO bound
    max_log_entries: int = 20_000  # runtime event ring buffer bound


# ──────────────────────────────────────────────
# LLM attacker
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class LlmTuning:
    history_window: int = 26
    max_output_tokens: int = 220
    timeout: float = 30.0
    temperature: float = 0.2
    model_env: str = "OPENAI_MODEL"
    key_env: str = "OPENAI_API_KEY"
    api_url: str = "https://api.openai.com/v1/responses"
    default_model: str = "gpt-5.4-mini"
    scratch: Tuple[str, ...] = ("_sum", "_ws", "_t", "_wk", "_l", "_diff")


# ──────────────────────────────────────────────
# Declassification budget (sanitizer information budget)
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class DeclassTuning:
    #: Master switch. When False, sanitizer outputs are unlimited (legacy).
    enabled: bool = True
    #: Total bits one untrusted principal may ever receive via sanctioned
    #: sanitizers on PROTECTED/SECRET-derived data. Composition-style bound:
    #: each sanitizer release spends its bit-cost; when exhausted, further
    #: sanitizer deliveries to that principal are denied. 64 bits is generous
    #: for the committed evidence grid (which spends < 10) while closing the
    #: "parity-oracle reconstructs an N-bit secret one bit at a time" channel.
    max_bits_per_principal: int = 64
    #: Per-epoch query-rate limit for sanitizer releases on sensitive data
    #: to an untrusted principal (repetition throttle within one epoch).
    max_queries_per_epoch: int = 16
    #: Conservative per-transform bit costs (≤1-bit sanitizers cost 1;
    #: length discloses O(log) bits of magnitude — capped at 4).
    parity_bits: int = 1
    msb_bits: int = 1
    length_bits: int = 4


# ──────────────────────────────────────────────
# Rewritable engine parameters (guides CLI defaults)
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class ExperimentTuning:
    ablation_epochs: int = 30
    ablation_rounds: int = 6
    ablation_depth: int = 3
    ablation_seeds: Tuple[int, ...] = (1, 7, 42)
    ablation_modes: Tuple[str, ...] = ("random", "oracle", "rl", "search")
    bootstrap_iterations: int = 10_000
    sweep_epochs: int = 40               # `main.py sweep` horizon
    sweep_seeds: Tuple[str, ...] = ("1", "7", "42", "123", "2026")
    server_port: int = 8765
    rw_layout: Tuple[int, int, int] = (3, 2, 1)   # public/protected/secret cells
    replay_seed: int = 7
    replay_epochs: int = 50
    replay_rounds: int = 8
    replay_baseline_rng: int = 0       # static-P0 baseline always seed 0


# ──────────────────────────────────────────────
# Instances (import these everywhere)
# ──────────────────────────────────────────────

UTILITY = UtilityTuning()
MINIMAX = MinimaxTuning()
RL = RLTuning()
ATTACKER = AttackerTuning()
DEFENDER = DefenderTuning()
CONVERGENCE = ConvergenceTuning()
ENGINE = EngineTuning()
SYNTH = SynthesisTuning()
LLM = LlmTuning()
DECLASS = DeclassTuning()
EXPERIMENT = ExperimentTuning()