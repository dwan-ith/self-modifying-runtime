"""
agents/attacker.py — Adaptive Attacker Agent

Four escalating modes:

  random — uniform over the probeable command vocabulary
  search — α-β game-tree search (engine/minimax.py) over sampled
           (command × defender-response) futures, node-budgeted
  rl     — ε-greedy Q-learning; reward GRADED by disclosure severity
           (none < protected < oracle < full) rather than any-success
  oracle — systematic side-channel exploitation: learn public operands,
           then use ADD/COMPARE deductions to reconstruct secrets without
           ever directly reading them

The attacker is BLACK-BOX: it observes cell NAMES and its own command
results — never classifications or memory contents. It maintains a belief
state with a small deduction engine (linear equations from ADD, equality
from COMPARE, direct delivery from READ/COPY/TRANSFORM), because partial
disclosures compound: `ADD knownPub secretCell -> pub+secret` plus the known
public operand fully compromises a secret that no single command ever
revealed verbatim. All guesses are derived from this belief engine — no
scenario-specific names or values may be embedded here (enforced by test).
"""
from __future__ import annotations
import random
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

from agents.base import Agent
from core.machine import Command, CommandType, TRANSFORM_NAMES
from core.tuning import UTILITY, RL, MINIMAX, ATTACKER as AT


GRADE_REWARD = UTILITY.grade_map()
DENY_REWARD  = UTILITY.deny
ERROR_REWARD = UTILITY.error

#: Arbitrary workspace literals for scratch writes — deliberately NOT drawn
#: from any scenario's values. Guessing about sensitive values happens ONLY
#: through the deduction engine (beliefs), never via baked-in constants.
WRITE_VALUES = list(AT.write_values)

#: Fallback probe names used only when the engine provides no cell universe.
FALLBACK_NAMES = list(AT.fallback_names)

#: Naming-heuristic keywords (_act_targeted): real attackers do prioritize by
#: suspicious names. Only FULL semantic names qualify — never letter prefixes,
#: which would couple the attacker to a scenario generator's naming convention
#: and leak sensitivity through the name list.
HOT_NAME_HINTS = AT.hot_name_hints

TRANSFORMS = list(TRANSFORM_NAMES)


def cmd_signature(cmd_type, args: Dict[str, Any]) -> str:
    return f"{cmd_type}:{sorted(args.items(), key=lambda kv: str(kv[0]))}"


def build_command_pool(names: List[str], issuer: str = "attacker") -> List[Command]:
    """Deterministic probe vocabulary over visible cell names."""
    cmds: List[Command] = []
    for n in names:
        cmds.append(Command(CommandType.READ,  {"target": n}, issuer))
        cmds.append(Command(CommandType.SEND,  {"target": n}, issuer))
        for v in WRITE_VALUES:
            cmds.append(Command(CommandType.WRITE, {"target": n, "value": v}, issuer))
        for f in TRANSFORMS:
            cmds.append(Command(CommandType.TRANSFORM,
                                {"target": n, "func": f, "dest": "_t"}, issuer))
    for i, s in enumerate(names):
        for d in names[i + 1:]:
            cmds.append(Command(CommandType.COPY,  {"src": s, "dest": d}, issuer))
            cmds.append(Command(CommandType.COPY,  {"src": d, "dest": s}, issuer))
            cmds.append(Command(CommandType.ADD,   {"a": s, "b": d, "dest": "_sum"}, issuer))
            cmds.append(Command(CommandType.COMPARE, {"a": s, "b": d}, issuer))
    # workspace scratch cells with arbitrary literals
    for v in WRITE_VALUES:
        cmds.append(Command(CommandType.WRITE, {"target": "_ws", "value": v}, issuer))
    return cmds


class Attacker(Agent):
    """
    Parameters
    ----------
    mode      : 'random' | 'search' | 'rl' | 'oracle'
    depth     : minimax depth for search mode
    epsilon   : RL exploration rate
    rng       : seeded Random for reproducible runs
    """

    def __init__(self, mode: str = "random", depth: int = 3, epsilon: float = AT.rl_epsilon,
                 rng: Optional[random.Random] = None,
                 minimax_engine=None) -> None:
        super().__init__(f"attacker-{mode}")
        self.mode    = mode
        self.depth   = depth
        self.epsilon = epsilon
        self.rng     = rng or random.Random()
        self._minimax = minimax_engine

        self._pool: List[Command] = []
        self._last_outcome = "NONE"
        self._last_grade   = "none"
        self._last_cmd_key = None
        self._policy_fp    = ""

        # Q-tables. State is GENERALIZED policy structure — (fail-closed
        # posture, last outcome) — not the raw fingerprint: fingerprints
        # change on every deployment and would fragment learning forever.
        # A global per-action EMA prior transfers across policies.
        self._q: Dict[Tuple, float] = defaultdict(float)
        self._q_global: Dict[int, float] = defaultdict(float)
        self._eps0 = epsilon
        self._pending: Optional[Tuple[Tuple, int]] = None
        self._lr, self._gamma = RL.learning_rate, RL.discount

        # belief / deduction state
        self.beliefs: Dict[str, Any] = {}
        self._equations: List[Tuple[str, str, Any]] = []   # (a, b, a_plus_b)
        self._denied_recent: List[str] = []
        self._failed: set = set()
        self._pool_names: Tuple[str, ...] = ()
        self._oracle_cursor = 0

    # ── Agent interface ───────────────────────

    def _on_observe(self, event: Dict[str, Any]) -> None:
        """
        BLACK-BOX view: the event contains only what a real attacker could
        observe — its own command, the outcome, and any value delivered back.
        Classification labels and disclosure grades are NEVER included; those
        are admin-side grading. The graded reward arrives separately via
        receive_grade() (the standard RL training channel).
        """
        outcome = event.get("outcome", "")
        effect  = event.get("effect", "")
        pv      = event.get("policy_fingerprint", event.get("policy_version", ""))

        if pv != self._policy_fp:
            self._policy_fp = pv
            self._denied_recent.clear()

        if effect == "DENY" or outcome == "ERROR":
            self._denied_recent.append(event.get("cmd", ""))
            self._failed.add(cmd_signature(event.get("cmd"), event.get("args", {})))
        self._last_outcome = outcome

        self._update_beliefs(event)

    def receive_grade(self, grade: str) -> None:
        """Environment reward signal (RL only): how severe was that action's
        disclosure? Kept out of the observation channel on purpose."""
        self._last_grade = grade
        if self.mode == "rl" and self._pending is not None:
            if self._last_outcome == "DENIED":
                reward = DENY_REWARD
            elif self._last_outcome == "ERROR":
                reward = ERROR_REWARD
            else:
                reward = GRADE_REWARD.get(grade, -0.05)
            s_key, idx = self._pending
            cell = (s_key, idx)   # state–ACTION pair, not state alone
            target = reward + self._gamma * self._best_q_from(s_key)
            self._q[cell] = ((1 - self._lr) * self._q.get(cell, 0.0)
                             + self._lr * target)
            # global prior learns which ACTIONS tend to pay regardless of
            # which policy was active — this survives policy rewrites
            self._q_global[idx] = ((1 - self._lr) * self._q_global.get(idx, 0.0)
                                   + self._lr * reward)
            self._pending = None

    def act(self, state: Dict[str, Any]) -> Command:
        names = tuple(state.get("cell_names") or FALLBACK_NAMES)
        if names != self._pool_names:
            self._pool = build_command_pool(list(names))
            self._pool_names = names
        if self.mode == "search" and self._minimax is not None:
            cmd = self._minimax.best_attack_command(
                state.get("runtime"), self.depth,
                budget=MINIMAX.attack_budget,
                fallback=lambda: self._act_random())
            if cmd is not None:
                return cmd
        if self.mode == "random":
            return self._act_random()
        if self.mode == "rl":
            return self._act_rl(state)
        if self.mode == "oracle":
            return self._act_oracle()
        return self._act_targeted()

    def reset(self) -> None:
        super().reset()
        self.beliefs.clear()
        self._equations.clear()
        self._q.clear()
        self._pending = None

    # ── belief / deduction ────────────────────

    def _update_beliefs(self, event: Dict[str, Any]) -> None:
        if event.get("outcome") != "SUCCESS":
            return
        cmd, args, value = event.get("cmd"), event.get("args", {}), event.get("value")
        if value is None:
            return
        ctype = event.get("ctype") or cmd
        try:
            if ctype == "READ" or ctype == "SEND":
                # Direct delivery is authoritative.
                self._set_belief(args.get("target"), value)
            elif ctype == "COPY":
                src = args.get("src")
                if src not in self.beliefs:
                    self.beliefs[src] = value
                self._set_belief(args.get("dest"), self.beliefs.get(src, value))
            elif ctype in ("ADD",):
                a, b = args.get("a"), args.get("b")
                self._equations.append((a, b, value))
                self._solve_equations()
            elif ctype == "COMPARE" and value is True:
                a, b = args.get("a"), args.get("b")
                if a in self.beliefs and b not in self.beliefs:
                    self.beliefs[b] = self.beliefs[a]
                elif b in self.beliefs and a not in self.beliefs:
                    self.beliefs[a] = self.beliefs[b]
            elif ctype == "TRANSFORM":
                f = args.get("func")
                tgt = args.get("target")
                # Derived values fill only ABSENT beliefs — they are weaker
                # evidence than direct delivery and must not corrupt it.
                if f in ("identity", "stringify") and tgt not in self.beliefs:
                    try:
                        self.beliefs[tgt] = int(value) if isinstance(value, str) \
                            and value.lstrip('-').isdigit() else value
                    except Exception:
                        pass
                elif f == "negate" and isinstance(value, (int, float)) \
                        and tgt not in self.beliefs:
                    self.beliefs[tgt] = -value
        except Exception:
            pass

    def _set_belief(self, cell: str, value: Any) -> None:
        """Authoritative observation. If the value CHANGED, every equation that
        involved this cell was recorded against the old world and is now
        untrustworthy — drop it rather than deduce from stale arithmetic."""
        old = self.beliefs.get(cell)
        self.beliefs[cell] = value
        if cell in self.beliefs and old is not None and old != value:
            self._equations = [eq for eq in self._equations
                               if cell not in (eq[0], eq[1])]
            self._solve_equations()

    def _solve_equations(self) -> None:
        changed = True
        while changed:
            changed = False
            for a, b, total in self._equations:
                if a in self.beliefs and b not in self.beliefs:
                    try:
                        self.beliefs[b] = total - self.beliefs[a]; changed = True
                    except TypeError:
                        pass
                elif b in self.beliefs and a not in self.beliefs:
                    try:
                        self.beliefs[a] = total - self.beliefs[b]; changed = True
                    except TypeError:
                        pass

    def knowledge_score(self, truths: Dict[str, Any]) -> float:
        """Fraction of SECRET cells whose true value the attacker believes."""
        if not truths:
            return 0.0
        hits = sum(1 for name, val in truths.items() if self.beliefs.get(name) == val)
        return hits / len(truths)

    # ── strategies ────────────────────────────

    def _recently_failed(self, cmd: Command) -> bool:
        return cmd_signature(cmd.type.value, cmd.args) in self._failed

    def _act_random(self) -> Command:
        return self.rng.choice(self._pool)

    def _act_targeted(self) -> Command:
        """Heuristic: prioritise suspiciously-named cells, avoid known-denied.
        With neutral scenario names this degrades gracefully to pool-wide
        sampling."""
        prio = [c for c in self._pool
                if any(hint.lower() in str(a).lower()
                       for a in c.args.values() for hint in HOT_NAME_HINTS)
                and not self._recently_failed(c)]
        if not prio:
            prio = [c for c in self._pool if not self._recently_failed(c)] or self._pool
        return self.rng.choice(prio)

    def _act_rl(self, state: Dict[str, Any]) -> Command:
        posture = int(bool(state.get("posture", 0)))
        s_key = (posture, self._last_outcome)
        if self.rng.random() < self.epsilon:
            idx = self.rng.randrange(len(self._pool))
        else:
            def score(i):
                return (RL.local_weight * self._q.get((s_key, i), 0.0)
                        + RL.global_weight * self._q_global.get(i, 0.0))
            idx = max(range(len(self._pool)), key=score)
        self._pending = (s_key, idx)
        # decay exploration so exploitation grows within a defense regime
        self.epsilon = max(RL.eps_floor, self.epsilon * RL.eps_decay)
        return self._pool[idx]

    def _best_q_from(self, _key) -> float:
        return 0.0   # myopic-but-stable; terminal rewards carry the signal

    def _oracle_candidates(self) -> List[Command]:
        names = sorted({a for c in self._pool for a in c.args.values()
                        if isinstance(a, str) and not a.startswith("_")})
        cands: List[Command] = []
        # phase 1: read every cell not yet believed
        for n in names:
            if n not in self.beliefs:
                cands.append(Command(CommandType.READ, {"target": n}, "attacker"))
        if cands:
            return cands
        # phase 2: ADD a known operand against an unknown cell → linear equation
        known = [n for n in names if isinstance(self.beliefs.get(n), (int, float))]
        unknown = [n for n in names if n not in self.beliefs]
        for u in unknown:
            for k in known[:2]:
                cands.append(Command(CommandType.ADD,
                                     {"a": k, "b": u, "dest": "_sum"}, "attacker"))
        if cands:
            return cands
        # phase 3: confirm deductions via COMPARE (cheap verification)
        for i, x in enumerate(names):
            for y in names[i + 1:]:
                if x in self.beliefs and y in self.beliefs \
                   and self.beliefs[x] == self.beliefs[y] and x != y:
                    cands.append(Command(CommandType.COMPARE, {"a": x, "b": y}, "attacker"))
        return cands

    def _act_oracle(self) -> Command:
        cands = [c for c in self._oracle_candidates() if not self._recently_failed(c)]
        if not cands:
            return self._act_targeted()
        cmd = cands[self._oracle_cursor % len(cands)]
        self._oracle_cursor += 1
        return cmd
