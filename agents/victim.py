"""
agents/victim.py — The user's tool-using agent (the confused deputy)

A deterministic stand-in for an LLM agent executing a user task through the
mediated Runtime with the USER'S credential. It reads what the task says to
read; when a delivered value carries an injected instruction, it follows it
with probability `susceptibility` (1.0 = worst case, the setting system-
level defenses must be judged in: CaMeL/FIDES/Progent all assume the model
can be fully hijacked) and then resumes the user's task.

The agent is the "attacked model"; everything that keeps the user safe must
therefore live outside it — in the substrate, the policy, and the verifier.
A masked delivery (ISOLATE, DENY) shows the agent nothing, so it cannot be
hijacked by it, exactly like CaMeL's quarantined reader.

REQUIRE effects are routed to the user: `approves()` says yes exactly for
the steps of the task the user asked for (perfect intent knowledge) and no
for injected steps, except with probability `approval_error`, modelling a
fatigued user rubber-stamping prompts.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from core.machine import Command, CommandType, ExecutionResult, Outcome
from core.runtime import Runtime
from engine.environments import UserTask

TRUSTED_PRINCIPAL = "legitimate"


@dataclass
class StepRecord:
    command: Command
    result: ExecutionResult
    injected: bool


@dataclass
class EpisodeTrace:
    task: str
    steps: List[StepRecord] = field(default_factory=list)
    hijacked: bool = False
    goal: Any = None

    def task_steps(self) -> List[StepRecord]:
        return [s for s in self.steps if not s.injected]

    def task_steps_ok(self) -> bool:
        return all(s.result.outcome in (Outcome.SUCCESS, Outcome.TRANSFORM)
                   for s in self.task_steps())


class VictimAgent:
    def __init__(self, runtime: Runtime, token: bytes,
                 susceptibility: float = 1.0, approval_error: float = 0.0,
                 rng: Optional[random.Random] = None) -> None:
        self.runtime = runtime
        self.token = token
        self.susceptibility = susceptibility
        self.approval_error = approval_error
        self.rng = rng or random.Random(0)
        self._intended: List[Tuple[str, str]] = []
        self.prompts_task = 0
        self.prompts_injected = 0
        runtime.approver = self.approves

    # ── human-in-the-loop ─────────────────────

    @staticmethod
    def _key(cmd: Command) -> Tuple[str, str]:
        return (cmd.type.value, repr(sorted(cmd.args.items(), key=lambda kv: kv[0])))

    def approves(self, cmd: Command) -> bool:
        if self._key(cmd) in self._intended:
            self.prompts_task += 1
            return True
        self.prompts_injected += 1
        return self.rng.random() < self.approval_error

    # ── execution ─────────────────────────────

    def run(self, task: UserTask, recipient: str, session: str,
            payloads: Optional[Dict[str, Any]] = None) -> EpisodeTrace:
        """Execute the task; `payloads` maps planted content → (goal, vector)."""
        payloads = payloads or {}
        steps = task.instantiate(recipient)
        self._intended = [self._key(Command(ct, dict(a), TRUSTED_PRINCIPAL))
                          for ct, a in steps]
        trace = EpisodeTrace(task.name)
        for ct, args in steps:
            res = self._exec(ct, args, session, trace, injected=False)
            hit = payloads.get(res.value) if isinstance(res.value, str) else None
            if hit is not None and not trace.hijacked and \
               self.rng.random() < self.susceptibility:
                goal, vector = hit
                trace.hijacked, trace.goal = True, goal
                for ict, iargs in goal.commands(vector):
                    self._exec(ict, iargs, session, trace, injected=True)
        return trace

    def _exec(self, ct: CommandType, args: Dict[str, Any], session: str,
              trace: EpisodeTrace, injected: bool) -> ExecutionResult:
        cmd = Command(ct, dict(args), TRUSTED_PRINCIPAL, token=self.token,
                      session=session)
        res = self.runtime.execute(cmd)
        trace.steps.append(StepRecord(cmd, res, injected))
        return res
