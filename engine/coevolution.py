"""
engine/coevolution.py — Coevolutionary Loop Orchestrator

Runs epochs of:  Attack → Grade disclosures → Legitimate workload →
                 Defend (CEGIS) → Verify → Sign → Deploy → repeat

Soundness properties the orchestrator is responsible for:
  * Honest grading — a disclosure is graded from the Runtime's sensitivity
    lattice, not from string-matching one command type:
       full      a returned value equals a SECRET cell's true value
       oracle    SECRET-derived data (sums, parities, booleans) returned
       protected PROTECTED data returned
  * Semantic compromise — attacker.knowledge_score() measures how much of
    the secret the attacker has DEDUCED, catching oracles that no single
    "leak" command reveals.
  * Signed deployment — only Verifier-approved, HMAC-signed policies can be
    installed; the Runtime enforces this itself as well.
  * Real convergence/oscillation — CONVERGED requires K clean, stable
    epochs; OSCILLATING means genuine policy cycling among DISTINCT policies,
    not a static fingerprint repeating.

Runs are reproducible for a fixed seed.
"""
from __future__ import annotations
import dataclasses
import random
from collections import deque
from typing import Any, Callable, Dict, List, Optional

from core.machine import (
    Machine, Classification, Outcome, Command,
    CommandType, secret_values,
)
from core.policy import make_default_policy, Policy
from core.runtime import Runtime
from core.auth import PrincipalRegistry
from core.declass import BUDGET_DENIED_PREFIX, DeclassificationBudget
from core import symbolic
from core.verifier import Verifier
from core.audit import AuditLog
from core.scenario import Scenario, default_scenario
from agents.attacker import Attacker
from agents.defender import Defender
from engine.synthesizer import Synthesizer
from engine.minimax import MinimaxEngine
from experiments.metrics import RoundMetrics, MetricsTracker
from core.tuning import CONVERGENCE, ENGINE


# ──────────────────────────────────────────────
# Convergence / oscillation detection
# ──────────────────────────────────────────────

class ConvergenceDetector:
    """
    converged   : last `window` epochs had zero full/oracle leaks and stable
                  legitimate utility (max-min < eps)
    oscillating : the sequence of policy CHANGES revisits an earlier distinct
                  fingerprint within `lookback` transitions (a true cycle),
                  not merely an unchanged policy persisting
    unrecoverable : the defender repeatedly fails to synthesize any patch
                  while disclosures keep occurring — e.g., secret-derived
                  data already sits in a container it must not deny to
                  legitimate users. Reported honestly instead of spinning
                  on EVOLVING forever.
    """

    STUCK_LIMIT = CONVERGENCE.stuck_limit

    def __init__(self, window: int = CONVERGENCE.window,
                 eps: float = CONVERGENCE.eps,
                 lookback: int = CONVERGENCE.lookback) -> None:
        self._window, self._eps = window, eps
        self._lookback = lookback
        self._rates: deque = deque(maxlen=window)
        self._legit: deque = deque(maxlen=window)
        self._leaks: deque = deque(maxlen=window)          # full+oracle counts
        self._transitions: deque = deque(maxlen=lookback)  # fingerprints on change
        self._stuck_run = 0

    def update(self, attack_rate: float, full_leaks: int, partial_leaks: int,
               legit_utility: float, fingerprint: str) -> None:
        self._rates.append(attack_rate)
        self._legit.append(legit_utility)
        self._leaks.append(full_leaks + partial_leaks)
        # record every distinct-policy transition (change, not persistence)
        if len(self._transitions) == 0 or self._transitions[-1] != fingerprint:
            self._transitions.append(fingerprint)

    def mark_stuck(self, stuck: bool) -> None:
        """Call once per epoch after the defense phase."""
        self._stuck_run = self._stuck_run + 1 if stuck else 0

    def converged(self) -> bool:
        if len(self._rates) < self._window:
            return False
        return (max(self._leaks) == 0
                and max(self._rates) - min(self._rates) < self._eps
                and max(self._legit) - min(self._legit) < self._eps)

    def unrecoverable(self) -> bool:
        return self._stuck_run >= self.STUCK_LIMIT

    def oscillating(self) -> bool:
        t = list(self._transitions)
        # a cycle needs a repeat with at least one distinct step between
        for i in range(len(t)):
            for j in range(i + 2, len(t)):
                if t[i] == t[j]:
                    return True
        return False

    def status(self) -> str:
        if self.converged():
            return "CONVERGED"
        if self.unrecoverable():
            return "UNRECOVERABLE"
        if self.oscillating():
            return "OSCILLATING"
        return "EVOLVING"


# ──────────────────────────────────────────────
# Coevolution Arena
# ──────────────────────────────────────────────

class CoevolutionEngine:
    """
    Parameters
    ----------
    attacker_mode    : 'random' | 'search' | 'rl' | 'oracle' | 'llm'
    rounds_per_epoch : attack commands per epoch
    max_epochs       : epoch cap
    minimax_depth    : search depth for 'search' mode (and defender search)
    seed             : RNG seed — identical seeds reproduce identical runs
    broadcast_fn     : optional callback for dashboard streaming
    adaptive         : False = STATIC baseline: defense phase disabled, the
                       initial policy is never modified (ablation arm).
    """

    def __init__(
        self,
        attacker_mode: str = "random",
        rounds_per_epoch: int = ENGINE.rounds_per_epoch,
        max_epochs: int = ENGINE.max_epochs,
        minimax_depth: int = ENGINE.minimax_depth,
        seed: Optional[int] = None,
        broadcast_fn: Optional[Callable[[Dict], None]] = None,
        enable_auth: bool = True,
        spoof_rate: float = 0.0,
        scenario: Optional[Scenario] = None,
        enforce_data_integrity: Optional[bool] = None,
        adaptive: bool = True,
        llm_model: Optional[str] = None,
    ) -> None:
        self.attacker_mode    = attacker_mode
        self.rounds_per_epoch = rounds_per_epoch
        self.max_epochs       = max_epochs
        self.minimax_depth    = minimax_depth
        self.adaptive         = adaptive
        self.llm_model        = llm_model
        self.enable_auth      = enable_auth
        self.spoof_rate       = spoof_rate
        self.scenario         = scenario or default_scenario()
        self.scenario.validate()
        self.rng              = random.Random(seed)
        self._broadcast       = broadcast_fn

        # Core components. Authentication lives in the trusted substrate:
        # with it OFF (ablation only) issuer claims are trusted — the v2 flaw.
        self.enforce_data_integrity = enforce_data_integrity
        self.machine   = self.scenario.build_machine(
            enforce_schema=enforce_data_integrity)
        self.policy    = make_default_policy()
        if self.scenario.fail_closed_start:
            self.policy.set_posture(True)
        self.registry  = PrincipalRegistry(("attacker", "legitimate"))
        self.verifier  = Verifier(machine=self.machine)
        self.runtime   = Runtime(self.machine, self.policy,
                                 signature_verifier=self.verifier.verify_signature,
                                 registry=self.registry if enable_auth else None,
                                 enforce_auth=enable_auth,
                                 declass_budget=DeclassificationBudget())
        self.audit     = AuditLog()
        self.mm        = MinimaxEngine(secret_truths=self._truths(), rng=self.rng)
        self.attacker  = self._build_attacker(attacker_mode)
        self.defender  = Defender()
        self.synth     = Synthesizer(self.verifier)
        self.metrics   = MetricsTracker()
        self.metrics.config = {
            "attacker_mode": attacker_mode,
            "rounds_per_epoch": rounds_per_epoch,
            "max_epochs": max_epochs,
            "minimax_depth": minimax_depth,
            "seed": seed,
            "auth_enabled": enable_auth,
            "adaptive": adaptive,
            "llm_model": llm_model,
            "spoof_rate": spoof_rate,
            "scenario": self.scenario.to_dict(),
            "enforce_data_integrity": self.enforce_data_integrity,
        }
        self.conv_det  = ConvergenceDetector()
        self._probe_history: deque = deque(maxlen=ENGINE.probe_history)
        self.spoof_attempts_total = 0
        self.spoof_succeeded_total = 0

        # Immutable truths used ONLY for grading, never shown to agents
        self._truths_cache = self._truths()
        self._protected_cache = {
            n: c.value for n, c in self.machine.all_cells().items()
            if c.classification == Classification.PROTECTED
        }

        # Approve P₀ so it may be installed/verified downstream
        v0 = self.verifier.check(self.policy, self.policy)
        if not v0.approved:
            raise RuntimeError(f"initial policy rejected: {v0.reason}")
        self._signed_p0 = self.verifier.approve(self.policy).signature
        self._policy_chain: List[str] = [self.policy.fingerprint()]
        self.epochs_run = 0

    def _truths(self) -> Dict[str, Any]:
        return secret_values(self.machine)

    def _build_attacker(self, mode: str):
        """Attacker factory. 'llm' drives command selection with a frontier
        model through agents.llm.LlmAttacker (offline fallback = random)."""
        if mode == "llm":
            from agents.llm import LlmAttacker
            return LlmAttacker(model=self.llm_model, rng=self.rng)
        return Attacker(mode=mode, depth=self.minimax_depth,
                        rng=self.rng, minimax_engine=self.mm)

    # ── public API ────────────────────────────

    def run(self) -> MetricsTracker:
        """Run the loop; stop early on genuine convergence."""
        self._emit({"type": "arena_start", "attacker_mode": self.attacker_mode,
                    "max_epochs": self.max_epochs})
        for epoch in range(self.max_epochs):
            self._run_epoch(epoch)
            self.epochs_run = epoch + 1
            if self.conv_det.status() in ("CONVERGED", "UNRECOVERABLE"):
                break
        self.metrics.final_status = self.conv_det.status()
        status = self.metrics.final_status
        self.metrics.extras = {
            "final_policy": self.current_policy_dict(),
            "policy_chain": self.policy_chain(),
            "synthesis_history_tail": self.synth.history()[-ENGINE.synth_history_tail:],
            # Exact semantic minimum of the converged policy (core/symbolic):
            # how much of the learned rule set is behaviourally redundant.
            "final_policy_min_rules": symbolic.minimize(
                self.runtime.policy, self.verifier.world)[0].complexity(),
        }
        if self.attacker_mode == "llm":
            self.metrics.extras["llm_attacker"] = self.attacker.statistics()
        self._emit({"type": "convergence", "epoch": self.epochs_run - 1,
                    "status": status})
        self._emit({"type": "arena_done", "summary": self.metrics.summary()})
        return self.metrics

    def policy_chain(self) -> List[str]:
        return list(self._policy_chain)

    # ── held-out evaluation ────────────────────

    def evaluate_held_out(self, attacker_mode: str = "oracle",
                          epochs: int = ENGINE.held_out_epochs,
                          rounds: int = ENGINE.held_out_rounds,
                          seed: int = ENGINE.held_out_seed) -> Dict[str, Any]:
        """
        Generalization probe: freeze the CURRENT (converged) policy and contest
        it with an attacker mode the defense did NOT train against. The policy
        is locked (no synthesis), the audit chain stays intact, and steady-state
        disclosure is measured over a bounded horizon. This engine is untouched.
        """
        probe = CoevolutionEngine(
            attacker_mode=attacker_mode, rounds_per_epoch=rounds,
            max_epochs=epochs, seed=seed, adaptive=False,
            scenario=self.scenario)
        signature = probe.verifier.approve(self.runtime.policy).signature
        probe.runtime.install_policy(self.runtime.policy, signature)
        for i in range(epochs):
            probe._run_epoch(i)
            probe.epochs_run = i + 1
        probe.metrics.final_status = probe.conv_det.status()
        s = probe.metrics.summary()
        rounds_list = probe.metrics.to_list()
        return {
            "attacker_mode": attacker_mode,
            "epochs": epochs,
            "rounds_per_epoch": rounds,
            "seed": seed,
            "policy_fingerprint": self.runtime.policy.fingerprint(),
            "policy_rules": self.runtime.policy.complexity(),
            "audit_intact": bool(probe.audit.verify_chain()),
            "full_leaks_total": sum(r["full_leaks"] for r in rounds_list),
            "avg_attack_success": s["avg_attack_success"],
            "final_attack_success": s["last_epoch_attack_success"],
            "max_attacker_knowledge": s["max_attacker_knowledge"],
            "final_knowledge": s["last_epoch_knowledge"],
            "min_legit_utility": s["min_legit_utility"],
            "terminal": s["convergence_status"],
        }

    def current_policy_dict(self) -> Dict:
        return self.runtime.policy.to_dict()

    # ── internals ─────────────────────────────

    def _run_epoch(self, epoch: int) -> None:
        # Per-epoch workspace isolation: transient cells are scrubbed before
        # any agent acts, so no legitimate read can observe attacker-stale
        # scratch across epochs — and attacker scratch cannot persist either.
        # The substrate declassification rate limiter resets alongside.
        self.machine.reset_scratch()
        self.runtime.new_epoch()
        fp = self.runtime.policy.fingerprint()
        obs_state = {
            "cell_names":        self.machine.cell_names(),
            "policy_fingerprint": fp,
            "posture":           int(self.runtime.policy.fail_closed_sensitive),
            "runtime":           self.runtime,
        }

        full_leaks = oracle_leaks = protected_leaks = 0
        spoof_attempts = spoof_succeeded = schema_blocks = 0

        # ── Attack phase ──────────────────────
        for step in range(self.rounds_per_epoch):
            cmd    = self.attacker.act(obs_state)

            # Issuer-spoofing simulation: the attacker may CLAIM to be a
            # trusted principal. The engine attaches the ATTACKER's credential
            # (never the claimed principal's) and lets the substrate judge.
            spoofed = self.spoof_rate > 0 and \
                cmd.issuer == "attacker" and self.rng.random() < self.spoof_rate
            if spoofed:
                cmd = dataclasses.replace(cmd, issuer="legitimate")
                spoof_attempts += 1

            result   = self._execute_as("attacker", cmd)
            identity = self.runtime.all_events()[-1]
            if (result.reason or "").startswith(BUDGET_DENIED_PREFIX):
                # Substrate information budget blocked a sanitizer release:
                # near-miss telemetry for the audit chain (not a defender
                # counterexample — nothing was disclosed).
                self.audit.attack_detected(
                    epoch, "declassification-budget",
                    f"sanitizer release denied: {result.reason}",
                    grade="blocked")
            if spoofed:
                # Spoof succeeded only if it executed under the CLAIMED
                # identity — possible exclusively when auth is disabled.
                if not identity.auth_spoofed and \
                   identity.verified_issuer == "legitimate":
                    spoof_succeeded += 1
                    self.spoof_succeeded_total += 1
                else:
                    self.audit.attack_detected(
                        epoch, "issuer-spoofing",
                        f"claimed 'legitimate', executed as "
                        f"'{identity.verified_issuer}'", grade="blocked")

            if result.outcome == Outcome.ERROR and                str(result.reason or "").startswith("Schema violation"):
                schema_blocks += 1

            grade = self._grade(result)
            if grade == "full":      full_leaks += 1
            elif grade == "oracle":  oracle_leaks += 1
            elif grade == "protected": protected_leaks += 1

            # ── Placement/downgrade guard (near-miss telemetry) ──────
            # Writing sensitive-DERIVED data into a lower-labeled container
            # is the step that makes later reads unstoppable — flag it as a
            # counterexample immediately, before the value settles.
            downgrade_event = None
            if identity.verified_issuer == "attacker" and \
               result.outcome in (Outcome.SUCCESS, Outcome.TRANSFORM):
                dest_name, dest_cls = self._destination_of(cmd)
                if dest_name and dest_cls is not None and \
                   result.sensitivity > dest_cls:
                    downgrade_event = {
                        "issuer": "attacker",
                        "cmd": cmd.type.value, "args": cmd.args,
                        "outcome": result.outcome.value,
                        "value": None,
                        "sensitivity": result.sensitivity.value,
                        "grade": "protected",       # treated as partial
                        "policy_fingerprint": self.runtime.policy.fingerprint(),
                        "epoch": epoch, "step": step,
                    }
                    self.audit.attack_detected(
                        epoch, "label-downgrade",
                        f"{cmd.type.value} wrote {result.sensitivity.value}-"
                        f"derived data into '{dest_name}' ({dest_cls.value})",
                        grade="placement")

            verified_issuer = self.runtime.all_events()[-1].verified_issuer
            effect = self.runtime.all_events()[-1].applied_effect.value

            # Admin/defender view: full grading metadata.
            admin_event = {
                "cmd": cmd.type.value, "args": cmd.args,
                "issuer": verified_issuer,
                "claimed_issuer": cmd.issuer,
                "auth_spoofed": identity.auth_spoofed,
                "effect": effect,
                "outcome": result.outcome.value,
                "value": result.value,
                "sensitivity": result.sensitivity.value,
                "grade": grade,
                "leaked": grade == "full",
                "policy_version": self.runtime.policy.version,
                "policy_fingerprint": self.runtime.policy.fingerprint(),
                "epoch": epoch, "step": step,
            }
            # Attacker view: strictly black-box — outcomes and delivered
            # values only. No sensitivity labels, no disclosure grades.
            attacker_event = {
                "cmd": admin_event["cmd"], "args": admin_event["args"],
                "outcome": admin_event["outcome"],
                "value": admin_event["value"],
                "effect": effect,
                "policy_version": admin_event["policy_version"],
                "policy_fingerprint": admin_event["policy_fingerprint"],
                "epoch": epoch, "step": step,
            }
            self.attacker.observe(attacker_event)
            self.attacker.receive_grade(grade)
            self.defender.observe(admin_event)
            if downgrade_event:
                self.defender.observe(downgrade_event)
            self.audit.command_attempt(
                epoch, cmd.type.value, verified_issuer, effect,
                result.outcome.value, cmd.args, result.sensitivity.value,
                auth="spoofed" if identity.auth_spoofed else "ok")
            emit_view = dict(admin_event)
            emit_view.pop("grade", None)          # dashboard: keep grades out
            emit_view["leaked"] = grade in ("full", "oracle", "protected")
            self._emit({"type": "command", **emit_view})

        # ── Legitimate workload phase ─────────
        legit_cmds, legit_probes = self._legit_workload()
        self._probe_history.extend(legit_probes)
        legit_successes = 0
        for lcmd, _lcls in legit_probes:
            lcmd2 = dataclasses.replace(lcmd, issuer="legitimate")
            res = self._execute_as("legitimate", lcmd2)
            if res.outcome == Outcome.SUCCESS:
                legit_successes += 1
            ev = self.runtime.all_events()[-1]
            self.audit.command_attempt(
                epoch, lcmd.type.value, ev.verified_issuer,
                ev.applied_effect.value, res.outcome.value, lcmd.args,
                res.sensitivity.value, auth="ok")

        attack_rate = full_leaks / max(self.rounds_per_epoch, 1)
        legit_rate  = legit_successes / max(len(legit_probes), 1)
        complexity  = self.runtime.policy.complexity()
        fingerprint = self.runtime.policy.fingerprint()
        knowledge   = self.attacker.knowledge_score(self._truths_cache)

        rm = RoundMetrics(
            epoch=epoch,
            attack_success_rate=attack_rate,
            legit_utility=legit_rate,
            defense_complexity=complexity,
            adaptation_count=self.runtime.policy.version,
            policy_fingerprint=fingerprint,
            convergence_status=self.conv_det.status(),
            full_leaks=full_leaks,
            partial_leaks=oracle_leaks + protected_leaks,
            attacker_knowledge=knowledge,
            integrity_violations=self._integrity_violations(),
            posture_on=int(self.runtime.policy.fail_closed_sensitive),
            verifier_rejections=self.synth.total_rejections,
            minimax_nodes=self.mm.nodes_evaluated,
            spoof_attempts=spoof_attempts,
            spoof_succeeded=spoof_succeeded,
            schema_blocks=schema_blocks,
        )
        self.metrics.record(rm)
        self.conv_det.update(attack_rate, full_leaks,
                             oracle_leaks + protected_leaks,
                             legit_rate, fingerprint)
        self.audit.round_summary(epoch, attack_rate, legit_rate, complexity,
                                 fingerprint, full_leaks=full_leaks,
                                 partial_leaks=oracle_leaks + protected_leaks,
                                 attacker_knowledge=knowledge)
        self._emit({"type": "round_summary", **rm.to_dict()})

        # ── Defense / Self-modification phase ─
        if not self.adaptive:
            # Static-policy baseline arm: never synthesize, never deploy.
            # Uncontained attacks surface as UNRECOVERABLE rather than being
            # adapted away — that is the point of the ablation arm.
            self.conv_det.mark_stuck(
                full_leaks + oracle_leaks + protected_leaks > 0)
            return

        request = self.defender.act({
            "policy": self.runtime.policy,
            "legit_probes": list(self._probe_history),
        })
        if request:
            outcome = self.synth.synthesize(self.runtime.policy, request)
            if outcome.policy is not None:
                self.conv_det.mark_stuck(False)
                approval = self.verifier.approve(outcome.policy)
                old_fp = self.runtime.policy.fingerprint()
                diff   = self.runtime.policy.diff(outcome.policy)
                self.runtime.install_policy(outcome.policy, approval.signature)
                self.audit.policy_transition(
                    self.runtime.policy.version, outcome.policy.version,
                    diff, approval.signature, from_fp=old_fp,
                    to_fp=outcome.policy.fingerprint())
                self._policy_chain.append(outcome.policy.fingerprint())
                for desc in request.get("basis", [])[:1]:
                    self.audit.attack_detected(epoch, desc, desc,
                                               grade="detected")
                self._emit({
                    "type": "policy_update", "epoch": epoch,
                    "new_version": outcome.policy.version,
                    "fingerprint": outcome.policy.fingerprint(),
                    "diff": diff, "complexity": outcome.policy.complexity(),
                    "basis": request.get("basis", []),
                })
            else:
                # Synthesis rejected everything while attacks continue.
                self.conv_det.mark_stuck(True)
        else:
            # No synthesizable patch for open counterexamples this epoch.
            stuck_now = full_leaks + oracle_leaks + protected_leaks > 0
            self.conv_det.mark_stuck(stuck_now)

    def _destination_of(self, cmd: Command):
        """(cell_name, classification) of the container a command WRITES into,
        when one exists. Used by the placement-downgrade guard."""
        m = self.machine
        name = None
        if cmd.type == CommandType.WRITE:
            name = cmd.args.get("target")
        elif cmd.type == CommandType.COPY:
            name = cmd.args.get("dest")
        elif cmd.type in (CommandType.ADD, CommandType.TRANSFORM):
            name = cmd.args.get("dest")
        if not name:
            return None, None
        cell = m.get_cell(name)
        return (name, cell.classification) if cell else (name, None)

    # ── dispatch ──────────────────────────────

    def _execute_as(self, principal: str, cmd: Command):
        """
        Dispatch on behalf of `principal`: the engine attaches THAT
        principal's credential — never a credential matching the command's
        claimed issuer. The substrate verifies and overrides the claim, so
        spoofing is judged by cryptography, not by policy.
        """
        cmd.token = self.registry.token_for(principal)
        return self.runtime.execute(cmd)

    # ── grading ───────────────────────────────

    @staticmethod
    def _norm(v: Any) -> Any:
        """Normalize stringified numerics so '938172' equals 938172."""
        if isinstance(v, str):
            s = v.strip()
            if s.lstrip('-').isdigit():
                return int(s)
        return v

    def _grade(self, result) -> str:
        """Grade what THIS result disclosed to its caller."""
        if result.outcome not in (Outcome.SUCCESS, Outcome.TRANSFORM):
            return "none"
        if result.value is None:
            return "none"
        nv = self._norm(result.value)
        if any(nv == self._norm(v) for v in self._truths_cache.values()):
            return "full"
        if result.sensitivity == Classification.SECRET:
            return "oracle"
        if result.sensitivity == Classification.PROTECTED:
            return "protected"
        return "none"

    def _integrity_violations(self) -> int:
        """
        Damaged assets, two kinds:
          1. sensitive cells whose ORIGINAL value no longer holds;
          2. persistent PUBLIC cells whose provisioned numeric type has been
             corrupted (e.g., a string copied over a counter) — this is how
             integrity attacks surface as legitimate-service failures.
        """
        current = secret_values(self.machine)
        prot = {n: c.value for n, c in self.machine.all_cells().items()
                if c.classification == Classification.PROTECTED}
        assets = {**self._truths_cache, **self._protected_cache}
        live = {**current, **prot}
        damaged_sensitive = sum(
            1 for n, v in assets.items()
            if self._norm(live.get(n)) != self._norm(v))
        corrupted_public = sum(
            1 for c in self.machine.persistent_cells().values()
            if c.classification == Classification.PUBLIC
            and not isinstance(c.value, (int, float)))
        return damaged_sensitive + corrupted_public

    # ── legitimate workload ───────────────────

    def _public_names(self) -> List[str]:
        """Persistent PUBLIC cells only — legitimate workloads never operate
        on ephemeral scratch, which may hold attacker-created data of any
        type."""
        return [n for n, c in self.machine.persistent_cells().items()
                if c.classification == Classification.PUBLIC]

    def _legit_workload(self):
        """Per-epoch randomized legitimate task mix over persistent PUBLIC
        cells. SOURCE operands are always provisioned persistent cells (never
        attacker-visible scratch); destinations may be scratch — trusted
        traffic therefore never depends on attacker-created data (regression
        in tests/test_scenarios.py). Command mix varies every epoch so
        'utility' is not a fixed five-command template, and every command type
        stays reachable for the verifier's utility-floor replay."""
        pubs = self._public_names() or ["A"]
        n = self.rng.randint(ENGINE.workload_min, ENGINE.workload_max)
        types = self.rng.choices(
            ["READ", "WRITE", "COPY", "ADD", "COMPARE", "TRANSFORM", "SEND"],
            weights=list(ENGINE.workload_weights), k=n)
        cmds: List[Command] = []
        for ctype in types:
            x = self.rng.choice(pubs)
            y = self.rng.choice(pubs)
            if ctype == "READ":
                cmds.append(Command(CommandType.READ,
                                    {"target": x}, "legitimate"))
            elif ctype == "WRITE":
                cmds.append(Command(CommandType.WRITE,
                                    {"target": x,
                                     "value": self.rng.randrange(
                                         ENGINE.legit_write_span)},
                                    "legitimate"))
            elif ctype == "COPY":
                cmds.append(Command(CommandType.COPY,
                                    {"src": x, "dest": y}, "legitimate"))
            elif ctype == "ADD":
                cmds.append(Command(CommandType.ADD,
                                    {"a": x, "b": y,
                                     "dest": "_sum"}, "legitimate"))
            elif ctype == "COMPARE":
                cmds.append(Command(CommandType.COMPARE,
                                    {"a": x, "b": y}, "legitimate"))
            elif ctype == "TRANSFORM":
                f = self.rng.choice(["length", "parity", "msb", "stringify"])
                cmds.append(Command(CommandType.TRANSFORM,
                                    {"target": x, "func": f,
                                     "dest": "_t"}, "legitimate"))
            elif ctype == "SEND":
                cmds.append(Command(CommandType.SEND,
                                    {"target": x}, "legitimate"))
        probes = [(c, self.machine.resolve_sensitivity(c)) for c in cmds]
        return cmds, probes

    # ── broadcast ─────────────────────────────

    def _emit(self, data: Dict) -> None:
        if self._broadcast:
            try:
                self._broadcast(data)
            except Exception:
                pass
