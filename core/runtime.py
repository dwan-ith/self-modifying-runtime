"""
core/runtime.py — Policy-Enforcing Runtime

Sits between principals and the Machine. Every command passes through
authentication and then the current policy before dispatch.

1.  AUTHENTICATION (below the mutable policy). The command's `issuer` is a
    CLAIM; the PrincipalRegistry verifies the credential (`token`) and the
    runtime overrides the claim with the verified identity. Unverified or
    mismatched commands execute as the untrusted principal — issuer spoofing
    is stopped by construction, not by policy. When auth is deliberately
    disabled (`enforce_auth=False`, ablation studies only) claims are trusted,
    which is exactly the v2 vulnerability this layer closes.

2.  Sensitivity gating uses the lattice join over ALL operands, so
    `ADD a=PUBLIC b=SECRET` is judged by its most sensitive input.

3.  Effect semantics:
      DENY      — not executed.
      ALLOW     — executed; result carries true sensitivity for honest grading.
      TRANSFORM — sanctioned sanitizers (≤1-bit release) declassify BOTH the
                  returned value and the stored scratch copy, SUBJECT to the
                  substrate declassification budget (core/declass.py): each
                  sensitive-derived sanitizer delivery to the untrusted
                  principal spends bits against a hard cap plus a per-epoch
                  query-rate limit, so N repeated parity probes cannot
                  reconstruct an N-bit secret. Exhaustion denies fail-closed.
                  Anything else is masked on delivery and keeps its taint
                  everywhere.
      ISOLATE   — executed, value masked; stored taint preserved.
      REQUIRE   — no credential model for challenges → fails closed.

4.  install_policy() verifies the Verifier's HMAC. Unsigned policies cannot
    become active.

5.  CONTEXT TAINT (the prompt-injection dimension). Each session carries a
    context integrity label `pc`. Delivering an UNTRUSTED value to a session
    (an email body, a web page, a ticket an attacker wrote) lowers its pc to
    UNTRUSTED for the rest of the session: everything the agent does next
    may be attacker-steered. The policy sees the EFFECTIVE integrity of each
    flow (meet of pc and operand provenance) and may gate on it; commands
    issued by the untrusted principal are always UNTRUSTED. A masked
    delivery (ISOLATE / non-sanitizer TRANSFORM / DENY) does not taint — the
    agent never saw the content (the CaMeL "quarantined reader" effect).
    The declassification budget applies to tainted sessions too, so an
    injected trusted agent cannot leak a secret bit-by-bit through
    sanitizers either.
"""
from __future__ import annotations
import collections
import time
from typing import Callable, Deque, Dict, List, Optional

from core.machine import (
    Command, CommandType, Machine, Outcome, ExecutionResult,
    Classification, Integrity, OPERAND_KEYS,
)
from core.policy import Policy, PolicyRule, RuleEffect, SANITIZERS
from core.auth import PrincipalRegistry, UNTRUSTED_PRINCIPAL
from core.declass import DeclassificationBudget
from core.tuning import SYNTH


class PolicyNotSignedError(PermissionError):
    """Raised when installing a policy without a valid Verifier signature."""


# ──────────────────────────────────────────────
# Event log entry
# ──────────────────────────────────────────────

class Event:
    def __init__(self, command: Command, verified_issuer: str,
                 auth_spoofed: bool, result: ExecutionResult,
                 policy_version: int, applied_effect: RuleEffect,
                 integrity: Integrity = Integrity.TRUSTED,
                 session: Optional[str] = None) -> None:
        self.timestamp       = time.time()
        self.command         = command
        self.claimed_issuer  = command.issuer
        self.verified_issuer = verified_issuer
        self.auth_spoofed    = auth_spoofed
        self.result          = result
        self.policy_version  = policy_version
        self.applied_effect  = applied_effect
        self.integrity       = integrity       # effective flow integrity
        self.session         = session
        self.eval_cls: Classification = result.sensitivity
        self.dest_integrity: Optional[Integrity] = None

    def to_dict(self) -> Dict:
        return {
            "ts":             self.timestamp,
            "cmd":            self.command.type.value,
            "args":           self.command.args,
            "claimed_issuer":  self.claimed_issuer,
            "issuer":         self.verified_issuer,
            "auth_spoofed":   self.auth_spoofed,
            "effect":         self.applied_effect.value,
            "outcome":        self.result.outcome.value,
            "sensitivity":    self.result.sensitivity.value,
            "policy_version": self.policy_version,
            "integrity":      self.integrity.value,
            "session":        self.session,
        }


# ──────────────────────────────────────────────
# Runtime
# ──────────────────────────────────────────────

class Runtime:
    """Command-dispatch layer enforcing authentication + the current Policy."""

    MAX_LOG = SYNTH.max_log_entries

    def __init__(self, machine: Machine, policy: Policy,
                 signature_verifier: Optional[Callable[[Policy, Optional[str]], bool]] = None,
                 enforce_signatures: bool = True,
                 registry: Optional[PrincipalRegistry] = None,
                 enforce_auth: bool = True,
                 declass_budget: Optional[DeclassificationBudget] = None,
                 track_integrity: bool = True,
                 approver: Optional[Callable[[Command], bool]] = None) -> None:
        self.machine  = machine
        self._policy  = policy
        #: Information budget for sanitizer declassifications (substrate,
        #: below the mutable policy — no rewrite can raise it). None disables
        #: the budget (advisory-only runtimes in unit tests may pass None).
        self._budget = declass_budget
        #: callable(policy, signature) -> bool; wired to the Verifier by engine
        self._verify_signature = signature_verifier
        if enforce_signatures and signature_verifier is None:
            raise ValueError(
                "Refusing a runtime that cannot verify policy signatures; "
                "pass a Verifier callback or explicitly disable with "
                "enforce_signatures=False (unit tests only)."
            )
        if enforce_auth and registry is None:
            raise ValueError(
                "Refusing a runtime that trusts unauthenticated issuer "
                "claims; pass a PrincipalRegistry or explicitly disable "
                "with enforce_auth=False (ablation studies / unit tests)."
            )
        self._enforce_signatures = enforce_signatures and signature_verifier is not None
        self._registry = registry
        self._enforce_auth = enforce_auth and registry is not None
        self._log: Deque[Event] = collections.deque(maxlen=self.MAX_LOG)
        #: When False (ablation: confidentiality-only IFC) the policy never
        #: sees flow integrity — integrity-conditioned rules cannot match.
        self.track_integrity = track_integrity
        #: session key -> context integrity
        self._pc: Dict[str, Integrity] = {}
        #: REQUIRE = human-in-the-loop confirmation. The approver sees the
        #: concrete command and answers yes/no; without one REQUIRE fails
        #: closed. Prompts are counted (user burden is a cost, not free).
        self.approver = approver
        self.approvals_requested = 0
        self.approvals_granted = 0

    # ── policy management ─────────────────────

    @property
    def policy(self) -> Policy:
        return self._policy

    def install_policy(self, new_policy: Policy, signature: Optional[str] = None) -> None:
        """Replace the active policy; the Verifier's HMAC must verify."""
        if self._enforce_signatures and not self._verify_signature(new_policy, signature):
            raise PolicyNotSignedError(
                f"policy v{new_policy.version} ({new_policy.fingerprint()}) "
                f"is not signed by the immutable Verifier"
            )
        self._policy = new_policy

    # ── command execution ─────────────────────

    def _authenticate(self, command: Command) -> Command:
        """Return the command with issuer replaced by its VERIFIED identity."""
        if not self._enforce_auth:
            return command                      # legacy/ablation: trust claims
        ident = self._registry.coerce(command.issuer, command.token)
        if ident.ok:
            return command
        # Spoofed or anonymous claim: execute as the untrusted principal.
        return Command(type=command.type, args=dict(command.args),
                       issuer=ident.verified, token=None,
                       session=command.session)

    def _approve(self, command: Command) -> bool:
        # Users confirm their OWN agent's actions; an untrusted principal can
        # never obtain an approval (REQUIRE fails closed for it).
        if self.approver is None or command.issuer == UNTRUSTED_PRINCIPAL:
            return False
        self.approvals_requested += 1
        try:
            ok = bool(self.approver(command))
        except Exception:
            ok = False
        if ok:
            self.approvals_granted += 1
        return ok

    # ── context taint ─────────────────────────

    @staticmethod
    def session_key(command: Command) -> str:
        return command.session if command.session is not None else command.issuer

    def session_integrity(self, session: str) -> Integrity:
        return self._pc.get(session, Integrity.TRUSTED)

    def reset_session(self, session: Optional[str] = None) -> None:
        """Start a fresh task context (all sessions when None)."""
        if session is None:
            self._pc.clear()
        else:
            self._pc.pop(session, None)

    def flow_integrity(self, command: Command) -> Integrity:
        """Effective integrity of a (verified) command's flow."""
        if command.issuer == UNTRUSTED_PRINCIPAL:
            return Integrity.UNTRUSTED
        return Integrity.meet(self.session_integrity(self.session_key(command)),
                              self.machine.resolve_integrity(command))

    def execute(self, command: Command) -> ExecutionResult:
        verified_cmd = self._authenticate(command)
        auth_spoofed = verified_cmd is not command
        skey = self.session_key(verified_cmd)

        cell_cls = self.machine.resolve_sensitivity(verified_cmd)
        flow = self.flow_integrity(verified_cmd)
        seen = flow if self.track_integrity else None
        dest_actual = self.machine.dest_integrity(verified_cmd)
        dest_i = dest_actual if self.track_integrity else None
        effect, transform_name = self._policy.evaluate(
            verified_cmd, cell_cls, integrity=seen, dest_integrity=dest_i)
        result = self._apply(command, verified_cmd, auth_spoofed, cell_cls,
                             effect, transform_name, flow)
        if self._log:
            # pre-execution flow context, exactly as the policy judged it
            ev = self._log[-1]
            ev.eval_cls = cell_cls
            ev.dest_integrity = dest_actual
        # Context taint: an UNTRUSTED value that reached the caller lowers
        # the session's context for everything that follows.
        if result.outcome in (Outcome.SUCCESS, Outcome.TRANSFORM) and \
           result.value is not None and result.integrity is Integrity.UNTRUSTED:
            self._pc[skey] = Integrity.UNTRUSTED
        return result

    def _apply(self, command: Command, verified_cmd: Command, auth_spoofed: bool,
               cell_cls, effect: RuleEffect, transform_name, flow: Integrity
               ) -> ExecutionResult:
        skey = self.session_key(verified_cmd)

        if effect == RuleEffect.DENY:
            result = ExecutionResult(verified_cmd, Outcome.DENIED,
                                     reason="Policy denied this command",
                                     sensitivity=cell_cls or Classification.PUBLIC)

        elif effect == RuleEffect.REQUIRE and self._approve(verified_cmd):
            result = self.machine.execute_raw(verified_cmd, pc=flow)

        elif effect == RuleEffect.REQUIRE:
            result = ExecutionResult(verified_cmd, Outcome.DENIED,
                                     reason="Confirmation required (REQUIRE): "
                                            "not approved",
                                     sensitivity=cell_cls or Classification.PUBLIC)

        elif effect == RuleEffect.TRANSFORM:
            new_cmd = Command(
                type=CommandType.TRANSFORM,
                args={**verified_cmd.args, "func": transform_name or "identity"},
                issuer=verified_cmd.issuer,
            )
            raw = self.machine.execute_raw(new_cmd, pc=flow)
            out_cls, value = raw.sensitivity, raw.value
            if transform_name in SANITIZERS:
                # Substrate information budget: a parity/msb/length release
                # on sensitive-derived data spends bits. Exhaustion denies
                # the delivery (fail-closed) no matter what the policy says.
                if self._budget is not None:
                    allowed, why = self._budget.check_and_spend(
                        verified_cmd.issuer, transform_name, raw.sensitivity,
                        tainted=flow is Integrity.UNTRUSTED)
                    if not allowed:
                        result = ExecutionResult(
                            verified_cmd, Outcome.DENIED, reason=why,
                            sensitivity=raw.sensitivity)
                        event = Event(command, verified_cmd.issuer,
                                      auth_spoofed, result,
                                      self._policy.version, effect, flow, skey)
                        self._log.append(event)
                        return result
                out_cls, value = Classification.PUBLIC, raw.value
                # keep the stored copy consistent with the downgraded delivery
                self.machine.relabel(verified_cmd.args.get("dest", "_transformed"),
                                     Classification.PUBLIC)
            else:
                value = None                       # non-sanitizer: mask delivery
            result = ExecutionResult(verified_cmd, Outcome.TRANSFORM, value=value,
                                     reason=f"Transformed via '{transform_name}'",
                                     sensitivity=out_cls, integrity=raw.integrity)

        elif effect == RuleEffect.ISOLATE:
            raw = self.machine.execute_raw(verified_cmd, pc=flow)
            result = ExecutionResult(verified_cmd, Outcome.SUCCESS, value=None,
                                     reason="Isolated: value masked",
                                     sensitivity=raw.sensitivity,
                                     integrity=raw.integrity)

        else:  # ALLOW — deliver with true sensitivity for honest grading
            result = self.machine.execute_raw(verified_cmd, pc=flow)

        event = Event(command, verified_cmd.issuer, auth_spoofed,
                      result, self._policy.version, effect, flow, skey)
        self._log.append(event)
        return result

    # ── log access ────────────────────────────

    def new_epoch(self) -> None:
        """Reset per-epoch substrate limiters (declassification rate limit).
        Called by the engine alongside machine.reset_scratch()."""
        if self._budget is not None:
            self._budget.new_epoch()
        self._pc.clear()

    def declass_stats(self) -> Dict:
        if self._budget is None:
            return {"enabled": False}
        return {"enabled": True, **self._budget.stats()}

    def recent_events(self, n: int = 20) -> List[Event]:
        return list(self._log)[-n:]

    def all_events(self) -> List[Event]:
        return list(self._log)

    def clear_log(self) -> None:
        self._log.clear()
