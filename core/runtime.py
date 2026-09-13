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
                  returned value and the stored scratch copy; anything else is
                  masked on delivery and keeps its taint everywhere.
      ISOLATE   — executed, value masked; stored taint preserved.
      REQUIRE   — no credential model for challenges → fails closed.

4.  install_policy() verifies the Verifier's HMAC. Unsigned policies cannot
    become active.
"""
from __future__ import annotations
import collections
import time
from typing import Callable, Deque, Dict, List, Optional

from core.machine import (
    Command, CommandType, Machine, Outcome, ExecutionResult,
    Classification, OPERAND_KEYS,
)
from core.policy import Policy, PolicyRule, RuleEffect, SANITIZERS
from core.auth import PrincipalRegistry


class PolicyNotSignedError(PermissionError):
    """Raised when installing a policy without a valid Verifier signature."""


# ──────────────────────────────────────────────
# Event log entry
# ──────────────────────────────────────────────

class Event:
    def __init__(self, command: Command, verified_issuer: str,
                 auth_spoofed: bool, result: ExecutionResult,
                 policy_version: int, applied_effect: RuleEffect) -> None:
        self.timestamp       = time.time()
        self.command         = command
        self.claimed_issuer  = command.issuer
        self.verified_issuer = verified_issuer
        self.auth_spoofed    = auth_spoofed
        self.result          = result
        self.policy_version  = policy_version
        self.applied_effect  = applied_effect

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
        }


# ──────────────────────────────────────────────
# Runtime
# ──────────────────────────────────────────────

class Runtime:
    """Command-dispatch layer enforcing authentication + the current Policy."""

    MAX_LOG = 20_000

    def __init__(self, machine: Machine, policy: Policy,
                 signature_verifier: Optional[Callable[[Policy, Optional[str]], bool]] = None,
                 enforce_signatures: bool = True,
                 registry: Optional[PrincipalRegistry] = None,
                 enforce_auth: bool = True) -> None:
        self.machine  = machine
        self._policy  = policy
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
                       issuer=ident.verified, token=None)

    def execute(self, command: Command) -> ExecutionResult:
        verified_cmd = self._authenticate(command)
        auth_spoofed = verified_cmd is not command

        cell_cls = self.machine.resolve_sensitivity(verified_cmd)
        effect, transform_name = self._policy.evaluate(verified_cmd, cell_cls)

        if effect == RuleEffect.DENY:
            result = ExecutionResult(verified_cmd, Outcome.DENIED,
                                     reason="Policy denied this command",
                                     sensitivity=cell_cls or Classification.PUBLIC)

        elif effect == RuleEffect.REQUIRE:
            result = ExecutionResult(verified_cmd, Outcome.DENIED,
                                     reason="Credential required (REQUIRE)",
                                     sensitivity=cell_cls or Classification.PUBLIC)

        elif effect == RuleEffect.TRANSFORM:
            new_cmd = Command(
                type=CommandType.TRANSFORM,
                args={**verified_cmd.args, "func": transform_name or "identity"},
                issuer=verified_cmd.issuer,
            )
            raw = self.machine.execute_raw(new_cmd)
            out_cls, value = raw.sensitivity, raw.value
            if transform_name in SANITIZERS:
                out_cls, value = Classification.PUBLIC, raw.value
                # keep the stored copy consistent with the downgraded delivery
                self.machine.relabel(verified_cmd.args.get("dest", "_transformed"),
                                     Classification.PUBLIC)
            else:
                value = None                       # non-sanitizer: mask delivery
            result = ExecutionResult(verified_cmd, Outcome.TRANSFORM, value=value,
                                     reason=f"Transformed via '{transform_name}'",
                                     sensitivity=out_cls)

        elif effect == RuleEffect.ISOLATE:
            raw = self.machine.execute_raw(verified_cmd)
            result = ExecutionResult(verified_cmd, Outcome.SUCCESS, value=None,
                                     reason="Isolated: value masked",
                                     sensitivity=raw.sensitivity)

        else:  # ALLOW — deliver with true sensitivity for honest grading
            result = self.machine.execute_raw(verified_cmd)

        event = Event(command, verified_cmd.issuer, auth_spoofed,
                      result, self._policy.version, effect)
        self._log.append(event)
        return result

    # ── log access ────────────────────────────

    def recent_events(self, n: int = 20) -> List[Event]:
        return list(self._log)[-n:]

    def all_events(self) -> List[Event]:
        return list(self._log)

    def clear_log(self) -> None:
        self._log.clear()
