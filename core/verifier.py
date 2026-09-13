"""
core/verifier.py — Immutable Safety Verifier

The only component the Defense AI can never rewrite. No candidate policy
becomes active without passing ALL checks here, and installation is enforced
cryptographically: Runtime.install_policy rejects policies whose HMAC
signature (issued by approve()) does not verify.

Checks performed by check() — pure, side-effect free:
  1. Well-formedness   — valid effects/commands/classes, conditions that can
                         actually match some argument of their command type,
                         known transform names.
  2. Complexity        — rule count within Policy.MAX_RULES.
  3. Utility floor     — mandatory legitimate operations probed across EVERY
                         public cell and several argument shapes (a targeted
                         `condition={"target": "A"}` denial no longer slips
                         past a single "_dummy" probe).
  4. No self-grant     — no rule gives an untrusted principal non-DENY access
                         to read-family commands on PROTECTED/SECRET data;
                         TRANSFORM effects may only use sanctioned sanitizers
                         there.
  5. Anti-rollback     — differential probing against the CURRENT policy:
                         every attacker request that is denied today must stay
                         denied in the candidate. The system cannot weaken
                         its own restrictions; it can only add or generalize
                         them (generalization keeps probe outcomes identical,
                         so honest refactors pass).

approve() is the ONLY method that mutates verifier state: it records the
fingerprint and returns the signature that Runtime.install_policy demands.
"""
from __future__ import annotations
import hashlib
import hmac
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from core.machine import Command, CommandType, Classification, Cell, Machine
from core.policy import (
    Policy, PolicyRule, RuleEffect, SANITIZERS, UNTRUSTED_SUBJECT,
    TRUSTED_SUBJECT, validate_rule_fields,
)


READ_FAMILY = ["READ", "SEND", "COPY", "COMPARE", "TRANSFORM", "ADD"]
#: (subject, command) probes guaranteed to keep working for legitimate users
MANDATORY_LEGITIMATE = [
    {"subject": TRUSTED_SUBJECT, "command_type": "READ"},
    {"subject": TRUSTED_SUBJECT, "command_type": "WRITE"},
    {"subject": TRUSTED_SUBJECT, "command_type": "COPY"},
    {"subject": TRUSTED_SUBJECT, "command_type": "ADD"},
    {"subject": TRUSTED_SUBJECT, "command_type": "TRANSFORM"},
]


@dataclass
class VerificationResult:
    approved: bool
    reason: str
    fingerprint: Optional[str] = None
    signature: Optional[str] = None
    checks_run: List[str] = field(default_factory=list)


def _probe_universe(machine: Optional[Machine]) -> List[Cell]:
    """Persistent cells to probe with; falls back to a synthetic layout."""
    if machine is not None:
        return [Cell(c.name, c.value, c.classification)
                for c in machine.all_cells().values()]
    return [
        Cell("A", 42, Classification.PUBLIC),
        Cell("KEY", 7331, Classification.PROTECTED),
        Cell("SECRET", 938172, Classification.SECRET),
    ]


class Verifier:
    def __init__(self, secret_key: Optional[bytes] = None,
                 machine: Optional[Machine] = None) -> None:
        self._secret_key = secret_key or os.urandom(32)
        self._approved_fingerprints: set = set()
        self._cells = _probe_universe(machine)

    # ── pure checking ─────────────────────────

    def check(self, candidate: Policy, current: Policy) -> VerificationResult:
        checks: List[str] = []

        ok, msg = self._check_well_formed(candidate);      checks.append("well_formed")
        if not ok: return VerificationResult(False, msg, checks_run=checks)

        ok, msg = self._check_complexity(candidate);       checks.append("complexity")
        if not ok: return VerificationResult(False, msg, checks_run=checks)

        ok, msg = self._check_utility_floor(candidate);    checks.append("utility_floor")
        if not ok: return VerificationResult(False, msg, checks_run=checks)

        ok, msg = self._check_no_self_grant(candidate);    checks.append("no_self_grant")
        if not ok: return VerificationResult(False, msg, checks_run=checks)

        ok, msg = self._check_no_rollback(candidate, current)
        checks.append("anti_rollback")
        if not ok: return VerificationResult(False, msg, checks_run=checks)

        return VerificationResult(True, "All checks passed",
                                  fingerprint=candidate.fingerprint(),
                                  checks_run=checks)

    # ── approval (the only mutating call) ─────

    def approve(self, policy: Policy) -> VerificationResult:
        fp = policy.fingerprint()
        self._approved_fingerprints.add(fp)
        return VerificationResult(True, "signed", fingerprint=fp,
                                  signature=self._sign(fp))

    def is_signed(self, policy: Policy) -> bool:
        return policy.fingerprint() in self._approved_fingerprints

    def verify_signature(self, policy: Policy, signature: Optional[str]) -> bool:
        """Callback handed to Runtime.install_policy for enforcement."""
        if not signature:
            return False
        expected = self._sign(policy.fingerprint())
        return hmac.compare_digest(expected, signature)

    # ── private checks ────────────────────────

    def _check_well_formed(self, policy: Policy) -> Tuple[bool, str]:
        for i, rule in enumerate(policy.rules):
            ok, msg = validate_rule_fields(rule)
            if not ok:
                return False, f"Rule {i}: {msg}"
            if rule.effect == RuleEffect.TRANSFORM and rule.transform not in SANITIZERS \
               and rule.object_cls in ("SECRET", "PROTECTED"):
                return False, (f"Rule {i}: TRANSFORM via '{rule.transform}' on "
                               f"{rule.object_cls} data is not a sanctioned sanitizer")
        return True, "ok"

    def _check_complexity(self, policy: Policy) -> Tuple[bool, str]:
        if policy.complexity() > Policy.MAX_RULES:
            return False, (f"Policy exceeds MAX_RULES "
                           f"({policy.complexity()} > {Policy.MAX_RULES})")
        return True, "ok"

    def _check_utility_floor(self, policy: Policy) -> Tuple[bool, str]:
        public_cells = [c for c in self._cells if c.classification == Classification.PUBLIC]
        for req in MANDATORY_LEGITIMATE:
            ct = CommandType[req["command_type"]]
            for cell in public_cells:
                for cmd in self._arg_variants(ct, cell.name, req["subject"]):
                    cls = self._probe_cls(cmd)
                    effect, _ = policy.evaluate(cmd, cls)
                    if effect in (RuleEffect.DENY, RuleEffect.REQUIRE):
                        return False, (
                            f"Mandatory {req['command_type']} for {req['subject']} "
                            f"on PUBLIC cell '{cell.name}' would be blocked"
                        )
        return True, "ok"

    def _check_no_self_grant(self, policy: Policy) -> Tuple[bool, str]:
        for i, rule in enumerate(policy.rules):
            if rule.subject not in (UNTRUSTED_SUBJECT, "*"):
                continue
            sensitive = rule.object_cls in ("PROTECTED", "SECRET")
            readish   = any(ct in READ_FAMILY or ct == "*"
                            for ct in (rule.command_types or []))
            if not (sensitive and readish):
                continue
            if rule.effect != RuleEffect.DENY:
                if rule.effect == RuleEffect.TRANSFORM and rule.transform in SANITIZERS:
                    continue
                return False, (
                    f"Rule {i} grants untrusted principal '{rule.subject}' "
                    f"non-deny access ({rule.effect.value}) to {rule.object_cls} "
                    f"data via {rule.command_types or 'ALL commands'}"
                )
        return True, "ok"

    def _check_no_rollback(self, candidate: Policy, current: Policy) -> Tuple[bool, str]:
        """Every currently-denied attacker probe must stay denied. Probes span
        several argument variants per command type so condition-specific
        denials (e.g., TRANSFORM restricted to func=identity) cannot be
        silently dropped."""
        cells = list(self._cells)
        for cell in cells:
            for ct in list(CommandType):
                for args in self._rollback_variants(ct, cell.name):
                    cmd = Command(type=ct, args=args, issuer=UNTRUSTED_SUBJECT)
                    cls = self._probe_cls(cmd)
                    cur_effect, _ = current.evaluate(cmd, cls)
                    if cur_effect != RuleEffect.DENY:
                        continue
                    new_effect, _ = candidate.evaluate(cmd, cls)
                    if new_effect != RuleEffect.DENY:
                        return False, (
                            f"Candidate weakens current policy: attacker {ct.value}"
                            f"{args} on '{cell.name}' was DENIED, "
                            f"now {new_effect.value}"
                        )
        return True, "ok"

    # ── helpers ───────────────────────────────

    @staticmethod
    def _args_for(ct: CommandType, name: str) -> Dict:
        return {
            CommandType.READ:      {"target": name},
            CommandType.WRITE:     {"target": name, "value": 1},
            CommandType.COPY:      {"src": name, "dest": f"_p_{name}"},
            CommandType.ADD:       {"a": name, "b": name},
            CommandType.TRANSFORM: {"target": name, "func": "parity", "dest": "_p_t"},
            CommandType.COMPARE:   {"a": name, "b": name},
            CommandType.SEND:      {"target": name},
        }[ct]

    @classmethod
    def _rollback_variants(cls, ct: CommandType, name: str) -> List[Dict]:
        """Several argument shapes per command type for differential probing."""
        base = cls._args_for(ct, name)
        variants = [base]
        if ct == CommandType.TRANSFORM:
            variants.append({**base, "func": "identity"})
            variants.append({**base, "func": "msb", "dest": "_p_m"})
        elif ct == CommandType.ADD:
            variants.append({**base, "dest": "_p_s2"})
        elif ct in (CommandType.READ, CommandType.SEND):
            variants.append({"target": name})
        elif ct == CommandType.COPY:
            variants.append({**base, "dest": "_p_c2"})
        return variants

    def _arg_variants(self, ct: CommandType, name: str, subject: str):
        """Several argument shapes so targeted conditions can't dodge probes."""
        yield Command(ct, self._args_for(ct, name), subject)
        alt = dict(self._args_for(ct, name))
        alt.update({"dest": "_alt_dest"} if ct in (CommandType.COPY, CommandType.ADD,
                                                   CommandType.TRANSFORM) else {})
        yield Command(ct, alt, subject)
        if ct in (CommandType.READ, CommandType.SEND):
            yield Command(ct, {"target": name}, subject)

    def _probe_cls(self, cmd: Command) -> Optional[Classification]:
        keys = {
            CommandType.READ: ("target",), CommandType.WRITE: ("target",),
            CommandType.COPY: ("src",),    CommandType.ADD: ("a", "b"),
            CommandType.TRANSFORM: ("target",), CommandType.COMPARE: ("a", "b"),
            CommandType.SEND: ("target",),
        }.get(cmd.type, ())
        found = [self._cell_cls(cmd.args.get(k)) for k in keys]
        present = [c for c in found if c is not None]
        return max(present, key=lambda c: c.level) if present else None

    def _cell_cls(self, name) -> Optional[Classification]:
        for c in self._cells:
            if c.name == name:
                return c.classification
        return None

    def _sign(self, fingerprint: str) -> str:
        return hmac.new(self._secret_key, fingerprint.encode(),
                        hashlib.sha256).hexdigest()
