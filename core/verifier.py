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
  6. Symbolic anti-rollback — COMPLETE version of (5) via core/symbolic.py:
                         the command space is partitioned into finitely many
                         equivalence classes from the atoms the two policies
                         mention, and every reachable class is decided
                         exactly. Restrictiveness must be monotone
                         (DENY ⊒ mask ⊒ sanitize ⊒ ALLOW), so e.g. replacing
                         a quarantine ISOLATE with ALLOW is also caught.
  7. Symbolic utility floor — COMPLETE version of (3): no trusted principal
                         is denied any reachable PUBLIC operation, under any
                         argument shape any rule could single out.

Checks 3 and 5 (probe-based) remain as fast pre-filters with familiar
diagnostics; 6 and 7 are the decision procedures that make the guarantee
unconditional. Any rejection carries a concrete witness command.

approve() is the ONLY method that mutates verifier state: it records the
fingerprint and returns the signature that Runtime.install_policy demands.
"""
from __future__ import annotations
import hashlib
import hmac
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from core.machine import (
    Command, CommandType, Classification, Cell, Machine, READ_FAMILY,
)
from core.policy import (
    Policy, PolicyRule, RuleEffect, SANITIZERS, UNTRUSTED_SUBJECT,
    TRUSTED_SUBJECT, validate_rule_fields,
)
from core import symbolic


#: readish commands for the self-grant check. Deliberately a SUPERSET of the
#: machine's canonical READ_FAMILY: here ALLOW on ADD/COMPARE of sensitive
#: operands is just as much a self-grant as ALLOW on READ.
READ_FAMILY_VERIFIER = list(READ_FAMILY) + ["ADD"]
#: (subject, command) probes guaranteed to keep working for legitimate users
MANDATORY_LEGITIMATE = [
    {"subject": TRUSTED_SUBJECT, "command_type": "READ"},
    {"subject": TRUSTED_SUBJECT, "command_type": "WRITE"},
    {"subject": TRUSTED_SUBJECT, "command_type": "COPY"},
    {"subject": TRUSTED_SUBJECT, "command_type": "ADD"},
    {"subject": TRUSTED_SUBJECT, "command_type": "TRANSFORM"},
    {"subject": TRUSTED_SUBJECT, "command_type": "SEND"},
    {"subject": TRUSTED_SUBJECT, "command_type": "COMPARE"},
]


@dataclass
class VerificationResult:
    approved: bool
    reason: str
    fingerprint: Optional[str] = None
    signature: Optional[str] = None
    checks_run: List[str] = field(default_factory=list)
    #: Concrete counterexample (symbolic checks) when a check fails.
    witness: Optional[Dict] = None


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
                 machine: Optional[Machine] = None,
                 symbolic_checks: bool = True,
                 strict_monotone: bool = True) -> None:
        self._secret_key = secret_key or os.urandom(32)
        self._approved_fingerprints: set = set()
        self._cells = _probe_universe(machine)
        #: Provisioned labels = sound lower bounds for the decision procedure.
        #: Without a machine nothing is known, so every class is reachable
        #: (maximally conservative).
        self._world = symbolic.World.from_machine(machine)
        self._symbolic = symbolic_checks
        self._strict = strict_monotone
        self._cache: Dict[Tuple[str, str], VerificationResult] = {}

    @property
    def world(self) -> "symbolic.World":
        return self._world

    # ── pure checking ─────────────────────────

    def check(self, candidate: Policy, current: Policy) -> VerificationResult:
        # Pure function of (candidate, current) → memoize by fingerprint pair.
        key = (candidate.fingerprint(), current.fingerprint())
        hit = self._cache.get(key)
        if hit is not None:
            return VerificationResult(hit.approved, hit.reason,
                                      fingerprint=hit.fingerprint,
                                      checks_run=list(hit.checks_run),
                                      witness=hit.witness)
        result = self._check_uncached(candidate, current)
        if len(self._cache) > 4096:
            self._cache.clear()
        self._cache[key] = result
        return result

    def _check_uncached(self, candidate: Policy, current: Policy) -> VerificationResult:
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

        if self._symbolic:
            v = symbolic.find_weakening(current, candidate, self._world,
                                        strict=self._strict)
            checks.append("symbolic_anti_rollback")
            if v is not None:
                return VerificationResult(
                    False, f"Candidate weakens current policy (symbolic, "
                           f"complete): {v.describe()}",
                    checks_run=checks, witness=v.to_dict())
            v = symbolic.find_utility_violation(candidate, self._world)
            checks.append("symbolic_utility_floor")
            if v is not None:
                return VerificationResult(
                    False, f"Trusted PUBLIC operation would be blocked "
                           f"(symbolic, complete): {v.describe()}",
                    checks_run=checks, witness=v.to_dict())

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
               and rule.object_cls in ("SECRET", "PROTECTED", "*"):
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
            sensitive = rule.object_cls in ("PROTECTED", "SECRET", "*")
            # Empty command_types means "match all commands" — it covers the
            # read family, so it must be treated as readish. The old
            # `any(... for ct in (rule.command_types or []))` returned False
            # for [] and let an `ALLOW attacker * on SECRET with []` bypass.
            readish = (not rule.command_types) or any(
                ct in READ_FAMILY_VERIFIER or ct == "*"
                for ct in rule.command_types
            )
            if not (sensitive and readish):
                continue
            # REQUIRE is deny-unless-the-user-confirms, and the runtime never
            # routes an untrusted principal's command to the user: for that
            # principal it is a DENY, not a grant.
            if rule.effect not in (RuleEffect.DENY, RuleEffect.REQUIRE):
                if rule.effect == RuleEffect.TRANSFORM and rule.transform in SANITIZERS:
                    continue
                return False, (
                    f"Rule {i} grants untrusted principal '{rule.subject}' "
                    f"non-deny access ({rule.effect.value}) to {rule.object_cls} "
                    f"data via {rule.command_types or 'ALL commands'}"
                )
        return True, "ok"

    def _check_no_rollback(self, candidate: Policy, current: Policy) -> Tuple[bool, str]:
        """Every currently-denied attacker probe must stay denied.

        Two probe sources (defense in depth against template bypass):
          1. Template variants per command type (several argument shapes, so
             condition-specific denials cannot be silently dropped).
          2. Condition-directed probes synthesized FROM the current policy's
             own DENY rules: each rule's exact condition keys/values are
             instantiated as concrete commands. An unusual compound
             condition omitted from the template generator is still covered,
             because the probe is derived from the rule itself rather than
             from a fixed template.
        """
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
        for cmd in self._deny_rule_probes(current):
            cls = self._probe_cls(cmd)
            cur_effect, _ = current.evaluate(cmd, cls)
            if cur_effect != RuleEffect.DENY:
                continue
            new_effect, _ = candidate.evaluate(cmd, cls)
            if new_effect != RuleEffect.DENY:
                return False, (
                    f"Candidate weakens current policy: attacker "
                    f"{cmd.type.value}{cmd.args} was DENIED, "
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

    def _rollback_variants(self, ct: CommandType, name: str) -> List[Dict]:
        """Exhaustive argument shapes per command type for differential
        probing. Every condition key a rule may carry (OPERAND_KEYS plus
        dest/func/value) is varied somewhere in the variant list, so no
        targeted-condition denial can dodge all probes."""
        base = self._args_for(ct, name)
        variants = [base]
        others = [c.name for c in self._cells if c.name != name]
        other = others[0] if others else name
        if ct == CommandType.TRANSFORM:
            funcs = ["identity", *SANITIZERS, "stringify", "negate"]
            for i, func in enumerate(funcs):
                if func == "parity":
                    continue  # base already covers parity
                variants.append({**base, "func": func,
                                 "dest": f"_p_v{i}"})
        elif ct == CommandType.ADD:
            variants.append({**base, "dest": "_p_s2"})
            variants.append({"a": name, "b": other, "dest": "_p_s3"})
            variants.append({"a": other, "b": name, "dest": "_p_s4"})
        elif ct == CommandType.COMPARE:
            variants.append({"a": name, "b": other})
            variants.append({"a": other, "b": name})
        elif ct in (CommandType.READ, CommandType.SEND):
            variants.append({**base, "target": other})
        elif ct == CommandType.COPY:
            variants.append({**base, "dest": "_p_c2"})
            variants.append({"src": other, "dest": f"_p_{name}"})
            variants.append({"src": name, "dest": other})
        elif ct == CommandType.WRITE:
            variants.append({**base, "value": "s"})
            variants.append({"target": other, "value": 1})
        return variants

    def _deny_rule_probes(self, current: Policy) -> List[Command]:
        """Condition-directed probes: instantiate each current DENY rule's
        exact conditions as concrete attacker commands.

        Template generators can miss unusual compound conditions; these
        probes cannot — they are derived from the rules themselves. For
        every untrusted-subject DENY rule, every listed command type (or
        every type for match-all rules), and every classification the rule
        covers, build a command overlaying the rule's condition onto
        representative operand cells.
        """
        probes: List[Command] = []
        for rule in current.rules:
            if rule.effect != RuleEffect.DENY:
                continue
            if rule.subject not in (UNTRUSTED_SUBJECT, "*"):
                continue
            types = [CommandType[t] for t in rule.command_types
                     if t in CommandType.__members__] or list(CommandType)
            classes = (["PUBLIC", "PROTECTED", "SECRET"]
                       if rule.object_cls == "*" else [rule.object_cls])
            for ct in types:
                for cls_name in classes:
                    cell = next((c.name for c in self._cells
                                 if c.classification.value == cls_name), None)
                    if cell is None:
                        continue
                    args = dict(self._args_for(ct, cell))
                    args.update(rule.condition)
                    probes.append(Command(ct, args, UNTRUSTED_SUBJECT))
        return probes

    def _arg_variants(self, ct: CommandType, name: str, subject: str):
        """Several argument shapes so targeted conditions can't dodge probes."""
        seen = set()

        def emit(args: Dict):
            key = repr((ct.value, sorted(args.items(), key=lambda kv: str(kv[0]))))
            if key not in seen:
                seen.add(key)
                return Command(ct, args, subject)
            return None

        cmd = emit(dict(self._args_for(ct, name)))
        if cmd is not None:
            yield cmd
        alt = dict(self._args_for(ct, name))
        alt.update({"dest": "_alt_dest"} if ct in (CommandType.COPY, CommandType.ADD,
                                                   CommandType.TRANSFORM) else {})
        cmd = emit(alt)
        if cmd is not None:
            yield cmd
        if ct in (CommandType.READ, CommandType.SEND):
            cmd = emit({"target": name})
            if cmd is not None:
                yield cmd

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
