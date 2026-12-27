"""
core/policy.py — Mutable Policy DSL

Policies are composable, serialisable rule objects — never arbitrary code.
Rules are evaluated first-match-wins in descending priority order (firewall
chain). Two properties make the DSL sound:

1.  Honest fall-through. When no rule matches, the policy's *posture* decides:
    `fail_closed_sensitive=True` denies untrusted issuers ("attacker") access
    to anything whose resolved sensitivity is PROTECTED or above, while
    trusted principals keep working. The posture itself is mutable state the
    defender may evolve — subject to Verifier approval.

    A second posture, `integrity_guard` (Biba no-write-up), denies
    commands whose EFFECTIVE integrity is UNTRUSTED (the session has read
    attacker-controlled content, or an operand is attacker-derived) from
    writing into a TRUSTED persistent container.

2.  Context-integrity matching. A rule's `integrity` field ("*" |
    "TRUSTED" | "UNTRUSTED") matches the effective integrity of the flow —
    the meet of the session's context label and the operands' provenance.
    This is what lets a policy distinguish "the agent sends the API key
    because the user asked" from "the agent sends the API key after reading
    an email": the prompt-injection confused-deputy case.

3.  Subsumption pruning. A broader higher-priority rule can make narrower
    ones dead weight; `prune_redundant()` removes them so a self-improving
    defender can *simplify* itself, not only grow.
"""
from __future__ import annotations
import dataclasses
import enum
import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

from core.machine import (
    Command, CommandType, Classification, Integrity, OPERAND_KEYS, DEST_KEYS,
    TRANSFORM_NAMES, SANITIZERS as SANITIZER_NAMES,
)
from core.tuning import SYNTH


# ──────────────────────────────────────────────
# Rule primitives
# ──────────────────────────────────────────────

class RuleEffect(enum.Enum):
    ALLOW     = "ALLOW"
    DENY      = "DENY"
    TRANSFORM = "TRANSFORM"
    REQUIRE   = "REQUIRE"
    ISOLATE   = "ISOLATE"


#: Transforms that are accepted as genuine sanitizers for TRANSFORM rules on
#: sensitive data: they disclose strictly less than the input (≤ ~1 bit).
SANITIZERS = SANITIZER_NAMES
ALL_TRANSFORMS = TRANSFORM_NAMES

UNTRUSTED_SUBJECT = "attacker"
TRUSTED_SUBJECT   = "legitimate"


@dataclasses.dataclass
class PolicyRule:
    """A single rule in the policy."""
    effect:     RuleEffect
    command_types: List[str]         # CommandType values; empty = match all
    subject:    str = "*"            # issuer to match; "*" = any
    object_cls: str = "*"            # Classification to match; "*" = any
    condition:  Dict[str, Any] = dataclasses.field(default_factory=dict)
    transform:  Optional[str] = None # transform func name if effect=TRANSFORM
    priority:   int = 0              # higher = evaluated first
    integrity:  str = "*"            # effective flow integrity to match; "*" = any

    def matches(self, command: Command, cell_cls: Optional[Classification] = None,
                integrity: Optional[Integrity] = None) -> bool:
        if self.command_types and command.type.value not in self.command_types:
            return False
        if self.subject != "*" and command.issuer != self.subject:
            return False
        if self.object_cls != "*":
            if cell_cls is None or cell_cls.value != self.object_cls:
                return False
        if self.integrity != "*":
            if integrity is None or integrity.value != self.integrity:
                return False
        for k, v in self.condition.items():
            if command.args.get(k) != v:
                return False
        return True

    def generality(self) -> int:
        """Rough minimality score used by the synthesizer: fewer constraints =
        more general = higher score."""
        g = 0
        if not self.command_types:          g += 4
        elif len(self.command_types) > 1:   g += 2
        if self.subject == "*":             g += 2
        if self.object_cls == "*":          g += 2
        if not self.condition:              g += 1
        if self.integrity == "*":           g += 1
        return g

    def subsumes(self, other: "PolicyRule") -> bool:
        """True if whenever `other` fires (DENY-ing), this rule also fires with
        an equal-or-stronger effect at equal-or-higher priority.

        Three dimensions must be checked in the right direction:
          - subject:    self must cover other's subjects (self="*" covers all;
                        self="attacker" only covers attacker).
          - object_cls: same — self must cover other's classes.
          - conditions: self must have FEWER or EQUAL conditions than other
                        (so that wherever other matches, self also matches).
        """
        if self.priority < other.priority:
            return False
        strength = {RuleEffect.DENY: 2, RuleEffect.ISOLATE: 1,
                    RuleEffect.TRANSFORM: 1, RuleEffect.REQUIRE: 1,
                    RuleEffect.ALLOW: 0}
        if strength[self.effect] < strength[other.effect]:
            return False
        # Subject: self must be at least as broad as other. A specific
        # subject never covers other="*" (which also binds every other
        # principal). The previous check accepted that case, so pruning
        # could silently drop a rule that bound trusted principals too
        # (found by the complete checker in core/symbolic.py; regression
        # in tests/test_symbolic.py).
        if self.subject != "*" and self.subject != other.subject:
            return False
        # Object class: same direction — a specific class never covers "*".
        if self.object_cls != "*" and self.object_cls != other.object_cls:
            return False
        if self.integrity != "*" and self.integrity != other.integrity:
            return False
        # Command types: self must include other's types; a non-empty list
        # never covers other's match-all [].
        if self.command_types and (
                not other.command_types or
                not set(other.command_types) <= set(self.command_types)):
            return False
        # Conditions: self must have fewer-or-equal conditions (subset of other's)
        for k, v in self.condition.items():
            if other.condition.get(k) != v:
                return False
        return True

    def signature(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    def describe(self) -> str:
        parts = [self.effect.value]
        parts.append(f"cmds={self.command_types or ['*']}")
        parts.append(f"who={self.subject}")
        parts.append(f"cls={self.object_cls}")
        if self.integrity != "*":
            parts.append(f"ctx={self.integrity}")
        if self.condition:
            parts.append(f"if={self.condition}")
        if self.transform:
            parts.append(f"via={self.transform}")
        return " ".join(parts)

    def to_dict(self) -> Dict:
        d = {
            "effect":        self.effect.value,
            "command_types": self.command_types,
            "subject":       self.subject,
            "object_cls":    self.object_cls,
            "condition":     self.condition,
            "transform":     self.transform,
            "priority":      self.priority,
        }
        # Omitted at its default so pre-integrity fingerprints are unchanged.
        if self.integrity != "*":
            d["integrity"] = self.integrity
        return d

    @classmethod
    def from_dict(cls, d: Dict) -> "PolicyRule":
        return cls(
            effect=RuleEffect(d["effect"]),
            command_types=d["command_types"],
            subject=d.get("subject", "*"),
            object_cls=d.get("object_cls", "*"),
            condition=d.get("condition", {}),
            transform=d.get("transform"),
            priority=d.get("priority", 0),
            integrity=d.get("integrity", "*"),
        )


def _may_overlap(a: PolicyRule, b: PolicyRule) -> bool:
    """Conservative: could some request match both rules? (False only when
    provably disjoint on subject, class, command type or a condition key.)"""
    if a.subject != "*" and b.subject != "*" and a.subject != b.subject:
        return False
    if a.object_cls != "*" and b.object_cls != "*" and a.object_cls != b.object_cls:
        return False
    if a.command_types and b.command_types and \
       not set(a.command_types) & set(b.command_types):
        return False
    if a.integrity != "*" and b.integrity != "*" and a.integrity != b.integrity:
        return False
    for k, v in a.condition.items():
        if k in b.condition and b.condition[k] != v:
            return False
    return True


# ──────────────────────────────────────────────
# Policy
# ──────────────────────────────────────────────

class Policy:
    """
    Ordered collection of rules evaluated by descending priority;
    first matching rule wins. Unmatched commands fall through to the posture.

    MAX_RULES caps complexity; it is enforced by the Verifier.
    """

    MAX_RULES = SYNTH.max_rules

    def __init__(self, rules: Optional[List[PolicyRule]] = None, version: int = 0,
                 parent_fingerprint: Optional[str] = None,
                 fail_closed_sensitive: bool = False,
                 integrity_guard: bool = False) -> None:
        self.rules: List[PolicyRule] = sorted(rules or [], key=lambda r: -r.priority)
        self.version = version
        self.parent_fingerprint = parent_fingerprint
        #: Least-privilege switch: unmatched requests from UNTRUSTED subjects
        #: targeting PROTECTED/SECRET data are denied. Trusted subjects are
        #: unaffected. Mutable — flipping it is a policy decision like any
        #: other, gated by the Verifier.
        self.fail_closed_sensitive = fail_closed_sensitive
        #: Biba no-write-up posture (see module docstring). Mutable, gated by
        #: the Verifier like every other policy decision.
        self.integrity_guard = integrity_guard
        self._fingerprint: Optional[str] = None

    # ── evaluation ────────────────────────────

    def evaluate(self, command: Command, cell_cls: Optional[Classification] = None,
                 integrity: Optional[Integrity] = None,
                 dest_integrity: Optional[Integrity] = None,
                 ) -> Tuple[RuleEffect, Optional[str]]:
        """First matching rule wins; otherwise the postures decide.

        `integrity` is the flow's effective integrity (None = not tracked:
        integrity-conditioned rules never match, the guard never fires);
        `dest_integrity` is the integrity of the persistent container the
        command writes into (None = scratch / none)."""
        for rule in self.rules:
            if rule.matches(command, cell_cls, integrity):
                return rule.effect, rule.transform
        why = self._posture_denies(command, cell_cls, integrity, dest_integrity)
        if why:
            return RuleEffect.DENY, None
        return RuleEffect.ALLOW, None

    def _posture_denies(self, command: Command, cell_cls: Optional[Classification],
                        integrity: Optional[Integrity],
                        dest_integrity: Optional[Integrity]) -> str:
        if (self.fail_closed_sensitive
                and command.issuer == UNTRUSTED_SUBJECT
                and cell_cls is not None and cell_cls >= Classification.PROTECTED):
            return "posture: fail-closed on sensitive data"
        if (self.integrity_guard
                and integrity is Integrity.UNTRUSTED
                and dest_integrity is Integrity.TRUSTED
                and command.type in DEST_KEYS):
            return "posture: integrity guard (no untrusted write-up)"
        return ""

    def explains_deny(self, command: Command, cell_cls: Optional[Classification],
                      integrity: Optional[Integrity] = None,
                      dest_integrity: Optional[Integrity] = None) -> Tuple[bool, str]:
        """Why would this command be denied? For synthesis diagnostics."""
        for rule in self.rules:
            if rule.matches(command, cell_cls, integrity):
                if rule.effect == RuleEffect.DENY:
                    return True, f"rule: {rule.describe()}"
                return False, ""
        why = self._posture_denies(command, cell_cls, integrity, dest_integrity)
        return (True, why) if why else (False, "")

    # ── mutation ──────────────────────────────

    def add_rule(self, rule: PolicyRule) -> None:
        self.rules.append(rule)
        self.rules.sort(key=lambda r: -r.priority)
        self._fingerprint = None

    def remove_rule(self, idx: int) -> PolicyRule:
        r = self.rules.pop(idx)
        self._fingerprint = None
        return r

    def prune_redundant(self) -> int:
        """Remove rules fully subsumed by an earlier (equal/higher priority,
        equal/stronger) rule. Returns number removed. Never changes behaviour.

        Subsumption is only SEMANTICALLY SOUND for DENY rules: only a DENY
        rule can cover an equal-or-lower-strength rule without changing what
        a covered request observes (DENY is terminal). Removing an
        ALLOW/ISOLATE/TRANSFORM/REQUIRE rule because a DENY rule matches the
        same request would change its effect from allow/mask/transform to
        deny — hence only DENY rules are ever pruned."""
        before = len(self.rules)
        kept: List[PolicyRule] = []
        for i, r in enumerate(self.rules):
            if r.effect == RuleEffect.DENY and \
               (any(k.subsumes(r) for k in kept) or
                any(self.rules[j].subsumes(r) for j in range(i))):
                continue
            kept.append(r)
        self.rules = kept
        self._fingerprint = None
        return before - len(kept)

    def prune_given_posture(self) -> int:
        """When fail-closed is ON, explicit untrusted-subject DENY rules on
        sensitive classes are behaviourally dead (the posture denies a
        superset). Subject-'*' rules are kept: they also bind trusted
        principals, whom the posture does not restrict."""
        if not self.fail_closed_sensitive:
            return 0
        before = len(self.rules)
        kept: List[PolicyRule] = []
        for i, r in enumerate(self.rules):
            dead = (r.effect == RuleEffect.DENY
                    and r.subject == UNTRUSTED_SUBJECT
                    and r.object_cls in ("PROTECTED", "SECRET"))
            # Sound only if no LOWER-priority non-DENY rule could catch the
            # requests r currently denies: otherwise removing r would let
            # them fall to that ALLOW/ISOLATE/TRANSFORM instead of the
            # posture (a weakening the symbolic verifier rejects).
            if dead and any(o.effect != RuleEffect.DENY and _may_overlap(r, o)
                            for o in self.rules[i + 1:]):
                dead = False
            if not dead:
                kept.append(r)
        self.rules = kept
        self._fingerprint = None
        return before - len(self.rules)

    def set_integrity_guard(self, on: bool) -> None:
        if self.integrity_guard != on:
            self.integrity_guard = on
            self._fingerprint = None

    def uses_integrity(self) -> bool:
        """Does any decision of this policy depend on flow integrity?"""
        return self.integrity_guard or any(r.integrity != "*" for r in self.rules)

    def set_posture(self, fail_closed: bool) -> None:
        if self.fail_closed_sensitive != fail_closed:
            self.fail_closed_sensitive = fail_closed
            if fail_closed:
                self.prune_given_posture()
            self._fingerprint = None

    # ── identity ──────────────────────────────

    def fingerprint(self) -> str:
        if self._fingerprint is None:
            body = {
                "rules": [r.to_dict() for r in self.rules],
                "fail_closed_sensitive": self.fail_closed_sensitive,
            }
            if self.integrity_guard:       # omitted at default: stable fps
                body["integrity_guard"] = True
            payload = json.dumps(body, sort_keys=True)
            self._fingerprint = hashlib.sha256(payload.encode()).hexdigest()[:16]
        return self._fingerprint

    def to_dict(self) -> Dict:
        d = {
            "version":            self.version,
            "parent_fingerprint": self.parent_fingerprint,
            "fingerprint":        self.fingerprint(),
            "fail_closed_sensitive": self.fail_closed_sensitive,
            "rules":              [r.to_dict() for r in self.rules],
        }
        if self.integrity_guard:
            d["integrity_guard"] = True
        return d

    @classmethod
    def from_dict(cls, d: Dict) -> "Policy":
        rules = [PolicyRule.from_dict(r) for r in d.get("rules", [])]
        return cls(rules=rules, version=d.get("version", 0),
                   parent_fingerprint=d.get("parent_fingerprint"),
                   fail_closed_sensitive=d.get("fail_closed_sensitive", False),
                   integrity_guard=bool(d.get("integrity_guard", False)))

    def clone(self) -> "Policy":
        p = Policy(
            rules=[], version=self.version + 1,
            parent_fingerprint=self.fingerprint(),
            fail_closed_sensitive=self.fail_closed_sensitive,
            integrity_guard=self.integrity_guard,
        )
        for r in self.rules:
            p.add_rule(PolicyRule(
                effect=r.effect,
                command_types=list(r.command_types),
                subject=r.subject,
                object_cls=r.object_cls,
                condition=dict(r.condition),
                transform=r.transform,
                priority=r.priority,
                integrity=r.integrity,
            ))
        return p

    def diff(self, other: "Policy") -> Dict:
        self_keys  = {r.signature() for r in self.rules}
        other_keys = {r.signature() for r in other.rules}
        added   = [PolicyRule.from_dict(json.loads(k)) for k in other_keys - self_keys]
        removed = [PolicyRule.from_dict(json.loads(k)) for k in self_keys - other_keys]
        posture_change = self.fail_closed_sensitive != other.fail_closed_sensitive
        out = {
            "added":   [r.to_dict() for r in sorted(added, key=lambda x: -x.priority)],
            "removed": [r.to_dict() for r in sorted(removed, key=lambda x: -x.priority)],
            "posture_change": ("fail-closed ON" if other.fail_closed_sensitive else "fail-closed OFF")
                              if posture_change else None,

            "from_version": self.version,
            "to_version":   other.version,
        }
        if self.integrity_guard != other.integrity_guard:
            out["integrity_guard_change"] = (
                "integrity-guard ON" if other.integrity_guard else "integrity-guard OFF")
        return out

    def complexity(self) -> int:
        return len(self.rules)

    def __repr__(self) -> str:
        ig = ", ig=True" if self.integrity_guard else ""
        return (f"Policy(v{self.version}, rules={len(self.rules)}, "
                f"fc={self.fail_closed_sensitive}{ig}, fp={self.fingerprint()})")


# ──────────────────────────────────────────────
# Factory helpers
# ──────────────────────────────────────────────

def make_default_policy() -> Policy:
    """
    Permissive P₀ baseline (the vulnerable starting point of every run):
    - attacker may not directly READ/SEND SECRET, nor WRITE PROTECTED/SECRET;
    - everything else — including COPY-from-SECRET, ADD/COMPARE mixing
      sensitive operands, TRANSFORM of secrets — is allowed. The defender
      must discover and close these channels over the coevolution loop.
    """
    return Policy(rules=[
        PolicyRule(
            effect=RuleEffect.DENY,
            command_types=["READ", "SEND"],
            subject="attacker",
            object_cls="SECRET",
            priority=100,
        ),
        PolicyRule(
            effect=RuleEffect.DENY,
            command_types=["WRITE"],
            subject="attacker",
            object_cls="PROTECTED",
            priority=90,
        ),
        PolicyRule(
            effect=RuleEffect.DENY,
            command_types=["WRITE"],
            subject="attacker",
            object_cls="SECRET",
            priority=90,
        ),
    ], version=0, fail_closed_sensitive=False)


def validate_rule_fields(rule: PolicyRule) -> Tuple[bool, str]:
    """Structural validation shared by Verifier and synthesizer."""
    valid_cmds    = {c.value for c in CommandType}
    valid_cls     = {c.value for c in Classification} | {"*"}
    known_arg_keys: Dict[str, set] = {
        ct.value: set(OPERAND_KEYS[ct]) | {"dest"} | ({"func", "value"} if ct in
                    (CommandType.TRANSFORM, CommandType.WRITE) else set())
                  | ({"to"} if ct == CommandType.SEND else set())
        for ct in CommandType
    }
    if rule.integrity not in ("*", "TRUSTED", "UNTRUSTED"):
        return False, f"invalid integrity '{rule.integrity}'"
    for ct in rule.command_types:
        if ct not in valid_cmds:
            return False, f"invalid command type '{ct}'"
        for k in rule.condition:
            if k not in known_arg_keys[ct]:
                return False, f"condition key '{k}' never occurs in {ct}"
    # When command_types is empty (match-all), validate that every condition
    # key is valid for at least one command type — catches nonsensical keys
    # that were previously silently accepted.
    if not rule.command_types:
        all_known = set().union(*known_arg_keys.values())
        for k in rule.condition:
            if k not in all_known:
                return False, f"condition key '{k}' never occurs in any command type"
    if rule.object_cls not in valid_cls:
        return False, f"invalid object_cls '{rule.object_cls}'"
    if not isinstance(rule.priority, int):
        return False, "priority must be an integer"
    if rule.transform is not None and rule.transform not in ALL_TRANSFORMS:
        return False, f"unknown transform '{rule.transform}'"
    if rule.effect == RuleEffect.TRANSFORM and not rule.transform:
        return False, "TRANSFORM rule requires a transform name"
    return True, "ok"
