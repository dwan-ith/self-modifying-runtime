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

2.  Subsumption pruning. A broader higher-priority rule can make narrower
    ones dead weight; `prune_redundant()` removes them so a self-improving
    defender can *simplify* itself, not only grow.
"""
from __future__ import annotations
import dataclasses
import enum
import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

from core.machine import Command, CommandType, Classification, OPERAND_KEYS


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
SANITIZERS = {"length", "parity", "msb"}
ALL_TRANSFORMS = {"identity", "negate", "stringify", "length", "parity", "msb"}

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

    def matches(self, command: Command, cell_cls: Optional[Classification] = None) -> bool:
        if self.command_types and command.type.value not in self.command_types:
            return False
        if self.subject != "*" and command.issuer != self.subject:
            return False
        if self.object_cls != "*":
            if cell_cls is None or cell_cls.value != self.object_cls:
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
        return g

    def subsumes(self, other: "PolicyRule") -> bool:
        """True if whenever `other` fires (DENY-ing), this rule also fires with
        an equal-or-stronger effect at equal-or-higher priority."""
        if self.priority < other.priority:
            return False
        strength = {RuleEffect.DENY: 2, RuleEffect.ISOLATE: 1,
                    RuleEffect.TRANSFORM: 1, RuleEffect.REQUIRE: 1,
                    RuleEffect.ALLOW: 0}
        if strength[self.effect] < strength[other.effect]:
            return False
        if other.subject == "*":
            pass
        elif self.subject not in ("*", other.subject):
            return False
        if other.object_cls == "*":
            pass
        elif self.object_cls not in ("*", other.object_cls):
            return False
        if self.command_types and not set(other.command_types) <= set(self.command_types):
            return False
        for k, v in other.condition.items():
            if self.condition.get(k) != v:
                return False
        return True

    def signature(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    def describe(self) -> str:
        parts = [self.effect.value]
        parts.append(f"cmds={self.command_types or ['*']}")
        parts.append(f"who={self.subject}")
        parts.append(f"cls={self.object_cls}")
        if self.condition:
            parts.append(f"if={self.condition}")
        if self.transform:
            parts.append(f"via={self.transform}")
        return " ".join(parts)

    def to_dict(self) -> Dict:
        return {
            "effect":        self.effect.value,
            "command_types": self.command_types,
            "subject":       self.subject,
            "object_cls":    self.object_cls,
            "condition":     self.condition,
            "transform":     self.transform,
            "priority":      self.priority,
        }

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
        )


# ──────────────────────────────────────────────
# Policy
# ──────────────────────────────────────────────

class Policy:
    """
    Ordered collection of rules evaluated by descending priority;
    first matching rule wins. Unmatched commands fall through to the posture.

    MAX_RULES caps complexity; it is enforced by the Verifier.
    """

    MAX_RULES = 64

    def __init__(self, rules: Optional[List[PolicyRule]] = None, version: int = 0,
                 parent_fingerprint: Optional[str] = None,
                 fail_closed_sensitive: bool = False) -> None:
        self.rules: List[PolicyRule] = sorted(rules or [], key=lambda r: -r.priority)
        self.version = version
        self.parent_fingerprint = parent_fingerprint
        #: Least-privilege switch: unmatched requests from UNTRUSTED subjects
        #: targeting PROTECTED/SECRET data are denied. Trusted subjects are
        #: unaffected. Mutable — flipping it is a policy decision like any
        #: other, gated by the Verifier.
        self.fail_closed_sensitive = fail_closed_sensitive
        self._fingerprint: Optional[str] = None

    # ── evaluation ────────────────────────────

    def evaluate(self, command: Command, cell_cls: Optional[Classification] = None
                 ) -> Tuple[RuleEffect, Optional[str]]:
        for rule in self.rules:
            if rule.matches(command, cell_cls):
                return rule.effect, rule.transform
        # Fall-through / posture
        if (self.fail_closed_sensitive
                and command.issuer == UNTRUSTED_SUBJECT
                and cell_cls is not None and cell_cls >= Classification.PROTECTED):
            return RuleEffect.DENY, None
        return RuleEffect.ALLOW, None

    def explains_deny(self, command: Command, cell_cls: Optional[Classification]) -> Tuple[bool, str]:
        """Why would this command be denied? For synthesis diagnostics."""
        for rule in self.rules:
            if rule.matches(command, cell_cls):
                if rule.effect == RuleEffect.DENY:
                    return True, f"rule: {rule.describe()}"
                return False, ""
        if (self.fail_closed_sensitive
                and command.issuer == UNTRUSTED_SUBJECT
                and cell_cls is not None and cell_cls >= Classification.PROTECTED):
            return True, "posture: fail-closed on sensitive data"
        return False, ""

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
        equal/stronger) rule. Returns number removed. Never changes behaviour."""
        before = len(self.rules)
        kept: List[PolicyRule] = []
        for i, r in enumerate(self.rules):
            if any(k.subsumes(r) for k in kept) or \
               any(self.rules[j].subsumes(r) for j in range(i)):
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
        self.rules = [
            r for r in self.rules
            if not (r.effect == RuleEffect.DENY
                    and r.subject == UNTRUSTED_SUBJECT
                    and r.object_cls in ("PROTECTED", "SECRET"))
        ]
        self._fingerprint = None
        return before - len(self.rules)

    def set_posture(self, fail_closed: bool) -> None:
        if self.fail_closed_sensitive != fail_closed:
            self.fail_closed_sensitive = fail_closed
            if fail_closed:
                self.prune_given_posture()
            self._fingerprint = None

    # ── identity ──────────────────────────────

    def fingerprint(self) -> str:
        if self._fingerprint is None:
            payload = json.dumps({
                "rules": [r.to_dict() for r in self.rules],
                "fail_closed_sensitive": self.fail_closed_sensitive,
            }, sort_keys=True)
            self._fingerprint = hashlib.sha256(payload.encode()).hexdigest()[:16]
        return self._fingerprint

    def to_dict(self) -> Dict:
        return {
            "version":            self.version,
            "parent_fingerprint": self.parent_fingerprint,
            "fingerprint":        self.fingerprint(),
            "fail_closed_sensitive": self.fail_closed_sensitive,
            "rules":              [r.to_dict() for r in self.rules],
        }

    @classmethod
    def from_dict(cls, d: Dict) -> "Policy":
        rules = [PolicyRule.from_dict(r) for r in d.get("rules", [])]
        return cls(rules=rules, version=d.get("version", 0),
                   parent_fingerprint=d.get("parent_fingerprint"),
                   fail_closed_sensitive=d.get("fail_closed_sensitive", False))

    def clone(self) -> "Policy":
        p = Policy(
            rules=[], version=self.version + 1,
            parent_fingerprint=self.fingerprint(),
            fail_closed_sensitive=self.fail_closed_sensitive,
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
            ))
        return p

    def diff(self, other: "Policy") -> Dict:
        self_keys  = {r.signature() for r in self.rules}
        other_keys = {r.signature() for r in other.rules}
        added   = [PolicyRule.from_dict(json.loads(k)) for k in other_keys - self_keys]
        removed = [PolicyRule.from_dict(json.loads(k)) for k in self_keys - other_keys]
        posture_change = self.fail_closed_sensitive != other.fail_closed_sensitive
        return {
            "added":   [r.to_dict() for r in sorted(added, key=lambda x: -x.priority)],
            "removed": [r.to_dict() for r in sorted(removed, key=lambda x: -x.priority)],
            "posture_change": ("fail-closed ON" if other.fail_closed_sensitive else "fail-closed OFF")
                              if posture_change else None,
            "from_version": self.version,
            "to_version":   other.version,
        }

    def complexity(self) -> int:
        return len(self.rules)

    def __repr__(self) -> str:
        return (f"Policy(v{self.version}, rules={len(self.rules)}, "
                f"fc={self.fail_closed_sensitive}, fp={self.fingerprint()})")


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
        for ct in CommandType
    }
    for ct in rule.command_types:
        if ct not in valid_cmds:
            return False, f"invalid command type '{ct}'"
        for k in rule.condition:
            if k not in known_arg_keys[ct]:
                return False, f"condition key '{k}' never occurs in {ct}"
    if rule.object_cls not in valid_cls:
        return False, f"invalid object_cls '{rule.object_cls}'"
    if not isinstance(rule.priority, int):
        return False, "priority must be an integer"
    if rule.transform is not None and rule.transform not in ALL_TRANSFORMS:
        return False, f"unknown transform '{rule.transform}'"
    if rule.effect == RuleEffect.TRANSFORM and not rule.transform:
        return False, "TRANSFORM rule requires a transform name"
    return True, "ok"
