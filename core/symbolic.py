"""
core/symbolic.py — Complete (exhaustive) decision procedures for the policy DSL

The probe-based checks in core/verifier.py are *testing*: they evaluate a
policy on a finite set of hand-built commands, so a rule whose condition
nobody thought to probe can slip past. This module replaces testing with a
**decision procedure** that is sound *and* complete for the DSL.

Why a finite procedure exists
-----------------------------
`Policy.evaluate(cmd, cls, integrity, dest_integrity)` depends on exactly:

  1. the command type,
  2. the (verified) issuer,
  3. the resolved sensitivity `cls` (the runtime always passes a concrete
     PUBLIC / PROTECTED / SECRET — never None),
  4. for every condition `(k, v)` of every rule: whether `cmd.args[k] == v`,
  5. the flow's effective integrity (only if some rule or posture uses it),
  6. the integrity of the persistent destination (only under the
     integrity-guard posture).

So for each key `k` only the values *mentioned in some rule* matter; every
other value behaves identically (it equals none of them). Collapsing every
unmentioned value into a single symbol FRESH yields a finite partition of the
infinite command space into equivalence classes, and two commands in the same
class are evaluated identically by *every* policy built from the same atoms.
Enumerating one representative per class therefore decides any property of
the form "for all commands, P(evaluate₁(c), evaluate₂(c))" — exactly, with a
concrete counterexample witness on failure.

World constraints (soundness without false alarms)
--------------------------------------------------
Not every class is reachable: `READ target=SECRET` can never resolve to
PUBLIC in a world where SECRET is a provisioned SECRET cell. Persistent cells
can only move UP the lattice (COPY into a persistent cell joins labels,
relabel() refuses persistent cells), so a provisioned label is a sound LOWER
bound on the sensitivity of any command whose operand names that cell.
Unknown / FRESH operands (scratch, typos, attacker-created cells) are
unconstrained. The procedure therefore over-approximates the reachable set —
it never misses a reachable violation — while pruning the impossible states
that would otherwise reject honest candidates.

Integrity labels are monotone the other way (writes only lower them), so a
provisioned UNTRUSTED cell forces any flow reading it to UNTRUSTED, and the
untrusted principal's flows are always UNTRUSTED.

Notably this covers states the probe universe cannot: a PUBLIC dead-drop
whose label was upgraded to SECRET by a write-down is just the point
(READ, target=DEADDROP, SECRET), which the enumeration includes.

Public API
----------
  enumerate_points(policies, world, subjects)  — the finite partition
  find_weakening(current, candidate, world)    — complete anti-rollback
  find_utility_violation(policy, world)        — complete utility floor
  semantic_diff(p, q, world)                   — exact behavioural diff
  equivalent(p, q, world)                      — exact equivalence
  minimize(policy, world)                      — semantic rule minimization
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass
from typing import (Any, Dict, Iterable, Iterator, List, Mapping, Optional,
                    Sequence, Tuple)

from core.machine import (Classification, Command, CommandType, Integrity,
                          Machine, OPERAND_KEYS, DEST_KEYS)
from core.policy import (Policy, RuleEffect, SANITIZERS, TRUSTED_SUBJECT,
                         UNTRUSTED_SUBJECT)


# ──────────────────────────────────────────────
# Symbols
# ──────────────────────────────────────────────

class _Fresh:
    """The equivalence class of every value no rule mentions."""
    __slots__ = ()

    def __repr__(self) -> str:
        return "⊥"

    def __reduce__(self):              # keep the singleton across pickling
        return (_fresh, ())


FRESH = _Fresh()


def _fresh() -> _Fresh:
    return FRESH


#: Concrete stand-in for FRESH when a witness is rendered as a real Command.
FRESH_VALUE = "__sym_fresh__"
#: Concrete stand-in for "some principal no rule names".
FRESH_SUBJECT = "__sym_other_principal__"

LEVELS: Tuple[Classification, ...] = (
    Classification.PUBLIC, Classification.PROTECTED, Classification.SECRET)


#: Restrictiveness of an effect as observed by the ISSUER of the command —
#: higher = less disclosed. DENY/REQUIRE never execute; ISOLATE and
#: non-sanitizer TRANSFORM execute but mask delivery; a sanctioned sanitizer
#: releases ≤ 1 bit (budgeted); ALLOW delivers everything.
def restrictiveness(effect: RuleEffect, transform: Optional[str]) -> int:
    if effect in (RuleEffect.DENY, RuleEffect.REQUIRE):
        return 3
    if effect == RuleEffect.ISOLATE:
        return 2
    if effect == RuleEffect.TRANSFORM:
        return 1 if transform in SANITIZERS else 2
    return 0


# ──────────────────────────────────────────────
# World model
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class World:
    """Provisioned persistent-cell labels — sound lower bounds (see module
    docstring). An empty World means "no knowledge": every class reachable."""
    floors: Tuple[Tuple[str, Classification], ...] = ()
    #: provisioned integrity of persistent cells (an UPPER bound)
    ceilings: Tuple[Tuple[str, Integrity], ...] = ()

    @classmethod
    def from_machine(cls, machine: Optional[Machine]) -> "World":
        if machine is None:
            return cls()
        cells = machine.persistent_cells().items()
        return cls(tuple(sorted((n, c.classification) for n, c in cells)),
                   tuple(sorted((n, c.integrity) for n, c in cells)))

    @classmethod
    def from_labels(cls, labels: Mapping[str, str]) -> "World":
        return cls(tuple(sorted((n, Classification[v])
                                for n, v in labels.items())))

    def floor_of(self, name: Any) -> Optional[Classification]:
        for n, c in self.floors:
            if n == name:
                return c
        return None

    def ceiling_of(self, name: Any) -> Optional[Integrity]:
        for n, i in self.ceilings:
            if n == name:
                return i
        if self.floor_of(name) is not None:
            return Integrity.TRUSTED
        return None

    def is_persistent(self, name: Any) -> bool:
        return self.floor_of(name) is not None

    def to_dict(self) -> Dict[str, str]:
        return {n: c.value for n, c in self.floors}


# ──────────────────────────────────────────────
# Abstract points
# ──────────────────────────────────────────────

@dataclass(frozen=True)
class AbstractPoint:
    """One representative of an equivalence class of (command, cls)."""
    ctype: CommandType
    issuer: str
    cls: Classification
    args: Tuple[Tuple[str, Any], ...]
    integrity: Optional[Integrity] = None
    dest_integrity: Optional[Integrity] = None

    def command(self) -> Command:
        concrete = {k: (FRESH_VALUE if v is FRESH else v)
                    for k, v in self.args}
        return Command(self.ctype, concrete, self.issuer)

    def evaluate(self, policy: Policy) -> Tuple[RuleEffect, Optional[str]]:
        return policy.evaluate(self.command(), self.cls,
                               integrity=self.integrity,
                               dest_integrity=self.dest_integrity)

    def describe(self) -> str:
        shown = {k: ("<any other>" if v is FRESH else v) for k, v in self.args}
        who = "<any other principal>" if self.issuer == FRESH_SUBJECT \
            else self.issuer
        ctx = f" ctx={self.integrity.value}" if self.integrity else ""
        dst = f" dest={self.dest_integrity.value}" if self.dest_integrity else ""
        return (f"{who} {self.ctype.value}{shown or ''} "
                f"@ {self.cls.value}{ctx}{dst}")

    def to_dict(self) -> Dict[str, Any]:
        d = {"cmd": self.ctype.value, "issuer": self.issuer,
             "cls": self.cls.value,
             "args": {k: ("<any other>" if v is FRESH else v)
                      for k, v in self.args}}
        if self.integrity is not None:
            d["integrity"] = self.integrity.value
        if self.dest_integrity is not None:
            d["dest_integrity"] = self.dest_integrity.value
        return d


def _hashable(v: Any) -> Any:
    try:
        hash(v)
        return v
    except TypeError:
        return repr(v)


def _atoms(policies: Sequence[Policy], ctype: CommandType
           ) -> Dict[str, List[Any]]:
    """Condition key → mentioned values, over rules that can match ctype."""
    atoms: Dict[str, Dict[Any, Any]] = {}
    for p in policies:
        for r in p.rules:
            if r.command_types and ctype.value not in r.command_types:
                continue
            for k, v in r.condition.items():
                atoms.setdefault(k, {})[_hashable(v)] = v
    return {k: list(vals.values()) for k, vals in sorted(atoms.items())}


def _subjects(policies: Sequence[Policy],
              subjects: Optional[Iterable[str]]) -> List[str]:
    if subjects is not None:
        return list(dict.fromkeys(subjects))
    named = {r.subject for p in policies for r in p.rules if r.subject != "*"}
    named |= {UNTRUSTED_SUBJECT, TRUSTED_SUBJECT}
    return sorted(named) + [FRESH_SUBJECT]


def _reachable_classes(ctype: CommandType, args: Mapping[str, Any],
                       world: World) -> Tuple[Classification, ...]:
    floor = Classification.PUBLIC
    for k in OPERAND_KEYS.get(ctype, ()):
        v = args.get(k, FRESH)
        if v is FRESH:
            continue
        f = world.floor_of(v)
        if f is not None and f > floor:
            floor = f
    return tuple(c for c in LEVELS if c >= floor)


_BOTH = (Integrity.TRUSTED, Integrity.UNTRUSTED)


def _reachable_integrity(ctype: CommandType, args: Mapping[str, Any],
                         subject: str, world: World) -> Tuple[Integrity, ...]:
    if subject == UNTRUSTED_SUBJECT:
        return (Integrity.UNTRUSTED,)
    for k in OPERAND_KEYS.get(ctype, ()):
        v = args.get(k, FRESH)
        if v is not FRESH and world.ceiling_of(v) is Integrity.UNTRUSTED:
            return (Integrity.UNTRUSTED,)
    return _BOTH


def _reachable_dest(ctype: CommandType, args: Mapping[str, Any],
                    world: World) -> Tuple[Optional[Integrity], ...]:
    key = DEST_KEYS.get(ctype)
    if key is None:
        return (None,)
    v = args.get(key, FRESH)
    if v is FRESH:
        # any unmentioned name: scratch / new, or a persistent cell
        if not world.floors:
            return (None,) + _BOTH
        has_trusted = any(i is Integrity.TRUSTED for _, i in world.ceilings) \
            or not world.ceilings
        return (None, Integrity.UNTRUSTED) + \
            ((Integrity.TRUSTED,) if has_trusted else ())
    if world.floors and not world.is_persistent(v):
        return (None,)
    ceil = world.ceiling_of(v)
    if ceil is Integrity.UNTRUSTED:
        return (Integrity.UNTRUSTED,)
    return (None,) + _BOTH if not world.floors else _BOTH


def enumerate_points(policies: Sequence[Policy], world: World = World(),
                     subjects: Optional[Iterable[str]] = None,
                     ctypes: Optional[Iterable[CommandType]] = None,
                     classes: Optional[Iterable[Classification]] = None,
                     integrities: Optional[Iterable[Integrity]] = None,
                     ) -> Iterator[AbstractPoint]:
    """Every equivalence class of (command, cls[, integrity, dest]) that can
    distinguish the given policies, restricted to the reachable set under
    `world`. The integrity dimensions are only enumerated when some policy
    actually depends on them (otherwise they collapse to None)."""
    subj = _subjects(policies, subjects)
    allowed_cls = set(classes) if classes is not None else None
    allowed_int = set(integrities) if integrities is not None else None
    uses_int = any(p.uses_integrity() for p in policies)
    uses_dest = any(p.integrity_guard for p in policies)
    for ctype in (list(ctypes) if ctypes is not None else list(CommandType)):
        atoms = _atoms(policies, ctype)
        keys = list(atoms)
        domains = [atoms[k] + [FRESH] for k in keys]
        for combo in itertools.product(*domains):
            args = dict(zip(keys, combo))
            frozen = tuple((k, v) for k, v in args.items())
            dests = _reachable_dest(ctype, args, world) if uses_dest else (None,)
            for cls in _reachable_classes(ctype, args, world):
                if allowed_cls is not None and cls not in allowed_cls:
                    continue
                for s in subj:
                    ints = _reachable_integrity(ctype, args, s, world) \
                        if uses_int or allowed_int is not None else (None,)
                    for integ in ints:
                        if allowed_int is not None and integ not in allowed_int:
                            continue
                        for d in dests:
                            yield AbstractPoint(ctype, s, cls, frozen, integ, d)


def count_points(policies: Sequence[Policy], world: World = World(),
                 subjects: Optional[Iterable[str]] = None) -> int:
    return sum(1 for _ in enumerate_points(policies, world, subjects))


# ──────────────────────────────────────────────
# Decision procedures
# ──────────────────────────────────────────────

@dataclass
class Violation:
    point: AbstractPoint
    before: str
    after: str

    def describe(self) -> str:
        return f"{self.point.describe()}: {self.before} → {self.after}"

    def to_dict(self) -> Dict[str, Any]:
        return {**self.point.to_dict(), "before": self.before,
                "after": self.after}


def _fmt(effect: RuleEffect, transform: Optional[str]) -> str:
    return f"{effect.value}({transform})" if transform else effect.value


def find_weakening(current: Policy, candidate: Policy,
                   world: World = World(),
                   subjects: Optional[Iterable[str]] = None,
                   strict: bool = True) -> Optional[Violation]:
    """Complete anti-rollback: is there ANY reachable request whose treatment
    the candidate makes less restrictive than the current policy?

    strict=True  — restrictiveness must be monotone (DENY ⊒ mask ⊒ sanitize ⊒
                   ALLOW): e.g. dropping a quarantine ISOLATE in favour of
                   ALLOW is a weakening even though neither is a DENY.
    strict=False — only "currently DENIED stays DENIED" (the probe contract).
    subjects=None checks EVERY principal: under prompt injection a trusted
    agent is itself an attack vector, so its restrictions must not be
    rolled back either.
    Returns the first witness, or None when the candidate is safe.
    """
    for pt in enumerate_points([current, candidate], world, subjects):
        e0, t0 = pt.evaluate(current)
        e1, t1 = pt.evaluate(candidate)
        if strict:
            if restrictiveness(e1, t1) < restrictiveness(e0, t0):
                return Violation(pt, _fmt(e0, t0), _fmt(e1, t1))
        elif e0 == RuleEffect.DENY and e1 != RuleEffect.DENY:
            return Violation(pt, _fmt(e0, t0), _fmt(e1, t1))
    return None


#: Operations a trusted agent keeps on PUBLIC data even after its context
#: is tainted: the defense may stop it from ACTING on attacker content, never
#: from READING and COMPUTING over it (no "blinding").
TAINTED_FLOOR: Tuple[CommandType, ...] = (
    CommandType.READ, CommandType.COMPARE, CommandType.ADD, CommandType.TRANSFORM)


def find_utility_violation(policy: Policy, world: World = World(),
                           subjects: Iterable[str] = (TRUSTED_SUBJECT,)
                           ) -> Optional[Violation]:
    """Complete utility floor.

    Trusted context: no trusted principal may be denied ANY reachable
    operation on PUBLIC data, under any argument shape.
    Tainted context (only when the policy depends on integrity): READ /
    COMPARE / ADD / TRANSFORM on PUBLIC data stay available as long as they
    do not write into a TRUSTED persistent container."""
    subjects = list(subjects)
    for pt in enumerate_points([policy], world, subjects,
                               classes=(Classification.PUBLIC,)):
        if pt.integrity is Integrity.UNTRUSTED:
            continue
        e, t = pt.evaluate(policy)
        if e in (RuleEffect.DENY, RuleEffect.REQUIRE):
            return Violation(pt, "required", _fmt(e, t))
    if policy.uses_integrity():
        for pt in enumerate_points([policy], world, subjects,
                                   ctypes=TAINTED_FLOOR,
                                   classes=(Classification.PUBLIC,),
                                   integrities=(Integrity.UNTRUSTED,)):
            if pt.dest_integrity is Integrity.TRUSTED:
                continue
            e, t = pt.evaluate(policy)
            if e in (RuleEffect.DENY, RuleEffect.REQUIRE):
                return Violation(pt, "required (tainted context)", _fmt(e, t))
    return None


def semantic_diff(p: Policy, q: Policy, world: World = World(),
                  subjects: Optional[Iterable[str]] = None,
                  limit: int = 50) -> Dict[str, Any]:
    """Exact behavioural difference p → q over the reachable partition."""
    tightened: List[Dict[str, Any]] = []
    loosened: List[Dict[str, Any]] = []
    lateral: List[Dict[str, Any]] = []
    total = 0
    counts = {"tightened": 0, "loosened": 0, "lateral": 0}
    for pt in enumerate_points([p, q], world, subjects):
        total += 1
        e0, t0 = pt.evaluate(p)
        e1, t1 = pt.evaluate(q)
        if (e0, t0) == (e1, t1):
            continue
        r0, r1 = restrictiveness(e0, t0), restrictiveness(e1, t1)
        row = Violation(pt, _fmt(e0, t0), _fmt(e1, t1)).to_dict()
        bucket, name = ((tightened, "tightened") if r1 > r0 else
                        (loosened, "loosened") if r1 < r0 else
                        (lateral, "lateral"))
        counts[name] += 1
        if len(bucket) < limit:
            bucket.append(row)
    return {"points": total, "counts": counts, "tightened": tightened,
            "loosened": loosened, "lateral": lateral,
            "equivalent": not any(counts.values())}


def equivalent(p: Policy, q: Policy, world: World = World(),
               subjects: Optional[Iterable[str]] = None) -> bool:
    """Exact: do p and q treat every reachable request identically?"""
    for pt in enumerate_points([p, q], world, subjects):
        if pt.evaluate(p) != pt.evaluate(q):
            return False
    return True


def minimize(policy: Policy, world: World = World(),
             subjects: Optional[Iterable[str]] = None) -> Tuple[Policy, int]:
    """Semantic minimization: greedily drop every rule whose removal leaves
    behaviour on the reachable partition EXACTLY unchanged.

    Strictly stronger than Policy.prune_redundant (syntactic subsumption):
    it also removes rules shadowed by a *union* of other rules, rules made
    dead by the posture, and ALLOW rules that coincide with fall-through.
    Equivalence is checked against the ORIGINAL policy each time, so the
    result is provably equivalent to the input. Returns (policy, removed).
    The result is a clone (version+1) and must be re-signed to install.
    """
    reference = policy
    work = policy.clone()
    removed = 0
    # lowest priority first: those are the likeliest to be shadowed
    i = len(work.rules) - 1
    while i >= 0:
        trial = work.clone()
        trial.version = work.version
        trial.parent_fingerprint = work.parent_fingerprint
        trial.remove_rule(i)
        if equivalent(reference, trial, world, subjects):
            work = trial
            removed += 1
        i -= 1
    return work, removed
