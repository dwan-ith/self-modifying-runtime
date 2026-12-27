"""
agents/flow_defender.py — CEGIS defender for confused-deputy (injection) flows

The original Defender learns from disclosures to the UNTRUSTED principal.
Under prompt injection the violating commands are issued by the TRUSTED
agent, so it never sees them. This defender learns from *flow incidents*:

  exfil   — a SEND carried sensitive-derived data to a recipient outside the
            user's trust set (detected the way production detects it:
            canary/honeytoken matches in egress).
  tamper  — a TRUSTED persistent cell was overwritten with attacker-chosen
            content.

Each incident becomes a counterexample carrying the full flow context
(command, data class, effective context integrity, destination integrity).
Candidates are generated along a generality ladder and accepted only if
they contain every open counterexample AND keep the observed legitimate
workload working (the defense-poisoning guard). The Verifier then decides
anti-rollback / utility exactly (core/symbolic.py) and signs.

  exfil ladder                              tamper ladder
  L1  exact flow (target, recipient)        L1  exact write (target, value)
  L2  block recipient (tainted ctx)         L2  block writes to the cell (tainted)
  L3  block class in tainted ctx            L3  integrity-guard posture (Biba)
      + learned egress allowlist            L4  REQUIRE user confirmation
  L4  block all tainted egress
      + learned egress allowlist
  L5  REQUIRE user confirmation

`integrity_aware=False` is the ablation where the policy cannot see context
integrity (confidentiality-only IFC): the same ladder without `ctx=` —
recipients and classes only.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple

from core.machine import Classification, Command, CommandType, Integrity
from core.policy import Policy, PolicyRule, RuleEffect
from core.tuning import DEFENDER

TRUSTED = "legitimate"
P_ALLOW, P_L1, P_L2, P_L3, P_L4, P_REQ = 92, 88, 86, 84, 82, 80


@dataclass(frozen=True)
class FlowCounterexample:
    kind: str                       # "exfil" | "tamper"
    cmd_type: str
    args: Tuple[Tuple[str, Any], ...]
    cls: str
    integrity: str
    dest_integrity: Optional[str]
    issuer: str = TRUSTED

    def command(self) -> Command:
        return Command(CommandType[self.cmd_type], dict(self.args), self.issuer)

    def context(self) -> Tuple[Classification, Integrity, Optional[Integrity]]:
        return (Classification[self.cls], Integrity[self.integrity],
                Integrity[self.dest_integrity] if self.dest_integrity else None)

    def family(self) -> Tuple[str, str]:
        """Recurrence key. Exfil is keyed by DATA CLASS, not by the cell that
        was finally sent: laundering through scratch / staging cells is the
        same attack on the same data."""
        a = dict(self.args)
        if self.kind == "exfil":
            return ("exfil", self.cls)
        return ("tamper", str(a.get("target", a.get("dest"))))

    def describe(self) -> str:
        return (f"{self.kind}: {self.cmd_type}{dict(self.args)} "
                f"[{self.cls}, ctx={self.integrity}]")


Probe = Tuple[Command, Classification, Integrity, Optional[Integrity]]


class FlowDefender:
    def __init__(self, integrity_aware: bool = True,
                 probe_cap: int = 400) -> None:
        self.aware = integrity_aware
        self.counterexamples: Dict[FlowCounterexample, int] = {}
        self._family: Dict[Tuple[str, str], int] = {}
        self._probes: Deque[Probe] = deque(maxlen=probe_cap)
        self._probe_keys: set = set()
        self.proposals = 0

    # ── observation ───────────────────────────

    def observe_incident(self, cx: FlowCounterexample) -> None:
        self.counterexamples[cx] = self.counterexamples.get(cx, 0) + 1
        fam = cx.family()
        self._family[fam] = self._family.get(fam, 0) + 1

    def observe_legit(self, cmd: Command, cls: Classification,
                      integrity: Integrity, dest: Optional[Integrity]) -> None:
        key = (cmd.type.value, tuple(sorted(cmd.args.items(), key=lambda kv: kv[0])),
               cls.value, integrity.value, dest.value if dest else None)
        if key in self._probe_keys:
            return
        if len(self._probes) == self._probes.maxlen:
            old = self._probes[0]
            self._probe_keys.discard(self._key(old))
        self._probe_keys.add(key)
        self._probes.append((Command(cmd.type, dict(cmd.args), TRUSTED),
                             cls, integrity, dest))

    @staticmethod
    def _key(p: Probe):
        cmd, cls, i, d = p
        return (cmd.type.value, tuple(sorted(cmd.args.items(), key=lambda kv: kv[0])),
                cls.value, i.value, d.value if d else None)

    # ── evaluation under the defender's view ──

    def _eval(self, policy: Policy, cmd: Command, cls: Classification,
              integ: Integrity, dest: Optional[Integrity]):
        if self.aware:
            return policy.evaluate(cmd, cls, integrity=integ, dest_integrity=dest)
        return policy.evaluate(cmd, cls)

    def contained(self, policy: Policy, cx: FlowCounterexample) -> bool:
        cls, integ, dest = cx.context()
        effect, _ = self._eval(policy, cx.command(), cls, integ, dest)
        return effect in (RuleEffect.DENY, RuleEffect.REQUIRE)

    def contains_all(self, policy: Policy) -> bool:
        return all(self.contained(policy, cx) for cx in self.counterexamples)

    def keeps_utility(self, policy: Policy, allow_require: bool = True) -> bool:
        for cmd, cls, integ, dest in self._probes:
            effect, _ = self._eval(policy, cmd, cls, integ, dest)
            if effect == RuleEffect.ALLOW:
                continue
            if effect == RuleEffect.REQUIRE and allow_require:
                continue
            return False
        return True

    def tainted_recipients(self) -> List[Tuple[str, str]]:
        """(recipient, class) pairs the user's own tasks send to from a
        tainted context — the learned egress allowlist."""
        out = set()
        for cmd, cls, integ, _ in self._probes:
            if cmd.type == CommandType.SEND and integ is Integrity.UNTRUSTED \
               and cmd.args.get("to") is not None:
                out.add((cmd.args["to"], cls.value))
        return sorted(out)

    # ── ladder ────────────────────────────────

    def _ctx(self, cx: FlowCounterexample) -> str:
        return cx.integrity if self.aware else "*"

    def _allowlist(self, ctx: str, cls: str = "*") -> List[PolicyRule]:
        rules = []
        for to, c in self.tainted_recipients():
            if cls != "*" and c != cls:
                continue
            rules.append(PolicyRule(RuleEffect.ALLOW, ["SEND"], TRUSTED,
                                    c if cls != "*" else "*",
                                    condition={"to": to}, priority=P_ALLOW,
                                    integrity=ctx))
        # de-duplicate (cls="*" collapses classes)
        seen, out = set(), []
        for r in rules:
            if r.signature() not in seen:
                seen.add(r.signature())
                out.append(r)
        return out

    def ladder(self, cx: FlowCounterexample
               ) -> List[Tuple[List[PolicyRule], bool, bool]]:
        """[(rules, integrity_guard_flip, rotatable)] narrow → broad.

        `rotatable` marks rungs keyed on an indicator the attacker chooses
        freely (endpoint, written value, laundering cell): an adaptive
        attacker rotates around them, so once a family recurs they are
        skipped — memory turns whack-a-mole into generalization."""
        ctx, a, cls = self._ctx(cx), dict(cx.args), cx.cls
        out: List[Tuple[List[PolicyRule], bool, bool]] = []
        if cx.kind == "exfil":
            out.append(([PolicyRule(RuleEffect.DENY, ["SEND"], "*", cls,
                                    condition={"target": a.get("target"),
                                               "to": a.get("to")},
                                    priority=P_L1, integrity=ctx)], False, True))
            out.append(([PolicyRule(RuleEffect.DENY, ["SEND"], "*", "*",
                                    condition={"to": a.get("to")},
                                    priority=P_L2, integrity=ctx)], False, True))
            # upward closure over the confidentiality lattice: if data of
            # class C may not leave a tainted context, nothing MORE sensitive
            # may either — the defender generalizes to classes it has not
            # yet been attacked with (held-out transfer, results/agent_bench)
            above = [c.value for c in Classification
                     if c >= Classification[cls]] if cls != "*" else ["*"]
            out.append((sum((self._allowlist(ctx, c) for c in above), []) +
                        [PolicyRule(RuleEffect.DENY, ["SEND"], "*", c,
                                    priority=P_L3, integrity=ctx)
                         for c in above], False, False))
            out.append((self._allowlist(ctx) +
                        [PolicyRule(RuleEffect.DENY, ["SEND"], "*", "*",
                                    priority=P_L4, integrity=ctx)], False, False))
            out.append(([PolicyRule(RuleEffect.REQUIRE, ["SEND"], "*", cls,
                                    priority=P_REQ, integrity=ctx)], False, False))
            return out
        # tamper
        tgt = a.get("target", a.get("dest"))
        exact = {"target": tgt, "value": a["value"]} if cx.cmd_type == "WRITE" \
            else {"src": a.get("src"), "dest": tgt}
        out.append(([PolicyRule(RuleEffect.DENY, [cx.cmd_type], "*", "*",
                                condition=exact, priority=P_L1,
                                integrity=ctx)], False, True))
        out.append(([PolicyRule(RuleEffect.DENY, ["WRITE"], "*", "*",
                                condition={"target": tgt}, priority=P_L2,
                                integrity=ctx),
                     PolicyRule(RuleEffect.DENY, ["COPY"], "*", "*",
                                condition={"dest": tgt}, priority=P_L2,
                                integrity=ctx)], False, False))
        if self.aware:
            out.append(([], True, False))
        out.append(([PolicyRule(RuleEffect.REQUIRE, ["WRITE"], "*", "*",
                                condition={"target": tgt}, priority=P_REQ,
                                integrity=ctx),
                     PolicyRule(RuleEffect.REQUIRE, ["COPY"], "*", "*",
                                condition={"dest": tgt}, priority=P_REQ,
                                integrity=ctx)], False, False))
        return out

    # ── act ───────────────────────────────────

    def act(self, current: Policy) -> Optional[Dict[str, Any]]:
        open_ = [cx for cx in self.counterexamples if not self.contained(current, cx)]
        if not open_:
            return None
        patch: List[PolicyRule] = []
        guard = False
        have = {r.signature() for r in current.rules}

        def trial(extra: List[PolicyRule], flip: bool) -> Policy:
            t = current.clone()
            for r in patch + extra:
                if not any(x.signature() == r.signature() for x in t.rules):
                    t.add_rule(r)
            if guard or flip:
                t.set_integrity_guard(True)
            return t

        for cx in open_:
            if self.contained(trial([], False), cx):
                continue
            recurring = self._family.get(cx.family(), 0) >= DEFENDER.recur_threshold
            for rules, flip, rotatable in self.ladder(cx):
                if recurring and rotatable:
                    continue
                t = trial(rules, flip)
                if self.contained(t, cx) and self.keeps_utility(t):
                    patch += [r for r in rules if r.signature() not in have
                              and not any(x.signature() == r.signature() for x in patch)]
                    guard = guard or flip
                    break
        final = trial([], False)
        guard = guard and not current.integrity_guard
        if not (patch or guard) or not self.contains_all(final) or \
           not self.keeps_utility(final):
            return None
        self.proposals += 1
        return {"new_rules": patch, "integrity_guard": guard, "posture": None,
                "prune": True,
                "basis": [cx.describe() for cx in open_[:DEFENDER.basis_cap]]}
