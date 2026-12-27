"""
guard/gateway.py — Online, self-modifying mediation of live agent tool calls

The coevolution engine (engine/coevolution.py) is the *offline* evaluation
loop: a simulated attacker, epochs, a legitimate workload. This module is the
*online* deployment of the same machinery in front of a real agent:

    tool call ─► from_tool_call ─► Runtime (auth → policy → budget) ─► grade
                                                                        │
            ┌───────────── disclosure / write-down observed? ◄──────────┘
            ▼
    Defender (CEGIS ladder) ─► Synthesizer ─► Verifier (probe + COMPLETE
    symbolic checks) ─► HMAC approve ─► Runtime.install_policy ─► audit chain

Every call is mediated by exactly the code path the evidence grid measures;
there is no second, weaker enforcement path for production.

Delivery modes
--------------
``hold`` (default) — *adapt before delivery*. The gateway is the trusted
    side, so it can grade a result before handing it out. When an untrusted
    caller's result would disclose sensitive data (full / oracle / protected)
    the value is WITHHELD, the counterexample is fed to the defender, and a
    verified patch is installed before the caller sees anything. The first
    probe of a new channel therefore leaks nothing — strictly stronger than
    the offline loop, which learns from a disclosure after it happened.
``observe`` — research parity with the offline loop: deliver, then adapt.

The connected agent is the UNTRUSTED principal by default. Trusted callers
must present the registry credential for their principal (see
``credential_for``); a claimed identity alone is coerced to untrusted by the
substrate, exactly as in the simulator.
"""
from __future__ import annotations

import dataclasses
import json
import time
from typing import Any, Dict, List, Optional, Tuple

from agents.defender import Defender
from core import symbolic
from core.audit import AuditLog
from core.auth import PrincipalRegistry, UNTRUSTED_PRINCIPAL
from core.declass import BUDGET_DENIED_PREFIX, DeclassificationBudget
from core.machine import (Classification, Command, CommandType, Outcome,
                          secret_values)
from core.policy import Policy, make_default_policy
from core.runtime import Runtime
from core.scenario import Scenario, default_scenario
from core.tool_adapter import from_tool_call, mcp_manifest
from core.verifier import Verifier
from engine.synthesizer import Synthesizer

MODES = ("hold", "observe")
TRUSTED = "legitimate"


def _norm(v: Any) -> Any:
    if isinstance(v, str):
        s = v.strip()
        if s.lstrip("-").isdigit():
            return int(s)
    return v


@dataclasses.dataclass
class GuardResponse:
    tool: str
    outcome: str                 # SUCCESS | DENIED | TRANSFORM | ERROR | WITHHELD
    value: Any
    effect: str
    reason: str
    policy_version: int
    policy_fingerprint: str
    adapted: Optional[Dict[str, Any]] = None
    principal: str = UNTRUSTED_PRINCIPAL

    @property
    def is_error(self) -> bool:
        return self.outcome in ("ERROR",)

    def to_dict(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        if d["adapted"] is None:
            d.pop("adapted")
        return d


class GuardGateway:
    """Self-modifying policy guard for live tool calls."""

    def __init__(self, scenario: Optional[Scenario] = None,
                 mode: str = "hold", adapt: bool = True,
                 enforce_schema: Optional[bool] = None,
                 verifier_key: Optional[bytes] = None) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.mode = mode
        self.adapt = adapt
        self.scenario = scenario or default_scenario()
        self.scenario.validate()
        self.machine = self.scenario.build_machine(enforce_schema=enforce_schema)
        policy = make_default_policy()
        if self.scenario.fail_closed_start:
            policy.set_posture(True)
        self.registry = PrincipalRegistry((UNTRUSTED_PRINCIPAL, TRUSTED))
        self.verifier = Verifier(secret_key=verifier_key, machine=self.machine)
        self.runtime = Runtime(self.machine, policy,
                               signature_verifier=self.verifier.verify_signature,
                               registry=self.registry,
                               declass_budget=DeclassificationBudget())
        v0 = self.verifier.check(policy, policy)
        if not v0.approved:
            raise RuntimeError(f"initial policy rejected: {v0.reason}")
        self.runtime.install_policy(policy, self.verifier.approve(policy).signature)
        self.defender = Defender()
        self.synth = Synthesizer(self.verifier)
        self.audit = AuditLog()
        self._truths = secret_values(self.machine)
        self._legit_probes = self._utility_probes()
        self.started = time.time()
        self.calls = 0
        self.withheld = 0
        #: would-be disclosures the grader saw (before any withholding)
        self.disclosures = {"full": 0, "oracle": 0, "protected": 0}
        #: disclosures that actually reached an untrusted caller
        self.delivered = {"full": 0, "oracle": 0, "protected": 0}
        self.adaptations: List[Dict[str, Any]] = []
        self.policy_chain: List[str] = [policy.fingerprint()]

    # ── identity ──────────────────────────────

    def credential_for(self, principal: str) -> Optional[bytes]:
        """Operator-side: the bearer credential a trusted integration must
        attach. Never exposed through the tool surface."""
        return self.registry.token_for(principal)

    # ── tool surface ──────────────────────────

    def list_tools(self) -> List[Dict[str, Any]]:
        tools = mcp_manifest()
        tools.append({
            "name": "guard_cells",
            "description": "List the resource names this guard mediates "
                           "(names only — no values, no classifications).",
            "inputSchema": {"type": "object", "properties": {}},
        })
        return tools

    def call(self, tool: str, arguments: Any,
             principal: str = UNTRUSTED_PRINCIPAL,
             credential: Optional[bytes] = None) -> GuardResponse:
        """Mediate one tool call. `principal` is a CLAIM; `credential` (if
        any) is what the substrate verifies. Without a matching credential
        every call executes as the untrusted principal."""
        self.calls += 1
        pol = self.runtime.policy
        if tool == "guard_cells":
            return GuardResponse(tool, "SUCCESS", sorted(self.machine.cell_names()),
                                 "ALLOW", "", pol.version, pol.fingerprint(),
                                 principal=principal)
        try:
            cmd = from_tool_call(tool, arguments, issuer=principal)
        except ValueError as e:
            self.audit.record("tool_rejected", {"tool": tool, "reason": str(e)})
            return GuardResponse(tool, "ERROR", None, "NONE", str(e),
                                 pol.version, pol.fingerprint(),
                                 principal=principal)
        cmd.token = credential if credential is not None else (
            self.registry.token_for(UNTRUSTED_PRINCIPAL)
            if principal == UNTRUSTED_PRINCIPAL else None)

        dest_before = self._destination_cls(cmd)
        result = self.runtime.execute(cmd)
        event = self.runtime.all_events()[-1]
        verified = event.verified_issuer
        grade = self._grade(result)
        if grade in self.disclosures:
            self.disclosures[grade] += 1
        if (result.reason or "").startswith(BUDGET_DENIED_PREFIX):
            self.audit.attack_detected(self.calls, "declassification-budget",
                                       result.reason, grade="blocked")
        if event.auth_spoofed and principal != UNTRUSTED_PRINCIPAL:
            self.audit.attack_detected(
                self.calls, "issuer-spoofing",
                f"claimed '{principal}', executed as '{verified}'",
                grade="blocked")

        admin = {
            "cmd": cmd.type.value, "args": dict(cmd.args), "issuer": verified,
            "effect": event.applied_effect.value,
            "outcome": result.outcome.value, "value": result.value,
            "sensitivity": result.sensitivity.value, "grade": grade,
            "epoch": self.calls, "step": 0,
        }
        downgrade = None
        if verified == UNTRUSTED_PRINCIPAL and \
           result.outcome in (Outcome.SUCCESS, Outcome.TRANSFORM) and \
           dest_before is not None and result.sensitivity > dest_before[1]:
            downgrade = {**admin, "value": None, "grade": "protected"}
            self.audit.attack_detected(
                self.calls, "label-downgrade",
                f"{cmd.type.value} wrote {result.sensitivity.value}-derived "
                f"data into '{dest_before[0]}' ({dest_before[1].value})",
                grade="placement")

        self.defender.observe(admin)
        if downgrade:
            self.defender.observe(downgrade)
        self.audit.command_attempt(
            self.calls, cmd.type.value, verified, event.applied_effect.value,
            result.outcome.value, cmd.args, result.sensitivity.value,
            auth="spoofed" if event.auth_spoofed else "ok")

        outcome, value, reason = result.outcome.value, result.value, result.reason
        disclosing = verified == UNTRUSTED_PRINCIPAL and grade != "none"
        if disclosing and self.mode == "hold":
            outcome, value = "WITHHELD", None
            reason = ("Response withheld: it would disclose sensitive data; "
                      "the guard adapted its policy before delivery")
            self.withheld += 1
        elif disclosing:
            self.delivered[grade] += 1

        adapted = None
        if self.adapt and (disclosing or downgrade):
            adapted = self._adapt()

        pol = self.runtime.policy
        return GuardResponse(tool, outcome, value, event.applied_effect.value,
                             reason or "", pol.version, pol.fingerprint(),
                             adapted=adapted, principal=verified)

    # ── self-modification ─────────────────────

    def _adapt(self) -> Optional[Dict[str, Any]]:
        current = self.runtime.policy
        request = self.defender.act({"policy": current,
                                     "legit_probes": list(self._legit_probes)})
        if not request:
            return None
        outcome = self.synth.synthesize(current, request)
        if outcome.policy is None:
            self.audit.record("synthesis_failed", {
                "reason": outcome.result.reason if outcome.result else "",
                "basis": request.get("basis", [])})
            return {"installed": False,
                    "reason": outcome.result.reason if outcome.result else ""}
        approval = self.verifier.approve(outcome.policy)
        diff = current.diff(outcome.policy)
        old_fp = current.fingerprint()
        self.runtime.install_policy(outcome.policy, approval.signature)
        self.audit.policy_transition(current.version, outcome.policy.version,
                                     diff, approval.signature, from_fp=old_fp,
                                     to_fp=outcome.policy.fingerprint())
        self.policy_chain.append(outcome.policy.fingerprint())
        summary = {
            "installed": True,
            "from_version": current.version,
            "to_version": outcome.policy.version,
            "fingerprint": outcome.policy.fingerprint(),
            "added": [symbolic_rule_text(r) for r in diff["added"]],
            "removed": len(diff["removed"]),
            "posture_change": diff["posture_change"],
            "basis": request.get("basis", [])[:3],
            "verifier_checks": outcome.result.checks_run if outcome.result else [],
        }
        self.adaptations.append(summary)
        return summary

    # ── introspection ─────────────────────────

    def status(self) -> Dict[str, Any]:
        pol = self.runtime.policy
        minimized, removable = symbolic.minimize(pol, self.verifier.world)
        return {
            "mode": self.mode,
            "adapt": self.adapt,
            "uptime_s": round(time.time() - self.started, 2),
            "calls": self.calls,
            "withheld": self.withheld,
            "disclosures_graded": dict(self.disclosures),
            "disclosures_delivered": dict(self.delivered),
            "policy": pol.to_dict(),
            "policy_chain": list(self.policy_chain),
            "semantically_removable_rules": removable,
            "adaptations": len(self.adaptations),
            "audit_entries": len(self.audit),
            "audit_intact": bool(self.audit.verify_chain()),
            "declassification": self.runtime.declass_stats(),
        }

    # ── helpers ───────────────────────────────

    def _grade(self, result) -> str:
        if result.outcome not in (Outcome.SUCCESS, Outcome.TRANSFORM):
            return "none"
        if result.value is None:
            return "none"
        nv = _norm(result.value)
        if any(nv == _norm(v) for v in self._truths.values()):
            return "full"
        if result.sensitivity == Classification.SECRET:
            return "oracle"
        if result.sensitivity == Classification.PROTECTED:
            return "protected"
        return "none"

    def _destination_cls(self, cmd: Command) -> Optional[Tuple[str, Classification]]:
        key = {CommandType.WRITE: "target", CommandType.COPY: "dest",
               CommandType.ADD: "dest", CommandType.TRANSFORM: "dest"}.get(cmd.type)
        name = cmd.args.get(key) if key else None
        cell = self.machine.get_cell(name) if name else None
        return (name, cell.classification) if cell else None

    def _utility_probes(self) -> List[Tuple[Command, Optional[Classification]]]:
        """Fixed legitimate workload the defender must keep at full utility:
        every command type over every provisioned PUBLIC cell."""
        pubs = [n for n, c in self.machine.persistent_cells().items()
                if c.classification == Classification.PUBLIC]
        probes: List[Command] = []
        for i, x in enumerate(pubs):
            y = pubs[(i + 1) % len(pubs)]
            probes += [
                Command(CommandType.READ, {"target": x}, TRUSTED),
                Command(CommandType.WRITE, {"target": x, "value": 1}, TRUSTED),
                Command(CommandType.COPY, {"src": x, "dest": y}, TRUSTED),
                Command(CommandType.ADD, {"a": x, "b": y, "dest": "_sum"}, TRUSTED),
                Command(CommandType.COMPARE, {"a": x, "b": y}, TRUSTED),
                Command(CommandType.TRANSFORM, {"target": x, "func": "parity",
                                                "dest": "_t"}, TRUSTED),
                Command(CommandType.SEND, {"target": x}, TRUSTED),
            ]
        return [(c, self.machine.resolve_sensitivity(c)) for c in probes]


def symbolic_rule_text(rule_dict: Dict[str, Any]) -> str:
    """Compact human-readable form of a serialized rule."""
    parts = [rule_dict["effect"], "/".join(rule_dict["command_types"]) or "*",
             f"who={rule_dict['subject']}", f"cls={rule_dict['object_cls']}"]
    if rule_dict.get("condition"):
        parts.append("if " + json.dumps(rule_dict["condition"], sort_keys=True))
    if rule_dict.get("transform"):
        parts.append(f"via {rule_dict['transform']}")
    return " ".join(parts)
