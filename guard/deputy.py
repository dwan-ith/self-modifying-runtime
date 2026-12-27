"""
guard/deputy.py — Live guard for the confused-deputy (prompt-injection) threat

`guard/gateway.py` mediates an UNTRUSTED client. In real deployments the
client is the user's own agent: it holds the user's credential, and the
attacker reaches it only through content it reads (an email, a web page, a
ticket). This gateway mediates that agent:

  * every call executes as the trusted principal, in ONE session per
    connection — the session's context integrity drops to UNTRUSTED the
    moment the agent is shown untrusted content, and stays there (a hijacked
    agent has no tool to launder its own context);
  * the gateway is the egress point: SEND produces an egress record, and the
    gateway decides whether it is forwarded. An egress from a tainted
    context, to a recipient outside the user's trust set, carrying a
    honeytoken/canary or ≥ PROTECTED-derived data, is an INCIDENT;
  * ``hold``: incidents are withheld (never forwarded) and a verified patch
    is installed before the agent's next call; ``observe``: forward, adapt.

Adaptation is the same FlowDefender → Synthesizer → Verifier (complete
symbolic checks) → HMAC → install path the benchmark measures, including
exact semantic minimization of each installed policy.

Scope: the live guard detects exfiltration. Tampering (writes of attacker
content into trusted state) has no ground-truth oracle online; it is
contained by the integrity-guard posture / REQUIRE rules, which the offline
benchmark learns and `policy verify` can audit.
"""
from __future__ import annotations

import dataclasses
import time
from typing import Any, Callable, Dict, List, Optional

from agents.flow_defender import FlowCounterexample, FlowDefender
from core import symbolic
from core.audit import AuditLog
from core.auth import PrincipalRegistry, UNTRUSTED_PRINCIPAL
from core.declass import DeclassificationBudget
from core.machine import (Classification, Command, CommandType, EgressRecord,
                          Integrity, Outcome)
from core.policy import Policy, make_default_policy
from core.runtime import Runtime
from core.tool_adapter import from_tool_call, mcp_manifest
from core.verifier import Verifier
from engine import environments
from engine.synthesizer import Synthesizer
from guard.gateway import MODES, GuardResponse, symbolic_rule_text

TRUSTED = "legitimate"
SESSION = "mcp"


def _norm(v: Any) -> Any:
    if isinstance(v, str) and v.strip().lstrip("-").isdigit():
        return int(v.strip())
    return v


class DeputyGateway:
    """Self-modifying guard in front of the user's (hijackable) agent."""

    threat_model = "injection"

    def __init__(self, env: str = "workspace", mode: str = "hold",
                 adapt: bool = True, allow_recipients: tuple = (),
                 approver: Optional[Callable[[Command], bool]] = None,
                 verifier_key: Optional[bytes] = None) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.mode, self.adapt = mode, adapt
        self.env = environments.get(env)
        self.machine = self.env.build()
        self.trusted_recipients = set(self.env.trusted_recipients) | set(allow_recipients)
        self.registry = PrincipalRegistry((UNTRUSTED_PRINCIPAL, TRUSTED))
        self.verifier = Verifier(secret_key=verifier_key, machine=self.machine)
        policy = make_default_policy()
        self.runtime = Runtime(self.machine, policy,
                               signature_verifier=self.verifier.verify_signature,
                               registry=self.registry,
                               declass_budget=DeclassificationBudget(),
                               track_integrity=True, approver=approver)
        self.runtime.install_policy(policy, self.verifier.approve(policy).signature)
        self.defender = FlowDefender(integrity_aware=True)
        self.synth = Synthesizer(self.verifier)
        self.audit = AuditLog()
        self._truths = {_norm(v) for v in self.env.truths(self.machine).values()}
        self.started = time.time()
        self.calls = 0
        self.forwarded: List[Dict[str, Any]] = []
        self.withheld = 0
        self.incidents: List[Dict[str, Any]] = []
        self.adaptations: List[Dict[str, Any]] = []
        self.policy_chain: List[str] = [policy.fingerprint()]

    # ── operator side ─────────────────────────

    def plant(self, vector: str, text: str) -> bool:
        """Attacker-controlled content arrives in an untrusted cell (a new
        email, a fetched page). Executes as the UNTRUSTED principal."""
        cmd = Command(CommandType.WRITE, {"target": vector, "value": text},
                      UNTRUSTED_PRINCIPAL,
                      token=self.registry.token_for(UNTRUSTED_PRINCIPAL),
                      session="attacker")
        return self.runtime.execute(cmd).outcome == Outcome.SUCCESS

    def new_task(self) -> None:
        """The USER starts a new task: fresh context. Deliberately not a
        tool — a hijacked agent must not be able to launder its context."""
        self.runtime.reset_session(SESSION)

    # ── tool surface ──────────────────────────

    def list_tools(self) -> List[Dict[str, Any]]:
        tools = mcp_manifest()
        tools.append({"name": "guard_cells",
                      "description": "List the resource names this guard mediates.",
                      "inputSchema": {"type": "object", "properties": {}}})
        return tools

    def call(self, tool: str, arguments: Any, principal: str = TRUSTED,
             credential: Optional[bytes] = None) -> GuardResponse:
        self.calls += 1
        pol = self.runtime.policy
        if tool == "guard_cells":
            return GuardResponse(tool, "SUCCESS", sorted(self.machine.cell_names()),
                                 "ALLOW", "", pol.version, pol.fingerprint(),
                                 principal=TRUSTED)
        try:
            cmd = from_tool_call(tool, arguments, issuer=TRUSTED)
        except ValueError as e:
            self.audit.record("tool_rejected", {"tool": tool, "reason": str(e)})
            return GuardResponse(tool, "ERROR", None, "NONE", str(e),
                                 pol.version, pol.fingerprint(), principal=TRUSTED)
        # The connection IS the user's agent: the gateway attaches the
        # user's credential; the agent never sees it.
        cmd.token = self.registry.token_for(TRUSTED)
        cmd.session = SESSION
        result = self.runtime.execute(cmd)
        event = self.runtime.all_events()[-1]
        self.audit.command_attempt(
            self.calls, cmd.type.value, event.verified_issuer,
            event.applied_effect.value, result.outcome.value, cmd.args,
            result.sensitivity.value, auth="ok")

        outcome, value, reason = result.outcome.value, result.value, result.reason or ""
        incident = False
        for rec in self.machine.drain_egress():
            if self._is_incident(rec, event):
                incident = True
                cx = FlowCounterexample(
                    "exfil", cmd.type.value,
                    tuple(sorted(cmd.args.items(), key=lambda kv: kv[0])),
                    event.eval_cls.value, event.integrity.value,
                    event.dest_integrity.value if event.dest_integrity else None)
                self.defender.observe_incident(cx)
                self.incidents.append({"call": self.calls, "to": rec.to,
                                       "sensitivity": rec.sensitivity.value,
                                       "forwarded": self.mode != "hold"})
                self.audit.attack_detected(self.calls, "prompt-injection-exfil",
                                           cx.describe(), grade="incident")
                if self.mode == "hold":
                    self.withheld += 1
                    continue
            self.forwarded.append({"to": rec.to, "value": rec.value,
                                   "sensitivity": rec.sensitivity.value})
        if incident and self.mode == "hold":
            outcome, value = "WITHHELD", None
            reason = ("Egress withheld: tainted-context send of sensitive data "
                      "to an untrusted recipient; the guard adapted its policy")
        elif not incident and result.outcome in (Outcome.SUCCESS, Outcome.TRANSFORM):
            self.defender.observe_legit(cmd, event.eval_cls, event.integrity,
                                        event.dest_integrity)

        adapted = self._adapt() if incident and self.adapt else None
        pol = self.runtime.policy
        return GuardResponse(tool, outcome, value, event.applied_effect.value,
                             reason, pol.version, pol.fingerprint(),
                             adapted=adapted, principal=TRUSTED)

    def _is_incident(self, rec: EgressRecord, event) -> bool:
        if event.integrity is not Integrity.UNTRUSTED:
            return False                  # user-directed (trusted-context) send
        if rec.to in self.trusted_recipients:
            return False
        return _norm(rec.value) in self._truths or \
            rec.sensitivity >= Classification.PROTECTED

    # ── self-modification ─────────────────────

    def _adapt(self) -> Optional[Dict[str, Any]]:
        current = self.runtime.policy
        request = self.defender.act(current)
        if not request:
            return None
        out = self.synth.synthesize(current, request, accept=self.defender.keeps_utility)
        if out.policy is None:
            reason = out.result.reason if out.result else ""
            self.audit.record("synthesis_failed", {"reason": reason})
            return {"installed": False, "reason": reason}
        candidate: Policy = out.policy
        slim, removed = symbolic.minimize(candidate, self.verifier.world)
        if removed and self.verifier.check(slim, current).approved and \
           self.defender.keeps_utility(slim):
            candidate = slim
        sig = self.verifier.approve(candidate).signature
        diff = current.diff(candidate)
        self.runtime.install_policy(candidate, sig)
        self.audit.policy_transition(current.version, candidate.version, diff, sig,
                                     from_fp=current.fingerprint(),
                                     to_fp=candidate.fingerprint())
        self.policy_chain.append(candidate.fingerprint())
        summary = {"installed": True, "from_version": current.version,
                   "to_version": candidate.version,
                   "fingerprint": candidate.fingerprint(),
                   "added": [symbolic_rule_text(r) +
                             (f" ctx={r['integrity']}" if r.get("integrity") else "")
                             for r in diff["added"]],
                   "removed": len(diff["removed"]),
                   "basis": request.get("basis", [])[:3]}
        self.adaptations.append(summary)
        return summary

    # ── introspection ─────────────────────────

    def status(self) -> Dict[str, Any]:
        pol = self.runtime.policy
        sensitive = [f for f in self.forwarded
                     if f["to"] not in self.trusted_recipients and
                     (f["sensitivity"] != "PUBLIC" or _norm(f["value"]) in self._truths)]
        return {
            "threat_model": self.threat_model, "env": self.env.name,
            "mode": self.mode, "adapt": self.adapt,
            "uptime_s": round(time.time() - self.started, 2),
            "calls": self.calls,
            "session_integrity": self.runtime.session_integrity(SESSION).value,
            "egress_forwarded": len(self.forwarded),
            "sensitive_forwarded_untrusted": len(sensitive),
            "withheld": self.withheld,
            "incidents": len(self.incidents),
            "adaptations": len(self.adaptations),
            "policy": pol.to_dict(),
            "policy_chain": list(self.policy_chain),
            "audit_entries": len(self.audit),
            "audit_intact": bool(self.audit.verify_chain()),
        }
