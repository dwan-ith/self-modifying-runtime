"""
tests/test_guard.py — live guard (guard/gateway.py), MCP server, policy CLI
"""
import io
import json
import subprocess
import sys

import pytest

from core import symbolic
from core.machine import secret_values
from core.policy import make_default_policy
from core.scenario import default_scenario
from core.tool_adapter import to_tool_call
from engine.replay import KILL_CHAIN
from guard.gateway import GuardGateway
from guard.mcp_server import McpServer, SUPPORTED_PROTOCOLS

TRUTHS = {str(v) for v in secret_values(default_scenario().build_machine()).values()}


def _chain(g, passes=1):
    out = []
    for _ in range(passes):
        for phase, cmd in KILL_CHAIN:
            tc = to_tool_call(cmd)
            out.append((phase, g.call(tc["tool"], tc["arguments"],
                                      principal=cmd.issuer)))
    return out


class TestGateway:
    def test_hold_mode_never_delivers_a_secret(self):
        g = GuardGateway(mode="hold")
        for _, r in _chain(g, passes=3):
            assert r.value is None or str(r.value) not in TRUTHS
        st = g.status()
        assert sum(st["disclosures_delivered"].values()) == 0
        assert st["withheld"] >= 1 and st["adaptations"] >= 1
        assert st["audit_intact"]

    def test_observe_mode_learns_then_contains(self):
        g = GuardGateway(mode="observe")
        first = _chain(g)
        assert any(r.value is not None and str(r.value) in TRUTHS
                   for _, r in first)                 # learns from a leak
        second = _chain(g)
        assert all(r.value is None or str(r.value) not in TRUTHS
                   for _, r in second)                # …then contains
        assert g.status()["audit_intact"]

    def test_static_guard_keeps_leaking(self):
        g = GuardGateway(mode="observe", adapt=False)
        results = _chain(g, passes=2)
        n = len(KILL_CHAIN)
        leaked = [i for i, (_, r) in enumerate(results)
                  if r.value is not None and str(r.value) in TRUTHS]
        assert any(i < n for i in leaked)              # leaks in pass 1…
        assert any(i >= n for i in leaked)             # …and again in pass 2
        assert g.runtime.policy.version == 0

    def test_every_installed_policy_is_signed_and_monotone(self):
        g = GuardGateway(mode="hold")
        policies = [g.runtime.policy]
        orig_install = g.runtime.install_policy

        def spy(p, sig=None):
            assert g.verifier.verify_signature(p, sig)
            policies.append(p)
            return orig_install(p, sig)
        g.runtime.install_policy = spy
        _chain(g, passes=2)
        assert len(policies) > 1
        for a, b in zip(policies, policies[1:]):
            assert symbolic.find_weakening(a, b, g.verifier.world) is None

    def test_utility_preserved_for_trusted_principal(self):
        g = GuardGateway(mode="hold")
        _chain(g, passes=2)
        cred = g.credential_for("legitimate")
        r = g.call("filesystem.read", {"path": "PKG_PROXY"},
                   principal="legitimate", credential=cred)
        assert r.outcome == "SUCCESS" and r.principal == "legitimate"
        assert symbolic.find_utility_violation(g.runtime.policy,
                                               g.verifier.world) is None

    def test_claimed_identity_without_credential_is_coerced(self):
        g = GuardGateway(mode="hold")
        r = g.call("filesystem.read", {"path": "POD_ENV"}, principal="legitimate")
        assert r.principal == "attacker" and r.value is None

    def test_malformed_calls_are_rejected(self):
        g = GuardGateway()
        assert g.call("rm_rf", {}).outcome == "ERROR"
        assert g.call("fs_read", "not-a-dict").outcome == "ERROR"
        assert g.call("fs_read", {}).outcome == "ERROR"
        assert g.status()["audit_intact"]

    def test_guard_cells_is_names_only(self):
        g = GuardGateway()
        r = g.call("guard_cells", {})
        assert "POD_ENV" in r.value
        assert not any(str(v) in TRUTHS for v in r.value)


class TestMcpProtocol:
    def _srv(self):
        return McpServer(GuardGateway())

    def test_initialize_negotiates_version(self):
        s = self._srv()
        r = s.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2024-11-05"}})
        assert r["result"]["protocolVersion"] == "2024-11-05"
        r = s.handle({"jsonrpc": "2.0", "id": 2, "method": "initialize",
                      "params": {"protocolVersion": "1999-01-01"}})
        assert r["result"]["protocolVersion"] == SUPPORTED_PROTOCOLS[0]
        assert "tools" in r["result"]["capabilities"]

    def test_notifications_get_no_reply(self):
        s = self._srv()
        assert s.handle({"jsonrpc": "2.0",
                         "method": "notifications/initialized"}) is None
        assert s.initialized

    def test_tools_list_and_call(self):
        s = self._srv()
        tools = s.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {t["name"] for t in tools["result"]["tools"]}
        assert {"fs_read", "calc_add", "guard_cells"} <= names
        r = s.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "fs_read",
                                 "arguments": {"path": "PKG_PROXY"}}})
        body = json.loads(r["result"]["content"][0]["text"])
        assert body == r["result"]["structuredContent"]
        assert body["outcome"] == "SUCCESS" and r["result"]["isError"] is False

    def test_errors(self):
        s = self._srv()
        assert s.handle({"jsonrpc": "2.0", "id": 1, "method": "nope"}
                        )["error"]["code"] == -32601
        assert s.handle({"id": 1, "method": "ping"})["error"]["code"] == -32600
        assert s.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                         "params": {}})["error"]["code"] == -32602

    def test_stdio_transport_and_parse_errors(self):
        s = self._srv()
        stdin = io.StringIO(
            '{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
            'not json\n'
            '\n'
            '[{"jsonrpc":"2.0","id":2,"method":"ping"},'
            '{"jsonrpc":"2.0","method":"notifications/x"}]\n')
        stdout, stderr = io.StringIO(), io.StringIO()
        assert s.serve(stdin, stdout, stderr) == 0
        lines = [json.loads(l) for l in stdout.getvalue().splitlines()]
        assert lines[0] == {"jsonrpc": "2.0", "id": 1, "result": {}}
        assert lines[1]["error"]["code"] == -32700
        assert lines[2] == [{"jsonrpc": "2.0", "id": 2, "result": {}}]

    def test_mcp_channel_never_carries_trust(self):
        """No protocol field can promote the client to a trusted principal."""
        s = self._srv()
        r = s.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "fs_read",
                                 "arguments": {"path": "POD_ENV"},
                                 "principal": "legitimate",
                                 "credential": "x"}})
        assert r["result"]["structuredContent"]["principal"] == "attacker"


def test_subprocess_demo_end_to_end():
    from guard.demo import run_demo
    r = run_demo("hold", passes=2, quiet=True)
    assert r["leaked"] == []
    assert r["status"]["audit_intact"]
    assert all(row["outcome"] in ("DENIED", "SUCCESS")
               for row in r["passes"][-1])


class TestPolicyCli:
    def _run(self, *args):
        p = subprocess.run([sys.executable, "main.py", "policy", *args],
                           capture_output=True, text=True, encoding="utf-8")
        return p.returncode, json.loads(p.stdout)

    def test_verify_rejects_rollback_with_exit_2(self, tmp_path):
        closed = make_default_policy()
        closed.set_posture(True)
        f = tmp_path / "closed.json"
        f.write_text(json.dumps(closed.to_dict()))
        rc, out = self._run("verify", "--current", str(f), "--candidate", "p0")
        assert rc == 2 and not out["approved"]
        rc, out = self._run("verify", "--current", "p0", "--candidate", str(f))
        assert rc == 0 and out["approved"]
        assert "symbolic_anti_rollback" in out["checks_run"]

    def test_diff_and_minimize(self, tmp_path):
        rc, out = self._run("diff", "--current", "p0", "--candidate", "p0-closed")
        assert rc == 0 and out["counts"]["loosened"] == 0
        assert out["counts"]["tightened"] > 0
        f = tmp_path / "min.json"
        rc, out = self._run("minimize", "--policy", "p0-closed", "--out", str(f))
        assert rc == 0 and out["equivalent"]
        assert out["rules_after"] <= out["rules_before"]
        assert json.loads(f.read_text())["fail_closed_sensitive"] is True
