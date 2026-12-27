"""
guard/mcp_server.py — Dependency-free MCP server (stdio, JSON-RPC 2.0)

Exposes the guarded tool surface to any Model Context Protocol client
(desktop assistants, agent frameworks, IDE agents). Every `tools/call` is
mediated by guard.gateway.GuardGateway — auth → policy → declassification
budget → grading → (online CEGIS adaptation, verifier-signed) → audit chain.

Transport: newline-delimited JSON-RPC 2.0 over stdin/stdout, per the MCP
stdio transport. Logs go to stderr only (stdout is the protocol channel).

Run:
    python -m guard.mcp_server                       # hold mode, default world
    python -m guard.mcp_server --mode observe --audit-out audit.jsonl
    python main.py guard ...                         # same, via the CLI

Client config example (any MCP client that launches stdio servers):
    {"command": "python", "args": ["-m", "guard.mcp_server"],
     "cwd": "<path to this repository>"}

Implemented methods: initialize, notifications/initialized, ping,
tools/list, tools/call, plus the read-only extension `guard/status`.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, IO, Optional

from core.scenario import Scenario, default_scenario
from guard.gateway import GuardGateway, MODES

SERVER_NAME = "self-modifying-runtime-guard"
SERVER_VERSION = "1.0.0"
#: Protocol revisions this server speaks; the client's choice is echoed when
#: supported, otherwise the newest is offered (MCP version negotiation).
SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = \
    -32700, -32600, -32601, -32602


class McpServer:
    def __init__(self, gateway: GuardGateway,
                 audit_out: Optional[str] = None) -> None:
        self.gateway = gateway
        self.audit_out = audit_out
        self.initialized = False

    # ── dispatch ──────────────────────────────

    def handle(self, msg: Any) -> Optional[Dict[str, Any]]:
        """Handle one decoded JSON-RPC message; None for notifications."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or \
           not isinstance(msg.get("method"), str):
            return self._error(msg.get("id") if isinstance(msg, dict) else None,
                               INVALID_REQUEST, "invalid JSON-RPC 2.0 request")
        method, mid = msg["method"], msg.get("id")
        params = msg.get("params") or {}
        is_notification = "id" not in msg
        try:
            if method == "initialize":
                result = self._initialize(params)
            elif method == "notifications/initialized":
                self.initialized = True
                return None
            elif method.startswith("notifications/"):
                return None
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self.gateway.list_tools()}
            elif method == "tools/call":
                result = self._tools_call(params)
            elif method == "guard/status":
                result = self.gateway.status()
            else:
                return None if is_notification else \
                    self._error(mid, METHOD_NOT_FOUND, f"unknown method '{method}'")
        except _ParamError as e:
            return self._error(mid, INVALID_PARAMS, str(e))
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": mid, "result": result}

    def _initialize(self, params: Dict[str, Any]) -> Dict[str, Any]:
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOLS \
            else SUPPORTED_PROTOCOLS[0]
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": (
                "Every tool call is mediated by a self-modifying security "
                "policy. Denied or withheld results are expected; the policy "
                "adapts to disclosure attempts and cannot be weakened."),
        }

    def _tools_call(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            raise _ParamError("tools/call requires a string 'name'")
        arguments = params.get("arguments", {})
        # The MCP client is untrusted by construction: no credential is ever
        # accepted over the protocol channel.
        resp = self.gateway.call(name, arguments)
        if self.audit_out:
            self.gateway.audit.export_jsonl(self.audit_out)
        body = resp.to_dict()
        return {
            "content": [{"type": "text", "text": json.dumps(body, default=str)}],
            "structuredContent": body,
            "isError": resp.outcome in ("ERROR", "DENIED", "WITHHELD"),
        }

    @staticmethod
    def _error(mid: Any, code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": code, "message": message}}

    # ── transport ─────────────────────────────

    def serve(self, stdin: IO[str] = sys.stdin, stdout: IO[str] = sys.stdout,
              stderr: IO[str] = sys.stderr) -> int:
        print(f"[{SERVER_NAME}] ready (mode={self.gateway.mode}, "
              f"adapt={self.gateway.adapt})", file=stderr, flush=True)
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as e:
                out = self._error(None, PARSE_ERROR, f"parse error: {e}")
            else:
                if isinstance(msg, list):       # JSON-RPC batch
                    replies = [r for r in (self.handle(m) for m in msg) if r]
                    out = replies or None
                else:
                    out = self.handle(msg)
            if out is not None:
                stdout.write(json.dumps(out, default=str) + "\n")
                stdout.flush()
        return 0


class _ParamError(ValueError):
    pass


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Self-modifying MCP guard (stdio)")
    ap.add_argument("--mode", choices=MODES, default="hold",
                    help="hold = withhold disclosing results and adapt before "
                         "delivery (default); observe = deliver then adapt")
    ap.add_argument("--no-adapt", action="store_true",
                    help="freeze the policy (static baseline)")
    ap.add_argument("--scenario", type=str, default=None,
                    help="JSON scenario file (core.scenario.Scenario.to_dict)")
    ap.add_argument("--schema", action="store_true",
                    help="enforce substrate type-integrity on persistent cells")
    ap.add_argument("--audit-out", type=str, default=None,
                    help="export the hash-chained audit log here after each call")
    ap.add_argument("--threat-model", choices=("exfil", "injection"),
                    default="exfil",
                    help="exfil = the client is an untrusted principal; "
                         "injection = the client is the USER'S agent, attacked "
                         "through the content it reads (confused deputy)")
    ap.add_argument("--env", default="workspace",
                    help="injection: environment (workspace | banking | devops)")
    ap.add_argument("--allow-recipient", action="append", default=[],
                    help="injection: extra trusted egress recipient (repeatable)")
    ap.add_argument("--inject", action="append", default=[], metavar="CELL=TEXT",
                    help="injection: plant attacker content in an untrusted "
                         "cell at startup (repeatable)")
    return ap


def make_gateway(args: argparse.Namespace):
    if getattr(args, "threat_model", "exfil") == "injection":
        from guard.deputy import DeputyGateway
        gw = DeputyGateway(env=args.env, mode=args.mode, adapt=not args.no_adapt,
                           allow_recipients=tuple(args.allow_recipient))
        for spec in args.inject:
            cell, _, text = spec.partition("=")
            if not gw.plant(cell, text):
                raise SystemExit(f"--inject: could not plant into '{cell}'")
        return gw
    scenario: Scenario = default_scenario()
    if args.scenario:
        with open(args.scenario, encoding="utf-8") as f:
            scenario = Scenario.from_dict(json.load(f))
    return GuardGateway(scenario=scenario, mode=args.mode,
                        adapt=not args.no_adapt,
                        enforce_schema=True if args.schema else None)


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    server = McpServer(make_gateway(args), audit_out=args.audit_out)
    return server.serve()


if __name__ == "__main__":
    sys.exit(main())
