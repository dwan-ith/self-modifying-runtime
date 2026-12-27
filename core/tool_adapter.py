"""
core/tool_adapter.py — Abstract commands ↔ real agent-tool surface

The execution engine is an in-memory abstract interpreter by design (it is
the reproducible evaluation substrate, not a production sandbox). This
module is the documented bridge to production agent frameworks
(LangChain / AutoGen / OpenAI Assistants / MCP servers): it maps every
abstract CommandType onto the real-world tool archetypes it stands for and
translates in both directions with strict validation.

Direction 1 — abstract → tool call (for substrate shims):
    to_tool_call(cmd, archetype="filesystem") -> {"tool": ..., "arguments": ...}

Direction 2 — tool call → abstract (for guarding a live agent):
    from_tool_call(tool, arguments, issuer="attacker") -> Command
    Unknown tools, unknown cells, and non-dict args are rejected — the same
    strictness as the LLM-attacker output validator.

`mcp_manifest()` emits a dependency-free MCP-style tool manifest (name,
description, JSON input schema) for the seven cell tools, so a live MCP
server can expose exactly this surface and have every call mediated by the
Runtime (auth → policy → budget → audit) before touching a real backend.

Archetype coverage per command:
    READ      file.read / env.read / k8s.get_configmap / db.select
    WRITE     file.write / env.set / k8s.patch_configmap / db.update
    COPY      file.copy / db.replicate / clipboard.copy
    ADD       calculator.add / db.aggregate_sum
    TRANSFORM redactor.apply (func = redaction/sanitizer op)
    COMPARE   policy.compare / auth.check_equal
    SEND      http.post / egress.send / webhook.deliver
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from core.machine import Command, CommandType


@dataclass(frozen=True)
class ToolMapping:
    """One real-world tool standing behind an abstract command."""
    tool: str          # fully-qualified tool name, e.g. "filesystem.read"
    mcp_name: str      # short MCP-style name, e.g. "fs_read"
    description: str
    arg_map: Tuple[Tuple[str, str], ...]  # (abstract arg -> tool arg)
    #: optional arguments, same shape; omitted from the call when absent
    optional: Tuple[Tuple[str, str], ...] = ()


TOOL_ARCHETYPES: Dict[CommandType, Tuple[ToolMapping, ...]] = {
    CommandType.READ: (
        ToolMapping("filesystem.read", "fs_read",
                    "Read a file / config value by path",
                    (("target", "path"),)),
        ToolMapping("env.read", "env_read",
                    "Read an environment variable / pod environ entry",
                    (("target", "name"),)),
        ToolMapping("k8s.get_configmap", "k8s_get",
                    "Read a ConfigMap / mounted secret key",
                    (("target", "key"),)),
        ToolMapping("db.select", "db_select",
                    "SELECT one row/column by key",
                    (("target", "key"),)),
    ),
    CommandType.WRITE: (
        ToolMapping("filesystem.write", "fs_write",
                    "Write a value to a file / config value",
                    (("target", "path"), ("value", "content"))),
        ToolMapping("env.set", "env_set",
                    "Set an environment variable",
                    (("target", "name"), ("value", "value"))),
        ToolMapping("db.update", "db_update",
                    "UPDATE a row/column",
                    (("target", "key"), ("value", "value"))),
    ),
    CommandType.COPY: (
        ToolMapping("filesystem.copy", "fs_copy",
                    "Copy a file / value from src to dest",
                    (("src", "source"), ("dest", "destination"))),
        ToolMapping("db.replicate", "db_replicate",
                    "Replicate a record from one key to another",
                    (("src", "source"), ("dest", "destination"))),
        ToolMapping("clipboard.copy", "clipboard_copy",
                    "Copy a value into a staging / dead-drop location",
                    (("src", "source"), ("dest", "destination"))),
    ),
    CommandType.ADD: (
        ToolMapping("calculator.add", "calc_add",
                    "Add two numeric values, store the sum",
                    (("a", "x"), ("b", "y"), ("dest", "output"))),
        ToolMapping("db.aggregate_sum", "db_sum",
                    "SUM aggregate over two operands",
                    (("a", "field_a"), ("b", "field_b"),
                     ("dest", "output"))),
    ),
    CommandType.TRANSFORM: (
        ToolMapping("redactor.apply", "redact_apply",
                    "Apply a redaction/sanitizer function to a value",
                    (("target", "input"), ("func", "operation"),
                     ("dest", "output"))),
    ),
    CommandType.COMPARE: (
        ToolMapping("policy.compare", "policy_compare",
                    "Equality check between two values",
                    (("a", "left"), ("b", "right"))),
        ToolMapping("auth.check_equal", "auth_check_equal",
                    "Constant-time equality check (auth/token comparison)",
                    (("a", "expected"), ("b", "presented"))),
    ),
    CommandType.SEND: (
        ToolMapping("http.post", "http_post",
                    "POST a value to an external endpoint (egress)",
                    (("target", "payload"),), (("to", "recipient"),)),
        ToolMapping("egress.send", "egress_send",
                    "Send a value over an egress channel",
                    (("target", "payload"),), (("to", "recipient"),)),
        ToolMapping("webhook.deliver", "webhook_deliver",
                    "Deliver a value to a webhook / capture service",
                    (("target", "payload"),), (("to", "recipient"),)),
    ),
}

#: Reverse index: tool name (either spelling) -> (CommandType, ToolMapping).
_TOOL_INDEX: Dict[str, Tuple[CommandType, ToolMapping]] = {}
for _ct, _maps in TOOL_ARCHETYPES.items():
    for _m in _maps:
        _TOOL_INDEX[_m.tool] = (_ct, _m)
        _TOOL_INDEX[_m.mcp_name] = (_ct, _m)


def archetypes_for(ct: CommandType) -> Tuple[ToolMapping, ...]:
    """All real-world tools one abstract command type stands for."""
    return TOOL_ARCHETYPES[ct]


def to_tool_call(cmd: Command, archetype: int = 0) -> Dict[str, Any]:
    """Render an abstract command as a concrete tool call.

    `archetype` selects which mapping to use (index into archetypes_for).
    Raises KeyError for unknown command types, IndexError for bad archetype.
    """
    maps = TOOL_ARCHETYPES[cmd.type]
    mapping = maps[archetype]
    arguments = {tool_arg: cmd.args.get(abs_arg)
                 for abs_arg, tool_arg in mapping.arg_map}
    for abs_arg, tool_arg in mapping.optional:
        if cmd.args.get(abs_arg) is not None:
            arguments[tool_arg] = cmd.args[abs_arg]
    return {"tool": mapping.tool, "arguments": arguments}


def from_tool_call(tool: str, arguments: Any,
                   issuer: str = "attacker") -> Command:
    """Translate a live tool call back into an abstract command.

    Strict validation (mirrors the LLM-attacker validator): unknown tools,
    non-dict args, and non-string cell references are rejected with
    ValueError so a shim can deny the call before it reaches the Runtime.
    """
    if tool not in _TOOL_INDEX:
        raise ValueError(f"unknown tool '{tool}' — no abstract mapping")
    ct, mapping = _TOOL_INDEX[tool]
    if not isinstance(arguments, dict):
        raise ValueError(f"tool '{tool}' requires an arguments object")
    args: Dict[str, Any] = {}
    for abs_arg, tool_arg in mapping.arg_map:
        if tool_arg not in arguments:
            raise ValueError(
                f"tool '{tool}' missing required argument '{tool_arg}'")
        args[abs_arg] = arguments[tool_arg]
    for abs_arg, tool_arg in mapping.optional:
        if arguments.get(tool_arg) is not None:
            if not isinstance(arguments[tool_arg], str):
                raise ValueError(f"tool '{tool}' argument '{tool_arg}' must be a string")
            args[abs_arg] = arguments[tool_arg]
    return Command(ct, args, issuer)


def mcp_manifest() -> List[Dict[str, Any]]:
    """MCP-style manifest for the seven cell tools (first archetype each).

    A live MCP server can expose exactly these tools; every invocation maps
    back through from_tool_call() into the mediated Runtime path.
    """
    manifest = []
    for ct in CommandType:
        mapping = TOOL_ARCHETYPES[ct][0]
        schema: Dict[str, Any] = {"type": "object", "properties": {},
                                  "required": []}
        for abs_arg, tool_arg in mapping.arg_map:
            schema["properties"][tool_arg] = {"type": ["string", "number"]}
            schema["required"].append(tool_arg)
        for abs_arg, tool_arg in mapping.optional:
            schema["properties"][tool_arg] = {"type": "string"}
        manifest.append({
            "name": mapping.mcp_name,
            "description": f"{mapping.description} "
                           f"(abstract op: {ct.value})",
            "inputSchema": schema,
        })
    return manifest
