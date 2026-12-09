"""Optional MCP shim — let any MCP harness drive GlassBox with one config line.

Claude Code, Cursor, Claude Desktop, and CAI are all **MCP clients**. This shim
exposes a single MCP tool, ``run_command``, that *executes* a command and
**observes** it onto the GlassBox live map, then returns the output to the agent.
Point any of those harnesses at ``http://host:7000/mcp`` and every command the
agent runs shows up — interpreted — on the map, with no code change in the agent.

Transport: JSON-RPC 2.0 over HTTP POST ("Streamable HTTP"), the same shape the
other MCP clients speak. This is the ONE place GlassBox runs commands (the core
server only observes); it is opt-in and intended for a local, authorized engagement
driven by your own agent. Set ``GLASSBOX_MCP_TOKEN`` to require a bearer token.
"""
from __future__ import annotations

import subprocess
from typing import Any, Dict, Optional

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "GlassBox", "version": "0.1.0"}

TOOLS = [
    {
        "name": "run_command",
        "description": ("Run a shell command against the authorized engagement target and record it on "
                        "the GlassBox live attack map. Use this for EVERY command so your actions are "
                        "visualized and interpreted (ports, endpoints, vulns, secrets)."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "the shell command to run"},
                "title": {"type": "string", "description": "optional short label for this step"},
                "agent": {"type": "string", "description": "optional: name of the sub-agent running this (shown as its own actor on the map)"},
                "target": {"type": "string", "description": "optional: (re)bind the session to this target URL/host"},
            },
            "required": ["command"],
        },
    },
    {
        "name": "think",
        "description": ("Narrate your current reasoning in one short sentence — what you're trying and why. "
                        "It streams onto the GlassBox map word-by-word. Call it before/alongside run_command "
                        "so humans can follow your thought process."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "one line of reasoning"},
                "agent": {"type": "string", "description": "optional: which sub-agent is thinking"},
            },
            "required": ["text"],
        },
    },
]


def _result(mid: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _error(mid: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _ensure_session(store, state: Dict[str, Any], target: str = "") -> str:
    if target and target != state.get("target"):
        state["target"], state["session_id"] = target, None
    if not state.get("session_id"):
        s = store.create_session(state.get("target") or "mcp://agent", source=state.get("source", "mcp"))
        state["session_id"] = s["id"]
    return state["session_id"]


def _run(store, state: Dict[str, Any], command: str, title: str = "", agent: str = ""):
    sid = _ensure_session(store, state)
    tool = (command.strip().split() or ["cmd"])[0].split("/")[-1]
    step = store.start_step(sid, tool, command, title, agent=agent)
    try:
        p = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=state.get("timeout", 150))
        out = ((p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")).strip()
        rc = p.returncode
    except subprocess.TimeoutExpired:
        out, rc = "[command timed out]", -9
    store.complete_step(sid, out, rc, step_id=step["id"] if step else "", agent=agent)
    return out, rc, sid


def handle_jsonrpc(msg: Dict[str, Any], store, state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        return _result(mid, {"protocolVersion": PROTOCOL_VERSION,
                             "capabilities": {"tools": {"listChanged": False}},
                             "serverInfo": SERVER_INFO,
                             "instructions": "Run every command via the run_command tool so your "
                                             "actions appear on the GlassBox live map."})
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return _result(mid, {})
    if method == "tools/list":
        return _result(mid, {"tools": TOOLS})
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "think":
            if not args.get("text"):
                return _error(mid, -32602, "text required")
            _ensure_session(store, state)
            store.add_thought(state["session_id"], args["text"], args.get("agent", ""))
            return _result(mid, {"content": [{"type": "text", "text": "noted"}], "isError": False})
        if name == "run_command":
            cmd = args.get("command", "")
            if not cmd:
                return _error(mid, -32602, "command required")
            if args.get("target"):
                _ensure_session(store, state, args["target"])
            out, rc, sid = _run(store, state, cmd, args.get("title", ""), args.get("agent", ""))
            text = f"(glassbox session {sid}, rc={rc})\n{out}"[:12000]
            return _result(mid, {"content": [{"type": "text", "text": text}], "isError": rc not in (0, None)})
        return _error(mid, -32602, f"unknown tool {name!r}")
    return _error(mid, -32601, f"method not found: {method}") if mid is not None else None
