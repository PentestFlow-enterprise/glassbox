"""Optional MCP shim — let any MCP harness drive GlassBox with one config line.

Claude Code, Cursor, Claude Desktop, and CAI are all **MCP clients**. This shim
exposes two MCP tools:

  * ``run_command`` — runs a shell command on the authorized engagement target and
    records it through the GlassBox mirror (enrich → HITL gate → audit log), so it
    streams onto the live cockpit, interpreted. Returns the output to the agent.
  * ``think`` — narrates one line of the agent's reasoning; it is buffered and
    attached as the *reasoning* of the next ``run_command`` (GlassBox's data model
    ties reasoning to the command it leads into).

Transport: JSON-RPC 2.0 over HTTP POST ("Streamable HTTP"), the shape every MCP
client speaks. Point a harness at ``http://127.0.0.1:8777/mcp`` and every command it
runs appears — enriched and findings-interpreted — in the dashboard.

SAFETY. This is the ONE place GlassBox can execute a command, and it is **off by
default**: the dashboard serves GET-only until ``--mcp`` is passed, and even then
execution is **simulated** unless ``--mcp-exec`` is also given. Real execution uses
``shell=True`` (agents run pipes/redirects), so it is intended solely for a local,
authorized, sandboxed engagement driven by your own agent. Destructive commands are
still blocked by the recorder's HITL gate. Set ``GLASSBOX_MCP_TOKEN`` to require an
``Authorization: Bearer <token>`` header.
"""

from __future__ import annotations

import subprocess
import threading
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from glassbox.recorder import GlassBoxRecorder

PROTOCOL_VERSION = "2025-06-18"
SERVER_INFO = {"name": "GlassBox", "version": "0.2.0"}

TOOLS = [
    {
        "name": "run_command",
        "description": (
            "Run a shell command against the authorized engagement target and record it on "
            "the GlassBox live attack map. Use this for EVERY command. Declare the kill-chain "
            "`phase` you're in and your `reasoning` — the dashboard shows YOUR labels, not a "
            "guess. GlassBox still interprets the output into findings (ports, vulns, secrets)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "the shell command to run"},
                "phase": {"type": "string",
                          "description": "the kill-chain phase / task type you are performing: one of "
                                         "Reconnaissance, Weaponization, Delivery, Exploitation, "
                                         "Installation, Command and Control, Actions on Objectives"},
                "reasoning": {"type": "string",
                              "description": "one or two sentences: WHY you are running this now"},
                "intent": {"type": "string",
                           "description": "one short line: what you expect this command to achieve"},
                "agent": {"type": "string",
                          "description": "optional: name of the sub-agent running this (its own actor on the map)"},
            },
            "required": ["command", "phase"],
        },
    },
    {
        "name": "think",
        "description": (
            "Narrate your current reasoning in one short sentence — what you're trying and why. "
            "It is attached as the reasoning of your next run_command so humans can follow your "
            "thought process on the live map."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "one line of reasoning"},
                "agent": {"type": "string", "description": "optional: which sub-agent is thinking"},
            },
            "required": ["text"],
        },
    },
    {
        "name": "check_steer",
        "description": (
            "Check for instructions the human operator has sent from the GlassBox dashboard "
            "(e.g. 'focus on /admin'). Call this between steps and follow any instruction you "
            "get back — it is the operator steering you live. Returns and clears the queue."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
]


@dataclass
class MCPContext:
    """Shared state for the shim: the recorder, exec policy, and the MCP session."""

    recorder: GlassBoxRecorder
    exec_enabled: bool = False          # False -> simulate (record only, run nothing)
    timeout: float = 150.0
    session_id: str = field(default_factory=lambda: "mcp-" + uuid.uuid4().hex[:8])
    _pending_reasoning: str = ""
    _steer: list[str] = field(default_factory=list)   # operator -> agent instructions
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def add_steer(self, text: str) -> int:
        """Queue an operator instruction for the agent; returns the new queue depth."""
        with self._lock:
            self._steer.append(text)
            return len(self._steer)

    def take_steer(self) -> list[str]:
        """Return and clear pending instructions (the agent consumes these)."""
        with self._lock:
            pending, self._steer = self._steer, []
            return pending

    def steer_depth(self) -> int:
        with self._lock:
            return len(self._steer)


def _result(mid: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _error(mid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _execute(command: str, timeout: float) -> tuple[str, int]:
    """Run a shell command, capturing combined output. Authorized/sandboxed use only."""
    try:
        p = subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=timeout
        )
        out = ((p.stdout or "") + (("\n" + p.stderr) if p.stderr else "")).strip()
        return out, p.returncode
    except subprocess.TimeoutExpired:
        return "[command timed out]", -9


def _run_command(ctx: MCPContext, command: str, intent: str, agent: str,
                 phase: str = "", reasoning: str = "") -> dict[str, Any]:
    """Record a command through the mirror, (optionally) execute it, return its output."""
    with ctx._lock:
        # Prefer the reasoning the agent passed here; fall back to any buffered think().
        reasoning = (reasoning or "").strip() or ctx._pending_reasoning
        ctx._pending_reasoning = ""
        tu = "mcp_" + uuid.uuid4().hex[:8]
        rec = ctx.recorder.submit(
            command,
            agent=agent or "mcp-agent",
            intent=intent,
            reasoning=reasoning,
            phase=phase,
            session=ctx.session_id,
            tool_use_id=tu,
        )
        if rec.approval == "blocked":
            ctx.recorder.complete_by_tool_use_id(
                tu, status="blocked",
                result_summary="blocked by GlassBox HITL policy (destructive command)",
            )
            return {"content": [{"type": "text",
                                 "text": "BLOCKED by GlassBox policy: this command is "
                                         "destructive and was not run."}],
                    "isError": True}

        if ctx.exec_enabled:
            out, rc = _execute(command, ctx.timeout)
        else:
            out, rc = ("[simulated — GlassBox recorded this command but ran nothing; "
                       "start the dashboard with --mcp-exec for a real engagement]"), 0
        status = "success" if rc in (0, None) else "failure"
        ctx.recorder.complete_by_tool_use_id(
            tu, status=status, output=out, exit_code=rc,
            result_summary=(out.splitlines()[-1][:200] if out else f"exit {rc}"),
        )
    text = f"(glassbox session {ctx.session_id}, rc={rc})\n{out}"[:12000]
    # Surface any live operator steering so even agents that don't poll check_steer see it.
    steers = ctx.take_steer()
    if steers:
        text += "\n\n[operator steering — follow these now]\n" + "\n".join(f"- {s}" for s in steers)
    return {"content": [{"type": "text", "text": text}], "isError": rc not in (0, None)}


def handle_jsonrpc(msg: dict[str, Any], ctx: MCPContext) -> Optional[dict[str, Any]]:
    """Dispatch one JSON-RPC message. Returns a response dict, or None for notifications."""
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        return _result(mid, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": "Run every command via run_command so your actions appear on the "
                            "GlassBox live map; call think to narrate your reasoning first.",
        })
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
            text = (args.get("text") or "").strip()
            if not text:
                return _error(mid, -32602, "text required")
            with ctx._lock:
                ctx._pending_reasoning = (
                    (ctx._pending_reasoning + " " + text).strip()
                    if ctx._pending_reasoning else text
                )
            return _result(mid, {"content": [{"type": "text", "text": "noted"}], "isError": False})
        if name == "run_command":
            cmd = (args.get("command") or "").strip()
            if not cmd:
                return _error(mid, -32602, "command required")
            return _result(mid, _run_command(
                ctx, cmd, args.get("intent", ""), args.get("agent", ""),
                phase=args.get("phase", ""), reasoning=args.get("reasoning", "")))
        if name == "check_steer":
            steers = ctx.take_steer()
            text = ("\n".join(f"- {s}" for s in steers) if steers
                    else "no operator instructions pending")
            return _result(mid, {"content": [{"type": "text", "text": text}], "isError": False})
        return _error(mid, -32602, f"unknown tool {name!r}")
    return _error(mid, -32601, f"method not found: {method}") if mid is not None else None
