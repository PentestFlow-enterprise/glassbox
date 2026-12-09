"""Tiny client for feeding your own agent's actions into GlassBox.

Drop this into any Python agent. It is stdlib-only (urllib) and the whole contract
is two calls: open a session for a target, then `observe` each tool your agent runs.

    from glassbox import GlassBoxClient

    gb = GlassBoxClient("http://127.0.0.1:7000")
    gb.session("http://target.example", source="my-agent")

    # simplest: report a finished command
    gb.observe(tool="nmap", command="nmap -sV target.example", output=out, returncode=0)

    # or wrap execution so the map shows "running" -> done live:
    with gb.step("nmap", "nmap -sV target.example") as s:
        s.output, s.returncode = run_my_tool(...)

GlassBox never runs anything — your agent does. It only observes and interprets.
"""
from __future__ import annotations

import json
import urllib.request
from typing import Any, Dict, Optional


class GlassBoxClient:
    def __init__(self, base_url: str = "http://127.0.0.1:7000", session_id: str = "", timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.session_id = session_id
        self.timeout = timeout

    # --- HTTP ------------------------------------------------------------
    def _post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        req = urllib.request.Request(self.base_url + path, data=json.dumps(body).encode(),
                                     method="POST", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.load(r)

    # --- API -------------------------------------------------------------
    def session(self, target: str, source: str = "agent", name: str = "") -> str:
        """Open a session for a target and remember it. Returns the session id."""
        s = self._post("/api/sessions", {"target": target, "source": source, "name": name})
        self.session_id = s["id"]
        return self.session_id

    def think(self, text: str, agent: str = "", session_id: str = "") -> Dict[str, Any]:
        """Narrate a line of reasoning — it streams onto the map word-by-word.
        Pass `agent` to attribute it to a specific sub-agent."""
        sid = session_id or self.session_id
        return self._post(f"/api/sessions/{sid}/think", {"text": text, "agent": agent})

    def start(self, tool: str, command: str, title: str = "", agent: str = "", session_id: str = "") -> str:
        """Mark a tool as running (lights up the beam). Returns a step id."""
        sid = session_id or self.session_id
        r = self._post(f"/api/sessions/{sid}/observe",
                       {"tool": tool, "command": command, "title": title, "agent": agent, "status": "running"})
        return (r.get("step") or {}).get("id", "")

    def finish(self, output: str, returncode: Any = 0, step_id: str = "", tool: str = "",
               command: str = "", title: str = "", agent: str = "", session_id: str = "") -> Dict[str, Any]:
        """Attach output to a step (creating one if no step_id) and interpret it."""
        sid = session_id or self.session_id
        return self._post(f"/api/sessions/{sid}/observe",
                          {"step_id": step_id, "tool": tool, "command": command, "title": title,
                           "agent": agent, "output": output, "returncode": returncode})

    def observe(self, tool: str, command: str, output: str, returncode: Any = 0,
                title: str = "", agent: str = "", session_id: str = "") -> Dict[str, Any]:
        """One-shot: report a tool that has already finished."""
        return self.finish(output, returncode, tool=tool, command=command, title=title,
                           agent=agent, session_id=session_id)

    def steer(self, action: str, target: str = "", note: str = "", session_id: str = "") -> Dict[str, Any]:
        """Operator → agent: queue a steering instruction (e.g. action='focus', target='/admin')."""
        sid = session_id or self.session_id
        return self._post(f"/api/sessions/{sid}/steer", {"action": action, "target": target, "note": note})

    def poll_steer(self, session_id: str = "") -> list:
        """Agent side: fetch and clear pending operator instructions. Call between steps."""
        sid = session_id or self.session_id
        req = urllib.request.Request(f"{self.base_url}/api/sessions/{sid}/steer", method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.load(r).get("instructions", [])

    def step(self, tool: str, command: str, title: str = "", agent: str = "", session_id: str = "") -> "_Step":
        """Context manager: marks running on enter, interprets output on exit.

            with gb.step("nmap", cmd) as s:
                s.output, s.returncode = run(cmd)
        """
        sid = session_id or self.session_id
        step_id = self.start(tool, command, title, agent=agent, session_id=sid)
        return _Step(self, step_id, tool, command, sid, agent)


class _Step:
    def __init__(self, client: GlassBoxClient, step_id: str, tool: str, command: str,
                 session_id: str, agent: str = ""):
        self._c, self.id, self.tool, self.command, self._sid = client, step_id, tool, command, session_id
        self.agent = agent
        self.output: str = ""
        self.returncode: Any = 0

    def __enter__(self) -> "_Step":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:              # tool blew up: capture it, don't swallow
            self.returncode = self.returncode or 1
            self.output = self.output or f"{exc_type.__name__}: {exc}"
        self._c.finish(self.output, self.returncode, step_id=self.id, tool=self.tool,
                       command=self.command, agent=self.agent, session_id=self._sid)
        return False                          # re-raise any exception
