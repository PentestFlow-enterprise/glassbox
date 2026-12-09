"""In-memory session store with a tiny pub/sub for live streaming.

A **session** is one observation target (e.g. a host under test). Each **step** is
one observed tool run, enriched with interpreted signals. Subscribers (the live
map) get every new/changed step pushed onto a queue.

Deliberately in-memory and dependency-free: GlassBox is a live lens, not a system
of record. Persist elsewhere (or POST into PentestFlow) if you need durability.
"""
from __future__ import annotations

import threading
import time
import uuid
from queue import Queue
from typing import Any, Dict, List, Optional

from . import interpreter


def _now() -> float:
    return time.time()


class Store:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._subs: Dict[str, List[Queue]] = {}

    # --- sessions ---------------------------------------------------------
    def create_session(self, target: str, source: str = "agent", name: str = "") -> Dict[str, Any]:
        sid = uuid.uuid4().hex[:12]
        sess = {
            "id": sid, "target": target, "host": interpreter.target_host(target),
            "source": source or "agent", "name": name or target,
            "created_at": _now(), "steps": [], "steer": [], "thoughts": [],
        }
        with self._lock:
            self._sessions[sid] = sess
            self._subs[sid] = []
        return self._public(sess)

    def list_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for s in sorted(self._sessions.values(), key=lambda s: s["created_at"], reverse=True):
                steps = s["steps"]
                out.append({"id": s["id"], "target": s["target"], "host": s["host"],
                            "source": s["source"], "created_at": s["created_at"],
                            "step_count": len(steps),
                            "findings": sum(1 for st in steps if st["severity"] in ("high", "critical")),
                            "running": any(st["status"] == "running" for st in steps)})
            return out

    def get_session(self, sid: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            s = self._sessions.get(sid)
            return self._public(s) if s else None

    # --- observations -----------------------------------------------------
    def start_step(self, sid: str, tool: str, command: str, title: str = "",
                   agent: str = "") -> Optional[Dict[str, Any]]:
        """Register a step as 'running' before the tool finishes (drives the live beam)."""
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            step = {"id": "st-" + uuid.uuid4().hex[:8], "tool": (tool or "").split("/")[-1],
                    "command": command, "title": title or command[:60], "status": "running",
                    "agent": agent or s["source"], "returncode": None, "signals": [],
                    "severity": "info", "ts": _now()}
            s["steps"].append(step)
        self._publish(sid, "step", step)
        return step

    def complete_step(self, sid: str, output: str, returncode: Any = 0,
                      step_id: str = "", tool: str = "", command: str = "",
                      title: str = "", agent: str = "") -> Optional[Dict[str, Any]]:
        """Attach output to a step (creating it if no step_id), interpret, and publish."""
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            step = next((x for x in s["steps"] if x["id"] == step_id), None) if step_id else None
            if step is None:
                step = {"id": "st-" + uuid.uuid4().hex[:8], "tool": (tool or "").split("/")[-1],
                        "command": command, "title": title or command[:60],
                        "agent": agent or s["source"], "ts": _now()}
                s["steps"].append(step)
            sigs = interpreter.interpret(step["tool"], step["command"], output, returncode)
            step.update(status=("success" if returncode in (0, None) else "failed"),
                        returncode=returncode, signals=sigs,
                        severity=interpreter.worst_severity(sigs))
            snap = dict(step)
        self._publish(sid, "step", snap)
        return snap

    # --- reasoning (the agent narrates what it's thinking/trying) ----------
    def add_thought(self, sid: str, text: str, agent: str = "") -> Optional[Dict[str, Any]]:
        """Record a line of agent reasoning and stream it to viewers (word-by-word in the UI)."""
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            t = {"id": "th-" + uuid.uuid4().hex[:8], "agent": agent or s["source"],
                 "text": str(text)[:2000], "ts": _now()}
            s["thoughts"].append(t)
            s["thoughts"] = s["thoughts"][-300:]   # cap memory
        self._publish(sid, "thought", t)
        return t

    # --- steering (operator -> agent back-channel) ------------------------
    def add_steer(self, sid: str, action: str, target: str = "", note: str = "") -> Optional[Dict[str, Any]]:
        """Queue an operator instruction for the agent to pick up, and notify viewers."""
        instr = {"id": "steer-" + uuid.uuid4().hex[:8], "action": action,
                 "target": target, "note": note, "ts": _now()}
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            s["steer"].append(instr)
        self._publish(sid, "steer", instr)
        return instr

    def take_steer(self, sid: str) -> list:
        """Return and CLEAR pending instructions — the agent consumes these."""
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return []
            pending, s["steer"] = s["steer"], []
            return pending

    # --- pub/sub ----------------------------------------------------------
    def subscribe(self, sid: str) -> Optional[Queue]:
        q: Queue = Queue(maxsize=1000)
        with self._lock:
            if sid not in self._sessions:
                return None
            self._subs[sid].append(q)
            # replay current state to the new subscriber
            s = self._sessions[sid]
            q.put(("meta", {"target": s["target"], "host": s["host"], "source": s["source"],
                            "session_id": sid}))
            for st in s["steps"]:
                q.put(("step", dict(st)))
            for th in s["thoughts"][-12:]:        # recent reasoning for context
                q.put(("thought", dict(th)))
        return q

    def unsubscribe(self, sid: str, q: Queue) -> None:
        with self._lock:
            if sid in self._subs and q in self._subs[sid]:
                self._subs[sid].remove(q)

    def _publish(self, sid: str, event: str, data: Dict[str, Any]) -> None:
        with self._lock:
            for q in list(self._subs.get(sid, [])):
                try:
                    q.put_nowait((event, data))
                except Exception:
                    pass

    # --- helpers ----------------------------------------------------------
    @staticmethod
    def _public(s: Dict[str, Any]) -> Dict[str, Any]:
        return {"id": s["id"], "target": s["target"], "host": s["host"], "source": s["source"],
                "name": s["name"], "created_at": s["created_at"], "steps": list(s["steps"]),
                "thoughts": list(s["thoughts"])}
