"""GlassBox HTTP server — stdlib only (no pip install required).

Exposes the ingest API, the live SSE stream, and the attack-map UI:

    POST /api/sessions                      {target, source?, name?} -> session
    GET  /api/sessions                      -> [sessions]
    GET  /api/sessions/{id}                 -> session with interpreted steps
    POST /api/sessions/{id}/observe         {tool, command, output?, returncode?, status?, step_id?}
    GET  /api/sessions/{id}/stream          -> text/event-stream (meta, step)
    GET  /                                  -> the live map (static/app.html)

Any source that can make an HTTP POST can feed GlassBox — a shell wrapper, a CI
job, or PentestFlow. GlassBox never runs commands itself; it only observes.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Empty, Queue
from typing import Any, Dict, Tuple
from urllib.parse import urlparse

from .store import Store

_STATIC = os.path.join(os.path.dirname(__file__), "static")


class Handler(BaseHTTPRequestHandler):
    store: Store = None  # type: ignore  (injected by serve())
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quieter default logging
        pass

    # --- helpers ----------------------------------------------------------
    def _json(self, code: int, obj: Any) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> Dict[str, Any]:
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def _static(self, name: str, ctype: str) -> None:
        path = os.path.join(_STATIC, name)
        if not os.path.isfile(path):
            self._json(404, {"error": "not found"})
            return
        with open(path, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _match(path: str) -> Tuple[str, str]:
        """Return (route, session_id) for /api/sessions[/{id}[/sub]]."""
        parts = [p for p in path.split("/") if p]
        if parts[:2] == ["api", "sessions"]:
            if len(parts) == 2:
                return "sessions", ""
            if len(parts) == 3:
                return "session", parts[2]
            if len(parts) == 4:
                return parts[3], parts[2]      # observe | stream
        return "", ""

    # --- verbs ------------------------------------------------------------
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/app.html", "/index.html"):
            return self._static("app.html", "text/html; charset=utf-8")
        route, sid = self._match(path)
        if route == "sessions":
            return self._json(200, {"sessions": self.store.list_sessions()})
        if route == "session":
            s = self.store.get_session(sid)
            return self._json(200, s) if s else self._json(404, {"error": "no such session"})
        if route == "stream":
            return self._stream(sid)
        self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        route, sid = self._match(path)
        if route == "sessions":
            b = self._body()
            if not b.get("target"):
                return self._json(400, {"error": "target required"})
            return self._json(201, self.store.create_session(b["target"], b.get("source", "agent"), b.get("name", "")))
        if route == "observe":
            b = self._body()
            if (b.get("status") or "").lower() == "running":
                step = self.store.start_step(sid, b.get("tool", ""), b.get("command", ""), b.get("title", ""))
            else:
                step = self.store.complete_step(sid, b.get("output", ""), b.get("returncode", 0),
                                                step_id=b.get("step_id", ""), tool=b.get("tool", ""),
                                                command=b.get("command", ""), title=b.get("title", ""))
            return self._json(200, {"step": step}) if step else self._json(404, {"error": "no such session"})
        self._json(404, {"error": "not found"})

    # --- SSE --------------------------------------------------------------
    def _stream(self, sid: str):
        q = self.store.subscribe(sid)
        if q is None:
            return self._json(404, {"error": "no such session"})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            while True:
                try:
                    event, data = q.get(timeout=15)
                except Empty:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    continue
                self.wfile.write(f"event: {event}\ndata: {json.dumps(data)}\n\n".encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ValueError):
            pass
        finally:
            self.store.unsubscribe(sid, q)


def serve(host: str = "127.0.0.1", port: int = 7000, store: Store = None) -> ThreadingHTTPServer:
    Handler.store = store or Store()
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    return httpd
