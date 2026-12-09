"""GlassBox command line: serve the UI, open a session, and observe commands.

    glassbox serve [--port 7000]
    glassbox session --target http://127.0.0.1:8000 [--source claude]
    glassbox run --session <id> -- nmap -sV 127.0.0.1

`run` executes the command, captures its output, and streams it to GlassBox as a
step (running -> done) so the live map reacts. GlassBox itself never decides what
to run — your agent or script does.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.request
from typing import Any, Dict

DEFAULT_URL = os.environ.get("GLASSBOX_URL", "http://127.0.0.1:7000")


def _api(url: str, method: str, path: str, body: Dict[str, Any] | None = None) -> Dict[str, Any]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url.rstrip("/") + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def _cmd_serve(a) -> int:
    from .server import serve
    httpd = serve(a.host, a.port)
    print(f"GlassBox live map  →  http://{a.host}:{a.port}/")
    print("Observe into it with:  glassbox session --target <t>   then   glassbox run --session <id> -- <cmd>")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")
    return 0


def _cmd_session(a) -> int:
    s = _api(a.url, "POST", "/api/sessions", {"target": a.target, "source": a.source, "name": a.name or ""})
    # print only the id on stdout so it can be captured: SID=$(glassbox session --target ...)
    print(s["id"])
    print(f"session {s['id']} · target {s['target']} · host {s['host']}", file=sys.stderr)
    return 0


def _cmd_run(a) -> int:
    if not a.command:
        print("error: provide a command after --", file=sys.stderr)
        return 2
    tool = os.path.basename(a.command[0])
    cmdline = " ".join(a.command)
    # mark running (lights up the beam immediately)
    started = _api(a.url, "POST", f"/api/sessions/{a.session}/observe",
                   {"tool": tool, "command": cmdline, "title": a.title or "", "status": "running"})
    step_id = (started.get("step") or {}).get("id", "")
    try:
        proc = subprocess.run(a.command, capture_output=True, text=True, timeout=a.timeout)
        out = ((proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")).strip()
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        out, rc = "[command timed out]", -9
    except FileNotFoundError:
        out, rc = f"command not found: {tool}", 127
    res = _api(a.url, "POST", f"/api/sessions/{a.session}/observe",
               {"step_id": step_id, "tool": tool, "command": cmdline, "output": out, "returncode": rc})
    sigs = (res.get("step") or {}).get("signals", [])
    print(f"[{tool}] rc={rc} · {len(sigs)} signal(s): "
          + ", ".join(f"{s['severity']}:{s['label']}" for s in sigs[:4]) + ("…" if len(sigs) > 4 else ""))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="glassbox", description="Live, interpreted attack map for security tools & agents.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="serve the live map + ingest API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=7000)
    s.set_defaults(fn=_cmd_serve)

    se = sub.add_parser("session", help="create an observation session for a target")
    se.add_argument("--target", required=True)
    se.add_argument("--source", default="agent", help="who is driving (e.g. claude, cursor, script)")
    se.add_argument("--name", default="")
    se.add_argument("--url", default=DEFAULT_URL)
    se.set_defaults(fn=_cmd_session)

    r = sub.add_parser("run", help="run a command and observe its output into a session")
    r.add_argument("--session", required=True)
    r.add_argument("--title", default="")
    r.add_argument("--timeout", type=int, default=150)
    r.add_argument("--url", default=DEFAULT_URL)
    r.add_argument("command", nargs=argparse.REMAINDER, help="-- <command and args>")
    r.set_defaults(fn=_cmd_run)

    a = p.parse_args(argv)
    # argparse.REMAINDER keeps a leading "--"; drop it
    if getattr(a, "command", None) and a.command and a.command[0] == "--":
        a.command = a.command[1:]
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
