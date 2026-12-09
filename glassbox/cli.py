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
import os
import subprocess
import sys

from .client import GlassBoxClient

DEFAULT_URL = os.environ.get("GLASSBOX_URL", "http://127.0.0.1:7000")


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
    gb = GlassBoxClient(a.url)
    sid = gb.session(a.target, source=a.source, name=a.name or "")
    print(sid)  # only the id on stdout: SID=$(glassbox session --target ...)
    print(f"session {sid} · target {a.target}", file=sys.stderr)
    return 0


def _cmd_run(a) -> int:
    if not a.command:
        print("error: provide a command after --", file=sys.stderr)
        return 2
    gb = GlassBoxClient(a.url, session_id=a.session)
    tool = os.path.basename(a.command[0])
    cmdline = " ".join(a.command)
    step_id = gb.start(tool, cmdline, title=a.title or "")  # lights up the beam immediately
    try:
        proc = subprocess.run(a.command, capture_output=True, text=True, timeout=a.timeout)
        out = ((proc.stdout or "") + (("\n" + proc.stderr) if proc.stderr else "")).strip()
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        out, rc = "[command timed out]", -9
    except FileNotFoundError:
        out, rc = f"command not found: {tool}", 127
    res = gb.finish(out, rc, step_id=step_id, tool=tool, command=cmdline)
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
