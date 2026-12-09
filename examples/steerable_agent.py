"""Template: a *steerable* agent — the operator guides it by clicking the map.

Same integration as integrate_agent.py, plus one addition: between steps the agent
calls `gb.poll_steer()` to pick up operator instructions sent from the live map
(e.g. clicking the `/admin` endpoint sends `focus /admin`). This is the "don't
prompt it — steer it" loop, prototyped one-way (operator → agent) over HTTP.

Run:
    python3 -m glassbox serve                 # terminal 1  -> http://127.0.0.1:7000
    python3 examples/vuln_app.py              # terminal 2  (needs flask)
    python3 examples/steerable_agent.py       # terminal 3
Then CLICK an endpoint on the map — the agent will focus it on its next turn.
"""
from __future__ import annotations

import os
import subprocess
import time

from glassbox import GlassBoxClient

TARGET = "http://127.0.0.1:8000"
BASE_PLAN = [
    ("whatweb", f"whatweb {TARGET}"),
    ("nmap", "nmap -sV -p 8000 127.0.0.1"),
    ("curl", f"curl -s {TARGET}/robots.txt"),
    ("gobuster", f"gobuster dir -u {TARGET} -w {os.path.join(os.path.dirname(__file__), 'wordlist.txt')} -q"),
]


def run_tool(command: str):
    try:
        p = subprocess.run(command.split(), capture_output=True, text=True, timeout=120)
        return ((p.stdout or "") + (p.stderr or "")).strip(), p.returncode
    except FileNotFoundError:
        return f"command not found: {command.split()[0]}", 127


def observe(gb, tool, command):
    with gb.step(tool, command) as s:
        s.output, s.returncode = run_tool(command)
    return s


def main():
    gb = GlassBoxClient(os.environ.get("GLASSBOX_URL", "http://127.0.0.1:7000"))
    gb.session(TARGET, source="steerable-agent")
    print("agent running — click an endpoint on the map to steer it.")

    for tool, command in BASE_PLAN:
        observe(gb, tool, command)

        # --- the steering loop: pick up whatever the operator clicked ---
        for instr in gb.poll_steer():
            if instr["action"] == "focus" and instr.get("target"):
                path = instr["target"]
                print(f"  ← operator steered me to focus {path}; going deeper")
                # the operator's click reshapes what the agent does next
                observe(gb, "curl", f"curl -s {TARGET}{path}")
                observe(gb, "nikto", f"nikto -host {TARGET}{path} -maxtime 20s")
        time.sleep(1.5)

    # keep listening briefly so late clicks still land
    print("base plan done — still listening for steering for 20s…")
    for _ in range(14):
        for instr in gb.poll_steer():
            if instr["action"] == "focus" and instr.get("target"):
                print(f"  ← focus {instr['target']}")
                observe(gb, "curl", f"curl -s {TARGET}{instr['target']}")
        time.sleep(1.5)
    print("done.")


if __name__ == "__main__":
    main()
