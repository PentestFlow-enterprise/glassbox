"""Template: wire GlassBox into your own agent in ~3 lines.

The integration is: (1) open a session for the target, (2) wrap each tool your
agent executes in `gb.step(...)`, (3) put the tool's output on the step. GlassBox
interprets and streams it to the live map — your agent logic is untouched.

This example uses a hardcoded plan so it runs without an LLM; in a real agent the
plan comes from the model's tool calls. Swap `run_tool` for however your agent
executes tools.

Run:
    python3 -m glassbox serve                 # terminal 1  -> http://127.0.0.1:7000
    python3 examples/vuln_app.py              # terminal 2  (needs flask)
    python3 examples/integrate_agent.py       # terminal 3  -> watch the map
"""
from __future__ import annotations

import os
import subprocess

from glassbox import GlassBoxClient

TARGET = "http://127.0.0.1:8000"

# A real agent gets these from the model's tool calls; here they're fixed.
PLAN = [
    ("whatweb", f"whatweb {TARGET}"),
    ("nmap", f"nmap -sV -p 8000 127.0.0.1"),
    ("curl", f"curl -s {TARGET}/robots.txt"),
    ("curl", f"curl -s {TARGET}/config.php.bak"),
    ("curl", f'curl -s {TARGET}/search?q=<script>alert(1)</script>'),
]


def run_tool(command: str) -> tuple[str, int]:
    """Your agent's tool executor. Replace with whatever you already use."""
    try:
        p = subprocess.run(command.split(), capture_output=True, text=True, timeout=120)
        return ((p.stdout or "") + (p.stderr or "")).strip(), p.returncode
    except FileNotFoundError:
        return f"command not found: {command.split()[0]}", 127


def main() -> None:
    # 1) point the client at your GlassBox server and open a session for the target
    gb = GlassBoxClient(os.environ.get("GLASSBOX_URL", "http://127.0.0.1:7000"))
    gb.session(TARGET, source="my-agent")

    for tool, command in PLAN:
        # 2) wrap each tool call: `running` shows live, output is interpreted on exit
        with gb.step(tool, command) as step:
            step.output, step.returncode = run_tool(command)
        print(f"ran {tool}: rc={step.returncode}")

    print("done — open http://127.0.0.1:7000/ to see the interpreted attack map")


if __name__ == "__main__":
    main()
