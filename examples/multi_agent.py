"""Template: a multi-agent engagement — each sub-agent narrates and acts on the map.

Shows the three things GlassBox now surfaces:
  • the actual commands each agent runs (and what it tried),
  • each agent's reasoning, streamed word-by-word (gb.think),
  • every sub-agent as its own actor (pass agent="…").

An orchestrator dispatches a recon sub-agent and an exploit sub-agent. In a real
system these are separate LLM agents; here they're functions so it runs without a model.

Run:
    python3 -m glassbox serve            # terminal 1  -> http://127.0.0.1:7000
    python3 examples/vuln_app.py         # terminal 2  (needs flask)
    python3 examples/multi_agent.py      # terminal 3  -> watch the map
"""
from __future__ import annotations

import os, subprocess, time

from glassbox import GlassBoxClient

TARGET = "http://127.0.0.1:8000"
WL = os.path.join(os.path.dirname(__file__), "wordlist.txt")


def run(cmd):
    try:
        p = subprocess.run(cmd.split(), capture_output=True, text=True, timeout=90)
        return ((p.stdout or "") + (p.stderr or "")).strip(), p.returncode
    except FileNotFoundError:
        return f"not found: {cmd.split()[0]}", 127


def act(gb, agent, tool, cmd):
    with gb.step(tool, cmd, agent=agent) as s:
        s.output, s.returncode = run(cmd)
    time.sleep(0.6)


def main():
    gb = GlassBoxClient(os.environ.get("GLASSBOX_URL", "http://127.0.0.1:7000"))
    gb.session(TARGET, source="orchestrator")

    gb.think("Planning the engagement — I'll dispatch a recon agent to map the surface, then an exploit agent to test it.", agent="orchestrator")
    time.sleep(1.2)

    # --- recon sub-agent ---
    gb.think("Fingerprinting the stack and brute-forcing paths to map the attack surface.", agent="recon-agent")
    time.sleep(0.8)
    act(gb, "recon-agent", "whatweb", f"whatweb {TARGET}")
    act(gb, "recon-agent", "nmap", "nmap -sV -p 8000 127.0.0.1")
    act(gb, "recon-agent", "curl", f"curl -s {TARGET}/robots.txt")
    act(gb, "recon-agent", "gobuster", f"gobuster dir -u {TARGET} -w {WL} -q")

    # --- exploit sub-agent ---
    gb.think("Recon found /config.php.bak and /search — I'll loot the backup and test for XSS and SQLi.", agent="exploit-agent")
    time.sleep(0.9)
    act(gb, "exploit-agent", "curl", f"curl -s {TARGET}/config.php.bak")
    act(gb, "exploit-agent", "curl", f"curl -s {TARGET}/search?q=<script>alert(1)</script>")
    act(gb, "exploit-agent", "curl", f"curl -s -X POST {TARGET}/login --data username=a'--")

    gb.think("Confirmed a leaked API key, reflected XSS, and a SQL error leak. Handing findings back to the operator.", agent="orchestrator")
    print("done — open http://127.0.0.1:7000/ to see all three agents on the map")


if __name__ == "__main__":
    main()
