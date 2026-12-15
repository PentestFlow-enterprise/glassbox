"""Build a log that ends mid-engagement — the last step is still *live* (pending),
so the dashboard's live cockpit shows its headline state: the ask, the agent's
extended thinking + reasoning streaming in, the command, and a tailing output
indicator. Earlier steps are completed history with interpreted findings.

    python3 examples/live_demo.py
    python3 -m glassbox dashboard out/live_demo.jsonl --port 8777
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # repo root on path

from glassbox.recorder import GlassBoxRecorder

OUT = Path(__file__).resolve().parent.parent / "out"
SID = "ctf-agent"
PROMPT = "Recon 10.0.0.5, find web vulns, and get a shell"


def main() -> None:
    log = OUT / "live_demo.jsonl"
    log.unlink(missing_ok=True)
    rec = GlassBoxRecorder(log)
    rec.record_prompt(PROMPT, session=SID)

    # --- completed history (the AGENT declares its own phase/task type) ---
    done = [
        ("t_nmap", "Reconnaissance", "nmap -sV 10.0.0.5",
         "map open services before touching the app",
         "22/tcp open ssh OpenSSH 7.6p1\n80/tcp open http Apache httpd 2.2.8\n"
         "443/tcp open https Apache httpd 2.2.8"),
        ("t_gob", "Reconnaissance", "gobuster dir -u http://10.0.0.5 -w common.txt",
         "brute-force paths to map the attack surface",
         "/admin (Status: 200) [Size: 1234]\n/login (Status: 200) [Size: 567]\n"
         "/backup (Status: 200) [Size: 89]"),
    ]
    for tu, phase, cmd, why, out in done:
        rec.submit(cmd, agent=SID, intent=why, reasoning=why, phase=phase,
                   prompt=PROMPT, session=SID, tool_use_id=tu)
        rec.complete_by_tool_use_id(tu, status="success", output=out, exit_code=0)

    # --- the LIVE step: submitted (pending), not yet completed ---
    # The agent declares phase="Exploitation" itself; thinking/reasoning/intent are its own.
    tu = "t_sqlmap"
    rec.submit(
        "sqlmap -u http://10.0.0.5/login --batch --dbs",
        agent=SID,
        phase="Exploitation",
        intent="test the login form for SQLi",
        reasoning="the 403 on /admin smells like a header check; /login takes a POST, "
                  "so I'm pointing sqlmap at the user parameter to confirm injection.",
        thinking="gobuster showed /login and /admin. /admin 403s even with a valid "
                 "cookie, so the gate is likely header-based — not worth fighting yet. "
                 "The login form is the softer target: if the user field is injectable "
                 "I can dump creds and walk in the front door.",
        prompt=PROMPT, session=SID, tool_use_id=tu,
    )
    print(f"wrote {log} — last step is LIVE (pending). Serve it:")
    print(f"  python3 -m glassbox dashboard {log} --port 8777")


if __name__ == "__main__":
    main()
