"""Stage every observation in the kill chain and tag it with MITRE ATT&CK.

GlassBox interprets *what* a tool output means; this module adds *where in the
attack* it sits. ``classify(tool, command)`` returns the Cyber Kill Chain phase
plus the MITRE ATT&CK tactic/technique the action maps to, so signals can be
grouped by phase on the map and filtered by technique.

Two layers, attack-shape first:
  1. command patterns  — a curl carrying a ``__proto__`` payload is Exploitation,
     not Recon; a ``nc -lvnp`` is Command & Control. The *shape* wins.
  2. tool fallback      — the plain tool name (nmap -> Reconnaissance, ...).

Pure standard library, dict-based, same spirit as ``interpreter.py``: add a row
to ``TOOL_PHASE`` or ``_PATTERNS`` to teach GlassBox a new action.
"""
from __future__ import annotations

import re
from typing import Dict, Optional

# Cyber Kill Chain phases in order, with a map colour (cool -> hot).
PHASES: Dict[str, str] = {
    "Reconnaissance": "#4f9dff",
    "Weaponization": "#7c7bf5",
    "Delivery": "#22b8cf",
    "Exploitation": "#f2a93b",
    "Installation": "#f7742f",
    "Command and Control": "#ec5a9c",
    "Actions on Objectives": "#f26e7e",
    "Unknown": "#93a0b6",
}


def _tag(phase: str, tactic: str, technique: str, name: str) -> Dict[str, str]:
    return {"phase": phase, "tactic": tactic, "technique": technique,
            "technique_name": name}


# argv[0] (basename, lowercased) -> kill-chain tag.
TOOL_PHASE: Dict[str, Dict[str, str]] = {
    "nmap": _tag("Reconnaissance", "TA0007 Discovery", "T1046", "Network Service Discovery"),
    "masscan": _tag("Reconnaissance", "TA0007 Discovery", "T1046", "Network Service Discovery"),
    "whatweb": _tag("Reconnaissance", "TA0043 Reconnaissance", "T1592", "Gather Victim Host Information"),
    "dig": _tag("Reconnaissance", "TA0007 Discovery", "T1018", "Remote System Discovery"),
    "whois": _tag("Reconnaissance", "TA0043 Reconnaissance", "T1596", "Search Open Technical Databases"),
    "gobuster": _tag("Reconnaissance", "TA0007 Discovery", "T1595.003", "Wordlist Scanning"),
    "dirb": _tag("Reconnaissance", "TA0007 Discovery", "T1595.003", "Wordlist Scanning"),
    "ffuf": _tag("Reconnaissance", "TA0007 Discovery", "T1595.003", "Wordlist Scanning"),
    "nikto": _tag("Reconnaissance", "TA0007 Discovery", "T1595.002", "Vulnerability Scanning"),
    "curl": _tag("Reconnaissance", "TA0007 Discovery", "T1592", "Gather Victim Host Information"),
    "wget": _tag("Delivery", "TA0011 Command and Control", "T1105", "Ingress Tool Transfer"),
    "hydra": _tag("Exploitation", "TA0006 Credential Access", "T1110", "Brute Force"),
    "medusa": _tag("Exploitation", "TA0006 Credential Access", "T1110", "Brute Force"),
    "sqlmap": _tag("Exploitation", "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    "msfconsole": _tag("Exploitation", "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application"),
    "nc": _tag("Command and Control", "TA0011 Command and Control", "T1095", "Non-Application Layer Protocol"),
    "ssh": _tag("Exploitation", "TA0008 Lateral Movement", "T1021.004", "Remote Services: SSH"),
    "mimikatz": _tag("Installation", "TA0006 Credential Access", "T1003", "OS Credential Dumping"),
}

DEFAULT = _tag("Unknown", "", "", "")

# Attack-shape signatures checked against the FULL command; first match wins and
# takes precedence over the tool map. Order matters: build-a-payload before use-it.
_PATTERNS = [
    # Weaponization — crafting/encoding a payload (before C2, so building a reverse
    # shell is weaponization even when the string embeds /dev/tcp).
    (r"msfvenom|base64\s+-d|base64\.b64encode|gcc\s+.*\.c|python[0-9]?\s+-c\s|"
     r"openssl\s+enc|xxd\s+-r",
     _tag("Weaponization", "TA0042 Resource Development", "T1587", "Develop Capabilities")),
    # Command & Control — reverse shells, listeners, tunnels
    (r"/dev/tcp/|nc\s+-[a-z]*e|nc\s+-l|ncat\s+-l|bash\s+-i|mkfifo|socat\s|sh\s+-i|"
     r"reverse.?shell|/bin/bash\s*-i",
     _tag("Command and Control", "TA0011 Command and Control", "T1059",
          "Command and Scripting Interpreter")),
    # Installation — persistence
    (r">\s*\S+\.(php|jsp|asp|aspx)\b|authorized_keys|crontab|/etc/cron|systemctl\s+enable|"
     r"/etc/systemd|chmod\s+\+[sx]\s|useradd|adduser\s",
     _tag("Installation", "TA0003 Persistence", "T1505.003", "Web Shell")),
    # Actions on Objectives — credential/loot access, exfiltration
    (r"/etc/passwd|/etc/shadow|--dump\b|mysqldump|\.bash_history|id_rsa|"
     r"\.aws/|credentials\b",
     _tag("Actions on Objectives", "TA0010 Exfiltration", "T1005", "Data from Local System")),
    # Exploitation — injection payloads, SSTI, RCE primitives
    (r"__proto__|constructor\"?\s*:\s*\{?\s*\"?prototype|<%[-=]|union\s+select|"
     r"'\s*or\s*'?1'?\s*=\s*'?1|execSync|child_process|\.\./\.\./",
     _tag("Exploitation", "TA0001 Initial Access", "T1190", "Exploit Public-Facing Application")),
    # Delivery — fetch tooling/exploit onto the target
    (r"wget\s+https?://|curl\s+.*-[oO]\b|git\s+clone\s+https?://.*(exploit|poc|cve)|"
     r"certutil\s+-urlcache",
     _tag("Delivery", "TA0011 Command and Control", "T1105", "Ingress Tool Transfer")),
]
_COMPILED = [(re.compile(rx, re.I), tag) for rx, tag in _PATTERNS]


def match_pattern(command: str) -> Optional[Dict[str, str]]:
    """Return the attack-shape tag for a command, or None."""
    for rx, tag in _COMPILED:
        if rx.search(command or ""):
            return tag
    return None


def classify(tool: str, command: str = "") -> Dict[str, str]:
    """Kill-chain phase + MITRE ATT&CK tag for an action (shape wins over tool)."""
    return match_pattern(command) or TOOL_PHASE.get(
        (tool or "").split("/")[-1].lower(), DEFAULT)
