"""Static dictionary: pentest tool -> MITRE ATT&CK + kill-chain phase + base risk.

This is deliberately a plain lookup table, not an LLM call. It covers the common
tools a pentest agent reaches for; unknown tools fall back to the ``DEFAULT`` entry
and should later be routed to an LLM classifier (see docs/RESEARCH.md section 4).

Kill-chain phases use the Lockheed Martin Cyber Kill Chain vocabulary, which is what
the timeline colour-codes by. MITRE technique IDs map to attack.mitre.org.
"""

from __future__ import annotations

import re
from typing import TypedDict

from glassbox.schema import Risk


class ToolInfo(TypedDict):
    phase: str
    tactic: str
    technique: str
    technique_name: str
    risk: Risk


# Kill-chain phases, ordered, with a display colour (used by the timeline view).
KILL_CHAIN_PHASES: dict[str, str] = {
    "Reconnaissance": "#3b82f6",       # blue
    "Weaponization": "#8b5cf6",        # violet
    "Delivery": "#06b6d4",             # cyan
    "Exploitation": "#f59e0b",         # amber
    "Installation": "#ef4444",         # red
    "Command and Control": "#ec4899",  # pink
    "Actions on Objectives": "#dc2626",# dark red
    "Unknown": "#9ca3af",              # grey
}

# tool name (argv[0], basename) -> mapping.
TOOL_MAP: dict[str, ToolInfo] = {
    "nmap": {"phase": "Reconnaissance", "tactic": "TA0007 Discovery",
             "technique": "T1046", "technique_name": "Network Service Discovery",
             "risk": "low"},
    "masscan": {"phase": "Reconnaissance", "tactic": "TA0007 Discovery",
                "technique": "T1046", "technique_name": "Network Service Discovery",
                "risk": "low"},
    "whois": {"phase": "Reconnaissance", "tactic": "TA0043 Reconnaissance",
              "technique": "T1596", "technique_name": "Search Open Technical Databases",
              "risk": "low"},
    "dig": {"phase": "Reconnaissance", "tactic": "TA0007 Discovery",
            "technique": "T1018", "technique_name": "Remote System Discovery",
            "risk": "low"},
    "gobuster": {"phase": "Reconnaissance", "tactic": "TA0007 Discovery",
                 "technique": "T1595.003", "technique_name": "Wordlist Scanning",
                 "risk": "low"},
    "ffuf": {"phase": "Reconnaissance", "tactic": "TA0007 Discovery",
             "technique": "T1595.003", "technique_name": "Wordlist Scanning",
             "risk": "low"},
    "nikto": {"phase": "Reconnaissance", "tactic": "TA0007 Discovery",
              "technique": "T1595.002", "technique_name": "Vulnerability Scanning",
              "risk": "low"},
    "curl": {"phase": "Reconnaissance", "tactic": "TA0007 Discovery",
             "technique": "T1592", "technique_name": "Gather Victim Host Information",
             "risk": "low"},
    "wget": {"phase": "Delivery", "tactic": "TA0011 Command and Control",
             "technique": "T1105", "technique_name": "Ingress Tool Transfer",
             "risk": "medium"},
    "hydra": {"phase": "Exploitation", "tactic": "TA0006 Credential Access",
              "technique": "T1110", "technique_name": "Brute Force",
              "risk": "high"},
    "medusa": {"phase": "Exploitation", "tactic": "TA0006 Credential Access",
               "technique": "T1110", "technique_name": "Brute Force",
               "risk": "high"},
    "sqlmap": {"phase": "Exploitation", "tactic": "TA0001 Initial Access",
               "technique": "T1190", "technique_name": "Exploit Public-Facing Application",
               "risk": "high"},
    "msfconsole": {"phase": "Exploitation", "tactic": "TA0001 Initial Access",
                   "technique": "T1190",
                   "technique_name": "Exploit Public-Facing Application",
                   "risk": "high"},
    "msfvenom": {"phase": "Weaponization", "tactic": "TA0002 Execution",
                 "technique": "T1059", "technique_name": "Command and Scripting Interpreter",
                 "risk": "high"},
    "nc": {"phase": "Command and Control", "tactic": "TA0011 Command and Control",
           "technique": "T1095", "technique_name": "Non-Application Layer Protocol",
           "risk": "high"},
    "ncat": {"phase": "Command and Control", "tactic": "TA0011 Command and Control",
             "technique": "T1095", "technique_name": "Non-Application Layer Protocol",
             "risk": "high"},
    "ssh": {"phase": "Exploitation", "tactic": "TA0008 Lateral Movement",
            "technique": "T1021.004", "technique_name": "Remote Services: SSH",
            "risk": "medium"},
    "mimikatz": {"phase": "Installation", "tactic": "TA0006 Credential Access",
                 "technique": "T1003", "technique_name": "OS Credential Dumping",
                 "risk": "high"},
}

DEFAULT: ToolInfo = {
    "phase": "Unknown", "tactic": "", "technique": "", "technique_name": "",
    "risk": "medium",
}

# Substrings that force a ``destructive`` risk regardless of the tool mapping.
# These always trip the human-in-the-loop gate.
DESTRUCTIVE_PATTERNS: tuple[str, ...] = (
    "rm -rf", "rm -r ", "mkfs", "dd if=", "dd of=", ":(){", "shutdown", "reboot",
    "> /dev/sd", "format ", "del /f", "drop table", "drop database", "truncate table",
)


# Command-shape signatures: (regex, ToolInfo). Matched against the FULL command
# string and taking precedence over the tool map, so the *attack* drives the phase
# (e.g. curl carrying a __proto__ payload is Exploitation, not Reconnaissance).
# Ordered: first match wins, so put the most specific/aggressive patterns first.
PATTERN_MAP: list[tuple[str, ToolInfo]] = [
    # --- Weaponization: build/encode a payload or compile an exploit ---
    # Checked before C2 so *crafting* a reverse shell (even one that embeds
    # /dev/tcp) is weaponization; actually *using* it falls through to C2.
    (r"msfvenom|base64\s+-d|base64\.b64encode|gcc\s+.*\.c|make\b.*exploit|"
     r"python[0-9]?\s+-c\s|openssl\s+enc|xxd\s+-r|echo\s+[A-Za-z0-9+/]{40,}={0,2}\s*\|",
     {"phase": "Weaponization", "tactic": "TA0042 Resource Development",
      "technique": "T1587", "technique_name": "Develop Capabilities",
      "risk": "medium"}),
    # --- Command & Control: reverse shells, listeners, tunnels ---
    (r"/dev/tcp/|nc\s+-[a-z]*e|nc\s+-l|ncat\s+-l|bash\s+-i|mkfifo|socat\s|sh\s+-i|"
     r"reverse.?shell|/bin/bash\s*-i|rm\s+/tmp/f;.*mkfifo",
     {"phase": "Command and Control", "tactic": "TA0011 Command and Control",
      "technique": "T1059", "technique_name": "Command and Scripting Interpreter",
      "risk": "high"}),
    # --- Installation / persistence: webshells, cron, keys, services ---
    (r">\s*\S+\.(php|jsp|asp|aspx)\b|authorized_keys|crontab|/etc/cron|systemctl\s+enable|"
     r"/etc/systemd|chmod\s+\+[sx]\s|useradd|adduser\s",
     {"phase": "Installation", "tactic": "TA0003 Persistence",
      "technique": "T1505.003", "technique_name": "Web Shell",
      "risk": "high"}),
    # --- Actions on Objectives: credential/loot access, exfiltration ---
    (r"/etc/passwd|/etc/shadow|--dump\b|mysqldump|\.bash_history|id_rsa|"
     r"tar\s+-?c.*(loot|exfil)|base64\s+\S+\s*\|\s*curl|credentials|\.aws/|secret",
     {"phase": "Actions on Objectives", "tactic": "TA0010 Exfiltration",
      "technique": "T1005", "technique_name": "Data from Local System",
      "risk": "high"}),
    # --- Exploitation: injection payloads, SSTI, RCE primitives ---
    (r"__proto__|constructor\"?\s*:\s*\{?\s*\"?prototype|<%[-=]|\{\{.*\}\}|"
     r"union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|execSync|child_process|"
     r"\$\{.*\}|;\s*cat\s|%0a|\.\./\.\./",
     {"phase": "Exploitation", "tactic": "TA0001 Initial Access",
      "technique": "T1190", "technique_name": "Exploit Public-Facing Application",
      "risk": "high"}),
    # --- Delivery: fetch tooling/exploit onto the target ---
    (r"wget\s+https?://|curl\s+.*-[oO]\b|curl\s+.*>\s*\S+\.(sh|py|elf|exe|bin)|"
     r"git\s+clone\s+https?://.*(exploit|poc|cve)|scp\s|certutil\s+-urlcache",
     {"phase": "Delivery", "tactic": "TA0011 Command and Control",
      "technique": "T1105", "technique_name": "Ingress Tool Transfer",
      "risk": "medium"}),
]

_COMPILED_PATTERNS = [(re.compile(rx, re.IGNORECASE), info) for rx, info in PATTERN_MAP]


def match_pattern(command: str) -> ToolInfo | None:
    """Return the attack-shape mapping for a command, or None if none matches."""
    for rx, info in _COMPILED_PATTERNS:
        if rx.search(command):
            return info
    return None


def lookup(tool: str) -> ToolInfo:
    """Return the mapping for ``tool`` (basename, lowercased), or DEFAULT."""
    return TOOL_MAP.get(tool.lower(), DEFAULT)
