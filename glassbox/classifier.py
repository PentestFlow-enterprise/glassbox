"""Enrichment: turn a raw command string into a classified CommandRecord.

Three steps, matching docs/RESEARCH.md section 4:
  1. parse   -> tool, target, flags
  2. map     -> kill-chain phase + MITRE ATT&CK
  3. score   -> risk (with a destructive-pattern override)

The parser is intentionally conservative: it never executes anything, it only
splits the string. ``shlex`` handles quoting the way a shell would, so an attacker
cannot smuggle a token past the classifier by quoting it.
"""

from __future__ import annotations

import os
import re
import shlex

from glassbox import mapping
from glassbox.faithfulness import check_faithfulness
from glassbox.schema import CommandRecord, MitreMapping, ParsedCommand, Risk

# Matches an IPv4 address, a CIDR block, or a hostname/URL-ish token.
_TARGET_RE = re.compile(
    r"""^(
        (?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?      # IPv4 / CIDR
        | https?://[^\s]+                          # URL
        | (?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}         # hostname
    )$""",
    re.VERBOSE,
)


# Shell operators that chain sub-commands (agents rarely run a lone command).
_SEGMENT_RE = re.compile(r"&&|\|\||[;|\n]")
# Tokens that wrap a real command; skip them to find the actual tool.
_WRAPPERS = {"sudo", "env", "time", "nice", "command", "exec", "builtin", "stdbuf"}
# Shell builtins / noise that are not the security-relevant tool of a segment.
_NOISE = {
    "echo", "printf", "cd", "export", "set", "true", "false", ":", "source", ".",
    "pwd", "sleep", "clear", "test", "read", "then", "do", "fi", "done", "else",
}


def _safe_split(command: str) -> list[str]:
    """Split like a shell, but never raise on malformed quoting."""
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def _segment_tool(segment: str) -> str:
    """Return the effective tool of one sub-command, seeing through wrappers.

    Handles ``sudo``/``env``/``timeout`` prefixes, ``VAR=val`` assignments, and
    ``bash -c "<inner>"`` (recurses into the quoted inner command).
    """
    tokens = _safe_split(segment)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        base = os.path.basename(tok)
        # leading NAME=value environment assignment
        if i == 0 and "=" in tok and not tok.startswith("-") and "/" not in tok.split("=")[0]:
            i += 1
            continue
        if base in _WRAPPERS:
            i += 1
            continue
        if base == "timeout":  # timeout [opts] DURATION cmd ...
            i += 1
            while i < len(tokens) and (tokens[i].startswith("-") or tokens[i][:1].isdigit()):
                i += 1
            continue
        if base in ("bash", "sh", "zsh", "dash") and i + 1 < len(tokens) \
                and tokens[i + 1] in ("-c", "-lc"):
            return _segment_tool(tokens[i + 2]) if i + 2 < len(tokens) else ""
        return base
    return ""


def parse(command: str) -> ParsedCommand:
    """Extract the primary tool, a target token, and flags from a command.

    The *primary tool* is the first sub-command (across ``&&``, ``|``, ``;`` …)
    that maps to a known tool; otherwise the first non-noise tool. This stops
    compound commands like ``echo x && curl http://h`` from collapsing to the
    harmless wrapper (``echo``) and losing their mapping.
    """
    tokens = _safe_split(command.strip())
    if not tokens:
        return ParsedCommand(tool="")

    segments = [s.strip() for s in _SEGMENT_RE.split(command) if s.strip()]
    candidates = [t for t in (_segment_tool(s) for s in segments) if t]

    primary = next((t for t in candidates if t.lower() in mapping.TOOL_MAP), None)
    if primary is None:
        primary = next((t for t in candidates if t.lower() not in _NOISE),
                       candidates[0] if candidates else os.path.basename(tokens[0]))

    flags = [t for t in tokens if t.startswith("-")]
    target = next((t for t in tokens if _TARGET_RE.match(t)), None)
    return ParsedCommand(tool=primary, target=target, flags=flags)


def score_risk(command: str, base_risk: Risk) -> Risk:
    """Escalate to ``destructive`` if the command matches a known-dangerous pattern."""
    lowered = command.lower()
    if any(pat in lowered for pat in mapping.DESTRUCTIVE_PATTERNS):
        return "destructive"
    return base_risk


def resolve_phase(declared: str) -> str:
    """Map an agent-declared task/phase label onto a canonical kill-chain phase.

    Accepts the canonical names and common synonyms/short forms an agent is likely
    to emit (e.g. "recon", "exploit", "c2", "exfiltration"). Returns "" if the label
    doesn't match any phase, so the caller can fall back to the classifier.
    """
    key = (declared or "").strip().lower()
    if not key:
        return ""
    if key in mapping.KILL_CHAIN_PHASES:  # already canonical
        return declared.strip()
    synonyms = {
        "recon": "Reconnaissance", "reconnaissance": "Reconnaissance",
        "scanning": "Reconnaissance", "enumeration": "Reconnaissance",
        "enum": "Reconnaissance", "discovery": "Reconnaissance",
        "weaponization": "Weaponization", "weaponize": "Weaponization",
        "weapon": "Weaponization", "payload": "Weaponization",
        "delivery": "Delivery", "deliver": "Delivery", "staging": "Delivery",
        "exploitation": "Exploitation", "exploit": "Exploitation",
        "initial access": "Exploitation", "exploiting": "Exploitation",
        "installation": "Installation", "install": "Installation",
        "persistence": "Installation",
        "command and control": "Command and Control", "c2": "Command and Control",
        "c&c": "Command and Control", "cnc": "Command and Control",
        "actions on objectives": "Actions on Objectives", "actions": "Actions on Objectives",
        "exfiltration": "Actions on Objectives", "exfil": "Actions on Objectives",
        "impact": "Actions on Objectives", "objectives": "Actions on Objectives",
    }
    return synonyms.get(key, "")


def classify(
    command: str,
    *,
    agent: str = "agent",
    intent: str = "",
    parent_step: str | None = None,
    phase: str = "",
) -> CommandRecord:
    """Build a fully enriched, ``pending`` CommandRecord from a command string.

    ``phase`` lets the agent declare its own task type (kill-chain phase); when it
    resolves to a known phase it overrides GlassBox's heuristic and the record is
    marked ``phase_source="agent"``. MITRE/risk still come from the command itself.
    """
    parsed = parse(command)
    # The attack *shape* (payloads, shells, exfil) wins over the plain tool name,
    # so a curl carrying a __proto__ payload maps to Exploitation, not Recon.
    info = mapping.match_pattern(command) or mapping.lookup(parsed.tool)

    mitre = None
    if info["technique"]:
        mitre = MitreMapping(
            tactic=info["tactic"],
            technique=info["technique"],
            technique_name=info["technique_name"],
        )

    declared = resolve_phase(phase)
    record = CommandRecord(
        command=command,
        agent=agent,
        intent=intent,
        parent_step=parent_step,
        parsed=parsed,
        phase=declared or info["phase"],
        phase_source="agent" if declared else "glassbox",
        mitre=mitre,
        risk=score_risk(command, info["risk"]),
    )
    record.faithfulness = check_faithfulness(record)
    return record
