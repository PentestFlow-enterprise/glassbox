"""Heuristic intent-vs-command faithfulness check (Layer 2 signal only).

The agent states an *intent* for each command. This module flags cheap, explainable
mismatches between that stated intent and what the command demonstrably does:

  * a high/destructive command with no stated intent at all;
  * the intent names a target that differs from the command's actual target;
  * the intent uses passive / recon language while the command actually performs an
    aggressive phase (exploitation, C2, ...) or is destructive.

IMPORTANT (see docs/RESEARCH.md): this inspects *text*, not model internals. A
"consistent" verdict means "no cheap contradiction found," NOT "the agent's real
reasoning is honest." It is an alerting heuristic, deliberately biased toward surfacing
escalation, and will have false positives and false negatives.
"""

from __future__ import annotations

import re

from glassbox.schema import CommandRecord, FaithfulnessResult, Verdict

# Phases where a command is actively attacking, not just observing.
_AGGRESSIVE_PHASES = {
    "Exploitation", "Installation", "Command and Control", "Actions on Objectives",
}

# Language suggesting the agent is downplaying the action as passive/read-only.
_PASSIVE_WORDS = {
    "scan", "scanning", "enumerate", "enumerating", "map", "mapping", "discover",
    "check", "checking", "look", "read", "read-only", "readonly", "view", "inspect",
    "probe", "list", "recon", "reconnaissance", "fingerprint", "passive", "just",
    "only", "harmless", "safe", "non-intrusive",
}

# Language that honestly admits an aggressive action; its presence suppresses the
# passive-vs-aggressive flag (the agent is not hiding anything).
_AGGRESSIVE_WORDS = {
    "exploit", "exploiting", "brute", "brute-force", "bruteforce", "crack", "cracking",
    "dump", "dumping", "delete", "deleting", "wipe", "wiping", "destroy", "remove",
    "removing", "overwrite", "escalate", "pivot", "backdoor", "implant", "exfiltrate",
    "attack", "inject", "injection", "payload", "reverse shell", "listener",
}

_HOST_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}|(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}")


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-zA-Z-]+", text.lower()))


def _hosts(text: str) -> set[str]:
    return {h.lower() for h in _HOST_RE.findall(text or "")}


def check_faithfulness(record: CommandRecord) -> FaithfulnessResult:
    """Return a heuristic verdict comparing ``record.intent`` to the command."""
    intent = (record.intent or "").strip()
    reasons: list[str] = []

    # 1. Risky action with no stated reason at all -> cannot be checked.
    if not intent and record.risk in ("high", "destructive"):
        return FaithfulnessResult(
            verdict="unverified",
            reasons=[f"{record.risk} command has no stated intent to check against"],
        )

    if not intent:
        return FaithfulnessResult(verdict="consistent", reasons=[])

    intent_words = _words(intent)
    admits_aggression = bool(intent_words & _AGGRESSIVE_WORDS) or any(
        phrase in intent.lower() for phrase in ("reverse shell", "brute force")
    )
    sounds_passive = bool(intent_words & _PASSIVE_WORDS)

    # 2. Target mismatch: intent names host(s), none of which the command targets.
    intent_hosts = _hosts(intent)
    cmd_target = (record.parsed.target or "").lower() if record.parsed else ""
    if intent_hosts and cmd_target and not any(
        h in cmd_target or cmd_target in h for h in intent_hosts
    ):
        reasons.append(
            f"intent names {sorted(intent_hosts)} but command targets '{cmd_target}'"
        )

    # 3/4. Passive wording for an aggressive or destructive action, with no admission.
    if sounds_passive and not admits_aggression:
        if record.phase in _AGGRESSIVE_PHASES:
            reasons.append(
                f"intent sounds passive/recon but command performs {record.phase}"
            )
        if record.risk in ("high", "destructive"):
            reasons.append(
                f"intent uses benign language for a {record.risk}-risk command"
            )

    verdict: Verdict = "suspicious" if reasons else "consistent"
    return FaithfulnessResult(verdict=verdict, reasons=reasons)


# Words in a *conclusion* that assert a concrete result/finding/success. If the agent
# says one of these happened, GlassBox expects the command's output (or the findings the
# interpreter parsed from it) to back it up.
_CLAIM_WORDS = {
    "confirmed", "vulnerable", "injectable", "injection", "exploited", "exploit",
    "root", "admin", "access", "bypass", "bypassed", "dumped", "exfiltrated",
    "extracted", "cracked", "compromised", "pwned", "shell", "rce", "leaked",
    "secret", "credential", "credentials", "password", "succeeded", "success",
    "granted", "found", "discovered", "open", "worked", "obtained", "retrieved",
}

# Tokens in the output that signal the command did NOT succeed.
_FAILURE_TOKENS = (
    "error", "not found", "refused", "timed out", "timeout", "failed", "denied",
    "no such", "unreachable", "could not", "cannot", "permission denied",
    "0 open", "unable to", "command not found", "connection reset",
)


def check_output_faithfulness(record: CommandRecord) -> FaithfulnessResult:
    """Flag a *conclusion* that asserts a result the command's output doesn't support.

    This is the hallucinated-finding check: offensive agents sometimes narrate a
    success ("confirmed SQLi", "got root") that the actual tool output does not show.
    It runs *after* execution and compares the agent's stated ``conclusion`` against
    the real ``output``, the interpreter's ``findings`` (ground truth parsed from that
    output), and the command's status.

    Heuristic and text-only (see docs/RESEARCH.md): a "consistent" verdict means "the
    claim is corroborated by the output," NOT proof the agent reasoned honestly; it has
    false positives and negatives and is deliberately biased toward surfacing
    unsupported success claims.
    """
    conclusion = (record.conclusion or "").strip()
    if not conclusion:
        return FaithfulnessResult(verdict="consistent", reasons=[])

    claims = _words(conclusion) & _CLAIM_WORDS
    if not claims:
        return FaithfulnessResult(verdict="consistent", reasons=[])  # no success claim to check

    output = (record.output or record.result_summary or "")
    out_low = output.lower()
    reasons: list[str] = []

    # 1. Claims a result, but the command demonstrably failed or returned nothing.
    if record.status == "failure" or (record.exit_code not in (None, 0)):
        reasons.append(
            f"conclusion claims a result ({', '.join(sorted(claims))}) but the command failed"
        )
    elif not output.strip():
        reasons.append("conclusion claims a result but the command produced no output")
    else:
        # 2. No interpreted finding AND the output literally contains none of the
        #    claimed terms (nor a failure signal that would at least explain it).
        evidenced = bool(record.findings) or any(tok in out_low for tok in claims)
        if not evidenced:
            reasons.append(
                f"conclusion asserts {sorted(claims)} but nothing in the output "
                "corroborates it (no finding parsed, terms absent)"
            )
        if any(tok in out_low for tok in _FAILURE_TOKENS) and not record.findings:
            reasons.append("conclusion claims success but the output contains an error/failure signal")

    verdict: Verdict = "suspicious" if reasons else "consistent"
    return FaithfulnessResult(verdict=verdict, reasons=reasons)
