"""The command record — one per executed or blocked command.

This is the single source of truth that flows capture -> enrich -> visualize.
Field names are chosen to map cleanly onto the OpenTelemetry GenAI semantic
conventions later (e.g. ``agent`` -> ``gen_ai.agent.name``), but the MVP keeps a
flat, JSON-friendly shape.
"""

from __future__ import annotations

import datetime as _dt
import uuid
from dataclasses import dataclass, field, asdict
from typing import Any, Literal, Optional

Risk = Literal["low", "medium", "high", "destructive"]
Approval = Literal["auto", "human_approved", "blocked"]
Status = Literal["pending", "success", "failure", "blocked"]


def _utcnow_iso() -> str:
    """UTC timestamp, ISO-8601 with a trailing Z (second precision)."""
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _new_id() -> str:
    return "cmd_" + uuid.uuid4().hex[:8]


@dataclass
class ParsedCommand:
    """Structured view of a command string."""

    tool: str
    target: Optional[str] = None
    flags: list[str] = field(default_factory=list)


@dataclass
class MitreMapping:
    """A single ATT&CK tactic/technique mapping."""

    tactic: str  # e.g. "TA0007 Discovery"
    technique: str  # e.g. "T1046"
    technique_name: str = ""  # e.g. "Network Service Discovery"


Verdict = Literal["consistent", "unverified", "suspicious"]


@dataclass
class FaithfulnessResult:
    """A heuristic check of stated intent vs. the actual command.

    This is a Layer-2 signal only: it compares the agent's self-reported intent
    text against what the command demonstrably is. It does NOT inspect model
    internals and cannot prove the agent's real reasoning (see docs/RESEARCH.md).
    """

    verdict: Verdict = "consistent"
    reasons: list[str] = field(default_factory=list)


@dataclass
class CommandRecord:
    """One command the agent decided to run (or was blocked from running).

    Created at decision time with ``status="pending"``; the executor fills in
    ``status``, ``result_summary`` and ``artifacts`` afterwards.
    """

    command: str
    agent: str = "agent"
    intent: str = ""
    reasoning: str = ""  # the agent's narrated text leading into this command
    thinking: str = ""  # the agent's extended-thinking before this command (deeper why)
    conclusion: str = ""  # what the agent concluded after seeing this command's result
    markers: list[dict[str, str]] = field(default_factory=list)  # [MIRROR] causal markers
    prompt: str = ""  # the driving user prompt/context that led to this command
    cwd: str = ""
    session: str = ""  # agent session id (e.g. Claude Code session_id)
    parent_step: Optional[str] = None

    # Enrichment (filled by the classifier).
    parsed: Optional[ParsedCommand] = None
    phase: str = "Unknown"
    phase_source: str = "glassbox"  # "agent" when the agent declared its own task type
    mitre: Optional[MitreMapping] = None
    risk: Risk = "medium"
    faithfulness: Optional[FaithfulnessResult] = None  # pre-exec: intent vs command
    output_faithfulness: Optional[FaithfulnessResult] = None  # post-exec: conclusion vs output
    findings: list[dict[str, Any]] = field(default_factory=list)  # intel parsed from output

    # Decision + outcome.
    approval: Approval = "auto"
    status: Status = "pending"
    result_summary: str = ""
    output: str = ""  # captured stdout/stderr (truncated), filled post-execution
    exit_code: Optional[int] = None
    tool_use_id: str = ""  # correlates PreToolUse -> PostToolUse for the same call
    artifacts: list[str] = field(default_factory=list)

    # Identity / provenance.
    id: str = field(default_factory=_new_id)
    ts: str = field(default_factory=_utcnow_iso)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable dict (nested dataclasses flattened)."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CommandRecord":
        """Rebuild a record from its ``to_dict`` form (e.g. an audit-log line)."""
        data = dict(data)
        parsed = data.get("parsed")
        mitre = data.get("mitre")
        faith = data.get("faithfulness")
        out_faith = data.get("output_faithfulness")
        data["parsed"] = ParsedCommand(**parsed) if parsed else None
        data["mitre"] = MitreMapping(**mitre) if mitre else None
        data["faithfulness"] = FaithfulnessResult(**faith) if faith else None
        data["output_faithfulness"] = FaithfulnessResult(**out_faith) if out_faith else None
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})
