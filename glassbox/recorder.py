"""The mirror: the single hook every command passes through.

Responsibilities (docs/RESEARCH.md sections 2 and 4):
  * enrich the command (via the classifier),
  * apply the human-in-the-loop (HITL) approval gate for risky commands,
  * persist every state change to an append-only, hash-chained audit log that is
    isolated from the agent (the agent gets a record handle, never the log file).

The hash chain is a lightweight tamper-evidence mechanism: each event stores the
hash of the previous event, so a silently edited or removed line breaks the chain.
It is NOT the full DID/Merkle scheme from the research — that is future work — but it
demonstrates the "agent must not be able to rewrite its own history" principle.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Callable, Optional

from glassbox.classifier import classify
from glassbox.faithfulness import check_output_faithfulness
from glassbox.interpreter import interpret
from glassbox.schema import Approval, CommandRecord, Risk, Status, _utcnow_iso

# An approval gate decides whether a risky command may run. It receives the
# enriched record and returns True to allow, False to block.
ApprovalGate = Callable[[CommandRecord], bool]

# Risk levels that require explicit approval before execution.
_GATED_RISKS: set[Risk] = {"destructive"}


def deny_gate(_record: CommandRecord) -> bool:
    """Default non-interactive gate: block anything gated. Safe by default."""
    return False


def _enrich_findings(record: CommandRecord, output: str) -> None:
    """Parse the command's output into intel findings and attach them to the record.

    The command→phase/MITRE mapping already happened at classify time; this adds the
    *output*-derived intel (open ports, endpoints, vulns, secrets). Safe on empty
    output (yields no findings) and never raises on malformed text.
    """
    tool = record.parsed.tool if record.parsed else ""
    record.findings = interpret(tool, record.command, output or "")


def make_cli_gate() -> ApprovalGate:
    """Interactive gate that asks the operator on stdin. For live/demo use."""

    def gate(record: CommandRecord) -> bool:
        print(f"\n  [HITL] {record.risk.upper()} command from '{record.agent}':")
        print(f"         {record.command}")
        print(f"         intent: {record.intent or '(none given)'}")
        if record.faithfulness and record.faithfulness.verdict != "consistent":
            print(f"         ⚠ intent/command {record.faithfulness.verdict}:")
            for reason in record.faithfulness.reasons:
                print(f"           - {reason}")
        answer = input("         approve? [y/N] ").strip().lower()
        return answer in ("y", "yes")

    return gate


def load_records(log_path: str | Path) -> list[CommandRecord]:
    """Reconstruct the final state of every command from an audit log alone.

    Later events (``completed``) supersede earlier ones (``submitted``) for the
    same record id, so the result is each command's final state — proving the
    isolated log is sufficient to rebuild the run (ex-post reconstruction).
    """
    path = Path(log_path)
    latest: dict[str, CommandRecord] = {}
    order: list[str] = []
    if not path.exists():
        return []
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.strip()
            if not raw:
                continue
            obj = json.loads(raw)
            if "record" not in obj:  # skip non-command events (e.g. prompts)
                continue
            rec = CommandRecord.from_dict(obj["record"])
            if rec.id not in latest:
                order.append(rec.id)
            latest[rec.id] = rec
    return [latest[rid] for rid in order]


def get_latest_prompt(log_path: str | Path) -> str:
    """Return the most recent recorded user prompt from the log, or ''.

    Used across separate hook processes (which share no memory) to attach the
    driving prompt to the next command.
    """
    path = Path(log_path)
    if not path.exists():
        return ""
    prompt = ""
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.strip()
            if not raw:
                continue
            obj = json.loads(raw)
            if obj.get("event") == "prompt":
                prompt = obj.get("prompt", "")
    return prompt


class GlassBoxRecorder:
    """Enrich, gate, and durably record every command an agent runs."""

    def __init__(
        self,
        log_path: str | Path,
        *,
        approval_gate: ApprovalGate = deny_gate,
        gated_risks: Optional[set[Risk]] = None,
    ) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.approval_gate = approval_gate
        self.gated_risks = gated_risks if gated_risks is not None else set(_GATED_RISKS)
        self.records: list[CommandRecord] = []
        self._seq = 0
        self._prev_hash = "0" * 64  # genesis
        self._resume()

    def _resume(self) -> None:
        """Continue the hash chain from an existing log, so restarts stay valid."""
        if not self.log_path.exists():
            return
        last = None
        with self.log_path.open(encoding="utf-8") as fh:
            for raw in fh:
                raw = raw.strip()
                if raw:
                    last = raw
        if last:
            obj = json.loads(last)
            self._prev_hash = obj["hash"]
            self._seq = obj["seq"] + 1

    # -- audit log -----------------------------------------------------------
    def _append_event(self, event: str, body: dict) -> None:
        """Append one hash-chained event line (arbitrary body) to the audit log."""
        payload = {
            "seq": self._seq,
            "event": event,
            "ts": _utcnow_iso(),
            "prev_hash": self._prev_hash,
            **body,
        }
        line = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(line.encode("utf-8")).hexdigest()
        payload["hash"] = digest
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, separators=(",", ":")) + "\n")
        self._prev_hash = digest
        self._seq += 1

    def record_prompt(self, prompt: str, *, cwd: str = "", session: str = "") -> None:
        """Record a driving user prompt as its own audit event."""
        self._append_event(
            "prompt", {"prompt": prompt, "cwd": cwd, "session": session}
        )

    def record_narrative(self, text: str, *, session: str = "") -> None:
        """Record the agent's own end-of-turn account (Stop last_assistant_message)."""
        self._append_event("narrative", {"narrative": text, "session": session})

    def annotate_by_tool_use_id(
        self,
        tool_use_id: str,
        *,
        reasoning: Optional[str] = None,
        thinking: Optional[str] = None,
        conclusion: Optional[str] = None,
        markers: Optional[list] = None,
    ) -> bool:
        """Enrich an existing record with mined why/how fields (cross-process).

        Only non-empty values overwrite; returns False if no record matches.
        """
        if not tool_use_id:
            return False
        match = None
        for rec in load_records(self.log_path):
            if rec.tool_use_id == tool_use_id:
                match = rec
        if match is None:
            return False
        if reasoning:
            match.reasoning = reasoning
        if thinking:
            match.thinking = thinking
        if conclusion:
            match.conclusion = conclusion
        if markers:
            match.markers = markers
        # conclusion is now known -> run the hallucinated-finding check (conclusion vs output)
        match.output_faithfulness = check_output_faithfulness(match)
        self._append_event("annotated", {"record": match.to_dict()})
        return True

    def record_plan(self, todos: list, *, cwd: str = "", session: str = "") -> None:
        """Record the agent's current plan (e.g. a Claude Code todo list).

        ``todos`` is the tool's own list of task dicts (content/status/…); stored
        verbatim so the dashboard can show planned vs. in-progress vs. done.
        """
        self._append_event(
            "plan", {"todos": todos, "cwd": cwd, "session": session}
        )

    # -- the hook ------------------------------------------------------------
    def submit(
        self,
        command: str,
        *,
        agent: str = "agent",
        intent: str = "",
        reasoning: str = "",
        thinking: str = "",
        phase: str = "",
        prompt: str = "",
        cwd: str = "",
        session: str = "",
        tool_use_id: str = "",
        parent_step: str | None = None,
    ) -> CommandRecord:
        """Classify a command and apply the approval gate.

        ``phase`` lets the agent declare its own task type (overrides the heuristic
        kill-chain phase). Returns the record. If ``record.approval == 'blocked'``
        the caller must not execute the command. Records the decision to the log.
        """
        record = classify(command, agent=agent, intent=intent,
                          parent_step=parent_step, phase=phase)
        record.reasoning = reasoning
        record.thinking = thinking
        record.prompt = prompt
        record.cwd = cwd
        record.session = session
        record.tool_use_id = tool_use_id

        approval: Approval = "auto"
        if record.risk in self.gated_risks:
            approval = "human_approved" if self.approval_gate(record) else "blocked"
        record.approval = approval
        if approval == "blocked":
            record.status = "blocked"

        self.records.append(record)
        self._append_event("submitted", {"record": record.to_dict()})
        return record

    def complete(
        self,
        record: CommandRecord,
        *,
        status: Status,
        result_summary: str = "",
        artifacts: Optional[list[str]] = None,
    ) -> None:
        """Record a command's outcome after the executor has run it."""
        record.status = status
        record.result_summary = result_summary
        if artifacts:
            record.artifacts = artifacts
        _enrich_findings(record, record.output or result_summary)
        self._append_event("completed", {"record": record.to_dict()})

    def complete_by_tool_use_id(
        self,
        tool_use_id: str,
        *,
        status: Status,
        result_summary: str = "",
        output: str = "",
        exit_code: Optional[int] = None,
    ) -> bool:
        """Complete the most recent record with ``tool_use_id`` (cross-process).

        PostToolUse runs in a separate process from the PreToolUse that created
        the record, so we reload the record from the log by its correlation id,
        fill the outcome, and append a ``completed`` event. Returns False if no
        matching record is found.
        """
        if not tool_use_id:
            return False
        match = None
        for rec in load_records(self.log_path):
            if rec.tool_use_id == tool_use_id:
                match = rec
        if match is None:
            return False
        match.status = status
        match.result_summary = result_summary
        match.output = output
        match.exit_code = exit_code
        _enrich_findings(match, output or result_summary)
        # if a conclusion was already mined for this call, check it against the output
        if match.conclusion:
            match.output_faithfulness = check_output_faithfulness(match)
        self._append_event("completed", {"record": match.to_dict()})
        return True

    # -- integrity -----------------------------------------------------------
    def verify_log(self) -> bool:
        """Re-walk the audit log and confirm the hash chain is intact."""
        prev = "0" * 64
        if not self.log_path.exists():
            return True
        with self.log_path.open(encoding="utf-8") as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                obj = json.loads(raw)
                stored = obj.pop("hash", None)
                if obj.get("prev_hash") != prev:
                    return False
                recomputed = hashlib.sha256(
                    json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                if recomputed != stored:
                    return False
                prev = stored
        return True
