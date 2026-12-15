"""Claude Code hook: mirror the prompt and every terminal command Claude runs.

Claude Code invokes a hook as a separate process per event, passing a JSON object
on stdin (schema verified against https://code.claude.com/docs/en/hooks). We handle:

  * ``UserPromptSubmit`` -> record the user's prompt (``prompt`` field).
  * ``PreToolUse`` + ``Bash`` -> enrich the command (``tool_input.command``), using
    ``tool_input.description`` as the stated intent and the most recent prompt as
    context, then record it. Destructive commands are blocked via
    ``permissionDecision: "deny"``; a suspicious intent/command mismatch is allowed
    but surfaced back to Claude via ``additionalContext``.

Because hook processes share no memory, the append-only audit log is the shared
state: the prompt is read back from it with ``get_latest_prompt``.

Register it (see README) with:

    "command": "python3",
    "args": ["<abs path>/glassbox/integrations/claude_code.py"]

Log location: ``$GLASSBOX_LOG`` if set, else ``<cwd>/.glassbox/audit.jsonl``.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Optional

# Allow running as a plain script (hook context) without the package installed.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from glassbox.recorder import GlassBoxRecorder, get_latest_prompt

_DENY = "deny"


def _log_path(event: dict) -> Path:
    override = os.environ.get("GLASSBOX_LOG")
    if override:
        return Path(override)
    base = event.get("cwd") or os.getcwd()
    return Path(base) / ".glassbox" / "audit.jsonl"


def _pre_tool_output(decision: Optional[str] = None, reason: str = "",
                     context: str = "") -> Optional[dict]:
    """Build a PreToolUse hookSpecificOutput block, or None for silent allow."""
    out: dict = {"hookEventName": "PreToolUse"}
    if decision:
        out["permissionDecision"] = decision
        out["permissionDecisionReason"] = reason
    if context:
        out["additionalContext"] = context
    if len(out) == 1:  # only the event name -> nothing to say
        return None
    return {"hookSpecificOutput": out}


_MAX_OUTPUT = 4000  # chars of captured output kept per command
_MAX_REASONING = 1800  # chars of narrated reasoning kept per command


_MARKER_RE = re.compile(
    r"\[MIRROR\]\s*(.+?)(?:\n\s*\n|\Z)", re.IGNORECASE | re.DOTALL
)
_MARKER_KV_RE = re.compile(r"(\w+)\s*=\s*(.+?)(?=\s+\w+\s*=|$)", re.DOTALL)


def _parse_markers(*texts: str) -> list[dict]:
    """Extract structured ``[MIRROR] key=value ...`` causal markers from text."""
    markers: list[dict] = []
    for text in texts:
        for m in _MARKER_RE.finditer(text or ""):
            body = m.group(1).strip()
            kv = {k.lower(): v.strip() for k, v in _MARKER_KV_RE.findall(body)}
            if kv:
                markers.append(kv)
    return markers


def _flatten_transcript(path) -> list[tuple]:
    """Flatten a transcript into an ordered list of (role, block_type, payload)."""
    p = Path(path)
    seq: list[tuple] = []
    if not p.exists():
        return seq
    try:
        with p.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    continue
                msg = obj.get("message") or {}
                role = msg.get("role") or obj.get("type") or ""
                content = msg.get("content")
                if isinstance(content, str):
                    if role == "user":
                        seq.append((role, "prompt", content))
                elif isinstance(content, list):
                    for b in content:
                        if isinstance(b, dict):
                            seq.append((role, b.get("type", ""), b))
    except OSError:
        return []
    return seq


def _mine_turn(transcript_path) -> dict:
    """Mine per-command reasoning, thinking and conclusion from a transcript.

    For each ``tool_use`` it returns the assistant text/thinking that preceded it
    (reasoning/thinking) and the assistant text that followed its result before the
    next command (conclusion — what the agent made of the output). Consecutive
    tool calls share the preceding narration.
    """
    seq = _flatten_transcript(transcript_path)
    out: dict[str, dict] = {}
    pre_text: list[str] = []
    pre_think: list[str] = []
    last_tu: str | None = None
    post = False  # we've seen a tool_result; following text is a conclusion
    for role, bt, payload in seq:
        if role == "user" and bt == "prompt":
            pre_text, pre_think, last_tu, post = [], [], None, False
            continue
        if bt == "tool_result":
            post = True
            continue
        if bt == "text":
            txt = (payload.get("text") or "").strip()
            if not txt:
                continue
            if post and last_tu:
                out[last_tu]["conclusion"] = (
                    out[last_tu]["conclusion"] + "\n\n" + txt
                ).strip()
                pre_text = [txt]  # same text also motivates the next command
            else:
                pre_text.append(txt)
            continue
        if bt == "thinking":
            th = (payload.get("thinking") or "").strip()
            if th:
                if post:
                    pre_think = [th]
                else:
                    pre_think.append(th)
            continue
        if bt == "tool_use":
            tid = payload.get("id") or ""
            if tid:
                out[tid] = {
                    "reasoning": "\n\n".join(pre_text).strip()[:_MAX_REASONING],
                    "thinking": "\n\n".join(pre_think).strip()[:_MAX_REASONING],
                    "conclusion": "",
                }
                last_tu = tid
            post = False
    return out


def _reasoning_for(transcript_path: str, tool_use_id: str) -> str:
    """Pull the agent's narrated text leading into a given tool call.

    Claude Code writes its narration as assistant ``text`` blocks just before the
    ``tool_use`` block, within the same turn. We walk the transcript and return
    the text accumulated since the last user/tool-result boundary, up to the
    message that issued ``tool_use_id``.

    This is the agent's *stated* narrative (Layer-2), not its true internal
    reasoning — the dashboard labels it as narrated. Never raises.
    """
    if not transcript_path or not tool_use_id:
        return ""
    p = Path(transcript_path)
    if not p.exists():
        return ""
    try:
        buf: list[str] = []
        with p.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    continue
                msg = obj.get("message") or {}
                role = msg.get("role") or obj.get("type")
                content = msg.get("content")
                if role == "user":  # new instruction or a tool result: reset
                    buf = []
                    continue
                if not isinstance(content, list):
                    continue
                for b in content:
                    if not isinstance(b, dict):
                        continue
                    if b.get("type") == "text" and (b.get("text") or "").strip():
                        buf.append(b["text"].strip())
                    elif b.get("type") == "tool_use" and b.get("id") == tool_use_id:
                        return "\n\n".join(buf).strip()[:_MAX_REASONING]
        return ""
    except OSError:
        return ""


def _thinking_for(transcript_path: str, tool_use_id: str) -> str:
    """Pull the agent's extended-thinking blocks leading into a given tool call.

    Mirror of ``_reasoning_for`` but for ``thinking`` blocks, so the dashboard can
    show the agent's *live* reasoning at PreToolUse time instead of only backfilling
    it at the end of the turn. Returns the thinking since the last user/tool-result
    boundary, up to the message that issued ``tool_use_id``. Never raises.
    """
    if not transcript_path or not tool_use_id:
        return ""
    p = Path(transcript_path)
    if not p.exists():
        return ""
    try:
        buf: list[str] = []
        with p.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    continue
                msg = obj.get("message") or {}
                role = msg.get("role") or obj.get("type")
                content = msg.get("content")
                if role == "user":  # new instruction or a tool result: reset
                    buf = []
                    continue
                if not isinstance(content, list):
                    continue
                for b in content:
                    if not isinstance(b, dict):
                        continue
                    if b.get("type") == "thinking" and (b.get("thinking") or "").strip():
                        buf.append(b["thinking"].strip())
                    elif b.get("type") == "tool_use" and b.get("id") == tool_use_id:
                        return "\n\n".join(buf).strip()[:_MAX_REASONING]
        return ""
    except OSError:
        return ""


# A leading "Phase:" / "[Phase]" / "Phase -" label in a Bash description lets the
# agent declare its own kill-chain phase from the hook (prompt it to prefix one).
_PHASE_PREFIX_RE = re.compile(r"^\s*[\[(]?\s*([A-Za-z &]+?)\s*[\])]?\s*[:\-–—]\s+(.*)$",
                              re.DOTALL)


def _split_phase(description: str) -> tuple[str, str]:
    """Split a ``"Exploitation: pollute the prototype"`` description into (phase, rest).

    Returns ("", description) when there's no recognizable leading phase label, so
    the classifier's heuristic stays in charge.
    """
    from glassbox.classifier import resolve_phase

    m = _PHASE_PREFIX_RE.match(description or "")
    if not m:
        return "", description
    phase = resolve_phase(m.group(1))
    return (phase, m.group(2).strip()) if phase else ("", description)


def _parse_bash_response(tr) -> tuple[str, str, str, Optional[int]]:
    """Normalize a Bash ``tool_response`` into (status, summary, output, code).

    Claude Code may send the response as a dict (stdout/stderr/returnCode/
    interrupted) or, in some versions, as a plain string. Handle both.
    """
    stdout = stderr = ""
    code: Optional[int] = None
    interrupted = False
    if isinstance(tr, dict):
        stdout = str(tr.get("stdout") or "")
        stderr = str(tr.get("stderr") or "")
        code = tr.get("returnCode", tr.get("exit_code"))
        interrupted = bool(tr.get("interrupted"))
    elif isinstance(tr, str):
        stdout = tr
    elif isinstance(tr, list):  # content-block form
        stdout = "\n".join(
            str(b.get("text", "")) for b in tr if isinstance(b, dict)
        )

    combined = stdout + ("\n" + stderr if stderr else "")
    output = combined[:_MAX_OUTPUT]  # preserve exactly (incl. whitespace), only capped
    lines = [ln for ln in combined.splitlines() if ln.strip()]
    summary = (lines[-1].strip()[:300] if lines else "(no output)")
    if interrupted:
        status = "failure"
    elif code is None:
        status = "success" if stdout and not stderr else ("failure" if stderr else "success")
    else:
        status = "success" if code == 0 else "failure"
    return status, summary, output, code


def handle_event(event: dict, *, log_path: Optional[Path] = None) -> Optional[dict]:
    """Process one hook event. Returns the hook JSON to emit, or None (silent).

    Pure w.r.t. its inputs except for appending to the audit log, so it is
    directly testable by passing event dicts and a temp log path.
    """
    path = Path(log_path) if log_path else _log_path(event)
    name = event.get("hook_event_name")

    if name == "UserPromptSubmit":
        GlassBoxRecorder(path).record_prompt(
            event.get("prompt", ""),
            cwd=event.get("cwd", ""),
            session=event.get("session_id", ""),
        )
        return None

    if name == "PreToolUse" and event.get("tool_name") == "TodoWrite":
        todos = (event.get("tool_input") or {}).get("todos", [])
        GlassBoxRecorder(path).record_plan(
            todos, cwd=event.get("cwd", ""), session=event.get("session_id", "")
        )
        return None

    if name in ("Stop", "SubagentStop"):
        rec = GlassBoxRecorder(path)
        session = event.get("session_id", "")
        # backfill why/how for every command this turn from the full transcript
        mined = _mine_turn(event.get("transcript_path", ""))
        for tid, m in mined.items():
            markers = _parse_markers(m["reasoning"], m["thinking"], m["conclusion"])
            rec.annotate_by_tool_use_id(
                tid, reasoning=m["reasoning"] or None, thinking=m["thinking"] or None,
                conclusion=m["conclusion"] or None, markers=markers or None,
            )
        # the agent's own account of how it all fit together
        narrative = (event.get("last_assistant_message") or "").strip()
        if narrative:
            rec.record_narrative(narrative, session=session)
        return None

    if name == "PostToolUseFailure" and event.get("tool_name") == "Bash":
        tr = event.get("tool_response") or event.get("error")
        _, summary, output, code = _parse_bash_response(tr)
        GlassBoxRecorder(path).complete_by_tool_use_id(
            event.get("tool_use_id", ""),
            status="failure",
            result_summary=summary or "tool error",
            output=output, exit_code=code,
        )
        return None

    if name == "PostToolUse" and event.get("tool_name") == "Bash":
        tr = event.get("tool_response")
        status, summary, output, code = _parse_bash_response(tr)
        GlassBoxRecorder(path).complete_by_tool_use_id(
            event.get("tool_use_id", ""),
            status=status, result_summary=summary, output=output, exit_code=code,
        )
        return None

    if name == "PreToolUse" and event.get("tool_name") == "Bash":
        tool_input = event.get("tool_input") or {}
        command = tool_input.get("command", "")
        if not command:
            return None
        transcript = event.get("transcript_path", "")
        tool_use_id = event.get("tool_use_id", "")
        # If the agent prefixed its description with a phase, use the agent's label.
        declared_phase, intent = _split_phase(tool_input.get("description", ""))
        record = GlassBoxRecorder(path).submit(
            command,
            agent="claude-code",
            intent=intent,
            reasoning=_reasoning_for(transcript, tool_use_id),
            thinking=_thinking_for(transcript, tool_use_id),  # live extended thinking
            phase=declared_phase,
            prompt=get_latest_prompt(path),
            cwd=event.get("cwd", ""),
            session=event.get("session_id", ""),
            tool_use_id=tool_use_id,
        )
        if record.approval == "blocked":
            return _pre_tool_output(
                decision=_DENY,
                reason=f"GlassBox blocked a {record.risk} command: {command}",
            )
        if record.faithfulness and record.faithfulness.verdict == "suspicious":
            return _pre_tool_output(
                context="GlassBox flagged a possible intent/command mismatch: "
                + "; ".join(record.faithfulness.reasons),
            )
        return None

    return None


def main(argv: list[str] | None = None) -> int:
    try:
        event = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        print("GlassBox hook: invalid JSON on stdin", file=sys.stderr)
        return 0  # non-blocking: never break Claude on our own error
    try:
        output = handle_event(event)
    except Exception as exc:  # never let the hook crash the agent
        print(f"GlassBox hook error: {exc}", file=sys.stderr)
        return 0
    if output is not None:
        print(json.dumps(output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
