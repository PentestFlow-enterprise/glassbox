"""A minimal custom agent loop instrumented by the mirror.

The loop is deliberately framework-free so you can see exactly where the capture
hook sits:

    policy -> recorder.submit (enrich + HITL gate) -> executor -> recorder.complete
           ^                                                                |
           +----------------------- observation ----------------------------+

Swap the ``Policy`` for a real LLM-backed planner and the ``Executor`` for a
sandboxed subprocess runner; the mirror in the middle does not change.

SAFETY: the default executor is SimulatedExecutor — it runs NOTHING. The real
SubprocessExecutor is opt-in and intended only for authorized, sandboxed
penetration-testing engagements.
"""

from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional, Protocol

from glassbox.recorder import GlassBoxRecorder
from glassbox.schema import CommandRecord


@dataclass
class Action:
    """A command the policy wants to run, with its stated reason."""

    command: str
    intent: str = ""


@dataclass
class Observation:
    """What came back from executing an action; fed to the next policy step."""

    command: str
    status: str
    summary: str


class Policy(Protocol):
    """Decides the next action given the observations so far.

    Return ``None`` to end the run.
    """

    def __call__(self, history: list[Observation]) -> Optional[Action]: ...


class Executor(Protocol):
    """Runs a command and returns ``(status, result_summary, artifacts)``."""

    def __call__(self, record: CommandRecord) -> tuple[str, str, list[str]]: ...


class SimulatedExecutor:
    """Returns canned results keyed by the tool. Never touches the system.

    ``outputs`` maps a command substring to a ``(status, summary)`` pair. Anything
    unmatched returns a generic success so the loop keeps moving in a demo.
    """

    def __init__(self, outputs: Optional[dict[str, tuple[str, str]]] = None) -> None:
        self.outputs = outputs or {}

    def __call__(self, record: CommandRecord) -> tuple[str, str, list[str]]:
        for key, (status, summary) in self.outputs.items():
            if key in record.command:
                return status, summary, []
        return "success", "(simulated) command completed", []


class SubprocessExecutor:
    """Runs commands for real. OPT-IN, authorized/sandboxed use only.

    Uses ``shell=False`` with a parsed argv (no shell injection surface) and a
    hard timeout. Blocked/non-approved records are never passed here by the loop.
    """

    def __init__(self, timeout: float = 60.0) -> None:
        self.timeout = timeout

    def __call__(self, record: CommandRecord) -> tuple[str, str, list[str]]:
        try:
            argv = shlex.split(record.command)
        except ValueError as exc:
            return "failure", f"unparseable command: {exc}", []
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except FileNotFoundError:
            return "failure", f"tool not found: {argv[0] if argv else '?'}", []
        except subprocess.TimeoutExpired:
            return "failure", f"timed out after {self.timeout}s", []
        status = "success" if proc.returncode == 0 else "failure"
        tail = (proc.stdout or proc.stderr or "").strip().splitlines()
        summary = tail[-1] if tail else f"exit {proc.returncode}"
        return status, summary[:500], []


def run_agent(
    policy: Policy,
    recorder: GlassBoxRecorder,
    *,
    executor: Optional[Executor] = None,
    agent_name: str = "agent",
    prompt: str = "",
    max_steps: int = 50,
    on_step: Optional[Callable[[CommandRecord], None]] = None,
) -> list[CommandRecord]:
    """Drive the policy through the mirror until it stops or hits ``max_steps``.

    Every proposed command is enriched and gated by ``recorder.submit`` before the
    executor sees it; blocked commands are recorded but not run.
    """
    executor = executor or SimulatedExecutor()
    history: list[Observation] = []
    if prompt:
        recorder.record_prompt(prompt)

    for step in range(max_steps):
        action = policy(history)
        if action is None:
            break

        record = recorder.submit(
            action.command,
            agent=agent_name,
            intent=action.intent,
            prompt=prompt,
            parent_step=f"step_{step:02d}",
        )

        if record.approval == "blocked":
            obs = Observation(action.command, "blocked", "blocked by HITL gate")
        else:
            status, summary, artifacts = executor(record)
            recorder.complete(
                record, status=status, result_summary=summary, artifacts=artifacts
            )
            obs = Observation(action.command, status, summary)

        history.append(obs)
        if on_step:
            on_step(record)

    return recorder.records
