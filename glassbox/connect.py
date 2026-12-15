"""Scaffold a per-folder Claude Code connection to GlassBox.

Connecting is *project-scoped and opt-in*: the GlassBox hook lives in a single
folder's ``.claude/settings.json``, so ONLY Claude Code sessions launched in that
folder are mirrored — not every session on the machine.

``scaffold(dir)`` writes (or merges into) ``<dir>/.claude/settings.json`` so the
hook fires on that folder's sessions, and reports the log path + launch command.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path


def hook_path() -> str:
    """Absolute path to the Claude Code hook entry script."""
    return str(Path(__file__).resolve().parent / "integrations" / "claude_code.py")


def _hook_entry() -> dict:
    """The hook command to register.

    If ``glassbox`` is installed on PATH (pip/pipx/standalone binary), use
    ``glassbox hook`` — it works even when the package lives inside a zipapp. From a
    source checkout it falls back to running the hook file with ``python3``.
    """
    exe = shutil.which("glassbox")
    if exe:
        return {"type": "command", "command": exe, "args": ["hook"]}
    return {"type": "command", "command": "python3", "args": [hook_path()]}


def build_settings() -> dict:
    """The hooks block that connects a session to GlassBox."""
    entry = _hook_entry()
    return {
        "hooks": {
            "UserPromptSubmit": [{"matcher": "", "hooks": [entry]}],
            "PreToolUse": [{"matcher": "Bash|TodoWrite", "hooks": [entry]}],
            "PostToolUse": [{"matcher": "Bash", "hooks": [entry]}],
            "PostToolUseFailure": [{"matcher": "Bash", "hooks": [entry]}],
            "Stop": [{"matcher": "", "hooks": [entry]}],
            "SubagentStop": [{"matcher": "", "hooks": [entry]}],
        }
    }


def scaffold(target_dir: str | Path, *, log_path: str | Path | None = None) -> dict:
    """Install the hook into ``<target_dir>/.claude/settings.json`` (merging).

    Returns a dict with the settings file, hook path, resolved log path, and
    whether GLASSBOX_LOG must be exported (only when a custom log is given).
    """
    d = Path(target_dir).resolve()
    claude_dir = d / ".claude"
    claude_dir.mkdir(parents=True, exist_ok=True)
    settings_file = claude_dir / "settings.json"

    data: dict = {}
    if settings_file.exists() and settings_file.read_text().strip():
        data = json.loads(settings_file.read_text())
    # Merge: set our two hook events, preserving any unrelated settings/hooks.
    data.setdefault("hooks", {})
    data["hooks"].update(build_settings()["hooks"])
    settings_file.write_text(json.dumps(data, indent=2) + "\n")

    if log_path:
        log = Path(log_path).resolve()
        needs_env = True
    else:
        log = d / ".glassbox" / "audit.jsonl"  # the hook's default under this cwd
        needs_env = False

    return {
        "dir": str(d),
        "settings_file": str(settings_file),
        "hook_path": hook_path(),
        "log_path": str(log),
        "needs_env": needs_env,
    }
