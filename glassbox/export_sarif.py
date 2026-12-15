"""Export interpreted findings as a SARIF 2.1.0 log.

SARIF (OASIS standard) is the lingua franca for static/dynamic analysis results and
is ingested by Faraday, DefectDojo, GitHub code scanning, and most SOC tooling. This
turns each finding the interpreter parsed from command output into a SARIF ``result``
so an agent's run drops straight into a vuln manager (see docs/AGENTIC_PENTEST.md).

Pure and dependency-free. Map:
  finding.type/label -> rule        severity  -> SARIF level (error/warning/note)
  finding.insight    -> message     target    -> result location (artifact uri)
  phase / MITRE      -> properties
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from glassbox.schema import CommandRecord
from glassbox.targets import normalize_target

SARIF_VERSION = "2.1.0"
_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
          "low": "note", "info": "note"}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-") or "finding"


def build_sarif(records: Iterable[CommandRecord], *, tool_version: str = "0.2.0") -> dict:
    """Build a SARIF 2.1.0 log dict from records' interpreted findings."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for rec in records:
        target = rec.parsed.target if rec.parsed else ""
        host = normalize_target(target or "")
        for f in (rec.findings or []):
            ftype = f.get("type", "finding")
            label = f.get("label", "")
            sev = f.get("severity", "info")
            rule_id = f"{ftype}/{_slug(label)}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f"{ftype.capitalize()}: {label}"[:120],
                    "shortDescription": {"text": label or ftype},
                    "defaultConfiguration": {"level": _LEVEL.get(sev, "note")},
                }
            result: dict[str, Any] = {
                "ruleId": rule_id,
                "level": _LEVEL.get(sev, "note"),
                "message": {"text": f.get("insight") or label or ftype},
                "properties": {
                    "severity": sev,
                    "phase": rec.phase,
                    "command": rec.command,
                    "tool": rec.parsed.tool if rec.parsed else "",
                    "recordId": rec.id,
                    "timestamp": rec.ts,
                },
            }
            if rec.mitre and rec.mitre.technique:
                result["properties"]["mitre"] = (
                    f"{rec.mitre.technique} {rec.mitre.technique_name}".strip()
                )
                # ATT&CK technique as a tag, the convention SARIF viewers surface.
                result["properties"]["tags"] = [rec.mitre.technique]
            if target:
                result["locations"] = [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": target}
                    },
                    "logicalLocations": [{"name": host or target, "kind": "host"}],
                }]
            results.append(result)

    return {
        "$schema": _SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {
                "name": "GlassBox",
                "informationUri": "https://github.com/PentestFlow-enterprise/glassbox-sec",
                "version": tool_version,
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


def write_sarif(records: Iterable[CommandRecord], out_path: str | Path, **kw) -> Path:
    """Write the SARIF log to ``out_path`` and return the path."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_sarif(list(records), **kw), indent=2))
    return out
