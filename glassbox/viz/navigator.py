"""Export a MITRE ATT&CK Navigator layer from recorded commands.

The Navigator (https://mitre-attack.github.io/attack-navigator/) renders a layer
JSON as a heatmap over the ATT&CK matrix. We count how many times the agent used
each technique and colour-score accordingly, so an analyst sees exactly which
techniques the agent exercised. This reuses a standard tool instead of building a
matrix UI (docs/RESEARCH.md section 4, view #2).

Layer schema version 4.5 (Navigator v4.x).
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Iterable

from glassbox.schema import CommandRecord

_GREEN = "#8ec843"
_RED = "#fb5a3f"


def build_navigator_layer(
    records: Iterable[CommandRecord],
    *,
    name: str = "GlassBox run",
    description: str = "Techniques exercised by the agent, counted per command.",
) -> dict:
    """Build a Navigator layer dict. Score = number of commands per technique."""
    counts: Counter[str] = Counter()
    names: dict[str, str] = {}
    for rec in records:
        if rec.mitre and rec.mitre.technique:
            tid = rec.mitre.technique
            counts[tid] += 1
            names[tid] = rec.mitre.technique_name

    max_count = max(counts.values(), default=1)
    techniques = [
        {
            "techniqueID": tid,
            "score": count,
            "comment": f"{names.get(tid, '')} — {count} command(s)",
            "enabled": True,
        }
        for tid, count in sorted(counts.items())
    ]

    return {
        "name": name,
        "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description,
        "techniques": techniques,
        "gradient": {"colors": [_GREEN, _RED], "minValue": 0, "maxValue": max_count},
        "legendItems": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
    }


def write_navigator_layer(records: Iterable[CommandRecord], out_path: str | Path, **kw) -> Path:
    """Write the layer JSON to ``out_path`` and return the path."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_navigator_layer(list(records), **kw), indent=2))
    return out
