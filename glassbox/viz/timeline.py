"""Render a recorded command stream as a self-contained HTML timeline.

One row per command, colour-coded by kill-chain phase, showing
``agent · command · target · MITRE · result``, with a risk/approval badge and an
expandable stated intent (docs/RESEARCH.md section 4, view #1).

All agent-supplied text (command, intent, result) is HTML-escaped before being
written into the page — these fields are untrusted output and must not be able to
inject markup into the report.
"""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Iterable

from glassbox.mapping import KILL_CHAIN_PHASES
from glassbox.schema import CommandRecord

_RISK_BADGE = {
    "low": "#16a34a",
    "medium": "#ca8a04",
    "high": "#ea580c",
    "destructive": "#dc2626",
}
_APPROVAL_BADGE = {
    "auto": "#6b7280",
    "human_approved": "#2563eb",
    "blocked": "#dc2626",
}


def _row(rec: CommandRecord) -> str:
    phase_color = KILL_CHAIN_PHASES.get(rec.phase, KILL_CHAIN_PHASES["Unknown"])
    risk_color = _RISK_BADGE.get(rec.risk, "#6b7280")
    appr_color = _APPROVAL_BADGE.get(rec.approval, "#6b7280")
    target = rec.parsed.target if rec.parsed and rec.parsed.target else "—"
    mitre = (
        f"{rec.mitre.technique} {escape(rec.mitre.technique_name)}"
        if rec.mitre else "—"
    )
    intent = escape(rec.intent) if rec.intent else "(no stated intent)"
    prompt_html = (
        f"<details><summary>prompt</summary><pre>{escape(rec.prompt)}</pre></details>"
        if rec.prompt else ""
    )

    findings_html = ""
    if rec.findings:
        sev_color = {
            "info": "#6b7280", "low": "#16a34a", "medium": "#ca8a04",
            "high": "#ea580c", "critical": "#dc2626",
        }
        items = "".join(
            f'<li><span class="fsev" style="color:{sev_color.get(fd.get("severity"), "#6b7280")}">'
            f'{escape(str(fd.get("severity", "")))}</span> '
            f'{escape(str(fd.get("label", "")))}'
            f'<span class="fins">{escape(str(fd.get("insight", "")))}</span></li>'
            for fd in rec.findings
        )
        findings_html = (
            f'<div class="findings"><b>findings ({len(rec.findings)})</b>'
            f'<ul>{items}</ul></div>'
        )

    faith_html = ""
    f = rec.faithfulness
    if f and f.verdict != "consistent":
        color = "#dc2626" if f.verdict == "suspicious" else "#ca8a04"
        items = "".join(f"<li>{escape(r)}</li>" for r in f.reasons)
        faith_html = (
            f'<div class="faith" style="border-color:{color};color:{color}">'
            f'⚠ intent/command {escape(f.verdict)}<ul>{items}</ul></div>'
        )

    return f"""
    <div class="row" style="border-left:6px solid {phase_color}">
      <div class="head">
        <span class="ts">{escape(rec.ts)}</span>
        <span class="agent">{escape(rec.agent)}</span>
        <span class="phase" style="color:{phase_color}">{escape(rec.phase)}</span>
        <span class="badge" style="background:{risk_color}">{escape(rec.risk)}</span>
        <span class="badge" style="background:{appr_color}">{escape(rec.approval)}</span>
        <span class="status status-{escape(rec.status)}">{escape(rec.status)}</span>
      </div>
      <code class="cmd">{escape(rec.command)}</code>
      <div class="meta">
        <span>target: {escape(str(target))}</span>
        <span>MITRE: {mitre}</span>
      </div>
      <div class="result">{escape(rec.result_summary) or "—"}</div>
      {findings_html}
      {faith_html}
      <details><summary>intent</summary><p>{intent}</p></details>
      {prompt_html}
    </div>"""


def render_timeline(records: Iterable[CommandRecord], title: str = "GlassBox timeline") -> str:
    """Return a complete HTML document string for the given records."""
    rows = "\n".join(_row(r) for r in records)
    legend = " ".join(
        f'<span class="lg" style="border-left:12px solid {c}">{escape(p)}</span>'
        for p, c in KILL_CHAIN_PHASES.items()
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>{escape(title)}</title>
<style>
  body {{ font:14px/1.5 system-ui,sans-serif; margin:2rem auto; max-width:880px;
          color:#111; background:#fafafa; }}
  h1 {{ font-size:1.4rem; }}
  .legend {{ margin:1rem 0; display:flex; flex-wrap:wrap; gap:.5rem; }}
  .lg {{ padding:.1rem .5rem; background:#fff; border:1px solid #eee; font-size:.8rem; }}
  .row {{ background:#fff; border:1px solid #eee; border-radius:6px; padding:.75rem 1rem;
          margin:.6rem 0; }}
  .head {{ display:flex; flex-wrap:wrap; gap:.6rem; align-items:center; font-size:.8rem; }}
  .ts {{ color:#888; font-variant-numeric:tabular-nums; }}
  .agent {{ font-weight:600; }}
  .phase {{ font-weight:600; }}
  .badge {{ color:#fff; padding:.05rem .45rem; border-radius:10px; font-size:.72rem; }}
  .status {{ margin-left:auto; font-weight:600; }}
  .status-success {{ color:#16a34a; }} .status-failure {{ color:#dc2626; }}
  .status-blocked {{ color:#dc2626; }} .status-pending {{ color:#ca8a04; }}
  code.cmd {{ display:block; margin:.5rem 0; padding:.4rem .6rem; background:#0f172a;
              color:#e2e8f0; border-radius:4px; overflow-x:auto; }}
  .meta {{ display:flex; gap:1.5rem; color:#555; font-size:.8rem; }}
  .result {{ margin-top:.3rem; color:#333; }}
  .faith {{ margin-top:.4rem; padding:.3rem .6rem; border:1px solid; border-radius:4px;
            font-size:.8rem; font-weight:600; }}
  .faith ul {{ margin:.2rem 0 0 1rem; padding:0; font-weight:400; }}
  .findings {{ margin-top:.4rem; font-size:.8rem; }}
  .findings ul {{ margin:.2rem 0 0 1rem; padding:0; list-style:none; }}
  .findings li {{ margin:.15rem 0; }}
  .findings .fsev {{ font-weight:700; text-transform:uppercase; font-size:.7rem;
                     margin-right:.4rem; }}
  .findings .fins {{ display:block; color:#666; margin-left:.1rem; }}
  details {{ margin-top:.3rem; font-size:.82rem; color:#555; }}
  details pre {{ white-space:pre-wrap; word-break:break-word; background:#f3f4f6;
                 padding:.4rem .6rem; border-radius:4px; margin:.3rem 0 0; }}
</style></head>
<body>
  <h1>{escape(title)}</h1>
  <div class="legend">{legend}</div>
  {rows}
</body></html>"""


def write_timeline(records: Iterable[CommandRecord], out_path: str | Path, **kw) -> Path:
    """Write the HTML timeline to ``out_path`` and return the path."""
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_timeline(list(records), **kw))
    return out
