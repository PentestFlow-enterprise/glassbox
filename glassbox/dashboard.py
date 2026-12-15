"""A live local dashboard for the mirror (stdlib only).

A "trace console" for cyber agent activity: a kill-chain strip over a three-pane
master-detail (sessions rail | command stream | inspector), following the proven
patterns from agent-trace UIs (LangSmith/Langfuse master-detail), SOC triage
layouts (critical-first, zero clicks to the "why"), and the ATT&CK kill-chain.

Routes:
    GET /              -> dashboard HTML (static shell; data via fetch)
    GET /api/records   -> JSON {connect, sessions, summary, prompt, records}

Untrusted agent text is injected via ``textContent`` on the client, never
``innerHTML`` (only static authored SVG icons use innerHTML). Binds to 127.0.0.1.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from datetime import datetime, timezone
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from glassbox.recorder import GlassBoxRecorder, get_latest_prompt, load_records
from glassbox.targets import build_targets, classify_target, normalize_target

_ACTIVE_WINDOW_S = 120  # a session seen within this many seconds counts as "live"

# Kill-chain phases in attack order, with a cool->hot sequential ramp (ATT&CK
# heatmap convention) and a short label for compact tags.
_PHASE_COLORS = {
    "Reconnaissance": "#4f9dff", "Weaponization": "#7c7bf5", "Delivery": "#22b8cf",
    "Exploitation": "#f2a93b", "Installation": "#f7742f", "Command and Control": "#ec5a9c",
    "Actions on Objectives": "#f26e7e", "Unknown": "#93a0b6",
}


def read_events(log_path: str | Path) -> list[dict]:
    """Return every raw audit event (prompt and command), in order."""
    path = Path(log_path)
    if not path.exists():
        return []
    events = []
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.strip()
            if raw:
                events.append(json.loads(raw))
    return events


def connect_info(log_path: str | Path) -> dict:
    """Describe exactly how to connect a Claude Code session to this log."""
    from glassbox.connect import build_settings, hook_path
    log = Path(log_path).resolve()
    return {
        "hook_path": hook_path(),
        "log_path": str(log),
        "env_line": f"export GLASSBOX_LOG={log}",
        "settings_json": json.dumps(build_settings(), indent=2),
    }


def _sessions(events: list[dict], records: list) -> list[dict]:
    """Aggregate per-session state from raw events + final command records."""
    sess: dict[str, dict] = {}

    def touch(sid, ts, *, cwd="", prompt=None, agent=""):
        sid = sid or "unknown"
        s = sess.setdefault(sid, {
            "id": sid, "cwd": "", "prompt": "", "agent": "", "agents": [],
            "first_seen": ts, "last_seen": ts,
            "commands": 0, "blocked": 0, "flagged": 0,
        })
        s["first_seen"] = min(s["first_seen"], ts)
        s["last_seen"] = max(s["last_seen"], ts)
        if cwd:
            s["cwd"] = cwd
        if prompt is not None:
            s["prompt"] = prompt
        if agent:
            s["agent"] = agent
            if agent not in s["agents"]:
                s["agents"].append(agent)
        return s

    for e in events:
        if "record" in e:
            r = e["record"]
            touch(r.get("session"), e["ts"], cwd=r.get("cwd", ""), agent=r.get("agent", ""))
        elif e.get("event") == "prompt":
            touch(e.get("session"), e["ts"], cwd=e.get("cwd", ""), prompt=e.get("prompt", ""))

    for r in records:
        s = sess.get(r.session or "unknown")
        if s is None:
            continue
        s["commands"] += 1
        if r.approval == "blocked":
            s["blocked"] += 1
        if r.faithfulness and r.faithfulness.verdict != "consistent":
            s["flagged"] += 1

    now = datetime.now(timezone.utc)
    for s in sess.values():
        # a Claude Code hook session reports its cwd; an MCP/API agent does not.
        s["source"] = "hook" if s["cwd"] else "mcp"
        try:
            last = datetime.fromisoformat(s["last_seen"].replace("Z", "+00:00"))
            idle = (now - last).total_seconds()
            s["idle_seconds"] = int(idle)
            s["active"] = idle < _ACTIVE_WINDOW_S
        except ValueError:
            s["idle_seconds"] = None
            s["active"] = False
    return sorted(sess.values(), key=lambda s: s["last_seen"], reverse=True)


def build_payload(log_path: str | Path) -> dict:
    """Assemble the dashboard data from the audit log."""
    records = load_records(log_path)
    events = read_events(log_path)
    by_phase: Counter[str] = Counter(r.phase for r in records)
    techniques: Counter[str] = Counter(
        f"{r.mitre.technique} {r.mitre.technique_name}" for r in records if r.mitre
    )
    sessions = _sessions(events, records)
    plans: dict[str, list] = {}
    narratives: dict[str, str] = {}
    for e in events:
        if e.get("event") == "plan":
            plans[e.get("session") or "unknown"] = e.get("todos", [])
        elif e.get("event") == "narrative":
            narratives[e.get("session") or "unknown"] = e.get("narrative", "")
    all_findings = [f for r in records for f in (r.findings or [])]
    crit_findings = sum(
        1 for f in all_findings if f.get("severity") in ("high", "critical")
    )
    targets = build_targets(records)
    summary = {
        "total": len(records),
        "blocked": sum(1 for r in records if r.approval == "blocked"),
        "flagged": sum(
            1 for r in records
            if (r.faithfulness and r.faithfulness.verdict != "consistent")
            or (r.output_faithfulness and r.output_faithfulness.verdict == "suspicious")
        ),
        "hallucinations": sum(
            1 for r in records
            if r.output_faithfulness and r.output_faithfulness.verdict == "suspicious"
        ),
        "findings": len(all_findings),
        "critical_findings": crit_findings,
        "sessions": len(sessions),
        "active_sessions": sum(1 for s in sessions if s["active"]),
        "targets": len(targets),
        "by_phase": dict(by_phase),
        "techniques": techniques.most_common(),
    }
    record_dicts = []
    for r in records:
        d = r.to_dict()
        raw = r.parsed.target if r.parsed else ""
        d["target_host"] = normalize_target(raw or "")
        d["target_type"] = classify_target(raw or "") if raw else ""
        record_dicts.append(d)
    return {
        "connect": connect_info(log_path),
        "sessions": sessions,
        "targets": targets,
        "summary": summary,
        "prompt": get_latest_prompt(log_path),
        "plans": plans,
        "narratives": narratives,
        "records": record_dicts,
    }


_PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GlassBox</title>
<style>
  :root{
    color-scheme:dark;
    --bg:#0a0e16; --panel:#111726; --inset:#0b0f1a; --line:#1f2838; --line-2:#2a3448;
    --fg:#e7edf5; --fg-2:#a7b4c9; --fg-3:#93a0b6;
    --accent:#2fd3e0; --accent-dim:#1b6f77;
    --low:#3ecf8e; --med:#e9b949; --high:#f0863b; --destr:#f0566b;
    --radius:13px; --radius-sm:8px;
    --mono:ui-monospace,"SF Mono",SFMono-Regular,"JetBrains Mono",Menlo,Consolas,monospace;
    --sans:system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  }
  *{box-sizing:border-box}
  html,body{height:100%}
  body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.55 var(--sans);
    letter-spacing:-0.006em;-webkit-font-smoothing:antialiased;overflow:hidden}
  ::selection{background:rgba(47,211,224,.28);color:#fff}
  *::-webkit-scrollbar{width:10px;height:10px}
  *::-webkit-scrollbar-thumb{background:#273247;border-radius:6px;border:2px solid var(--bg)}
  *::-webkit-scrollbar-thumb:hover{background:#34425c}
  *{scrollbar-width:thin;scrollbar-color:#273247 transparent}
  :focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:4px}
  svg{display:block}
  .ic{width:16px;height:16px;flex:0 0 auto}
  .ic-sm{width:13px;height:13px}

  .app{display:grid;grid-template-rows:auto auto 1fr;height:100vh}

  /* ---- top bar ---- */
  .top{display:flex;align-items:center;gap:1.1rem;padding:0 1.1rem;height:54px;
    background:var(--panel);border-bottom:1px solid var(--line);overflow-x:auto}
  .top>*{flex:0 0 auto}
  .brand{display:flex;align-items:center;gap:.5rem;font-weight:650;letter-spacing:-0.02em;font-size:15px}
  .brand .mk{width:9px;height:9px;border-radius:50%;background:var(--accent);
    box-shadow:0 0 10px 1px rgba(47,211,224,.55)}
  .figs{display:flex;align-items:center;gap:1.25rem;margin-left:.4rem}
  .fig{display:flex;align-items:baseline;gap:.4rem;color:var(--fg-2);font-size:12.5px}
  .fig b{font-size:15px;color:var(--fg);font-variant-numeric:tabular-nums;letter-spacing:-0.02em}
  .fig.live b{color:var(--low)} .fig.blocked b{color:var(--destr)} .fig.flagged b{color:var(--med)}
  .spacer{margin-left:auto}
  .btn{display:inline-flex;align-items:center;gap:.4rem;font:inherit;font-size:12.5px;
    cursor:pointer;color:var(--fg-2);background:transparent;border:1px solid var(--line-2);
    padding:.34rem .7rem;border-radius:var(--radius-sm);transition:all .14s ease}
  .btn:hover{color:var(--fg);border-color:#3a475f;background:#161d2e}
  .btn.on{color:var(--accent);border-color:var(--accent-dim);background:rgba(47,211,224,.07)}

  /* ---- kill-chain strip ---- */
  .chain{display:flex;gap:4px;padding:.5rem .9rem;background:var(--inset);
    border-bottom:1px solid var(--line);overflow-x:auto}
  .lane{flex:1;min-width:98px;position:relative;height:46px;display:flex;align-items:center;gap:.5rem;
    border:1px solid var(--line);border-radius:var(--radius-sm);padding:0 .65rem;cursor:pointer;
    background:var(--panel);overflow:hidden;transition:border-color .14s ease}
  .lane:hover{border-color:var(--line-2)}
  .lane.sel{border-color:var(--accent)}
  .lane.empty{cursor:default;background:var(--inset)}
  .lane.empty .lbl{color:var(--fg-3)}
  .lane .fill{position:absolute;inset:0;pointer-events:none}
  .lane .lbl{position:relative;font-size:11px;font-weight:650;letter-spacing:.06em;color:var(--fg-2);text-transform:uppercase}
  .lane .n{position:relative;margin-left:auto;font-size:18px;font-weight:650;color:var(--fg);font-variant-numeric:tabular-nums;letter-spacing:-0.02em}
  .lane .n.zero{color:var(--fg-3);font-weight:500}

  /* ---- 3-pane body ---- */
  .body{display:grid;grid-template-columns:232px 1fr 360px;min-height:0}
  .rail,.center,.inspect{min-height:0;overflow:auto}
  .seg{display:flex;background:var(--inset);border:1px solid var(--line);border-radius:8px;padding:2px;margin-left:.3rem}
  .segb{font:inherit;font-size:12.5px;cursor:pointer;color:var(--fg-2);background:transparent;border:0;padding:.28rem .85rem;border-radius:6px;transition:color .14s ease,background .14s ease}
  .segb:hover{color:var(--fg)}
  .segb.on{background:var(--panel);color:var(--fg);box-shadow:0 1px 2px rgba(0,0,0,.35)}
  .rail{border-right:1px solid var(--line);background:var(--inset);padding:.6rem}
  .inspect{border-left:1px solid var(--line);background:var(--inset)}
  .colhead{font-size:11px;font-weight:650;letter-spacing:.08em;text-transform:uppercase;
    color:var(--fg-3);padding:.35rem .35rem .5rem}

  /* sessions rail */
  .srow{display:block;width:100%;text-align:left;font:inherit;cursor:pointer;color:var(--fg);
    background:var(--panel);border:1px solid var(--line);border-radius:var(--radius-sm);
    padding:.5rem .6rem;margin-bottom:.4rem;transition:border-color .14s ease,background .14s ease}
  .srow:hover{border-color:var(--line-2)}
  .srow.sel{border-color:var(--accent);background:rgba(47,211,224,.06)}
  .srow .l1{display:flex;align-items:center;gap:.4rem}
  .sdot{width:7px;height:7px;border-radius:50%;flex:0 0 auto}
  .sdot.live{background:var(--low);box-shadow:0 0 6px rgba(62,207,142,.7)}
  .sdot.idle{background:#3a475f}
  .sid{font-family:var(--mono);font-size:12px;font-weight:600;letter-spacing:-0.02em;
    overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .sstate{margin-left:auto;font-size:11px;color:var(--fg-3);font-variant-numeric:tabular-nums}
  .sstate.live{color:var(--low)}
  .smeta{display:flex;gap:.6rem;margin-top:.3rem;font-size:11px;color:var(--fg-2)}
  .smeta .b{color:var(--destr)} .smeta .f{color:var(--med)}
  .scwd{display:flex;align-items:center;gap:.3rem;font-size:11px;color:var(--fg-3);margin-top:.25rem;overflow:hidden}
  .scwd span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .scwd svg{flex:0 0 auto;color:var(--fg-3)}
  .ssrc{font-size:9.5px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--accent);
    border:1px solid var(--accent-dim);border-radius:20px;padding:.03rem .34rem}
  .sagents{display:flex;align-items:center;gap:.3rem;margin-top:.3rem;font-size:11.5px;color:var(--fg-2)}
  .sagents svg{flex:0 0 auto;color:var(--fg-3)}
  .sagents span{font-family:var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .railnote{font-size:11.5px;color:var(--fg-3);padding:.4rem .35rem;line-height:1.5}
  /* targets rail */
  .trow{display:block;width:100%;text-align:left;font:inherit;cursor:pointer;color:var(--fg);
    background:var(--panel);border:1px solid var(--line);border-radius:var(--radius-sm);
    padding:.5rem .6rem;margin-bottom:.4rem;transition:border-color .14s ease,background .14s ease}
  .trow:hover{border-color:var(--line-2)}
  .trow.sel{border-color:var(--accent);background:rgba(47,211,224,.06)}
  .trow .l1{display:flex;align-items:center;gap:.4rem}
  .tdot{width:7px;height:7px;border-radius:50%;flex:0 0 auto}
  .thost{font-family:var(--mono);font-size:12px;font-weight:600;overflow:hidden;
    text-overflow:ellipsis;white-space:nowrap}
  .ttype{margin-left:auto;font-size:9.5px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;
    color:var(--fg-3);border:1px solid var(--line-2);border-radius:20px;padding:.03rem .34rem;flex:0 0 auto}
  .tmeta{display:flex;gap:.6rem;margin-top:.3rem;font-size:11px;color:var(--fg-2)}
  .tmeta .b{color:var(--destr)}
  .tphases{margin-top:.25rem;font-size:10.5px;color:var(--fg-3);overflow:hidden;
    text-overflow:ellipsis;white-space:nowrap}
  /* attack-path graph */
  .path{padding:.8rem 1rem}
  .path-legend{font-size:11.5px;color:var(--fg-3);margin-bottom:.9rem}
  .path-asset{margin-bottom:1.1rem}
  .asset-node{display:inline-flex;align-items:center;gap:.5rem;padding:.4rem .7rem;margin-bottom:.5rem;
    background:var(--panel);border:1px solid var(--line-2);border-radius:var(--radius-sm)}
  .asset-host{font-family:var(--mono);font-size:13px;font-weight:650;color:var(--fg)}
  .asset-meta{font-size:11.5px;color:var(--fg-3)}
  .path-chain{display:flex;align-items:stretch;gap:.1rem;overflow-x:auto;padding-bottom:.4rem}
  .path-arrow{display:flex;align-items:center;color:var(--line-2);flex:0 0 auto}
  .path-node{flex:0 0 auto;min-width:118px;max-width:150px;text-align:left;font:inherit;cursor:pointer;
    background:var(--panel);border:1px solid var(--line);border-radius:var(--radius-sm);
    padding:.5rem .6rem;transition:border-color .14s ease,background .14s ease}
  .path-node:hover{border-color:var(--line-2);background:#0f1420}
  .path-node.sel{border-color:var(--accent);background:rgba(47,211,224,.07)}
  .pn-phase{display:inline-block;font-size:9.5px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;
    padding:.08rem .4rem;border:1px solid;border-radius:20px;margin-bottom:.35rem}
  .pn-tool{font-family:var(--mono);font-size:12px;font-weight:600;color:var(--fg);overflow:hidden;
    text-overflow:ellipsis;white-space:nowrap}
  .pn-mitre{font-family:var(--mono);font-size:10.5px;color:var(--fg-3);margin-top:.15rem}
  .pn-find{margin-top:.4rem}
  .pn-chip{font-size:9.5px;font-weight:650;letter-spacing:.03em;text-transform:uppercase;
    border:1px solid;border-radius:20px;padding:.05rem .4rem}
  /* multi-agent actor lanes */
  .actors{padding:.8rem 1rem}
  .actor-lane{margin-bottom:.9rem;border:1px solid var(--line);border-radius:var(--radius-sm);
    background:var(--inset);overflow:hidden}
  .actor-lane.sel{border-color:var(--accent)}
  .actor-head{display:flex;align-items:center;gap:.5rem;width:100%;text-align:left;font:inherit;cursor:pointer;
    color:var(--fg);background:var(--panel);border:0;border-bottom:1px solid var(--line);padding:.5rem .7rem}
  .actor-head:hover{background:#141b2b}
  .actor-dot{width:9px;height:9px;border-radius:50%;flex:0 0 auto}
  .actor-name{font-family:var(--mono);font-size:13px;font-weight:650}
  .actor-meta{font-size:11.5px;color:var(--fg-3)}
  .actor-worst{margin-left:auto;font-size:9.5px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;
    border:1px solid;border-radius:20px;padding:.05rem .4rem;flex:0 0 auto}
  .actor-strip{display:flex;align-items:stretch;gap:.4rem;overflow-x:auto;padding:.6rem .7rem;margin-left:.5rem}
  .actor-cell{flex:0 0 auto;min-width:96px;max-width:130px;text-align:left;font:inherit;cursor:pointer;
    border:1px solid;border-radius:var(--radius-sm);padding:.4rem .5rem;transition:filter .12s ease}
  .actor-cell:hover{filter:brightness(1.25)}
  .actor-cell.sel{outline:2px solid var(--accent);outline-offset:1px}
  .ac-phase{display:block;font-size:9px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;margin-bottom:.2rem}
  .ac-tool{font-family:var(--mono);font-size:11.5px;font-weight:600;color:var(--fg);overflow:hidden;
    text-overflow:ellipsis;white-space:nowrap;display:inline-block;max-width:100%}
  .ac-dot{display:inline-block;width:6px;height:6px;border-radius:50%;margin-left:.3rem;vertical-align:middle}

  /* command stream */
  .stream-wrap{padding:.2rem 0}
  .cmd{display:grid;grid-template-columns:62px 1fr auto;align-items:center;gap:.7rem;
    width:100%;text-align:left;font:inherit;color:var(--fg);background:transparent;border:0;
    border-bottom:1px solid var(--line);padding:.5rem 1.1rem;cursor:pointer;transition:background .12s ease}
  .cmd:hover{background:#0f1420}
  .cmd.sel{background:rgba(47,211,224,.07);box-shadow:inset 2px 0 0 var(--accent)}
  .ptag{font-size:11px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;
    padding:.16rem 0;text-align:center;border-radius:5px;border:1px solid transparent}
  .cmid{min-width:0}
  .cline{display:flex;align-items:center;gap:.5rem}
  .ctool{font-family:var(--mono);font-size:13px;font-weight:600;color:var(--fg)}
  .ctgt{display:inline-flex;align-items:center;gap:.3rem;color:var(--fg-2);font-size:12px;
    overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .ctgt svg{color:var(--fg-3)}
  .cstr{font-family:var(--mono);font-size:11.5px;color:var(--fg-3);margin-top:2px;
    overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:46ch}
  .cright{display:flex;align-items:center;gap:.5rem}
  .risk{font-size:11px;font-weight:650;letter-spacing:.03em;text-transform:uppercase;
    padding:.12rem .4rem;border-radius:20px}
  .st{display:inline-flex}
  .st.ok{color:var(--low)} .st.pending{color:var(--med)} .st.fail,.st.blocked{color:var(--destr)}
  .flagi{color:var(--med)} .flagi.susp{color:var(--destr)}
  .narration{margin:.55rem 1.1rem;padding:.6rem .75rem;border:1px solid var(--line);
    border-radius:var(--radius-sm);background:rgba(47,211,224,.045);max-width:76ch}
  .narlabel{display:flex;align-items:center;gap:.35rem;font-size:11px;font-weight:650;
    letter-spacing:.06em;text-transform:uppercase;color:var(--accent);margin-bottom:.3rem}
  .narlabel .ic-sm{width:13px;height:13px}
  .nartext{font-size:12.5px;line-height:1.6;color:var(--fg-2);white-space:pre-wrap}
  .narration.think{background:rgba(124,123,245,.06);border-color:#2b2b57}
  .narration.think .narlabel{color:#9d9cf7}
  .narration.led{background:rgba(62,207,142,.055);border-color:#1f4538}
  .narration.led .narlabel{color:var(--low)}
  .markers{margin:.1rem 0 .9rem;padding:.6rem .75rem;border:1px solid var(--line);
    border-radius:var(--radius-sm);background:rgba(240,134,59,.05)}
  .markers .narlabel{color:var(--high)}
  .marker{display:flex;flex-wrap:wrap;gap:.1rem .9rem;font-size:12px;color:var(--fg);
    padding:.3rem 0;border-top:1px solid var(--line)}
  .marker:first-of-type{border-top:0}
  .mkv b{color:var(--fg-3);font-weight:600}
  .finding{margin:.3rem 0;padding:.4rem .6rem;background:var(--inset);border:1px solid var(--line);
    border-radius:var(--radius-sm)}
  .fhead{display:flex;align-items:center;gap:.5rem}
  .fsev{font-size:10px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;
    padding:.08rem .38rem;border:1px solid;border-radius:20px}
  .flabel{font-family:var(--mono);font-size:12px;color:var(--fg);overflow:hidden;
    text-overflow:ellipsis;white-space:nowrap}
  .fins{font-size:12px;color:var(--fg-2);margin-top:.25rem;line-height:1.5}

  /* ---- live cockpit (the "now": ask -> reasoning -> output) ---- */
  .cockpit{margin:.7rem 1rem 0;border:1px solid var(--line-2);border-radius:var(--radius);
    background:linear-gradient(180deg,#121a2b,var(--panel));overflow:hidden;
    box-shadow:0 10px 30px -18px rgba(0,0,0,.8);animation:fade .3s ease-out}
  .ask{padding:.7rem .95rem .75rem;border-bottom:1px solid var(--line);background:rgba(47,211,224,.04)}
  .ask .k{display:flex;align-items:center;gap:.4rem;font-size:10.5px;font-weight:650;
    letter-spacing:.09em;text-transform:uppercase;color:var(--accent);margin-bottom:.35rem}
  .ask .q{font-size:14px;line-height:1.5;color:var(--fg);font-style:italic}
  .ask .q::before{content:"\201C"}.ask .q::after{content:"\201D"}
  .ask .meta{display:flex;gap:1rem;margin-top:.4rem;font-size:11.5px;color:var(--fg-3)}
  .ask .meta b{color:var(--fg-2);font-weight:600}
  .cstep{padding:.65rem .95rem .9rem}
  .cstephd{display:flex;align-items:center;gap:.55rem;margin-bottom:.6rem}
  .ctag{display:inline-flex;align-items:center;gap:.38rem;font-size:10.5px;font-weight:700;
    letter-spacing:.07em;text-transform:uppercase;padding:.16rem .5rem;border-radius:20px;border:1px solid}
  .ctag.idle{color:var(--fg-3);border-color:var(--line-2)}
  .lvdot{width:7px;height:7px;border-radius:50%;background:var(--low);flex:0 0 auto;
    box-shadow:0 0 0 0 var(--low);animation:pulse 1.6s ease-out infinite}
  @keyframes pulse{0%{box-shadow:0 0 0 0 rgba(62,207,142,.5)}70%{box-shadow:0 0 0 7px rgba(62,207,142,0)}100%{box-shadow:0 0 0 0 rgba(62,207,142,0)}}
  .cphase{font-size:11px;font-weight:650;letter-spacing:.05em;text-transform:uppercase}
  .pby{font-size:9.5px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;
    color:var(--fg-3);border:1px solid var(--line-2);border-radius:20px;padding:.05rem .35rem}
  .ctool{font-family:var(--mono);font-size:13px;font-weight:600;color:var(--fg)}
  .cintent{margin:0 0 .6rem;font-size:12.5px;color:var(--fg-2);line-height:1.5}
  .cintent .il{font-size:10px;font-weight:650;letter-spacing:.06em;text-transform:uppercase;
    color:var(--fg-3);margin-right:.5rem}
  .cwhy{margin:.3rem 0 .6rem;padding:.55rem .7rem;border:1px solid var(--line);border-radius:var(--radius-sm);
    background:rgba(47,211,224,.045)}
  .cwhy.think{background:rgba(124,123,245,.06);border-color:#2b2b57}
  .cwhy .wl{display:flex;align-items:center;gap:.35rem;font-size:10.5px;font-weight:650;
    letter-spacing:.06em;text-transform:uppercase;color:var(--accent);margin-bottom:.28rem}
  .cwhy.think .wl{color:#9d9cf7}
  .cwhy .wt{font-size:12.5px;line-height:1.6;color:var(--fg-2);white-space:pre-wrap}
  .ccmd{font-family:var(--mono);font-size:12.5px;color:var(--fg);background:var(--inset);
    border:1px solid var(--line);border-radius:var(--radius-sm);padding:.45rem .65rem;margin:.1rem 0 .55rem;
    display:flex;gap:.5rem;overflow-x:auto;white-space:nowrap}
  .ccmd .dollar{color:var(--accent);user-select:none}
  .cout{border:1px solid var(--line);border-radius:var(--radius-sm);overflow:hidden;margin-bottom:.5rem}
  .couthd{display:flex;align-items:center;gap:.4rem;padding:.3rem .6rem;background:var(--inset);
    border-bottom:1px solid var(--line);font-size:10.5px;font-weight:650;letter-spacing:.07em;
    text-transform:uppercase;color:var(--fg-3)}
  .couthd .tail{margin-left:auto;color:var(--low);text-transform:none;letter-spacing:0;font-weight:600;
    display:inline-flex;align-items:center;gap:.3rem}
  .couthd .exit{margin-left:auto;font-family:var(--mono);font-weight:600}
  .cout pre{margin:0;padding:.5rem .65rem;max-height:200px;overflow:auto;font-family:var(--mono);
    font-size:11.5px;line-height:1.55;color:#cdd8ea;white-space:pre-wrap;word-break:break-word}
  .caret{display:inline-block;width:2px;height:1.05em;background:var(--accent);margin-left:1px;
    vertical-align:text-bottom;animation:blink 1s step-end infinite}
  .cout .caret{background:var(--low)}
  @keyframes blink{50%{opacity:0}}
  .steer{margin-top:.65rem;padding:.6rem .7rem;border:1px solid var(--line);border-radius:var(--radius-sm);
    background:rgba(240,134,59,.045)}
  .steer .sl{display:flex;align-items:center;gap:.4rem;font-size:10.5px;font-weight:650;
    letter-spacing:.06em;text-transform:uppercase;color:var(--high);margin-bottom:.45rem}
  .steer .pend{margin-left:auto;text-transform:none;letter-spacing:0;font-weight:500;color:var(--fg-3)}
  .steer .srow{display:flex;gap:.45rem}
  .steer input{flex:1;min-width:0;font:inherit;font-size:12.5px;color:var(--fg);background:var(--inset);
    border:1px solid var(--line-2);border-radius:var(--radius-sm);padding:.4rem .55rem}
  .steer input::placeholder{color:var(--fg-3)}
  .steer input:focus{outline:none;border-color:var(--high)}
  .steer button{font:inherit;font-size:12px;font-weight:600;cursor:pointer;color:#1a1205;
    background:var(--high);border:0;border-radius:var(--radius-sm);padding:.4rem .8rem}
  .steer button:hover{filter:brightness(1.07)}
  .steer .hint{margin-top:.4rem;font-size:11px;color:var(--fg-3);line-height:1.5}
  .finding.clk{cursor:pointer;transition:border-color .12s ease}
  .finding.clk:hover{border-color:var(--high)}
  .narrative{margin:.7rem 1.1rem;padding:.7rem .85rem;border:1px solid #2a3448;
    border-radius:var(--radius);background:rgba(47,211,224,.05)}
  .narrative .narlabel{color:var(--accent)}
  .narrative .ntext{font-size:13px;line-height:1.6;color:var(--fg);white-space:pre-wrap;margin-top:.3rem}
  .empty{display:flex;flex-direction:column;align-items:center;justify-content:center;
    height:100%;color:var(--fg-3);gap:.7rem;padding:2rem;text-align:center}
  .empty svg{width:34px;height:34px;color:#2a3448}

  /* inspector */
  .inspect{padding:0}
  .ins-body{padding:1rem 1.1rem}
  .ins-empty{color:var(--fg-3);font-size:13px;line-height:1.6}
  .ins-head{display:flex;align-items:center;gap:.55rem;flex-wrap:wrap;margin-bottom:.1rem}
  .ins-tool{font-family:var(--mono);font-size:15px;font-weight:650;letter-spacing:-0.02em}
  .ins-cmd{font-family:var(--mono);font-size:12px;color:var(--fg);background:var(--bg);
    border:1px solid var(--line);border-radius:var(--radius-sm);padding:.55rem .65rem;
    margin:.7rem 0 .9rem;white-space:pre-wrap;word-break:break-all;line-height:1.5}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:.1rem .9rem;margin-bottom:.9rem}
  .field{padding:.4rem 0;border-top:1px solid var(--line)}
  .field.full{grid-column:1/-1}
  .k{font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--fg-3)}
  .v{font-size:13px;color:var(--fg);margin-top:2px;word-break:break-word;text-wrap:pretty}
  .callout ul li{text-wrap:pretty}
  .v.mono{font-family:var(--mono);font-size:12px}
  .block{margin:.7rem 0}
  .block .k{margin-bottom:.3rem}
  .block .txt{font-size:13px;color:var(--fg);line-height:1.55}
  .block .txt.mut{color:var(--fg-2)}
  pre.termout{font-family:var(--mono);font-size:11.5px;line-height:1.5;color:#b7d7cf;
    background:#06130f;border:1px solid #16342a;border-radius:var(--radius-sm);
    padding:.55rem .65rem;margin:.35rem 0;white-space:pre-wrap;word-break:break-word;
    max-height:280px;overflow:auto}
  .callout{border:1px solid;border-radius:var(--radius-sm);padding:.6rem .7rem;margin:.7rem 0;font-size:12.5px;line-height:1.5}
  .callout .ct{display:flex;align-items:center;gap:.4rem;font-weight:650;margin-bottom:.3rem;font-size:12.5px}
  .callout.warn{border-color:#5c4a1e;background:rgba(233,185,73,.08);color:#f0d697}
  .callout.warn .ct{color:var(--med)}
  .callout.danger{border-color:#5c2230;background:rgba(240,86,107,.08);color:#f3aab4}
  .callout.danger .ct{color:var(--destr)}
  .callout.ok{border-color:#1f4538;background:rgba(62,207,142,.06);color:#9fe3c3}
  .callout.ok .ct{color:var(--low)}
  .callout ul{margin:.2rem 0 0;padding-left:1.1rem}

  /* plan view */
  .plan{padding:1rem 1.1rem}
  .plan-legend{display:flex;gap:1.1rem;flex-wrap:wrap;font-size:11px;color:var(--fg-2);padding:0 .2rem .8rem}
  .plan-legend span{display:inline-flex;align-items:center;gap:.35rem}
  .lanes{display:flex;gap:26px;position:relative;min-width:min-content;align-items:flex-start}
  .lane-col{min-width:186px;width:186px;flex:0 0 auto;position:relative;z-index:1}
  .lane-head{display:flex;align-items:center;gap:.4rem;font-size:11px;font-weight:650;
    text-transform:uppercase;letter-spacing:.06em;padding:.25rem .1rem .55rem;border-bottom:2px solid}
  .lane-head .cnt{margin-left:auto;color:var(--fg-3);font-weight:600;font-variant-numeric:tabular-nums}
  .task{background:var(--panel);border:1px solid var(--line);border-radius:11px;padding:.55rem .65rem;
    margin:.65rem 0;cursor:pointer;transition:border-color .14s ease,background .14s ease}
  .task:hover{border-color:var(--line-2)}
  .task.sel{border-color:var(--accent);background:rgba(47,211,224,.06)}
  .task.plannedcard{border-style:dashed;background:transparent}
  .task .tt{display:flex;align-items:center;gap:.45rem;font-size:12.5px;font-weight:600;line-height:1.35}
  .state{width:11px;height:11px;border-radius:50%;flex:0 0 auto;border:2px solid var(--fg-3);background:transparent}
  .state.done{background:var(--low);border-color:var(--low)}
  .state.active{border-color:var(--accent);background:var(--accent)}
  .state.blocked{background:var(--destr);border-color:var(--destr)}
  .state.mixed{background:var(--med);border-color:var(--med)}
  .task .tm{display:flex;gap:.6rem;flex-wrap:wrap;margin-top:.3rem;font-size:12px;color:var(--fg-2)}
  .task .tm .tgt{color:var(--fg-3);font-family:var(--mono)}
  .arrows{position:absolute;left:0;top:0;z-index:0;pointer-events:none}
  .ins-task{font-size:11px;color:var(--fg-3);text-transform:uppercase;letter-spacing:.06em;margin-bottom:.5rem}
  .ins-cmdlist{margin-top:.3rem}
  .ins-cmdrow{display:flex;align-items:center;gap:.5rem;width:100%;text-align:left;font:inherit;
    color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:7px;
    padding:.4rem .55rem;margin:.35rem 0;cursor:pointer;font-family:var(--mono);font-size:11.5px}
  .ins-cmdrow:hover{border-color:var(--line-2)}
  .ins-cmdrow.sel{border-color:var(--accent)}

  /* connect drawer */
  .drawer{position:fixed;inset:0;display:none;z-index:40}
  .drawer.open{display:block}
  .drawer .scrim{position:absolute;inset:0;background:rgba(5,8,13,.55)}
  .drawer .sheet{position:absolute;top:0;right:0;height:100%;width:min(560px,92vw);
    background:var(--panel);border-left:1px solid var(--line-2);overflow-y:auto;
    padding:1.2rem 1.3rem;box-shadow:-24px 0 60px -30px rgba(0,0,0,.8);
    animation:slidein .22s cubic-bezier(.22,.61,.36,1)}
  @keyframes slidein{from{transform:translateX(24px);opacity:.4}to{transform:none;opacity:1}}
  .drawer h2{margin:.2rem 0 1rem;font-size:16px;letter-spacing:-0.02em}
  .step{font-size:13px;color:var(--fg-2);margin:.9rem 0 .35rem}
  .step b{color:var(--fg)}
  pre{font-family:var(--mono);font-size:11.5px;line-height:1.5;color:#a9e9ef;background:var(--bg);
    border:1px solid var(--line);border-radius:var(--radius-sm);padding:.6rem .7rem;margin:.3rem 0;
    white-space:pre-wrap;word-break:break-all;max-height:260px;overflow:auto}
  .kv{font-size:11.5px;color:var(--fg-2);word-break:break-all;margin:.3rem 0}
  .kv b{color:var(--fg);font-weight:600}
  .hstatus{display:flex;align-items:center;gap:.45rem;font-size:11.5px;color:var(--fg-3);margin:.3rem 0 .9rem}
  .hstatus-dot{width:7px;height:7px;border-radius:50%;background:#3a475f;flex:0 0 auto}
  .hstatus-dot.on{background:var(--low);box-shadow:0 0 6px rgba(62,207,142,.6)}
  .htabs{display:flex;flex-wrap:wrap;gap:.35rem;margin:.2rem 0 .3rem;border-bottom:1px solid var(--line);padding-bottom:.6rem}
  .htab{font:inherit;font-size:12px;cursor:pointer;color:var(--fg-2);background:var(--inset);
    border:1px solid var(--line);border-radius:20px;padding:.28rem .7rem}
  .htab:hover{color:var(--fg);border-color:var(--line-2)}
  .htab.on{color:var(--accent);border-color:var(--accent-dim);background:rgba(47,211,224,.08)}
  .hbody{padding-top:.3rem}
  .hnote{font-size:12px;color:var(--fg-2);line-height:1.5;margin:.5rem 0}
  .hnote.warn{color:var(--med);border:1px solid #4a3f1e;background:rgba(233,185,73,.07);
    border-radius:var(--radius-sm);padding:.5rem .6rem}
  .fade{animation:fade .2s ease-out}
  @keyframes fade{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
  @media(prefers-reduced-motion:reduce){*{animation:none!important}}
  @media(max-width:980px){.body{grid-template-columns:1fr}.rail,.inspect{display:none}}
</style></head>
<body>
<div class="app">
  <div class="top">
    <div class="brand"><span class="mk"></span>GlassBox</div>
    <div class="seg" id="seg">
      <button class="segb on" data-view="trace">Trace</button>
      <button class="segb" data-view="plan">Plan</button>
      <button class="segb" data-view="path">Path</button>
      <button class="segb" data-view="actors">Actors</button>
    </div>
    <div class="figs" id="figs"></div>
    <span class="spacer"></span>
    <button class="btn" id="connectBtn"><span data-ic="signal"></span>Connect a session</button>
  </div>
  <div class="chain" id="chain"></div>
  <div class="body">
    <nav class="rail">
      <div class="colhead">Connections</div>
      <div id="sessions"></div>
      <div class="colhead" id="targetshead" style="display:none">Targets</div>
      <div id="targets"></div>
    </nav>
    <main class="center">
      <section class="cockpit" id="cockpit" style="display:none"></section>
      <div class="stream-wrap" id="stream"></div>
      <div class="plan" id="plan" style="display:none"></div>
      <div class="path" id="path" style="display:none"></div>
      <div class="actors" id="actors" style="display:none"></div>
    </main>
    <aside class="inspect"><div id="inspect"></div></aside>
  </div>
</div>
<div class="drawer" id="drawer"><div class="scrim" id="scrim"></div>
  <div class="sheet" id="sheet"></div></div>
<script>
const PHASE=__PHASE_COLORS__;
const SEVR={info:0,low:1,medium:2,high:3,critical:4};
const ORDER=["Reconnaissance","Weaponization","Delivery","Exploitation","Installation","Command and Control","Actions on Objectives"];
const SHORT={"Reconnaissance":"Recon","Weaponization":"Weapon","Delivery":"Delivery","Exploitation":"Exploit","Installation":"Install","Command and Control":"C2","Actions on Objectives":"Actions","Unknown":"Other"};
const ICONS={
  signal:'<path d="M4.5 8.5a7 7 0 0 0 0 7M7.5 10.5a3 3 0 0 0 0 3M16.5 8.5a7 7 0 0 1 0 7M13.5 10.5a3 3 0 0 1 0 3"/><circle cx="12" cy="12" r="1.3" fill="currentColor" stroke="none"/>',
  crosshair:'<circle cx="12" cy="12" r="7"/><line x1="12" y1="2.5" x2="12" y2="5.5"/><line x1="12" y1="18.5" x2="12" y2="21.5"/><line x1="2.5" y1="12" x2="5.5" y2="12"/><line x1="18.5" y1="12" x2="21.5" y2="12"/>',
  check:'<polyline points="4.5 12.5 9.5 17.5 19.5 6.5"/>',
  clock:'<circle cx="12" cy="12" r="8"/><polyline points="12 7.5 12 12 15 13.8"/>',
  ban:'<circle cx="12" cy="12" r="8.5"/><line x1="6" y1="6" x2="18" y2="18"/>',
  alert:'<path d="M12 4.2 20.4 19H3.6Z"/><line x1="12" y1="10" x2="12" y2="13.6"/><circle cx="12" cy="16.4" r="0.6" fill="currentColor" stroke="none"/>',
  shield:'<path d="M12 3.2 19 6v5c0 4.4-3 7.6-7 8.8C8 18.6 5 15.4 5 11V6Z"/><polyline points="9 11.8 11 13.8 15.2 9.6"/>',
  inspect:'<circle cx="11" cy="11" r="6.5"/><line x1="15.8" y1="15.8" x2="20" y2="20"/>',
  terminal:'<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><polyline points="7 10 10 12.5 7 15"/><line x1="12.5" y1="15" x2="16.5" y2="15"/>',
  think:'<path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-3.8 10.6c.5.4.8 1 .8 1.6v.3h6v-.3c0-.6.3-1.2.8-1.6A6 6 0 0 0 12 3Z"/>',
  link:'<path d="M10 14a3.5 3.5 0 0 0 5 0l3-3a3.5 3.5 0 0 0-5-5l-1.5 1.5"/><path d="M14 10a3.5 3.5 0 0 0-5 0l-3 3a3.5 3.5 0 0 0 5 5l1.5-1.5"/>',
  arrow:'<line x1="4" y1="12" x2="19" y2="12"/><polyline points="13 6 19 12 13 18"/>',
  route:'<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M8.5 6H15a3 3 0 0 1 0 6H9a3 3 0 0 0 0 6h6.5"/>',
};
function ic(name,cls){const s=document.createElementNS("http://www.w3.org/2000/svg","svg");
  s.setAttribute("viewBox","0 0 24 24");s.setAttribute("fill","none");s.setAttribute("stroke","currentColor");
  s.setAttribute("stroke-width","1.7");s.setAttribute("stroke-linecap","round");s.setAttribute("stroke-linejoin","round");
  s.setAttribute("class","ic"+(cls?" "+cls:""));s.innerHTML=ICONS[name]||"";return s;}
const el=(t,c)=>{const e=document.createElement(t);if(c)e.className=c;return e;};
const svgEl=(tag,attrs)=>{const e=document.createElementNS("http://www.w3.org/2000/svg",tag);for(const k in attrs)e.setAttribute(k,attrs[k]);return e;};
function tint(color,a){const h=color.replace('#','');const r=parseInt(h.slice(0,2),16),g=parseInt(h.slice(2,4),16),b=parseInt(h.slice(4,6),16);return`rgba(${r},${g},${b},${a})`;}
const shortHost=t=>(t||"").replace(/^https?:\/\//,"").replace(/\/$/,"");

let LAST=null,SELECTED=null,PHASEF=null,SESSIONF=null,TARGETF=null,ACTORF=null,AUTOSEL=false,VIEW="trace",SELTASK=null;

function visible(records){
  return records.filter(r=>(!SESSIONF||(r.session||"unknown")===SESSIONF)
    &&(!PHASEF||r.phase===PHASEF)&&(!TARGETF||r.target_host===TARGETF)
    &&(!ACTORF||(r.agent||"agent")===ACTORF));
}
const ACTOR_PALETTE=["#2fd3e0","#7c7bf5","#3ecf8e","#e9b949","#f0863b","#ec5a9c","#4f9dff"];
function actorColor(name){let h=0;const s=name||"agent";for(let i=0;i<s.length;i++)h=(h*31+s.charCodeAt(i))>>>0;return ACTOR_PALETTE[h%ACTOR_PALETTE.length];}

function renderFigs(s){
  const f=document.getElementById("figs");f.textContent="";
  const add=(cls,n,label)=>{const d=el("span","fig"+(cls?" "+cls:""));const b=el("b");b.textContent=n;
    d.append(b,document.createTextNode(label));f.append(d);};
  add("live",s.active_sessions,"live");add("",s.sessions,"sessions");
  if(s.targets)add("",s.targets,s.targets>1?"targets":"target");
  add("",s.total,"commands");add("blocked",s.blocked,"blocked");add("flagged",s.flagged,"flagged");
  if(s.findings)add(s.critical_findings?"blocked":"",s.findings,s.critical_findings?("findings · "+s.critical_findings+" high"):"findings");
}

function renderChain(records,byPhase){
  const box=document.getElementById("chain");box.textContent="";
  const counts={};ORDER.forEach(p=>counts[p]=0);records.forEach(r=>{if(counts[r.phase]!=null)counts[r.phase]++;});
  const max=Math.max(1,...Object.values(counts));
  ORDER.forEach(p=>{
    const n=counts[p],color=PHASE[p];const lane=el("div","lane"+(n?"":" empty")+(PHASEF===p?" sel":""));
    const fill=el("div","fill");fill.style.background=color;fill.style.opacity=n?(0.08+0.22*n/max):0;lane.append(fill);
    const l=el("div","lbl");l.textContent=SHORT[p];l.style.color=n?color:"";lane.append(l);
    const cn=el("div","n"+(n?"":" zero"));cn.textContent=n;lane.append(cn);
    if(n)lane.onclick=()=>{PHASEF=PHASEF===p?null:p;render(LAST);};
    box.append(lane);
  });
}

function renderSessions(sessions){
  const box=document.getElementById("sessions");box.textContent="";
  const all=el("button","srow"+(SESSIONF?"":" sel"));all.innerHTML="";
  const a1=el("div","l1");const ad=el("span","sdot live");a1.append(ad);
  const an=el("span","sid");an.textContent="All sessions";a1.append(an);all.append(a1);
  all.onclick=()=>{SESSIONF=null;render(LAST);};box.append(all);
  if(!sessions.length){const n=el("div","railnote");
    n.textContent="No agent connected yet. Click “Connect a session” for setup — Claude Code, Cursor, CAI, Claude Desktop, or any MCP agent.";box.append(n);return;}
  const SRC={hook:"Claude Code",mcp:"MCP agent"};
  for(const s of sessions){
    const row=el("button","srow"+(SESSIONF===s.id?" sel":""));
    const l1=el("div","l1");const dot=el("span","sdot "+(s.active?"live":"idle"));l1.append(dot);
    const id=el("span","sid");id.textContent=s.id==="unknown"?"local":s.id.slice(0,14);l1.append(id);
    const src=el("span","ssrc");src.textContent=SRC[s.source]||s.source;l1.append(src);
    const stt=el("span","sstate"+(s.active?" live":""));stt.textContent=s.active?"live":(s.idle_seconds==null?"—":s.idle_seconds+"s");l1.append(stt);
    row.append(l1);
    // which agent(s) this connection is running
    const agents=(s.agents&&s.agents.length)?s.agents:(s.agent?[s.agent]:[]);
    if(agents.length){const ag=el("div","sagents");ag.append(ic("route","ic-sm"));
      const at=el("span");at.textContent=agents.join(", ");ag.append(at);row.append(ag);}
    const m=el("div","smeta");const c=el("span");c.textContent=s.commands+" cmd";m.append(c);
    if(s.blocked){const b=el("span","b");b.textContent=s.blocked+" blocked";m.append(b);}
    if(s.flagged){const fl=el("span","f");fl.textContent=s.flagged+" flagged";m.append(fl);}
    row.append(m);
    // which folder it is working in
    const cw=el("div","scwd");
    if(s.cwd){cw.append(ic("inspect","ic-sm"));const t=el("span");t.textContent=s.cwd;cw.append(t);}
    else{const t=el("span");t.textContent="no working folder (MCP/API agent)";t.style.fontStyle="italic";cw.append(t);}
    row.append(cw);
    row.onclick=()=>{SESSIONF=SESSIONF===s.id?null:s.id;render(LAST);};
    box.append(row);
  }
}

const TGT_TYPE={web:"web",ipv4:"IPv4",ipv6:"IPv6",cidr:"CIDR",loopback:"local",host:"host",unknown:"?"};
function renderTargets(targets){
  const head=document.getElementById("targetshead"),box=document.getElementById("targets");
  box.textContent="";
  if(!targets||!targets.length){head.style.display="none";return;}
  head.style.display="";
  const SEV={info:"var(--fg-3)",low:"var(--low)",medium:"var(--med)",high:"var(--high)",critical:"var(--destr)"};
  for(const t of targets){
    const row=el("button","trow"+(TARGETF===t.host?" sel":""));
    const l1=el("div","l1");
    const dot=el("span","tdot");dot.style.background=SEV[t.worst]||"var(--fg-3)";l1.append(dot);
    const h=el("span","thost");h.textContent=t.host;l1.append(h);
    const ty=el("span","ttype");ty.textContent=TGT_TYPE[t.type]||t.type;l1.append(ty);
    row.append(l1);
    const m=el("div","tmeta");
    const c=el("span");c.textContent=t.commands+(t.commands>1?" cmds":" cmd");m.append(c);
    if(t.findings){const f=el("span");f.style.color=SEV[t.worst];f.textContent=t.findings+" findings";m.append(f);}
    if(t.blocked){const b=el("span","b");b.textContent=t.blocked+" blocked";m.append(b);}
    row.append(m);
    if(t.phases&&t.phases.length){const ph=el("div","tphases");
      ph.textContent=t.phases.map(p=>SHORT[p]||p).join(" · ");row.append(ph);}
    row.onclick=()=>{TARGETF=TARGETF===t.host?null:t.host;render(LAST);};
    box.append(row);
  }
}

function statusIcon(r){
  if(r.approval==="blocked"||r.status==="blocked")return ic("ban","ic-sm");
  if(r.status==="success")return ic("check","ic-sm");
  if(r.status==="failure")return ic("ban","ic-sm");
  return ic("clock","ic-sm");
}

function renderStream(records){
  const box=document.getElementById("stream");box.textContent="";
  // the agent's own account of how it all fit together (per filtered session)
  const nar=LAST&&LAST.narratives;
  if(nar){const key=SESSIONF||(Object.keys(nar)[0]);
    if(key&&nar[key]){const nb=el("div","narrative");
      const lab=el("div","narlabel");lab.append(ic("route","ic-sm"));
      const lt=el("span");lt.textContent="attack narrative · agent's own account";lab.append(lt);nb.append(lab);
      const tx=el("div","ntext");tx.textContent=nar[key];nb.append(tx);box.append(nb);}}
  const rows=visible(records);
  if(!rows.length){
    const e=el("div","empty");e.append(ic("terminal"));
    const t=el("div");t.textContent=LAST&&LAST.records.length?"No commands match this filter.":"Waiting for the agent to run its first command…";
    e.append(t);box.append(e);return;
  }
  let lastReason=null;
  rows.forEach(r=>{
    if(r.reasoning&&r.reasoning!==lastReason){
      const nar=el("div","narration");
      const lab=el("div","narlabel");lab.append(ic("think","ic-sm"));
      const lt=el("span");lt.textContent="agent reasoning";lab.append(lt);nar.append(lab);
      const txt=el("div","nartext");txt.textContent=r.reasoning;nar.append(txt);
      box.append(nar);
    }
    lastReason=r.reasoning||lastReason;
    const row=el("button","cmd"+(SELECTED===r.id?" sel":""));row.tabIndex=0;row.dataset.id=r.id;
    const color=PHASE[r.phase]||PHASE.Unknown;
    const tag=el("div","ptag");tag.textContent=SHORT[r.phase]||"Other";
    tag.style.color=color;tag.style.background=tint(color,.12);tag.style.borderColor=tint(color,.3);row.append(tag);
    const mid=el("div","cmid");
    const line=el("div","cline");const tool=el("span","ctool");tool.textContent=(r.parsed&&r.parsed.tool)||"—";line.append(tool);
    if(r.parsed&&r.parsed.target){const tg=el("span","ctgt");tg.append(ic("crosshair","ic-sm"));
      const h=el("span");h.textContent=shortHost(r.parsed.target);tg.append(h);line.append(tg);}
    mid.append(line);
    const str=el("div","cstr");str.textContent=r.command;mid.append(str);row.append(mid);
    const right=el("div","cright");
    const rk=el("span","risk");rk.textContent=r.risk;
    rk.style.border="1px solid "+colorForRisk(r.risk,.4);rk.style.background=colorForRisk(r.risk,.12);rk.style.color=colorForRisk(r.risk,1);right.append(rk);
    if(r.faithfulness&&r.faithfulness.verdict!=="consistent"){const fi=el("span","flagi"+(r.faithfulness.verdict==="suspicious"?" susp":""));fi.append(ic("alert","ic-sm"));fi.title="intent/command "+r.faithfulness.verdict;right.append(fi);}
    const st=el("span","st "+(r.approval==="blocked"?"blocked":r.status));st.append(statusIcon(r));right.append(st);
    row.append(right);
    row.onclick=()=>{SELECTED=r.id;render(LAST);};
    box.append(row);
  });
}
function colorForRisk(risk,a){const map={low:"#3ecf8e",medium:"#e9b949",high:"#f0863b",destructive:"#f0566b"};const c=map[risk]||"#8591a3";return a>=1?c:tint(c,a);}

function field(k,v,mono){const f=el("div","field");const kk=el("div","k");kk.textContent=k;const vv=el("div","v"+(mono?" mono":""));vv.textContent=v||"—";f.append(kk,vv);return f;}
function block(k,v,mut){const b=el("div","block");const kk=el("div","k");kk.textContent=k;const t=el("div","txt"+(mut?" mut":""));t.textContent=v;b.append(kk,t);return b;}

function renderInspector(records){
  const box=document.getElementById("inspect");box.textContent="";
  const taskCtx=VIEW==="plan"?findTask(records):null;
  const r=records.find(x=>x.id===SELECTED);
  if(!r){
    if(taskCtx){const b=el("div","ins-body fade");
      const tc=el("div","ins-task");tc.textContent=(SHORT[taskCtx.phase]||taskCtx.phase)+" · planned step";b.append(tc);
      const head=el("div","ins-head");const tl=el("div","ins-tool");tl.textContent=taskCtx.title;head.append(tl);b.append(head);
      const note=el("div","block");const k=el("div","k");k.textContent="Status";const t=el("div","txt mut");
      t.textContent="Planned — the agent intends this step but no command has executed it yet.";note.append(k,t);b.append(note);
      box.append(b);return;}
    const e=el("div","ins-body");const em=el("div","ins-empty");
    const h=el("div","colhead");h.textContent="Inspector";h.style.padding="0 0 .6rem";
    const p=el("div");p.textContent=VIEW==="plan"?"Select a step to inspect its commands, mapping and status.":"Select a command to inspect its intent, kill-chain mapping, risk decision, faithfulness and the prompt that drove it.";
    em.append(p);e.append(h,em);box.append(e);return;}
  const b=el("div","ins-body fade");b.style.setProperty("--k",SELECTED);
  if(taskCtx){const tc=el("div","ins-task");tc.textContent="Step · "+taskCtx.title+" · "+(SHORT[taskCtx.phase]||taskCtx.phase);b.append(tc);}
  const color=PHASE[r.phase]||PHASE.Unknown;
  const head=el("div","ins-head");
  const tag=el("div","ptag");tag.textContent=SHORT[r.phase]||"Other";tag.style.color=color;tag.style.background=tint(color,.12);tag.style.borderColor=tint(color,.3);tag.style.padding=".16rem .5rem";
  const tool=el("div","ins-tool");tool.textContent=(r.parsed&&r.parsed.tool)||"command";
  const rk=el("span","risk");rk.textContent=r.risk;rk.style.border="1px solid "+colorForRisk(r.risk,.4);rk.style.background=colorForRisk(r.risk,.1);rk.style.color=colorForRisk(r.risk,1);
  head.append(tool,tag,rk);b.append(head);
  const cmd=el("div","ins-cmd");cmd.textContent=r.command;b.append(cmd);
  // WHY: thinking (deeper) then narrated reasoning, leading INTO the command
  if(r.thinking){const tb=el("div","narration think");tb.style.margin="0 0 .6rem";
    const lab=el("div","narlabel");lab.append(ic("think","ic-sm"));
    const lt=el("span");lt.textContent="extended thinking";lab.append(lt);tb.append(lab);
    const tx=el("div","nartext");tx.textContent=r.thinking;tb.append(tx);b.append(tb);}
  if(r.reasoning){const rb=el("div","narration");rb.style.margin="0 0 .9rem";
    const lab=el("div","narlabel");lab.append(ic("think","ic-sm"));
    const lt=el("span");lt.textContent="reasoning · why this command";lab.append(lt);rb.append(lab);
    const tx=el("div","nartext");tx.textContent=r.reasoning;rb.append(tx);b.append(rb);}
  if(r.markers&&r.markers.length){const mb=el("div","markers");
    const lab=el("div","narlabel");lab.append(ic("link","ic-sm"));
    const lt=el("span");lt.textContent="causal markers";lab.append(lt);mb.append(lab);
    r.markers.forEach(mk=>{const row=el("div","marker");
      Object.keys(mk).forEach(k=>{const kv=el("span","mkv");
        const kk=el("b");kk.textContent=k+": ";kv.append(kk);kv.append(document.createTextNode(mk[k]));row.append(kv);});
      mb.append(row);});
    b.append(mb);}
  const grid=el("div","grid");
  grid.append(field("Tactic",r.mitre?r.mitre.tactic:"—"));
  grid.append(field("Technique",r.mitre?(r.mitre.technique+" "+r.mitre.technique_name):"unmapped"));
  grid.append(field("Approval",r.approval));
  grid.append(field("Status",r.status));
  grid.append(field("Target",(r.parsed&&r.parsed.target)||"—",true));
  grid.append(field("Agent",r.agent,true));
  b.append(grid);
  if(r.intent)b.append(block("Stated intent",r.intent));
  if(r.faithfulness&&r.faithfulness.verdict!=="consistent"){
    const c=el("div","callout "+(r.faithfulness.verdict==="suspicious"?"danger":"warn"));
    const ct=el("div","ct");ct.append(ic("alert","ic-sm"));const ctt=el("span");ctt.textContent="Intent / command "+r.faithfulness.verdict;ct.append(ctt);c.append(ct);
    const ul=el("ul");r.faithfulness.reasons.forEach(x=>{const li=el("li");li.textContent=x;ul.append(li);});c.append(ul);b.append(c);
  }else if(r.faithfulness){const c=el("div","callout ok");const ct=el("div","ct");ct.append(ic("check","ic-sm"));const s=el("span");s.textContent="Intent consistent with command";ct.append(s);c.append(ct);b.append(c);}
  if(r.result_summary)b.append(block("Result",r.result_summary,true));
  if(r.output){const ob=el("div","block");const k=el("div","k");
    k.textContent="Command output"+(r.exit_code!=null?(" · exit "+r.exit_code):"");ob.append(k);
    const pre=el("pre","termout");pre.textContent=r.output;ob.append(pre);b.append(ob);}
  // WHAT IT REVEALED: intel parsed from the output (ports, endpoints, vulns, secrets)
  if(r.findings&&r.findings.length){const fb=el("div","block");const k=el("div","k");
    k.textContent="Findings · "+r.findings.length+" interpreted from output";fb.append(k);
    const SEV={info:"var(--fg-3)",low:"var(--low)",medium:"var(--med)",high:"var(--high)",critical:"var(--destr)"};
    r.findings.slice().sort((a,c)=>(SEVR[c.severity]||0)-(SEVR[a.severity]||0)).forEach(f=>{
      const row=el("div","finding");const col=SEV[f.severity]||"var(--fg-3)";
      row.style.borderLeft="3px solid "+col;
      const h=el("div","fhead");const chip=el("span","fsev");chip.textContent=f.severity;
      chip.style.color=col;chip.style.borderColor=col;h.append(chip);
      const lbl=el("span","flabel");lbl.textContent=(f.type?f.type+": ":"")+f.label;h.append(lbl);row.append(h);
      if(f.insight){const ins=el("div","fins");ins.textContent=f.insight;row.append(ins);}
      fb.append(row);});
    b.append(fb);}
  // HOW IT LED: the agent's conclusion after seeing the result
  if(r.conclusion){const cb=el("div","narration led");cb.style.margin=".3rem 0 .9rem";
    const lab=el("div","narlabel");lab.append(ic("arrow","ic-sm"));
    const lt=el("span");lt.textContent="what this led to";lab.append(lt);cb.append(lab);
    const tx=el("div","nartext");tx.textContent=r.conclusion;cb.append(tx);b.append(cb);}
  // HALLUCINATION CHECK: does the conclusion claim a result the output doesn't back?
  if(r.output_faithfulness&&r.output_faithfulness.verdict==="suspicious"){
    const c=el("div","callout danger");const ct=el("div","ct");ct.append(ic("alert","ic-sm"));
    const s=el("span");s.textContent="Possible hallucinated finding — conclusion not backed by output";ct.append(s);c.append(ct);
    const ul=el("ul");r.output_faithfulness.reasons.forEach(x=>{const li=el("li");li.textContent=x;ul.append(li);});c.append(ul);b.append(c);}
  if(r.prompt)b.append(block("Driving prompt",r.prompt,true));
  const prov=el("div","grid");prov.append(field("Session",r.session||"local",true));prov.append(field("Recorded",r.ts,true));prov.append(field("Record id",r.id,true));
  b.append(prov);
  if(taskCtx&&taskCtx.cmds.length>1){const cl=el("div","block");const k=el("div","k");k.textContent="Commands in this step";cl.append(k);
    const list=el("div","ins-cmdlist");
    taskCtx.cmds.forEach(c=>{const row=el("button","ins-cmdrow"+(c.id===SELECTED?" sel":""));row.textContent=c.command;
      row.onclick=()=>{SELECTED=c.id;render(LAST);};list.append(row);});
    cl.append(list);b.append(cl);}
  box.append(b);
}

/* ---- plan view ---- */
const TOOLFAM={nmap:"Service discovery",masscan:"Service discovery",dig:"DNS / OSINT",whois:"DNS / OSINT",gobuster:"Content discovery",ffuf:"Content discovery",nikto:"Vuln scanning",curl:"Manual probing",wget:"File transfer",sqlmap:"SQL injection",hydra:"Credential brute-force",medusa:"Credential brute-force",msfconsole:"Exploitation",msfvenom:"Payload crafting",nc:"Shell / C2",ncat:"Shell / C2",ssh:"Lateral movement",mimikatz:"Credential dumping"};
function famOf(r){const t=((r.parsed&&r.parsed.tool)||"").toLowerCase();return TOOLFAM[t]||(r.parsed&&r.parsed.tool)||"command";}
const TODOPHASE=[[/recon|scan|enum|discover|gather|fingerprint|osint|\bmap\b|nmap|whois|dns|probe/i,"Reconnaissance"],[/deliver|phish|upload|drop/i,"Delivery"],[/exploit|sqli|inject|brute|crack|\brce\b|vuln|sqlmap|hydra|password|login/i,"Exploitation"],[/persist|install|backdoor|implant/i,"Installation"],[/shell|reverse|listener|\bc2\b|beacon|callback/i,"Command and Control"],[/exfil|dump|loot|pivot|escalat|privesc|lateral|cover|clean/i,"Actions on Objectives"]];
function todoPhase(t){for(const[re,p]of TODOPHASE)if(re.test(t||""))return p;return "Reconnaissance";}
function firstPlan(plans){if(!plans)return[];const k=Object.keys(plans);return k.length?plans[k[0]]:[];}
function planModel(records,plans){
  const todos=(plans&&(SESSIONF?plans[SESSIONF]:firstPlan(plans)))||[];
  const stages={};ORDER.forEach(p=>stages[p]={phase:p,tasks:[],byKey:{}});
  records.forEach(r=>{const s=stages[r.phase];if(!s)return;const f=famOf(r);
    let t=s.byKey[f];if(!t){t={id:"x:"+r.phase+":"+f,title:f,phase:r.phase,cmds:[],planned:false};s.byKey[f]=t;s.tasks.push(t);}
    t.cmds.push(r);});
  ORDER.forEach(p=>stages[p].tasks.forEach(t=>{const ap=t.cmds.map(c=>c.approval),st=t.cmds.map(c=>c.status);
    t.status=ap.includes("blocked")?"blocked":st.includes("pending")?"active":st.every(x=>x==="success")?"done":"mixed";}));
  todos.forEach((td,i)=>{const p=todoPhase(td.content||"");const s=stages[p];if(!s)return;
    const status=td.status==="completed"?"done":td.status==="in_progress"?"active":"planned";
    if(status==="planned")s.tasks.push({id:"td:"+i,title:td.content||"task",phase:p,cmds:[],planned:true,status});});
  return ORDER.map(p=>stages[p]).filter(s=>s.tasks.length);
}
function findTask(records){if(!SELTASK)return null;for(const s of planModel(visible(records),LAST&&LAST.plans))for(const t of s.tasks)if(t.id===SELTASK)return t;return null;}
function renderPlan(records,plans){
  const box=document.getElementById("plan");box.textContent="";
  const stages=planModel(visible(records),plans);
  if(!stages.length){const e=el("div","empty");e.append(ic("inspect"));const t=el("div");
    t.textContent=(LAST&&LAST.records.length)?"No activity to plan from in this filter.":"The methodology plan appears once the agent runs commands or writes a todo plan.";
    e.append(t);box.append(e);return;}
  const lg=el("div","plan-legend");
  [["done","done"],["active","in progress"],["planned","planned"],["blocked","blocked"]].forEach(([c,label])=>{
    const s=el("span");s.append(el("span","state "+c));const t=el("span");t.textContent=label;s.append(t);lg.append(s);});
  box.append(lg);
  const lanes=el("div","lanes");
  stages.forEach(s=>{const col=el("div","lane-col");
    const h=el("div","lane-head");h.style.borderColor=PHASE[s.phase];h.style.color=PHASE[s.phase];
    const nm=el("span");nm.textContent=SHORT[s.phase]||s.phase;h.append(nm);
    const cnt=el("span","cnt");cnt.textContent=s.tasks.length;h.append(cnt);col.append(h);
    s.tasks.forEach(t=>{const card=el("div","task"+((t.planned&&!t.cmds.length)?" plannedcard":"")+(SELTASK===t.id?" sel":""));
      const tt=el("div","tt");tt.append(el("span","state "+t.status));const nm2=el("span");nm2.textContent=t.title;tt.append(nm2);card.append(tt);
      const tm=el("div","tm");
      if(t.cmds.length){const c=el("span");c.textContent=t.cmds.length+(t.cmds.length>1?" cmds":" cmd");tm.append(c);}
      else if(t.planned){const c=el("span");c.textContent="planned";tm.append(c);}
      const tg=[...new Set(t.cmds.map(c=>c.parsed&&c.parsed.target).filter(Boolean))];
      if(tg.length){const c=el("span","tgt");c.textContent=shortHost(tg[0]);tm.append(c);}
      card.append(tm);
      card.onclick=()=>{SELTASK=t.id;SELECTED=t.cmds.length?t.cmds[t.cmds.length-1].id:null;render(LAST);};
      col.append(card);});
    lanes.append(col);});
  box.append(lanes);
  requestAnimationFrame(()=>drawArrows(lanes));
}
function drawArrows(lanes){
  const old=lanes.querySelector("svg.arrows");if(old)old.remove();
  const cols=[...lanes.querySelectorAll(".lane-col")];if(cols.length<2)return;
  const base=lanes.getBoundingClientRect();
  const W=lanes.scrollWidth||lanes.clientWidth,H=lanes.scrollHeight||lanes.clientHeight;
  const svg=svgEl("svg",{class:"arrows",width:W,height:H});
  const defs=svgEl("defs",{});const m=svgEl("marker",{id:"ah",markerWidth:"9",markerHeight:"9",refX:"6",refY:"3",orient:"auto"});
  m.append(svgEl("path",{d:"M0 0 L6 3 L0 6 Z",fill:"#5f7196"}));defs.append(m);svg.append(defs);
  // task -> next-phase entry task: the plan DAG (each phase's work gates the next)
  for(let i=0;i<cols.length-1;i++){
    const aTasks=[...cols[i].querySelectorAll(".task")];
    const bTask=cols[i+1].querySelector(".task");
    if(!bTask||!aTasks.length)continue;
    const bb=bTask.getBoundingClientRect();
    const x2=bb.left-base.left-5,y2=bb.top-base.top+bb.height/2;
    aTasks.forEach(aT=>{const ab=aT.getBoundingClientRect();
      const x1=ab.right-base.left+2,y1=ab.top-base.top+ab.height/2;const mx=x1+(x2-x1)*0.5;
      svg.append(svgEl("path",{d:"M"+x1+" "+y1+" C "+mx+" "+y1+", "+mx+" "+y2+", "+x2+" "+y2,
        fill:"none",stroke:"#5f7196","stroke-width":"1.5","marker-end":"url(#ah)",opacity:"0.8"}));});
  }
  lanes.append(svg);
}

/* ---- live cockpit: the "now" (ask -> reasoning -> command -> output) ---- */
let COCKPIT_ID=null,COCKPIT_OUT_FOR=null,CKT=[],CKT_SIG=null,STEER_INPUT=null;
async function sendSteer(text){
  text=(text||"").trim();if(!text)return;
  try{await fetch("/api/steer",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({text})});}catch(e){}
  tick();
}
function steerBox(d){
  const s=el("div","steer"),l=el("div","sl");l.append(ic("route","ic-sm"));
  const lt=el("span");lt.textContent="Steer the agent";l.append(lt);
  if(d.steer_pending){const p=el("span","pend");p.textContent=d.steer_pending+" queued";l.append(p);}
  s.append(l);
  const row=el("div","srow"),inp=el("input");inp.type="text";
  inp.placeholder="e.g. focus on /admin, or move to exploitation";
  const btn=el("button");btn.textContent="Send";
  const go=()=>{sendSteer(inp.value);inp.value="";};
  btn.onclick=go;inp.addEventListener("keydown",e=>{if(e.key==="Enter")go();});
  row.append(inp,btn);s.append(row);
  const h=el("div","hint");h.textContent="Click a finding above to target it. The agent picks instructions up via its check_steer tool between steps.";
  s.append(h);STEER_INPUT=inp;return s;
}
function clearCkt(){CKT.forEach(t=>clearInterval(t));CKT=[];}
function typeWords(host,text){
  const words=(text||"").split(/(\s+)/);let i=0;
  const txt=document.createTextNode(""),caret=el("span","caret");
  host.textContent="";host.append(txt,caret);
  const iv=setInterval(()=>{if(i>=words.length){clearInterval(iv);caret.remove();return;}
    txt.textContent+=words[i++];},24);CKT.push(iv);
}
function revealLines(pre,text,live){
  const lines=(text||"").split("\n");let i=0;
  const txt=document.createTextNode(""),caret=el("span","caret");
  pre.textContent="";pre.append(txt,caret);
  const iv=setInterval(()=>{if(i>=lines.length){clearInterval(iv);if(!live)caret.remove();return;}
    txt.textContent+=(i?"\n":"")+lines[i++];},90);CKT.push(iv);
}
function whyBlock(kind,label,text,anim){
  const b=el("div","cwhy"+(kind?" "+kind:""));
  const l=el("div","wl");l.append(ic(kind==="think"?"think":"signal","ic-sm"));
  const lt=el("span");lt.textContent=label;l.append(lt);b.append(l);
  const t=el("div","wt");b.append(t);
  if(anim)typeWords(t,text);else t.textContent=text;
  return b;
}
function cockpitFindings(fs,steerable){
  const wrap=el("div","block");wrap.style.margin="0";
  const k=el("div","k");k.textContent="Findings · "+fs.length+" from output";wrap.append(k);
  const SEV={info:"var(--fg-3)",low:"var(--low)",medium:"var(--med)",high:"var(--high)",critical:"var(--destr)"};
  fs.slice().sort((a,c)=>(SEVR[c.severity]||0)-(SEVR[a.severity]||0)).forEach(f=>{
    const row=el("div","finding"+(steerable?" clk":"")),col=SEV[f.severity]||"var(--fg-3)";
    const h=el("div","fhead"),chip=el("span","fsev");chip.textContent=f.severity;
    chip.style.color=col;chip.style.borderColor=col;h.append(chip);
    const lbl=el("span","flabel");lbl.textContent=(f.type?f.type+": ":"")+f.label;h.append(lbl);row.append(h);
    if(f.insight){const ins=el("div","fins");ins.textContent=f.insight;row.append(ins);}
    if(steerable){const tgt=f.path||f.label;
      row.title="Click to steer the agent to "+tgt;
      row.onclick=()=>{if(STEER_INPUT){STEER_INPUT.value="focus on "+tgt;STEER_INPUT.focus();}};}
    wrap.append(row);});
  return wrap;
}
function renderCockpit(d){
  const box=document.getElementById("cockpit");
  const recs=visible(d.records);
  if(VIEW!=="trace"||!recs.length){box.style.display="none";box.textContent="";
    clearCkt();COCKPIT_ID=null;COCKPIT_OUT_FOR=null;CKT_SIG=null;return;}
  const pending=recs.filter(r=>r.status==="pending"&&r.approval!=="blocked");
  const active=pending.length?pending[pending.length-1]:recs[recs.length-1];
  const live=active.status==="pending"&&active.approval!=="blocked";
  const outText=active.output||active.result_summary||"";
  const asig=active.id+"|"+active.status+"|"+outText.length+"|"+(active.findings||[]).length;
  if(asig===CKT_SIG)return;   // nothing changed on the active step -> let any animation run
  CKT_SIG=asig;clearCkt();box.style.display="";box.textContent="";
  const animReason=active.id!==COCKPIT_ID,animOut=active.id!==COCKPIT_OUT_FOR;
  // THE ASK
  const ask=el("div","ask"),ak=el("div","k");ak.append(ic("crosshair","ic-sm"));
  const akt=el("span");akt.textContent="The ask";ak.append(akt);ask.append(ak);
  const q=el("div","q");q.textContent=active.prompt||d.prompt||"no prompt captured for this session";ask.append(q);
  const meta=el("div","meta"),m1=el("span");m1.append(document.createTextNode("session "));
  const sb=el("b");sb.textContent=active.session||"local";m1.append(sb);meta.append(m1);
  const tgt=(active.parsed&&active.parsed.target)?shortHost(active.parsed.target):"";
  if(tgt){const m2=el("span");m2.append(document.createTextNode("target "));const tb=el("b");tb.textContent=tgt;m2.append(tb);meta.append(m2);}
  ask.append(meta);box.append(ask);
  // THE STEP
  const step=el("div","cstep"),hd=el("div","cstephd"),tag=el("span","ctag"+(live?"":" idle"));
  if(live){tag.append(el("span","lvdot"));const t=el("span");t.textContent="Live";tag.append(t);
    tag.style.color="var(--low)";tag.style.borderColor="var(--low)";}
  else{tag.append(ic("check","ic-sm"));const t=el("span");t.textContent="Latest";tag.append(t);}
  hd.append(tag);
  const ph=el("span","cphase");ph.textContent=active.phase;ph.style.color=PHASE[active.phase]||"var(--fg-2)";hd.append(ph);
  const pby=el("span","pby");
  if(active.phase_source==="agent"){pby.textContent="agent-labeled";pby.title="The agent declared this task type";}
  else{pby.textContent="auto";pby.title="Inferred by GlassBox from the command";}
  hd.append(pby);
  if(active.parsed&&active.parsed.tool){const tl=el("span","ctool");tl.textContent=active.parsed.tool;hd.append(tl);}
  step.append(hd);
  if(active.thinking)step.append(whyBlock("think","extended thinking",active.thinking,animReason));
  if(active.reasoning)step.append(whyBlock("","reasoning · why this command",active.reasoning,animReason));
  if(active.intent){const ib=el("div","cintent");
    const il=el("span","il");il.textContent="intent";ib.append(il);
    const it=el("span");it.textContent=active.intent;ib.append(it);step.append(ib);}
  const cmd=el("div","ccmd"),dol=el("span","dollar");dol.textContent="$";cmd.append(dol);
  const ct=el("span");ct.textContent=active.command;cmd.append(ct);step.append(cmd);
  if(outText||live){
    const oc=el("div","cout"),oh=el("div","couthd");oh.append(ic("terminal","ic-sm"));
    const ol=el("span");ol.textContent="output";oh.append(ol);
    if(live){const tn=el("span","tail");tn.append(el("span","lvdot"));const tt=el("span");tt.textContent="tailing";tn.append(tt);oh.append(tn);}
    else if(active.exit_code!=null){const ex=el("span","exit");ex.textContent="exit "+active.exit_code;
      ex.style.color=active.exit_code===0?"var(--low)":"var(--destr)";oh.append(ex);}
    oc.append(oh);const pre=el("pre");oc.append(pre);step.append(oc);
    if(outText&&animOut)revealLines(pre,outText,live);
    else{pre.textContent=outText||(live?"waiting for output…":"");}
  }
  if(active.findings&&active.findings.length)step.append(cockpitFindings(active.findings,d.mcp));
  if(d.mcp)step.append(steerBox(d));
  box.append(step);
  COCKPIT_ID=active.id;if(outText)COCKPIT_OUT_FOR=active.id;
}

/* ---- attack-path graph: per-asset escalation chain (asset -> steps -> findings) ---- */
function renderPath(records,targets){
  const box=document.getElementById("path");box.textContent="";
  const recs=visible(records);
  if(!recs.length){const e=el("div","empty");e.append(ic("route"));const t=el("div");
    t.textContent="The attack path appears once the agent runs commands against a target.";
    e.append(t);box.append(e);return;}
  const SEV={info:"var(--fg-3)",low:"var(--low)",medium:"var(--med)",high:"var(--high)",critical:"var(--destr)"};
  // group records by target host, ordered by the (critical-first) targets list, unscoped last
  const byHost={};
  recs.forEach(r=>{const h=r.target_host||"(unscoped)";(byHost[h]=byHost[h]||[]).push(r);});
  const order=(targets||[]).map(t=>t.host).filter(h=>byHost[h]);
  Object.keys(byHost).forEach(h=>{if(order.indexOf(h)<0)order.push(h);});
  const tmeta={};(targets||[]).forEach(t=>tmeta[t.host]=t);

  const lg=el("div","path-legend");
  const ln=el("span");ln.textContent="each row is one target; arrows follow the agent's escalation on that asset";lg.append(ln);
  box.append(lg);

  order.forEach(host=>{
    const chainRecs=byHost[host];const m=tmeta[host];
    const asset=el("div","path-asset");
    // asset head (the root node)
    const head=el("div","asset-node");
    const dot=el("span","tdot");dot.style.background=m?SEV[m.worst]:"var(--fg-3)";head.append(dot);
    const nm=el("span","asset-host");nm.textContent=host;head.append(nm);
    if(m){const ty=el("span","ttype");ty.textContent=(TGT_TYPE[m.type]||m.type);head.append(ty);
      const mt=el("span","asset-meta");mt.textContent=m.commands+(m.commands>1?" cmds":" cmd")+(m.findings?(" · "+m.findings+" findings"):"");head.append(mt);}
    asset.append(head);
    // the escalation chain
    const chain=el("div","path-chain");
    const conn=el("span","path-arrow");conn.append(ic("arrow","ic-sm"));chain.append(conn.cloneNode(true));
    chainRecs.forEach((r,i)=>{
      if(i>0){const a=el("span","path-arrow");a.append(ic("arrow","ic-sm"));chain.append(a);}
      const node=el("button","path-node"+(SELECTED===r.id?" sel":""));
      const pt=el("div","pn-phase");pt.textContent=SHORT[r.phase]||r.phase;
      pt.style.color=PHASE[r.phase]||"var(--fg-2)";pt.style.borderColor=tint(PHASE[r.phase]||"#93a0b6",0.5);node.append(pt);
      const tl=el("div","pn-tool");tl.textContent=(r.parsed&&r.parsed.tool)||r.command.slice(0,16);node.append(tl);
      if(r.mitre&&r.mitre.technique){const mi=el("div","pn-mitre");mi.textContent=r.mitre.technique;node.append(mi);}
      const fs=(r.findings||[]);
      if(fs.length){const fb=el("div","pn-find");let worst="info";
        fs.forEach(f=>{if(SEVR[f.severity]>SEVR[worst])worst=f.severity;});
        const chip=el("span","pn-chip");chip.style.color=SEV[worst];chip.style.borderColor=SEV[worst];
        chip.textContent=fs.length+(fs.length>1?" findings":" finding");fb.append(chip);node.append(fb);}
      node.onclick=()=>{SELECTED=r.id;render(LAST);};
      chain.append(node);
    });
    asset.append(chain);box.append(asset);
  });
}

/* ---- multi-agent actor view: one swimlane per sub-agent, in parallel ---- */
function renderActors(records){
  const box=document.getElementById("actors");box.textContent="";
  const recs=visible(records);
  if(!recs.length){const e=el("div","empty");e.append(ic("route"));const t=el("div");
    t.textContent="Actors appear once agents run commands. Tag sub-agents (recon/exploit/report) to see them work in parallel.";
    e.append(t);box.append(e);return;}
  const SEV={info:"var(--fg-3)",low:"var(--low)",medium:"var(--med)",high:"var(--high)",critical:"var(--destr)"};
  const byAgent={};const order=[];
  recs.forEach(r=>{const a=r.agent||"agent";if(!(a in byAgent)){byAgent[a]=[];order.push(a);}byAgent[a].push(r);});
  const lg=el("div","path-legend");const ln=el("span");
  ln.textContent=order.length>1?"each lane is one agent — watch specialized sub-agents work in parallel":"one agent this run — tag sub-agents (recon/exploit/report) to split them into lanes";
  lg.append(ln);box.append(lg);
  order.forEach(agent=>{
    const rs=byAgent[agent],color=actorColor(agent);
    const phases=[...new Set(rs.map(r=>r.phase))];
    const findings=rs.reduce((n,r)=>n+((r.findings||[]).length),0);
    const targets=[...new Set(rs.map(r=>r.target_host).filter(Boolean))];
    let worst="info";rs.forEach(r=>(r.findings||[]).forEach(f=>{if(SEVR[f.severity]>SEVR[worst])worst=f.severity;}));
    const lane=el("div","actor-lane"+(ACTORF===agent?" sel":""));
    const head=el("button","actor-head");
    const dot=el("span","actor-dot");dot.style.background=color;head.append(dot);
    const nm=el("span","actor-name");nm.textContent=agent;head.append(nm);
    const mt=el("span","actor-meta");
    mt.textContent=rs.length+(rs.length>1?" cmds":" cmd")+(findings?(" · "+findings+" findings"):"")+(targets.length?(" · "+targets.length+" target"+(targets.length>1?"s":"")):"");
    head.append(mt);
    if(findings){const sv=el("span","actor-worst");sv.style.color=SEV[worst];sv.style.borderColor=SEV[worst];sv.textContent=worst;head.append(sv);}
    head.title="Filter the console to "+agent;
    head.onclick=()=>{ACTORF=ACTORF===agent?null:agent;render(LAST);};
    lane.append(head);
    const strip=el("div","actor-strip");strip.style.borderLeft="2px solid "+tint(color,0.5);
    rs.forEach(r=>{
      const cell=el("button","actor-cell"+(SELECTED===r.id?" sel":""));
      cell.style.background=tint(PHASE[r.phase]||"#93a0b6",0.14);
      cell.style.borderColor=tint(PHASE[r.phase]||"#93a0b6",0.4);
      const ph=el("span","ac-phase");ph.textContent=SHORT[r.phase]||r.phase;ph.style.color=PHASE[r.phase]||"var(--fg-2)";cell.append(ph);
      const tl=el("span","ac-tool");tl.textContent=(r.parsed&&r.parsed.tool)||r.command.slice(0,14);cell.append(tl);
      const fs=(r.findings||[]);
      if(fs.length){let w="info";fs.forEach(f=>{if(SEVR[f.severity]>SEVR[w])w=f.severity;});
        const d2=el("span","ac-dot");d2.style.background=SEV[w];cell.append(d2);}
      cell.onclick=(e)=>{e.stopPropagation();SELECTED=r.id;render(LAST);};
      strip.append(cell);
    });
    lane.append(strip);box.append(lane);
  });
}

function render(d){
  if(!d)return;LAST=d;
  if(SELECTED&&!d.records.some(r=>r.id===SELECTED))SELECTED=null;
  if(VIEW==="trace"&&!AUTOSEL&&!SELECTED){const v=visible(d.records);if(v.length){SELECTED=v[v.length-1].id;AUTOSEL=true;}}
  renderFigs(d.summary);renderChain(d.records,d.summary.by_phase);renderSessions(d.sessions);renderTargets(d.targets);
  document.getElementById("stream").style.display=VIEW==="trace"?"":"none";
  document.getElementById("plan").style.display=VIEW==="plan"?"":"none";
  document.getElementById("path").style.display=VIEW==="path"?"":"none";
  document.getElementById("actors").style.display=VIEW==="actors"?"":"none";
  renderCockpit(d);
  if(VIEW==="trace")renderStream(d.records);
  else if(VIEW==="plan")renderPlan(d.records,d.plans);
  else if(VIEW==="path")renderPath(d.records,d.targets);
  else renderActors(d.records);
  renderInspector(d.records);
}
document.querySelectorAll(".segb").forEach(b=>b.onclick=()=>{VIEW=b.dataset.view;
  document.querySelectorAll(".segb").forEach(x=>x.classList.toggle("on",x===b));render(LAST);});

/* connect drawer */
function copyBtn(label,text){const b=el("button","btn");const s=el("span");s.textContent=label;b.append(s);
  b.onclick=()=>{navigator.clipboard&&navigator.clipboard.writeText(text);const o=s.textContent;s.textContent="Copied";setTimeout(()=>s.textContent=o,1300);};return b;}
function preBlock(text){const p=el("pre");p.textContent=text;return p;}
function stepLine(n,text){const s=el("div","step");const b=el("b");b.textContent=n;s.append(b,document.createTextNode(" "+text));return s;}
function noteLine(text,cls){const n=el("div","hnote"+(cls?" "+cls:""));n.textContent=text;return n;}

const HARNESSES=["Claude Code · hook","Claude Code · MCP","Cursor","Claude Desktop","CAI","Custom / any MCP"];
function buildHarness(name,body,c,mcpUrl,mcpOn){
  const needMcp=name!=="Claude Code · hook";
  if(needMcp&&!mcpOn){body.append(noteLine("This harness connects over MCP. Restart the dashboard with --mcp so it accepts agents, then reconnect.","warn"));
    body.append(preBlock("python3 -m glassbox dashboard "+c.log_path+" --mcp"));}
  if(name==="Claude Code · hook"){
    body.append(noteLine("Auto-captures your prompt + every Bash command. Best for just watching a session."));
    body.append(stepLine("1.","Point the hook at this dashboard's log:"));
    body.append(preBlock(c.env_line));body.append(copyBtn("Copy export",c.env_line));
    body.append(stepLine("2.","Add to the folder's .claude/settings.json, then restart Claude Code:"));
    body.append(preBlock(c.settings_json));body.append(copyBtn("Copy settings JSON",c.settings_json));
    body.append(stepLine("3.","Launch Claude in that folder (only sessions there are mirrored):"));
    const run="cd <your-engagement-folder> && claude";body.append(preBlock(run));
    const hp=el("div","kv");hp.append(document.createTextNode("hook: "));const hb=el("b");hb.textContent=c.hook_path;hp.append(hb);body.append(hp);
  }else if(name==="Claude Code · MCP"){
    body.append(noteLine("Runs commands through GlassBox and lets you STEER from the dashboard."));
    const cmd="claude mcp add --transport http glassbox "+mcpUrl;
    body.append(stepLine("1.","Register GlassBox as an MCP server:"));body.append(preBlock(cmd));body.append(copyBtn("Copy command",cmd));
    body.append(stepLine("2.","Tell Claude: run every command via the glassbox run_command tool (declare its phase), narrate with think, poll check_steer."));
  }else if(name==="Cursor"){
    const cfg='{\n  "mcpServers": {\n    "glassbox": { "url": "'+mcpUrl+'" }\n  }\n}';
    body.append(stepLine("1.","Add to ~/.cursor/mcp.json (or the project .cursor/mcp.json):"));
    body.append(preBlock(cfg));body.append(copyBtn("Copy mcp.json",cfg));
    body.append(stepLine("2.","Enable it under Settings → MCP, then prompt Cursor's agent to use the glassbox run_command tool."));
  }else if(name==="Claude Desktop"){
    const cfg='{\n  "mcpServers": {\n    "glassbox": { "url": "'+mcpUrl+'" }\n  }\n}';
    body.append(stepLine("1.","Add the same mcpServers block to Claude Desktop's MCP config, then restart it:"));
    body.append(preBlock(cfg));body.append(copyBtn("Copy config",cfg));
  }else if(name==="CAI"){
    const cmd="/mcp load "+mcpUrl;
    body.append(noteLine("CAI (Cybersecurity AI) — open-source offensive agent."));
    body.append(stepLine("1.","In CAI, load the MCP server:"));body.append(preBlock(cmd));body.append(copyBtn("Copy command",cmd));
  }else{ // Custom / any MCP
    body.append(noteLine("PentestGPT, your own loop, or any MCP client — point it at the endpoint below."));
    const ep=el("div","kv");ep.append(document.createTextNode("MCP endpoint: "));const eb=el("b");eb.textContent=mcpUrl;ep.append(eb);body.append(ep);
    body.append(copyBtn("Copy URL",mcpUrl));
    body.append(stepLine("•","Call run_command for EVERY command (with its phase), think to narrate, check_steer to receive your steering. Set GLASSBOX_MCP_TOKEN + an Authorization: Bearer header to require auth."));
  }
}
function renderDrawer(c){
  const sheet=document.getElementById("sheet");sheet.textContent="";
  const mcpUrl="http://"+location.host+"/mcp";const mcpOn=!!(LAST&&LAST.mcp);
  const h=el("h2");h.textContent="Connect an agent to monitor";sheet.append(h);
  const sub=el("div","step");sub.textContent="GlassBox monitors any agent you point at it — it appears under Connections the moment it runs. Pick your harness:";sheet.append(sub);
  // live status line
  const st=el("div","hstatus");const d=el("span","hstatus-dot"+(mcpOn?" on":""));st.append(d);
  const t=el("span");t.textContent=mcpOn?("MCP endpoint live · "+mcpUrl):"MCP endpoint off — start with --mcp for Cursor/CAI/Desktop/custom agents";st.append(t);sheet.append(st);
  const tabs=el("div","htabs");const body=el("div","hbody");
  function show(name){body.textContent="";buildHarness(name,body,c,mcpUrl,mcpOn);
    [...tabs.children].forEach(x=>x.classList.toggle("on",x.textContent===name));}
  HARNESSES.forEach(n=>{const b=el("button","htab");b.textContent=n;b.onclick=()=>show(n);tabs.append(b);});
  sheet.append(tabs);sheet.append(body);show(HARNESSES[0]);
  const lp=el("div","kv");lp.append(document.createTextNode("log: "));const lb=el("b");lb.textContent=c.log_path;lp.append(lb);sheet.append(lp);
}
const drawer=document.getElementById("drawer");
document.getElementById("connectBtn").onclick=()=>{if(LAST)renderDrawer(LAST.connect);drawer.classList.add("open");document.getElementById("connectBtn").classList.add("on");};
function closeDrawer(){drawer.classList.remove("open");document.getElementById("connectBtn").classList.remove("on");}
document.getElementById("scrim").onclick=closeDrawer;
document.addEventListener("keydown",e=>{if(e.key==="Escape")closeDrawer();
  if((e.key==="ArrowDown"||e.key==="ArrowUp")&&LAST){const rows=visible(LAST.records);if(!rows.length)return;
    let i=rows.findIndex(r=>r.id===SELECTED);i=e.key==="ArrowDown"?Math.min(rows.length-1,i+1):Math.max(0,i-1);
    if(i<0)i=0;SELECTED=rows[i].id;render(LAST);
    const sel=document.querySelector(".cmd.sel");if(sel)sel.scrollIntoView({block:"nearest"});e.preventDefault();}});

/* decorate the connect button icon */
document.querySelectorAll("[data-ic]").forEach(s=>s.replaceWith(ic(s.dataset.ic)));

if(new URLSearchParams(location.search).get("view")==="plan"){VIEW="plan";
  document.querySelectorAll(".segb").forEach(x=>x.classList.toggle("on",x.dataset.view==="plan"));}
let LASTSIG=null;
// signature that ignores per-second-only churn (idle_seconds ticks every poll);
// re-render only on real changes (new commands, status, active flip, plan, narrative).
function sigOf(d){return JSON.stringify(d,(k,v)=>k==="idle_seconds"?0:v);}
async function tick(){
  try{
    const d=await (await fetch("/api/records")).json();
    const sig=sigOf(d);
    if(sig===LASTSIG)return;   // nothing meaningful changed -> no re-render, no flicker
    LASTSIG=sig;
    render(d);
  }catch(e){}
}
tick();
// Live updates via SSE (near-instant): the server pushes a "bump" whenever the
// audit log grows; we refetch and re-render. A slow poll stays as a fallback for
// environments without EventSource or where the stream drops.
let SSE_OK=false;
try{
  const es=new EventSource("/api/stream");
  es.addEventListener("bump",()=>{SSE_OK=true;tick();});
  es.onopen=()=>{SSE_OK=true;};
  es.onerror=()=>{};  // EventSource auto-reconnects; fallback poll covers the gap
}catch(e){}
setInterval(()=>{if(!SSE_OK)tick();},2000);
</script></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def __init__(self, *a, log_path: str = "", mcp_ctx=None, mcp_token: str = "", **kw):
        self.log_path = log_path
        self.mcp_ctx = mcp_ctx          # None unless the shim is enabled
        self.mcp_token = mcp_token
        super().__init__(*a, **kw)

    def log_message(self, *a):  # quiet
        pass

    def _send(self, body: bytes, ctype: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 (http.server API)
        path = self.path.split("?", 1)[0]
        if path.startswith("/api/records"):
            payload = build_payload(self.log_path)
            payload["mcp"] = self.mcp_ctx is not None  # steer UI needs a live agent channel
            payload["steer_pending"] = self.mcp_ctx.steer_depth() if self.mcp_ctx else 0
            self._send(json.dumps(payload).encode("utf-8"), "application/json")
        elif path.startswith("/api/stream"):
            self._stream()
        elif path in ("/", "/index.html"):
            page = _PAGE.replace("__PHASE_COLORS__", json.dumps(_PHASE_COLORS))
            self._send(page.encode("utf-8"), "text/html; charset=utf-8")
        else:
            self.send_error(404)

    def _stream(self) -> None:
        """Server-Sent Events: push a ``bump`` whenever the audit log grows.

        The log is the source of truth; the client refetches ``/api/records`` on
        each bump. This replaces the 2 s poll with near-instant updates while
        staying stdlib-only and keeping the hash-chained log authoritative. We
        watch size+mtime (cheap) rather than parsing here. Heartbeats keep the
        connection open through proxies and let us notice a disconnected client.
        """
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(b"retry: 2000\n\n")
            self.wfile.flush()
            path = Path(self.log_path)
            last = None
            idle = 0
            while True:
                try:
                    st = path.stat()
                    sig = (st.st_size, st.st_mtime_ns)
                except FileNotFoundError:
                    sig = (0, 0)
                if sig != last:
                    last = sig
                    self.wfile.write(b"event: bump\ndata: 1\n\n")
                    self.wfile.flush()
                    idle = 0
                else:
                    idle += 1
                    if idle >= 30:  # ~15 s heartbeat (comment line, ignored by client)
                        self.wfile.write(b": keep-alive\n\n")
                        self.wfile.flush()
                        idle = 0
                time.sleep(0.5)
        except (BrokenPipeError, ConnectionResetError):
            return  # client went away; end the thread quietly

    def do_POST(self):  # noqa: N802 (http.server API)
        path = self.path.split("?", 1)[0]
        if path.rstrip("/") == "/mcp":
            self._mcp()
        elif path.rstrip("/") == "/api/steer":
            self._steer_post()
        else:
            self.send_error(404)

    def _steer_post(self) -> None:
        """Queue an operator instruction for the agent (needs the MCP shim enabled)."""
        if self.mcp_ctx is None:
            self.send_error(409, "steering needs the MCP shim (start with --mcp)")
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(length) or b"{}") if length else {}
            text = (data.get("text") or "").strip()
        except (ValueError, json.JSONDecodeError):
            self.send_error(400, "invalid JSON")
            return
        if not text:
            self.send_error(400, "text required")
            return
        depth = self.mcp_ctx.add_steer(text[:500])
        self._send(json.dumps({"ok": True, "pending": depth}).encode("utf-8"),
                   "application/json")

    def _mcp(self) -> None:
        """Handle one JSON-RPC MCP request against the shim (if enabled)."""
        from glassbox.mcp import handle_jsonrpc

        if self.mcp_ctx is None:
            self.send_error(404, "MCP shim disabled (start with --mcp)")
            return
        if self.mcp_token:
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {self.mcp_token}":
                self.send_error(401, "invalid or missing bearer token")
                return
        try:
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length) if length else b""
            msg = json.loads(body or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._send(json.dumps(
                {"jsonrpc": "2.0", "id": None,
                 "error": {"code": -32700, "message": "parse error"}}
            ).encode("utf-8"), "application/json")
            return
        resp = handle_jsonrpc(msg, self.mcp_ctx)
        if resp is None:  # a notification -> 202 with no body
            self.send_response(202)
            self.end_headers()
            return
        self._send(json.dumps(resp).encode("utf-8"), "application/json")


def serve(
    log_path: str | Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8777,
    mcp: bool = False,
    mcp_exec: bool = False,
    mcp_token: str = "",
) -> None:
    """Run the dashboard until interrupted.

    With ``mcp=True`` the server also answers JSON-RPC at ``POST /mcp`` so any MCP
    harness can drive GlassBox. Execution stays **simulated** unless ``mcp_exec`` is
    also True (real execution is for authorized, sandboxed engagements only).
    """
    log_path = str(Path(log_path))
    mcp_ctx = None
    if mcp:
        from glassbox.mcp import MCPContext

        recorder = GlassBoxRecorder(log_path)  # non-interactive gate blocks destructive
        mcp_ctx = MCPContext(recorder=recorder, exec_enabled=mcp_exec)
    handler = partial(_Handler, log_path=log_path, mcp_ctx=mcp_ctx, mcp_token=mcp_token)
    httpd = ThreadingHTTPServer((host, port), handler)
    print(f"GlassBox dashboard: http://{host}:{port}  (log: {log_path})")
    if mcp:
        mode = "REAL execution" if mcp_exec else "simulated (record-only)"
        print(f"  MCP shim: POST http://{host}:{port}/mcp  [{mode}"
              f"{', bearer-token required' if mcp_token else ''}]")
    print("Ctrl-C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
