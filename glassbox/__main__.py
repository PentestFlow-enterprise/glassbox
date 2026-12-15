"""Command-line entry point.

    python3 -m glassbox connect <dir> [--log PATH]
    python3 -m glassbox verify <audit.jsonl>
    python3 -m glassbox report <audit.jsonl> [--out DIR]
    python3 -m glassbox dashboard <audit.jsonl> [--port N]

``verify`` re-walks the hash chain and reports whether the audit log is intact.
``report`` reconstructs the run from the log alone and regenerates the timeline and
the MITRE ATT&CK Navigator layer — demonstrating that the isolated audit record is
sufficient to rebuild everything after the fact.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from glassbox.export_sarif import write_sarif
from glassbox.recorder import GlassBoxRecorder, load_records
from glassbox.viz.navigator import write_navigator_layer
from glassbox.viz.timeline import write_timeline


def _verify(args: argparse.Namespace) -> int:
    ok = GlassBoxRecorder(args.log).verify_log()
    print(f"audit log {'intact' if ok else 'TAMPERED'}: {args.log}")
    return 0 if ok else 1


def _report(args: argparse.Namespace) -> int:
    records = load_records(args.log)
    if not records:
        print(f"no records found in {args.log}", file=sys.stderr)
        return 1
    out = Path(args.out)
    tl = write_timeline(records, out / "timeline.html", title=f"GlassBox — {Path(args.log).name}")
    nav = write_navigator_layer(records, out / "navigator_layer.json")
    blocked = sum(1 for r in records if r.approval == "blocked")
    print(f"reconstructed {len(records)} commands ({blocked} blocked) from {args.log}")
    print(f"timeline : {tl}")
    print(f"navigator: {nav}")
    if args.sarif:
        sarif = write_sarif(records, out / "findings.sarif.json")
        n = sum(len(r.findings or []) for r in records)
        print(f"sarif    : {sarif}  ({n} findings)")
    return 0


def _dashboard(args: argparse.Namespace) -> int:
    import os

    from glassbox.dashboard import serve
    serve(
        args.log,
        port=args.port,
        mcp=args.mcp or args.mcp_exec,
        mcp_exec=args.mcp_exec,
        mcp_token=os.environ.get("GLASSBOX_MCP_TOKEN", ""),
    )
    return 0


def _hook(_args: argparse.Namespace) -> int:
    """Claude Code hook entry: read one event on stdin, mirror it, emit the response.

    Lets the installed ``glassbox`` command serve as the hook (``glassbox hook``), so
    it works from a pip/pipx install or the standalone binary — not just a source file.
    """
    from glassbox.integrations.claude_code import main as hook_main
    return hook_main()


def _connect(args: argparse.Namespace) -> int:
    from glassbox.connect import scaffold
    info = scaffold(args.dir, log_path=args.log)
    print(f"Connected folder: {info['dir']}")
    print(f"  wrote hook into : {info['settings_file']}")
    print(f"  mirror log      : {info['log_path']}")
    print()
    print("Next — in that folder, launch Claude Code (only sessions here are mirrored):")
    if info["needs_env"]:
        print(f"  export GLASSBOX_LOG={info['log_path']}")
    print(f"  cd {info['dir']} && claude")
    print()
    print("View it live:")
    print(f"  python3 -m glassbox dashboard {info['log_path']} --port 8777")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="glassbox")
    sub = parser.add_subparsers(dest="cmd", required=True)

    pv = sub.add_parser("verify", help="check the audit log hash chain")
    pv.add_argument("log", help="path to audit.jsonl")
    pv.set_defaults(func=_verify)

    pr = sub.add_parser("report", help="regenerate views from an audit log")
    pr.add_argument("log", help="path to audit.jsonl")
    pr.add_argument("--out", default="out", help="output directory (default: out)")
    pr.add_argument("--sarif", action="store_true",
                    help="also export findings as SARIF 2.1.0 (Faraday/DefectDojo/SIEM ingest)")
    pr.set_defaults(func=_report)

    pd = sub.add_parser("dashboard", help="serve a live dashboard for an audit log")
    pd.add_argument("log", help="path to audit.jsonl")
    pd.add_argument("--port", type=int, default=8777, help="port (default: 8777)")
    pd.add_argument("--mcp", action="store_true",
                    help="also expose the MCP shim at POST /mcp (record-only/simulated)")
    pd.add_argument("--mcp-exec", action="store_true",
                    help="MCP run_command executes for real (authorized, sandboxed use only; "
                         "implies --mcp). Token via GLASSBOX_MCP_TOKEN.")
    pd.set_defaults(func=_dashboard)

    ph = sub.add_parser("hook", help="internal: Claude Code hook entry (reads an event on stdin)")
    ph.set_defaults(func=_hook)

    pc = sub.add_parser("connect", help="wire a folder so Claude sessions there are mirrored")
    pc.add_argument("dir", help="folder to connect (created if missing)")
    pc.add_argument("--log", default=None,
                    help="shared log path (needs GLASSBOX_LOG export); "
                         "default is <dir>/.glassbox/audit.jsonl")
    pc.set_defaults(func=_connect)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
