# ◆ GlassBox

**Watch the black box work.** GlassBox is a live, interpreted *attack map* for
security tools and AI agents. It observes raw tool output, **interprets** it into
structured intel — open ports, discovered endpoints, confirmed vulnerabilities,
exposed secrets — and streams it to a real-time map: the target as a computer with
its IP, each tool as an attack beam, the attack surface and findings appearing as
they happen.

When an AI agent (or a scan script) runs `nmap`, `gobuster`, `nikto`, `sqlmap`, …,
all you normally see is a wall of text scrolling by. GlassBox turns that opaque
stream into something you can *watch and understand* — every output read live.

![GlassBox live attack map](docs/demo.png)

> Core is **pure Python standard library** — no pip install needed to run the
> server. The optional demo target needs Flask.

---

## Why

- **See the process, not a black box.** An agent's reasoning is hidden; its *actions*
  (the commands it runs and what they return) are the ground truth. GlassBox makes
  that ground truth legible in real time.
- **Interpretation, not just logs.** It doesn't dump output — it tells you what the
  output *means* ("`sqlmap` CONFIRMED SQL injection", "`/config.php.bak` leaks an API
  key", "reflected XSS on the search parameter"), with a severity.
- **Source-agnostic.** Anything that can make an HTTP POST can feed GlassBox: a shell
  wrapper, a CI job, your own agent, or [PentestFlow](#integrations). GlassBox never
  runs commands itself — it only observes.

## Quick start

```bash
# 1) Serve the live map + ingest API (stdlib only)
python3 -m glassbox serve                 # -> http://127.0.0.1:7000/

# 2) Open http://127.0.0.1:7000/ in a browser

# 3) Observe some commands into a session
SID=$(python3 -m glassbox session --target http://scanme.example --source script)
python3 -m glassbox run --session "$SID" -- nmap -sV scanme.example
python3 -m glassbox run --session "$SID" -- whatweb http://scanme.example
```

The map auto-follows the newest session, so step 3 lights up live.

### Full demo (local, self-contained)

```bash
pip install flask                         # only the demo target needs this
python3 examples/vuln_app.py              # authorized local target on :8000
python3 -m glassbox serve                 # in another terminal
examples/demo_scan.sh claude              # recon -> enumerate -> exploit, observed live
```

Open `http://127.0.0.1:7000/` and watch the recon → enumeration → exploitation run
build the map in real time.

## How it works

```
 source (agent / script / CI / PentestFlow)
   │  POST /api/sessions/{id}/observe  { tool, command, output, returncode }
   ▼
 GlassBox server ── interpreter.py ──►  signals: {type, label, severity, insight}
   │                                    (ports, paths, tech, vulns, secrets)
   └── SSE /stream ──►  live map (hosts as computers, tools as beams, intel feed)
```

- **`interpreter.py`** is the brain — pure functions mapping `(tool, command, output)`
  to signals. It knows `whatweb`, `nmap`, `gobuster`/`ffuf`, `nikto`, `sqlmap`, plus
  generic detectors for reflected XSS, SQL-error leaks, and exposed secrets.
- **`store.py`** keeps sessions in memory and publishes each step to subscribers.
- **`server.py`** is a stdlib `ThreadingHTTPServer` exposing the API, the SSE stream,
  and the UI.

## HTTP API

| Method | Path | Body / result |
|--------|------|---------------|
| `POST` | `/api/sessions` | `{target, source?, name?}` → session |
| `GET`  | `/api/sessions` | list of sessions |
| `GET`  | `/api/sessions/{id}` | session with interpreted steps |
| `POST` | `/api/sessions/{id}/observe` | `{tool, command, output?, returncode?, status?, step_id?}` |
| `GET`  | `/api/sessions/{id}/stream` | `text/event-stream` (`meta`, `step`) |
| `GET`  | `/` | the live map |

`observe` with `status: "running"` (and no output) lights the beam up; a follow-up
`observe` with the returned `step_id` + `output` completes and interprets it. The
`glassbox run` wrapper does both around a subprocess for you.

## Extending — teach GlassBox a new tool

Add a parser to `glassbox/interpreter.py` and register it:

```python
def _httpx(out: str):
    return [_sig("tech", line, "info", f"httpx: {line}") for line in out.splitlines() if line]

_TOOL_PARSERS["httpx"] = _httpx
```

## Integrations

GlassBox is standalone. To wire it into another tool, have that tool POST to
`/api/sessions/{id}/observe` as it captures command output — that's the whole contract.
A first-class **PentestFlow** adapter (stream a PentestFlow agent run into a GlassBox
session) is on the roadmap.

## Roadmap

- PentestFlow adapter (and a generic MCP/stdout tap).
- Multi-host maps (network view) and host-to-host pivots.
- MITRE ATT&CK tagging per step.
- Intra-command streaming (interpret long scans line-by-line).
- Export a session to JSON / SARIF.

## Scope & safety

GlassBox only *visualizes* — it enforces no policy and runs nothing on its own; the
source that feeds it is responsible for authorization and scope. The bundled
`examples/vuln_app.py` is intentionally vulnerable and binds to `127.0.0.1` only —
never expose it.

## License

MIT — see [LICENSE](LICENSE).
