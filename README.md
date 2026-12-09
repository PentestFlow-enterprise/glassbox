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

![GlassBox — multi-agent reasoning, live commands, and click-to-steer](docs/live.gif)

*Every sub-agent is its own actor; its **reasoning streams word-by-word**, the **actual commands it runs** show live, findings are interpreted as they land — and you **click an endpoint to steer it** instead of re-prompting. (Static view: [`docs/demo.png`](docs/demo.png).)*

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

## Use it with your security agent & harness

Most pentesters don't write an agent from scratch — they drive one through a **harness**
(Claude Code, Cursor, Claude Desktop) or use a security-specific agent (CAI, PentestGPT).
All of these speak **MCP**, so the fastest way to light up the map is the optional
**MCP shim**: add one server, and every command your agent runs is executed *and*
interpreted onto the map — no code in the agent.

### One config line (MCP shim)

```bash
# serve the map + the /mcp endpoint; optionally bind a target and require a token
GLASSBOX_MCP_TARGET=http://target.example python3 -m glassbox serve
```

| Harness / agent | What it is | Add GlassBox |
|---|---|---|
| **Claude Code** | Anthropic's CLI agent | `claude mcp add --transport http glassbox http://127.0.0.1:7000/mcp` |
| **Cursor** | AI editor with an agent mode | add to `~/.cursor/mcp.json`: `{"mcpServers":{"glassbox":{"url":"http://127.0.0.1:7000/mcp"}}}` |
| **Claude Desktop** | desktop app | same `mcpServers` block in its MCP config |
| **CAI** (Cybersecurity AI) | open-source offensive agent | `/mcp load http://127.0.0.1:7000/mcp` |
| **PentestGPT / custom** | LLM pentest agents | call the `run_command` tool, or use the [Python client](#use-glassbox-in-your-agent) |
| **Any MCP client** | — | point it at `http://host:7000/mcp` |

Then tell the agent to **use the `run_command` tool for every command** (and the **`think`
tool** to narrate its reasoning, with an optional `agent` arg to tag each sub-agent). Each
command executes and streams to the map, interpreted; each thought streams word-by-word. Set
`GLASSBOX_MCP_TOKEN=<secret>` to require `Authorization: Bearer`.

> The shim is the **one place GlassBox executes commands** — the core server only observes.
> Use it on a local, authorized engagement driven by your own agent.

### How a pentester actually uses this

1. Start GlassBox and open the map on a second screen.
2. In your harness (Cursor / Claude Code), add the `glassbox` MCP server (above) pointed at the target.
3. Ask in plain language: *"Recon and find web vulns on https://target — run everything through the glassbox run_command tool."*
4. **Watch** recon → enumeration → exploitation build on the map, with findings interpreted live (open ports, discovered endpoints, XSS/SQLi, leaked secrets) — instead of scrolling tool output.
5. **Steer it:** click a discovered endpoint (e.g. `/admin`) to tell the agent to go deeper there — no re-prompting. (prototype: [`examples/steerable_agent.py`](examples/steerable_agent.py))

## Use GlassBox in your agent

The whole contract is two steps: **open a session** for the target, then **`observe`
each tool your agent runs**. GlassBox interprets the output and streams it to the map —
your agent logic is untouched, and GlassBox never executes anything itself.

### Python (bundled client, stdlib-only)

```python
from glassbox import GlassBoxClient

gb = GlassBoxClient("http://127.0.0.1:7000")
gb.session("http://target.example", source="my-agent")   # 1) open a session

# 2) wrap each tool your agent runs — the beam shows "running", output is interpreted on exit
with gb.step("nmap", "nmap -sV target.example") as step:
    step.output, step.returncode = run_my_tool("nmap -sV target.example")

# ...or report a tool that already finished, in one call:
gb.observe(tool="sqlmap", command="sqlmap -u …", output=result_text, returncode=0)

# narrate reasoning — it streams onto the map word-by-word:
gb.think("The 403 on /admin smells like a header check — trying X-Forwarded-For.")

# multi-agent? tag each actor; every sub-agent gets its own node, colour and beams:
gb.think("mapping the surface", agent="recon-agent")
gb.observe("nmap", "nmap -sV t", out, 0, agent="recon-agent")
```

Runnable templates: [`examples/integrate_agent.py`](examples/integrate_agent.py) (single agent) and
[`examples/multi_agent.py`](examples/multi_agent.py) (orchestrator + recon/exploit sub-agents, with reasoning).

### Any language (raw HTTP)

The client is just two POSTs — call them from any stack:

```bash
# open a session
SID=$(curl -s localhost:7000/api/sessions \
  -d '{"target":"http://target.example","source":"my-agent"}' | jq -r .id)

# observe a tool the agent ran
curl -s localhost:7000/api/sessions/$SID/observe -d '{
  "tool":"nmap","command":"nmap -sV target.example",
  "output":"8000/tcp open http Apache httpd 2.2.8","returncode":0
}'
```

Send `{"tool":…,"command":…,"status":"running"}` first (no output) to light the beam up
live, then a second call with the returned `step_id` + `output` to complete it.

### Inside a framework (wrap the tool-execution hook)

Wherever your framework surfaces "a tool is about to run / just ran", make the two
`observe` calls. For example, a **LangChain** callback:

```python
from langchain_core.callbacks import BaseCallbackHandler
from glassbox import GlassBoxClient

class GlassBoxCallback(BaseCallbackHandler):
    def __init__(self, target):
        self.gb = GlassBoxClient(); self.gb.session(target, source="langchain"); self.ids = {}
    def on_tool_start(self, serialized, input_str, *, run_id, **kw):
        self.ids[run_id] = self.gb.start(serialized.get("name","tool"), input_str)
    def on_tool_end(self, output, *, run_id, **kw):
        self.gb.finish(str(output), 0, step_id=self.ids.pop(run_id, ""))
```

The same shape works for **OpenAI Agents SDK / Anthropic tool loops** (call `gb.observe`
when you execute a `tool_use` / function call and get its result), **CrewAI**, and
**LangGraph** (observe on each tool node). For agents that speak **MCP** or emit
**OpenTelemetry** traces, native taps are on the [roadmap](https://github.com/PentestFlow-enterprise/glassbox/issues/11)
so no code change will be needed.

### No agent? Pipe any command

```bash
SID=$(glassbox session --target http://target.example --source script)
glassbox run --session "$SID" -- nmap -sV target.example
```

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
| `POST` | `/api/sessions/{id}/observe` | `{tool, command, output?, returncode?, status?, step_id?, agent?}` |
| `POST` | `/api/sessions/{id}/think` | `{text, agent?}` — reasoning, streamed word-by-word |
| `GET`  | `/api/sessions/{id}/stream` | `text/event-stream` (`meta`, `step`, `thought`, `steer`) |
| `POST` | `/api/sessions/{id}/steer` | `{action, target?, note?}` — operator → agent instruction |
| `GET`  | `/api/sessions/{id}/steer` | agent polls; returns & clears pending instructions |
| `GET` / `POST` | `/mcp` | optional MCP shim (JSON-RPC 2.0) exposing the `run_command` tool |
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

See the [v0.2 epic](https://github.com/PentestFlow-enterprise/glassbox/issues/11) for tracked work.

- **Interactive steering** — guide the agent by clicking the map ("don't prompt it — steer it"). Prototype shipped (click an endpoint → the agent focuses it); MCP-native (elicitation) next. ([#12](https://github.com/PentestFlow-enterprise/glassbox/issues/12))
- OpenTelemetry GenAI / OpenInference span tap, and a bidirectional MCP tap ([#1](https://github.com/PentestFlow-enterprise/glassbox/issues/1), [#2](https://github.com/PentestFlow-enterprise/glassbox/issues/2)).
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
