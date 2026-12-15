# GlassBox

Make AI **cyber agent** actions observable, meaningful, and auditable.

Agents that act in pentesting hand you a final report but hide the *why*. GlassBox
sits on the agent's tool-call hook and turns every command into an enriched,
classified, audit-logged event, then visualizes the run. A raw `nmap -sV 10.0.0.5`
becomes **Reconnaissance → T1046 Network Service Discovery → target 10.0.0.5**, with
the agent's stated intent, a risk score, and an auto/approved/blocked decision.

See [`docs/RESEARCH.md`](docs/RESEARCH.md) for the problem analysis, the solution
landscape, and references.

> ⚠️ **Authorized use only.** The default executor is **simulated** — it runs nothing.
> The real `SubprocessExecutor` is opt-in and intended solely for authorized,
> sandboxed penetration-testing engagements.

## Install

GlassBox is **pure Python standard library** — zero runtime deps beyond `python3`.
It installs a `glassbox` command.

**Debian / Ubuntu — one line (no keys to fiddle with):**
```bash
curl -fsSL https://PentestFlow-enterprise.github.io/glassbox-sec/install.sh | sudo sh
```
This adds the signed apt repo and installs the `glassbox` command; updates then arrive
with normal `apt upgrade`. Prefer to wire apt up yourself:
```bash
curl -fsSL https://PentestFlow-enterprise.github.io/glassbox-sec/glassbox.gpg.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/glassbox.gpg
echo "deb [signed-by=/usr/share/keyrings/glassbox.gpg] https://PentestFlow-enterprise.github.io/glassbox-sec stable main" \
  | sudo tee /etc/apt/sources.list.d/glassbox.list
sudo apt update && sudo apt install glassbox-sec
```
Both are published by the release pipeline to GitHub Pages (signed); see
[`docs/RELEASING.md`](docs/RELEASING.md). Local `.deb`: `scripts/build.sh deb` then
`sudo apt install ./dist/glassbox-sec_*.deb`.

**Standalone binary (any Linux, no package manager):**
```bash
scripts/build.sh zipapp
sudo install -m755 dist/glassbox /usr/local/bin/glassbox
```

**Official Debian/Ubuntu archive** (the bare `sudo apt install glassbox-sec`, zero setup):
the repo ships a Policy-compliant `debian/` source package; getting it into the archive is
a sponsored review process — see [`docs/DEBIAN.md`](docs/DEBIAN.md) for the build/lint
commands and the ITP → sponsor → NEW-queue path (Ubuntu auto-syncs from Debian).

**Homebrew (macOS / Linuxbrew):**
```bash
brew install https://raw.githubusercontent.com/PentestFlow-enterprise/glassbox-sec/main/Formula/glassbox-sec.rb
```
The release pipeline keeps the formula pinned to the latest release's binary.

**pipx / pip (any OS):**
```bash
# from PyPI (after the first release is published):
pipx install glassbox-sec        # or:  pip install glassbox-sec
# straight from the repo, works today:
pipx install git+https://github.com/PentestFlow-enterprise/glassbox-sec
# or from a source checkout:
pipx install .                   # or:  pip install .
```

All give the same command:
```bash
glassbox --help
glassbox dashboard out/audit.jsonl            # live console at http://127.0.0.1:8777
glassbox verify   out/audit.jsonl             # check the tamper-evident log
glassbox report   out/audit.jsonl --sarif     # rebuild views + SARIF
glassbox connect  ~/engagement                # wire a Claude Code session to mirror
```

> The `.deb` and the standalone binary are **one self-contained file** (a Python zipapp)
> at `/usr/bin/glassbox` — no pip, no venv. `connect` auto-wires the installed
> `glassbox hook` so a Claude Code session mirrors with no file paths to manage. The PyPI
> distribution is **`glassbox-sec`** (the `glassbox` name was taken); the command is still
> `glassbox`. From a source checkout, `python3 -m glassbox …` works with nothing installed.

## Pipeline

```
policy → recorder.submit (enrich + HITL gate) → executor → recorder.complete
       ^                                                           |
       +------------------------- observation ---------------------+
```

- **Enrich** (`classifier.py`) — parse tool/target/flags, map to MITRE ATT&CK +
  kill-chain phase (`mapping.py`), score risk.
- **Interpret** (`interpreter.py`) — parse the command's *output* into structured
  **findings** (open ports, discovered endpoints, confirmed vulns, exposed secrets),
  each with a severity. So `nmap`'s wall of text becomes `22/tcp ssh · 80/tcp http`,
  and a `sqlmap` run becomes a **critical** "SQL injection confirmed". (Ported from
  the live-map GlassBox; phase/MITRE stay on the command, findings describe the
  output.)
- **Gate** (`recorder.py`) — destructive commands require human approval (HITL);
  every state change is written to a hash-chained, append-only audit log the agent
  cannot silently rewrite.
- **Visualize** (`viz/`) — a colour-coded HTML timeline and a MITRE ATT&CK Navigator
  layer JSON.

## Quick start (zero dependencies, stdlib only)

```bash
python3 examples/demo_run.py
```

Produces in `out/`:

| File | What |
|---|---|
| `audit.jsonl` | hash-chained audit log — `recorder.verify_log()` confirms integrity |
| `timeline.html` | open in a browser |
| `navigator_layer.json` | upload at <https://mitre-attack.github.io/attack-navigator/> |

Verify the audit log and rebuild the views **from the log alone** (ex-post
reconstruction — the isolated audit record is the source of truth):

```bash
python3 -m glassbox verify out/audit.jsonl
python3 -m glassbox report out/audit.jsonl --out out/rebuilt
python3 -m glassbox report out/audit.jsonl --out out/rebuilt --sarif  # + findings.sarif.json
```

`--sarif` also writes a **SARIF 2.1.0** `findings.sarif.json` (each interpreted finding
as a result: severity→level, target as the location, MITRE technique + phase as
properties) — drop an agent run straight into Faraday / DefectDojo / any SARIF viewer.
See [`docs/AGENTIC_PENTEST.md`](docs/AGENTIC_PENTEST.md) for the field scan and roadmap.

## Live dashboard

```bash
python3 -m glassbox dashboard out/audit.jsonl --port 8777   # http://127.0.0.1:8777
```

A single-page console (stdlib `http.server`, bound to `127.0.0.1`) that polls the
audit log every 2s and renders:

- **Connect an agent** — a multi-harness setup guide (tabs for **Claude Code** hook &
  MCP, **Cursor**, **Claude Desktop**, **CAI**, and **custom / any MCP** agent), each with
  one-click **Copy** config, plus a live MCP-endpoint status.
- **Connections** — one card per connected agent, showing its **source** (Claude Code vs
  MCP), the **agent(s)** it's running (sub-agents included), the **folder** it's working
  in (or "no working folder" for MCP/API agents), a **live/idle** indicator, and
  command/blocked/flagged counts. Click one to **filter the console** to it.
- **Targets** — one row per host the agent touched, each **typed** (web · IPv4 · CIDR ·
  loopback · host), with its command count, findings + worst severity, and the phases
  run against it, sorted critical-first. Click a target to **filter the console to that
  target's history**. (See `docs/TARGET_MODEL.md`.)
- **Stats** — commands, sessions, live, blocked, flagged; kill-chain phase bars; MITRE
  techniques exercised.
- **Command feed** — every command with phase · risk · approval · status · MITRE ·
  target · result, the faithfulness ⚠ flag, and collapsible intent + prompt. Each
  command's detail panel lists the **findings** interpreted from its output,
  severity-ranked; the top bar tallies total and high/critical findings.

Untrusted agent text is rendered via `textContent`, never `innerHTML`.

Run the tests:

```bash
python3 -m unittest discover -s tests
```

## Mirror a real Claude Code session (prompt + every terminal command)

GlassBox ships a [Claude Code hook](https://code.claude.com/docs/en/hooks) that
captures the **prompt you gave Claude** and **every `Bash` command it runs**, enriches
each one, and writes them to the audit log live. Destructive commands are **blocked**
(`permissionDecision: deny`); a misleading command description is **allowed but flagged**
back to Claude via `additionalContext`.

Register it in `.claude/settings.json` (use an absolute path to the hook):

```json
{
  "hooks": {
    "UserPromptSubmit": [
      { "matcher": "", "hooks": [
        { "type": "command", "command": "python3",
          "args": ["/ABS/PATH/glassbox/integrations/claude_code.py"] } ] }
    ],
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [
        { "type": "command", "command": "python3",
          "args": ["/ABS/PATH/glassbox/integrations/claude_code.py"] } ] }
    ]
  }
}
```

The log goes to `$GLASSBOX_LOG` (if set) or `<cwd>/.glassbox/audit.jsonl`. Then:

```bash
python3 -m glassbox report .glassbox/audit.jsonl --out out/claude_report
```

The timeline shows, per command, the kill-chain phase, MITRE technique, risk,
auto/approved/blocked decision, the command's **intent** (Claude's own description), and
the driving **prompt** — all collapsible.

## Connect any MCP harness (Cursor, CAI, Claude Desktop, …)

Beyond the Claude Code hook, GlassBox ships an optional **MCP shim** so any MCP
client can drive it with one config line. Start the dashboard with `--mcp` and it
also answers JSON-RPC at `POST /mcp`, exposing two tools:

- **`run_command`** — runs a shell command through the mirror (enrich → HITL gate →
  audit log → findings) and returns the output; it streams onto the live cockpit.
- **`think`** — one line of reasoning, attached to the next `run_command`.
- **`check_steer`** — returns live operator instructions (see steering below).

**Steer it, don't re-prompt it.** With `--mcp` on, the live cockpit shows a *Steer the
agent* box — type an instruction (or click a finding to target it) and it queues for the
agent, which picks it up via `check_steer` between steps (and `run_command` surfaces any
pending steer in its result). `POST /api/steer {"text": "focus on /admin"}` is the raw
endpoint.

```bash
# record-only (simulated — runs nothing; safe default)
python3 -m glassbox dashboard out/audit.jsonl --mcp

# real execution — AUTHORIZED, SANDBOXED engagements only
GLASSBOX_MCP_TOKEN=secret python3 -m glassbox dashboard out/audit.jsonl --mcp-exec
```

| Harness | Add GlassBox |
|---|---|
| **Claude Code** | `claude mcp add --transport http glassbox http://127.0.0.1:8777/mcp` |
| **Cursor** | `~/.cursor/mcp.json`: `{"mcpServers":{"glassbox":{"url":"http://127.0.0.1:8777/mcp"}}}` |
| **CAI** | `/mcp load http://127.0.0.1:8777/mcp` |
| **Any MCP client** | point it at `http://127.0.0.1:8777/mcp` |

> ⚠️ `--mcp-exec` is the **one place GlassBox runs commands** (`shell=True`). It is
> off by default, destructive commands are still **blocked** by the HITL gate, and it
> is intended solely for local, authorized, sandboxed engagements. Set
> `GLASSBOX_MCP_TOKEN` to require an `Authorization: Bearer` header.

## Wiring in your own agent loop

Replace the scripted policy and the simulated executor; the mirror stays the same.

```python
from glassbox.recorder import GlassBoxRecorder, make_cli_gate
from glassbox.loop import Action, run_agent, SubprocessExecutor

recorder = GlassBoxRecorder("out/audit.jsonl", approval_gate=make_cli_gate())

def my_policy(history):
    # call your LLM with `history`, return Action(command=..., intent=...) or None
    ...

run_agent(my_policy, recorder, executor=SubprocessExecutor())  # authorized/sandboxed only
```

## Layout

```
glassbox/
  schema.py      CommandRecord (the one record that flows through everything)
  mapping.py     tool → MITRE ATT&CK + kill-chain phase + base risk (static dict)
  classifier.py  parse → map → score → faithfulness
  interpreter.py command output → findings (ports/endpoints/vulns/secrets + severity)
  faithfulness.py heuristic intent-vs-command mismatch check (Layer-2 signal only)
  recorder.py    the hook: enrich, HITL gate, hash-chained audit log
  loop.py        custom agent loop + Simulated/Subprocess executors
  dashboard.py   live web dashboard: live cockpit + Trace/Plan + SSE + /mcp
  mcp.py         MCP shim: run_command + think tools (any harness drives GlassBox)
  __main__.py    CLI: `verify`, `report`, `dashboard` (`--mcp` / `--mcp-exec`)
  viz/
    timeline.py  HTML timeline (view #1) — shows prompt + intent per command
    navigator.py ATT&CK Navigator layer (view #2)
  integrations/
    claude_code.py  Claude Code hook: capture prompt + every Bash command
examples/demo_run.py · examples/live_demo.py
tests/test_glassbox.py
docs/RESEARCH.md · docs/UI_LIVE_REASONING.md · docs/research/
```

## Roadmap

From `docs/AGENTIC_PENTEST.md` (how agent-based pentest is done + gap analysis):
- **Per-target coverage/resume state** — untouched / in-progress / cleared per target.
- LLM fallback classifier for unknown commands.
- Full cryptographic accountability: W3C DID signing + Merkle audit tree.
- OpenTelemetry GenAI / OpenInference span ingest → feed from any instrumented agent.

Already shipped beyond the base MVP:
- the **faithfulness check** (`faithfulness.py`) — flags when the stated `intent`
  downplays an aggressive/destructive command or names a different target. A heuristic
  Layer-2 signal (text vs command), **not** a claim about true internal reasoning.
- the **output interpreter** (`interpreter.py`) — command output → findings.
- the **live cockpit** — SSE-streamed ask → reasoning → output (`docs/UI_LIVE_REASONING.md`).
- the **MCP shim** (`mcp.py`) — any MCP harness drives GlassBox via `POST /mcp`.
- **click-to-steer** — the operator guides a live MCP agent from the cockpit (`check_steer`).
- **per-target differentiation** — the Targets rail + filter (`docs/TARGET_MODEL.md`).
- **SARIF export** — findings → Faraday/DefectDojo/SIEM (`report --sarif`).
- the **attack-path graph** (Path view) — per-asset escalation chains, the agentic
  hallmark of chaining findings into a path (`docs/AGENTIC_PENTEST.md`).
- the **multi-agent actor view** (Actors view) — one swimlane per sub-agent, so you
  watch specialized Recon / Exploit / Report agents work in parallel; click a lane to
  filter the console to that actor.
- the **hallucinated-finding check** — a *post-execution* honesty check (complementing
  the pre-execution intent check): flags when the agent's **conclusion** claims a result
  (`confirmed SQLi`, `got root`) the command's **output** doesn't back up (failed, empty,
  or no corroborating finding/term). Heuristic Layer-2 signal, not proof.
