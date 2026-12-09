# GlassBox — Messaging & Positioning

*Working doc for the landing page, README hero, launch posts, and talks. Benchmarked
against dev-tool/OSS launches that create a category with concrete proof (e.g. the way
ffuf/nuclei lead with the job, and Langfuse leads with "see your LLM app"). Every claim
here maps to something already shipped.*

---

## Category & positioning statement

**Category:** live agent operations map for offensive security (an *operator cockpit*,
not a trace viewer).

> For **pentesters and red-teamers who run AI agents**, who are tired of **reading walls
> of tool output to know what their agent is doing**, **GlassBox** is a **live, interpreted
> attack map** that **turns an agent's raw commands into a real-time picture of the target —
> and lets you steer the agent by clicking it.** Unlike **agent-observability tools**
> (post-hoc trace viewers for developers) or the **ATT&CK Navigator** (static coverage),
> GlassBox is **live, security-aware, and interactive**.

## Value proposition

You point your AI agent at a target and it runs `nmap`, `gobuster`, `nikto`, `sqlmap`… and
dumps thousands of lines. GlassBox watches that same output and shows you the *meaning* on a
live map: the target as a host with its IP, each tool as an attack beam, the attack surface
filling in, and findings — open ports, exposed endpoints, confirmed XSS/SQLi, leaked secrets —
called out with severity as they happen. When you see where to go next, you click the map to
send the agent there, instead of stopping to re-prompt.

---

## Landing-page hero

**Headline:** See what your AI agent is actually doing.

**Subhead:** GlassBox turns a security agent's wall of tool output into a live attack map —
ports, endpoints, vulnerabilities and secrets, interpreted in real time. Then click the map
to steer the agent instead of re-prompting. Open source, one line to plug into Cursor, Claude
Code, or CAI.

**Primary CTA:** `Star on GitHub` → github.com/PentestFlow-enterprise/glassbox
**Secondary CTA:** `Run it in 60 seconds` (quick-start) · `Watch the demo`

*Alt hero for the security-first audience:*
**Headline:** Your AI is hacking. Watch it on a map.
**Subhead:** Live, interpreted attack map for AI pentest agents — stop scrolling tool output.

---

## Three messaging pillars

### 1. See it — a live map, not a log
Raw tool output is noise; GlassBox reads it for you. The interpreter converts each command's
output into signals (open ports, discovered endpoints graded by sensitivity, tech/EOL
fingerprint, reflected XSS, SQL-error leaks and confirmed injection, exposed credentials),
each with a severity, and streams them to the map the instant they happen.
- **Proof:** live SSE map; `interpreter.py` with tested parsers for whatweb/nmap/gobuster/
  nikto/sqlmap + generic XSS/SQLi/secret detectors; "interpreted intel" feed that reads every
  output as a one-line finding.

### 2. Plug it in in one line — works with the agents you already use
Pentesters drive agents through harnesses. GlassBox ships an MCP shim, so Cursor, Claude Code,
Claude Desktop, and CAI light up the map by adding one server — no code in the agent.
- **Proof:** `/mcp` endpoint exposing a `run_command` tool that executes and observes;
  one-line add for Claude Code (`claude mcp add …`), Cursor (`~/.cursor/mcp.json`), CAI
  (`/mcp load …`); plus a source-agnostic `observe` HTTP API and a stdlib Python client for
  custom agents.

### 3. Steer it — the map is the control surface
When you can see the attack surface, you can direct the agent by pointing at it. Click a
discovered endpoint and the agent goes deeper there — guidance by direct manipulation instead
of typing another prompt.
- **Proof:** click-to-steer on endpoints in the map; `POST/GET /api/sessions/{id}/steer`
  back-channel; `examples/steerable_agent.py` that changes behaviour from operator clicks.
  (MCP-native steering via elicitation is next — issue #12.)

---

## The "see → steer" narrative

Today the story is **visibility**: *stop staring at text — see what your agent is doing.*
That is the wedge, and it is real now.

The bigger story is **control**: *don't prompt your agent — steer it.* Once the agent's work
is a picture, the picture becomes the interface. You stop describing what you want in a text
box and start pointing at it on the map. That turns GlassBox from a nicer dashboard into a
human-in-the-loop control plane for security agents — and it is where the product is headed.

Two launch beats, in order: **See** (now), then **Steer** (next).

---

## Audience & personas

- **Primary — the agent-running pentester / bug-bounty hunter.** Already runs AI agents via
  Claude Code, Cursor, or CAI against authorized targets. Pain: the agent is capable but
  opaque; keeping up means scrolling raw output and re-prompting to redirect. Wants situational
  awareness and a faster way to steer. *Hires GlassBox to:* know what the agent found, catch it
  going down a rabbit hole, and point it at the right thing.
- **Secondary — red-team / offensive-security lead.** Oversees agent-assisted engagements;
  wants a live operator view and (later) exports that speak ATT&CK. *Hires GlassBox to:* watch
  an engagement at a glance and keep a human in the loop on risky steps.
- **Tertiary — security-agent/tool builder.** Building a pentest agent or MCP tool server and
  wants a drop-in live view for demos and debugging. *Hires GlassBox to:* visualize their
  agent without building a UI.

**Anti-persona:** teams wanting a general-purpose LLM-app trace debugger (use Langfuse/
LangSmith/Phoenix) or static ATT&CK coverage reporting (use the Navigator). GlassBox is live,
offensive, and interactive.

---

## Competitive framing (one line each)

- **Agent-observability (Langfuse, LangSmith, Phoenix):** developer trace viewers — post-hoc,
  generic spans, no security meaning. GlassBox is live and security-aware.
- **MITRE ATT&CK Navigator:** static coverage heatmaps, not a live agent view. (GlassBox will
  *export* to it.)
- **Attack-graph tools:** topology, not live or agent-driven. GlassBox builds the picture as
  the agent works.

---

## Taglines (pick per channel)

- **See what your agent is actually doing.** *(primary — visibility)*
- **Don't prompt your agent — steer it.** *(control / the bigger bet)*
- **Your AI is hacking. Watch it on a map.** *(security-first, punchy)*
- **Stop reading your agent's output. Watch it work.**
- **The operator cockpit for AI security agents.** *(category line)*

## Boilerplate

> GlassBox is an open-source, live attack map for AI security agents. It observes the raw
> output of the tools your agent runs, interprets it into findings in real time, and renders a
> map you can click to steer the agent. It plugs into Cursor, Claude Code, and CAI with one
> line. MIT licensed — github.com/PentestFlow-enterprise/glassbox

---

## Words to use / avoid

- **Use:** live, interpreted, attack map, steer, operator, attack surface, findings, observe,
  one line, see what your agent is doing.
- **Avoid:** "observability platform" (sounds like the dev trace-viewer category), "dashboard"
  (undersells the interaction), generic "AI-powered", and the "it's not X, it's Y" construction.
