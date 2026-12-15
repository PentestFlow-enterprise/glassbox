# GlassBox — differentiating activity by target (research + design)

> Group an engagement by the **target** each command hits, give every target a
> **type**, and show per-target **history**. Research synthesis + what we built.
> Date: 2026-12-14.

## Why

Today GlassBox streams a flat timeline and groups only by *session* (agent) and
*kill-chain phase*. But a real engagement touches several **targets** (hosts, URLs,
IP ranges), and the question an operator actually asks is *"what has the agent done
**to this host**, and what did it find there?"* — a host/asset-centric view.

## What the field does (benchmarks)

Host/asset-centric organization is the settled pattern:

- **Faraday** (open-source vuln management, 80+ tools) groups findings by **host /
  service / severity** and dedupes per asset. [1][2]
- **Pentest-Tools.com** attack-surface view aggregates results **grouped by IP,
  hostname, or port**. [3]
- **Attack-graph / knowledge-graph agents** (RedAmon → Neo4j; MulVAL lineage) model
  the engagement as **typed nodes** — host/service, finding, credential, asset — so the
  agent reasons over *a target and its findings*, not findings in isolation. [4][5]
- The port-7000 GlassBox already made **one session = one observation target** and
  reduced a URL/host:port to a bare host for the node label (`target_host`). [prior art]

**Takeaway:** normalize each command's target to a canonical host, give it a **type**
(web / IPv4 / CIDR / host / loopback), and aggregate commands + findings per target.
This is cheap, derivable from the existing `parsed.target`, and matches what analysts
already expect.

## Model (what we built)

`glassbox/targets.py` — pure, dependency-free:

- **`normalize_target(raw)`** → canonical host: strips scheme, userinfo, path, and
  `:port` (`https://user@10.0.0.5:3000/admin` → `10.0.0.5`). This is the group key.
- **`classify_target(raw)`** → a **type**: `web` (http/https URL), `cidr`
  (`10.0.0.0/24`), `ipv4`, `loopback` (`127.*`/`localhost`), `host` (domain), or
  `unknown`. This is the "type" the operator sees per target.
- **`build_targets(records)`** → one aggregate per target: `host`, `type`, command
  count, kill-chain `phases` touched, `findings` count + `worst` severity, distinct
  `sessions`, `blocked` count, and `first`/`last` timestamps — sorted worst-severity
  first (SOC "critical-first" convention).

**Save / history.** No new storage: the hash-chained audit log is already the source of
truth and persists, so the per-target aggregate is *derived* from it and survives
restarts (rebuilt in `build_payload`). "History for a target" = the command stream
filtered to that target, which the log already holds in time order.

**Show.** The dashboard's left rail gains a **Targets** group under Sessions: each row
shows the host, a type badge, command count, and a worst-severity dot. Clicking a target
**filters the whole console** (timeline, cockpit, kill-chain strip) to that target's
history — the same filter mechanism as the session/phase filters. Each record in the API
payload is tagged with `target_host` + `target_type` so the client can filter and badge
without re-parsing.

## Scope / non-goals

- One engagement log at a time (cross-engagement target history = aggregating multiple
  logs, later). Multi-host *graph* edges (host→host pivots) stay on the attack-graph
  roadmap; this is grouping, not topology.

## References
1. Faraday — open-source vuln management (group by host/service/severity) — https://appsecsanta.com/faraday
2. Faraday — Claude/Codex pentest → Faraday (MCP ingest) — https://faradaysec.com/hands-on-claude-codex-pentest-%E2%86%92-faraday/
3. Pentest-Tools.com — attack surface (group by IP/hostname/port) — https://pentest-tools.com/docs/capabilities/attack-surface
4. Thinking in Graphs: Neo4j-backed exploit-chain reasoning for LLM pentest agents — https://arxiv.org/pdf/2610.20902
5. Towards Efficient Attack Tree Generation from Attack Graphs — https://arxiv.org/pdf/2611.31302
