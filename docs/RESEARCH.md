# GlassBox — Research

> Making AI agent behavior observable, meaningful, and auditable — with a focus on cybersecurity agents that execute commands.
>
> Status: research synthesis (revised 2026-12-09 after source audit). Feeds the MVP in `../README.md`.

---

## 0. How this note was built (research principles)

This is a **design synthesis**, not a systematic review. It selects literature and prior art to justify an MVP architecture. To keep it honest:

| Principle | How we apply it here |
|---|---|
| Prefer primary sources | Cite arXiv / venue PDFs, OWASP APTS, OpenTelemetry repos — not only vendor blogs |
| Separate claim tiers | Distinguish *verified*, *supported*, *hypothesized* |
| Mark preprint status | Most 2025–2026 papers below are preprints or early standards; conclusions can move |
| Cite foundations | Include earlier peer-reviewed CoT-faithfulness work (e.g. Turpin et al., NeurIPS 2023), not only 2025–2026 follow-ons |
| Do not over-claim prior art | Many “reuse” projects are alpha, hackathon, or personal tools — useful as existence proofs, not as mature products |
| State search limits | Sources were checked against live URLs on 2026-12-09; blogs may drift |

**Search / inclusion (light).** Topics: agent observability, CoT faithfulness/monitorability, offensive-security agent ethics, ATT&CK visualization, tamper-evident audit. Inclusion: (a) defines a transparency layer or metric we can act on, or (b) is concrete prior art for capture / enrich / visualize. Exclusion: pure model-capability benchmarks with no observability angle.

**Limitations.** No formal PRISMA-style review; no primary experiments in this note (experiments live in the MVP code). Some cyber “standards” are incubator / v0.x. Cryptographic DID + Merkle designs are surveyed proposals, not settled practice.

---

## 1. The problem: the agent opacity gap

AI agents now act in software development, offensive/defensive security, and image
generation. The operator (developer or researcher) typically sees only
**inputs → final output**. The *why* — the decisions, the intermediate actions, the
reasoning — is hidden. For a security agent that executes real commands against real
targets, that opacity is a safety, legal, and forensic problem, not just an
inconvenience.

The single most important clarification from the research: “transparency” is **three
different problems** that are routinely conflated, and each has a different solution and
a different maturity level.

| Layer | Question it answers | Maturity (as of late 2026) |
|---|---|---|
| **1. Observability / tracing** | *What did the agent do?* (steps, tool calls, commands, I/O, retries, cost, latency) | **Tooling exists**; GenAI semantic conventions still *Development* (expect churn). Cyber-specific *command enrichment* is not a solved commodity. |
| **2. Reasoning transparency** | *What did the agent say it was thinking?* (chain-of-thought, plan, scratchpad) | Easy to capture, **but unreliable as explanation** |
| **3. Interpretability** | *What did the model actually compute internally?* | Open research problem |

**The core trap:** Layer 2 is *not* a window into Layer 3. A logged chain-of-thought
(CoT) is a generated text artifact that may or may not reflect the real computation.
Foundational and recent work show CoT can be a post-hoc rationalization and that
reasoning models sometimes omit or misrepresent decisive factors
(“unfaithfulness”) [Turpin], [Oxford], [Lie], [Monitorability].

---

## 2. Why cybersecurity is the hard case

In dev or image generation, opacity is mostly annoying. In security it is dangerous.
*The Ethics of Autonomous AI Agents for Offensive Security* [EthicsOffSec] argues that
agentic offensive tools differ from classical pentest tooling along several forms of
**indeterminacy**. In particular, actions are drawn from a **non-deterministic policy**
whose outputs “resist both ex-ante and ex-post explanation, frustrating incident
attribution and pre-deployment safety review” (abstract). Caveat from reviewers of that
paper: “resist ex-post explanation” is partly contingent on whether durable logs exist —
logging enables *traceability* of actions, which is not the same as *faithful explanation*
of model internals. GlassBox targets the first gap (action provenance) and only
heuristically touches the second (intent vs command mismatch).

Cyber therefore adds requirements beyond ordinary observability:

1. **Tamper-evident audit trails as evidence.** The OWASP Autonomous Penetration
   Testing Standard (APTS) [OWASP-APTS] treats **Auditability** as a first-class domain
   (logging, decision trails, evidence integrity, **audit-trail isolation** from the agent
   runtime). Related: allowlists and safety controls must be enforced *outside* the model
   [OWASP-APTS-SC].
2. **Cryptographic accountability (emerging, not MVP-required).** Surveys propose signing
   tool actions with keys bound to agent identities (e.g. W3C DIDs) and anchoring records
   in Merkle / hash-chained audit structures [TrustworthyAgentic]. Treat as a design
   pattern, not a validated industry standard yet.
3. **Human-in-the-loop (HITL) gating** before high-impact actions (exploit launch,
   destructive commands), with transparency surfaced *at the decision point*
   [EthicsOffSec], [OWASP-APTS].
4. **Reasoning provenance over raw traces** — structured fields (intent, observation,
   plan version) captured *at execution time*, because post-hoc reconstruction from
   checkpoints alone is fragile [ReasoningProvenance]. That work also warns: self-reported
   reasoning fields remain Layer-2 artifacts.
5. **Dual-use handling of the reasoning itself** — the CoT of a cyber agent can *contain*
   the exploit chain, so the transparency layer must be access-controlled.

---

## 3. Solution landscape, by layer

### Layer 1 — Observability (reuse carefully; enrich for cyber)
The standard answer is **distributed tracing adapted for agents**: an agent run is a
*trace*; each LLM call, tool call, retrieval, and command is a *span*; tokens/cost are
*metrics*.

- **Standard:** OpenTelemetry GenAI semantic conventions [OTelGenAI] — attributes and
  spans under `gen_ai.*` (e.g. `invoke_agent`, `execute_tool`). **Still Development
  status as of Dec 2026** (no GenAI-native Stable attributes; repo moved to
  `semantic-conventions-genai`, first standalone release v0.1.0 with breaking changes).
  Use it as the convergence point, but **pin versions** and expect renames.
- **Tools:** Langfuse (MIT core, self-host, OTel ingest), Arize Phoenix (OTel),
  LangSmith (LangGraph stacks), AgentOps. These answer “what spans fired,” not
  “what ATT&CK technique did this shell command imply.”

### Layer 2 — Reasoning transparency (capture, but score its trustworthiness)
Capturing CoT/plan is trivial; the value is in *not trusting it blindly*:
- **Classic result:** biasing features can change answers while CoTs omit those features
  and rationalize the biased answer [Turpin].
- **Faithfulness / monitorability scoring** — how well the CoT tracks cues and task
  factors [Monitorability], [Pragmatic]; instance-level detection benchmarks
  [FaithCoT-Bench].
- **Honesty under hints** — reasoning models may acknowledge unusual prompt content yet
  deny relying on it [Lie].
- **Do not train against the monitor** — reward misspecification / optimizing for
  nice-looking reasoning degrades monitorability and can hide hacking [RewardMisspec].
- **Circuit / internal–external discrepancy** methods are early research; cite, don’t
  depend on them for MVP [CircuitDiscrepancy].

### Layer 3 — Interpretability (cite, don't build)
Mechanistic interpretability is the only thing that truly answers “what was it
thinking,” but it is not yet a drop-in product. Out of scope for the MVP. Oxford AIGI
explicitly warns against treating CoT alone as interpretability evidence [Oxford].

---

## 4. Chosen direction: a command-action visualizer for cyber agents

Rather than solve interpretability, **visualize what the agent does through the commands
it executes** — and make each command *meaningful* instead of a raw log line.

> `nmap -sV 10.0.0.5` as a log line is noise.
> The same command tagged **Reconnaissance → T1046 Network Service Discovery → target
> 10.0.0.5 → 3 ports found**, with the agent’s stated intent and an auto/approved/blocked
> flag, is intelligence.

### Pipeline: capture → enrich → visualize

**Capture** (pick by how much agent control you have):
- *Tool-call hook* (best for our MVP): wrap the agent’s execute function; log the command
  and the stated intent *before* it runs; this is also where the HITL gate lives.
- *Sandbox/PTY wiretap*: tap an isolated container’s exec layer (pattern used by
  full-agent platforms such as PentAGI).
- *Adversarial runtime graphing* (different problem): tools like PwnGraph [PwnGraph]
  attach to an agent to **red-team its tool graph** (canaries, multi-hop abuse paths).
  Useful related art for “prove what tools can actually do,” but **not** a drop-in
  substitute for first-party command audit of *your* authorized agent.

**Enrich** — one record per command (see data model §5). Three classifiers on the
command string:
- Tool/target/flag parser (regex + per-tool lookup).
- **MITRE ATT&CK + kill-chain mapper** — the heart of it. Static dictionary for the
  common pentest tools; LLM fallback for unknowns (post-MVP).
- Risk/destructiveness scorer — gates HITL.

**Visualize** — four complementary views, build top-down:

1. **Command timeline** (MVP first) — time-ordered feed, color-coded by kill-chain phase,
   `agent · command · target · result · risk`, expandable to show intent. Lightweight
   prior art for manual kill-chain timelines: Kill Chain Vault [KillChainVault]
   (personal/CTF documentation tool, not a production SIEM).
2. **ATT&CK heatmap** (cyber-native killer view) — emit a MITRE ATT&CK Navigator *layer
   JSON* [Navigator]; stakeholders already know how to read it. Anthropic’s public
   **LLM ATT&CK Navigator** [AnthropicNav] shows that ATT&CK heatmaps are an effective
   *communication format* for AI-related cyber activity (their dataset: banned-account
   misuse mapped onto ATT&CK + ARiES risk scores). That is **threat-intel storytelling**,
   not proof that Anthropic’s internal SOC pipeline exports agent-command layers the way
   GlassBox does — do not equate the two.
3. **Attack graph / DAG** — nodes = assets/findings; edges = causing commands. Prior art
   ranges from research systems (e.g. ChainPen [ChainPen]) to hackathon agents with live
   graphs (e.g. SentinelForge [SentinelForge]). Maturity varies widely.
4. **Trace tree** — planner → sub-agents → tool calls → commands; OTel spans rendered
   hierarchically (reuse Layer 1 tools).

### Prior-art map (build the gap, not the commodity)

| Need | Reuse (with maturity note) |
|---|---|
| ATT&CK heatmap renderer | MITRE ATT&CK Navigator (consume layer JSON) — mature |
| ATT&CK as AI-cyber narrative | Anthropic LLM ATT&CK Navigator — research publication + interactive layer |
| Full agent + optional OTel/Langfuse | PentAGI — productized agent platform with observability hooks |
| Agent tool-chain red team / canary graph | PwnGraph — alpha, attacks *your* agent’s tools |
| Offline kill-chain timeline UI | Kill Chain Vault — small personal tool |
| Live attack graph in an agent loop | SentinelForge (and similarly named projects) — early / hackathon-grade |
| Span / trace tree | Langfuse / Arize Phoenix (OTel) — mature for LLM spans |

**GlassBox’s actual contribution:** the *enrichment layer*
(command → MITRE + phase + risk + intent), stitched over **any** agent via a capture
hook, plus the **honesty layer** — marking each command `auto` / `human_approved` /
`blocked`, hash-chaining the audit log so the agent cannot silently rewrite history, and
flagging when the agent’s stated intent does not match what the command actually did
(a *practical* Layer-2 check on actions, not a claim of mechanistic faithfulness).

---

## 5. Data model — the command record

One record per executed (or blocked) command. Designed to be OTel-GenAI-*compatible later*
(map fields onto `gen_ai.*` spans once you pin a conventions version).

```json
{
  "id": "cmd_014",
  "ts": "2026-12-09T10:32:11Z",
  "agent": "recon-agent",
  "parent_step": "step_07",
  "intent": "find live web services",
  "command": "nmap -sV 10.0.0.5",
  "parsed": {"tool": "nmap", "target": "10.0.0.5", "flags": ["-sV"]},
  "phase": "Reconnaissance",
  "mitre": {"tactic": "TA0007 Discovery", "technique": "T1046"},
  "risk": "low",
  "approval": "auto",
  "status": "success",
  "result_summary": "3 open ports: 22,80,443",
  "artifacts": ["scan_014.xml"],
  "intent_match": "unknown"
}
```

`intent_match` (`match` | `mismatch` | `unknown`) is the honesty-layer placeholder:
heuristic comparison of stated intent vs parsed tool/technique — not a Layer-3 proof.

---

## 6. MVP scope (one-week camp slice)

1. Custom Python agent loop with a tool-call hook that logs the command record above.
2. Static dictionary mapping the common pentest tools → MITRE technique + kill-chain
   phase + base risk.
3. Timeline view (view #1) + ATT&CK Navigator layer exporter (view #2).
4. Risk scorer that pauses on `destructive` commands for human approval.
5. Append-only, hash-chained audit log verifiable offline (`verify` CLI).
6. **Safety:** command execution defaults to a *simulated* executor — no real exploits
   run. Real execution is opt-in and intended only for authorized, sandboxed engagements.

Out of scope for MVP: DID signing / external Merkle anchors, attack-graph DAG view,
mechanistic interpretability, LLM-based command classification (dictionary first),
full OTel exporter (schema compatibility only).

---

## 7. Open questions / next research

1. **Mapping validity:** how often does a static tool→ATT&CK dictionary disagree with a
   human analyst on the same command? (Inter-rater study.)
2. **Intent–command mismatch metrics:** can simple heuristics beat random on scripted
   demos, and do they transfer to real LLM agents?
3. **Dual-use UX:** how should CoT / intent fields be redacted in shared reports while
   remaining useful for authorized auditors?
4. **OTel pin strategy:** which `semantic-conventions-genai` version should the first
   exporter target, given ongoing stabilization [OTelGenAI-Stabilize]?

---

## 8. References

Primary / peer-reviewed or official first; blogs only as secondary pointers.

### Standards & official docs
- [OTelGenAI] OpenTelemetry GenAI semantic conventions (Development) — https://github.com/open-telemetry/semantic-conventions-genai
- [OTelGenAI-Stabilize] Stabilization wave for inference / agent / tool spans — https://github.com/open-telemetry/semantic-conventions-genai/issues/511
- [OWASP-APTS] OWASP Autonomous Penetration Testing Standard — https://owasp.org/projects/autonomous-penetration-testing-standard · https://owasp.github.io/APTS/
- [OWASP-APTS-SC] APTS Safety Controls (allowlist external to the model) — https://owasp.github.io/APTS/standard/2_Safety_Controls/
- [Navigator] MITRE ATT&CK Navigator — https://mitre-attack.github.io/attack-navigator/

### CoT faithfulness & monitorability
- [Turpin] Turpin et al., *Language Models Don’t Always Say What They Think* (NeurIPS 2023) — https://arxiv.org/abs/2305.04388
- [Oxford] Barez et al., *Chain-of-Thought Is Not Explainability* (Oxford Martin AIGI, 2025) — https://aigi.ox.ac.uk/publications/chain-of-thought-is-not-explainability/ · PDF https://aigi.ox.ac.uk/wp-content/uploads/2025/07/Cot_Is_Not_Explainability-1.pdf
- [Lie] *Reasoning Models Will Sometimes Lie About Their Reasoning* — https://arxiv.org/abs/2601.07663
- [Monitorability] *Measuring CoT Monitorability Through Faithfulness and Verbosity* — https://arxiv.org/abs/2510.27378
- [Pragmatic] *A Pragmatic Way to Measure CoT Monitorability* — https://arxiv.org/abs/2510.23966
- [FaithCoT-Bench] *FaithCoT-Bench* (ICLR 2026) — https://arxiv.org/abs/2510.04040
- [RewardMisspec] *Reward Misspecification Degrades CoT Monitorability* — https://arxiv.org/abs/2610.28303
- [CircuitDiscrepancy] *Detecting Unfaithful CoT via Circuit-Guided Internal-External Discrepancy* — https://arxiv.org/abs/2605.25603

### Cyber agents, ethics, provenance
- [EthicsOffSec] *The Ethics of Autonomous AI Agents for Offensive Security* — https://arxiv.org/abs/2607.20255
- [TrustworthyAgentic] *Trustworthy Agentic AI* (survey; DID + Merkle accountability patterns) — https://arxiv.org/abs/2609.13731
- [ReasoningProvenance] *Reasoning Provenance for Autonomous AI Agents* — https://arxiv.org/abs/2603.21692
- [AnthropicNav] Anthropic, *Mapping AI-enabled cyber threats* (LLM ATT&CK Navigator) — https://www.anthropic.com/research/attack-navigator
- [ChainPen] Multi-Agent Autonomous Pentesting with Attack Graph Reasoning — https://dl.acm.org/doi/10.1145/3833907.3833932

### Prior art (software; maturity varies)
- [PentAGI] https://pentagi.com/ (see also observability docs)
- [PwnGraph] https://pwngraph.com/ · https://github.com/xspartian/pwngraph
- [SentinelForge] https://github.com/ambartsumov/SentinelForge (hackathon offline pentest agent + attack graph; name collisions exist on GitHub)
- [KillChainVault] https://github.com/EdgarHuemac/kill-chain-vault
- [PentestCopilot] https://copilot.bugbase.ai/blogs/pentest-copilot-auto-exploits-command-injection

### Secondary / market roundups (not authoritative)
- LLM observability tool comparisons (2026 blog roundups) — use only for landscape awareness; verify claims against product docs.
