# How AI Agents Expose Their Process — and How to Visualize It

**A state-of-the-art review to inform GlassBox**
Research date: 2026-12-09 · Mode: deep · Audience: GlassBox maintainers (technical)

---

## Executive summary

An AI agent's *reasoning* is hidden inside the model, but its **process of work is fully
observable** as a stream of structured artifacts: reasoning/"thinking" blocks, tool
calls, tool results, plans, and status updates. Over the last two years the industry has
converged on how to represent that stream. Two specifications matter most: the
**OpenTelemetry GenAI semantic conventions** (vendor-neutral spans for `invoke_agent`,
`execute_tool`, `plan`, with attributes like `gen_ai.tool.name`, `gen_ai.tool.call.arguments`,
`gen_ai.tool.call.result`) [1][2][3], and **OpenInference** (12 span "kinds" — LLM, CHAIN,
AGENT, TOOL, RETRIEVER, etc. — carrying `tool.name`, `tool.parameters`, `llm.input_messages`)
[4][5]. For *live* process signalling specifically, the **Model Context Protocol (MCP)**
defines JSON-RPC `notifications/progress` and `notifications/message` (logging) streams [6][7][8].
At the model-output layer, the de-facto shape is **typed content blocks** — `tool_use`,
`tool_result`, and `thinking` — streamed as SSE deltas [9], a direct descendant of the
**ReAct** thought→action→observation loop [10].

On visualization, there is both a mature industry practice and a growing HCI research base.
The proven production patterns are the **trace tree**, the **timeline/waterfall (flame) view**,
and the **agent/interaction graph (DAG)** — all three now shipped by Langfuse, LangSmith,
Phoenix, and AgentOps [11][12][13][14][15]. Academic HCI work pushes further: interactive
chain-of-thought hierarchies [16], ReTrace's space-filling + sequential-timeline reasoning
views (17 of 18 users preferred visualization over raw text) [17], and diagnosis-oriented
trace tools [18][19]. In the **offensive-security** niche, the dominant visual languages are the
**MITRE ATT&CK Navigator** (technique heatmaps/layers) [20][21] and **attack graphs** (node-link
host/exploit graphs; MulVAL lineage) [30], and the newest autonomous-pentest research centres on
**structured attack-path/attack-tree state** and **dual asset+exploration graphs** (ARTEX,
"Staying on the Attack Path", MazeRunner) [22][23][24][25].

**The gap GlassBox fills** is real: observability tools visualize *traces* (what the agent did,
as spans), and security tools visualize *coverage* (ATT&CK heatmaps) or *topology* (attack
graphs) — but almost nothing **interprets raw tool output into security meaning and renders it
live as an attack map**. GlassBox's "observe → interpret → stream → map" pipeline is a
defensible, under-occupied position. The actionable recommendation: keep the interpreter and
live map as the differentiator, but **adopt the standard wire formats as ingest adapters** —
an OTLP/OpenInference span tap and an MCP-notification tap — and **export** to the two security
lingua francas (ATT&CK Navigator layer JSON; an attack-graph/node-link JSON). That makes GlassBox
interoperable on input, unique in interpretation, and familiar on output.

---

## Introduction

### Scope

This report answers three questions to inform the design of **GlassBox** (an open-source tool
that observes raw security-tool/agent output, interprets it into signals, and renders a live
attack map):

1. **How do agents surface their process of work?** — reasoning/thinking tokens, tool-call
   traces, ReAct loops, plans, and the standardized telemetry formats (OpenTelemetry GenAI,
   OpenInference, LangSmith/Langfuse/Phoenix tracing, MCP).
2. **What do the output artifacts actually look like?** — the concrete data structures: spans,
   events, typed content blocks, token-stream deltas.
3. **What is the state of the art in visualizing that process?** — industry trace viewers and
   dashboards, HCI/academic research, and offensive-security-specific visualization.

**In scope:** coding/security/computer-use agents, LLM-agent observability standards, and
visualization patterns. **Out of scope:** model internals/mechanistic interpretability (neuron
activations), and general APM not specific to agents.

### Methodology

~30 sources gathered via multi-provider web search and primary-document fetch, triangulated
across three source types: (a) **primary specifications** (OpenTelemetry, OpenInference, MCP,
Anthropic docs), (b) **industry tooling** (Langfuse, LangSmith, Phoenix, AgentOps), and (c)
**peer-reviewed / arXiv research** (ReAct, CoT-visualization HCI papers, LLM-pentest papers).
Primary specs were fetched directly to quote exact attribute names. See the Methodology Appendix.

### Key assumptions (high-materiality, surfaced per the autonomy principle)

- **GenAI telemetry conventions remain "Development"-stability.** Every `gen_ai.*` attribute is
  still Development-stage in OpenTelemetry [1]; names can shift. GlassBox should treat them as a
  moving target and isolate them behind an adapter.
- **"Process of work" = observable actions, not hidden cognition.** We treat the tool-call /
  result / thinking-block stream as ground truth; we do not assume access to model weights.
- **GlassBox's audience values live, at-a-glance situational awareness** over exhaustive
  post-hoc trace debugging (that is what Langfuse/LangSmith already do well).

---

## Finding 1 — Agents surface their work as a reason→act→observe loop of typed events

The structural backbone of essentially every tool-using agent is **ReAct** (Yao et al., ICLR
2023): the model interleaves *reasoning traces* (thoughts) and *task-specific actions*, following
a trajectory of **Thought → Action → Observation → Thought → …**, where the observation is
whatever the environment or tool returns [10]. ReAct's own contribution was explicitly framed as
transparency as much as performance: it provides "transparent decision traces that helped humans
understand the reasoning behind model actions" [10]. This loop is "the structure behind nearly
every modern tool-using agent and function-calling framework" [10].

That loop surfaces, at the model-output layer, as **typed content blocks**. In Anthropic's
Messages API, an assistant turn is an array of blocks — `text`, `thinking`, and `tool_use` —
and the subsequent user turn carries the matching `tool_result` block [9]. The ordering is
strict: a `tool_result` must immediately follow its `tool_use`, and `thinking` blocks must be
passed back unchanged with tool results [9]. In streaming, these arrive as **SSE deltas** —
`thinking_delta` events for reasoning, and fragmented `input_json_delta` events that assemble a
tool call's arguments incrementally [9]. The practical consequence for GlassBox: **the raw agent
stream is already a sequence of discrete, typed, timestamped events** — thought, action
(tool+args), observation (result) — which is exactly the granularity a live map needs. GlassBox's
current `observe {tool, command, output, returncode}` model is a faithful, if simplified,
projection of this loop (command = action, output = observation).

Plans/todos are the fourth artifact. Both OpenTelemetry (a `plan` operation for "agent planning
or task decomposition") [2] and agent frameworks expose an explicit planning/decomposition step,
which is what enables the "todo list" progress UIs now common in coding agents.

---

## Finding 2 — Two telemetry standards now define the agent-process schema: OpenTelemetry GenAI and OpenInference

For durable, cross-tool representation the field has standardized on two overlapping conventions.

**OpenTelemetry GenAI semantic conventions** (the vendor-neutral standard, under the CNCF). It
defines agent operations — `create_agent`, `invoke_agent`, `invoke_workflow`, and `plan` — plus a
dedicated **`execute_tool`** span for a single tool invocation [1][2]. The tool-span attributes
are precisely specified [2]:

| Attribute | Requirement |
|---|---|
| `gen_ai.operation.name` | Required |
| `gen_ai.tool.name` | Required |
| `gen_ai.tool.call.id` | Conditionally required (if provider supplied) |
| `gen_ai.tool.type` | Recommended |
| `gen_ai.tool.description` | Recommended |
| `gen_ai.tool.call.arguments` | Opt-in |
| `gen_ai.tool.call.result` | Opt-in |

Agent spans carry `gen_ai.agent.name`, `gen_ai.agent.id`, `gen_ai.agent.description`, and
`gen_ai.request.model` [1]. The span is named `"{gen_ai.operation.name} {gen_ai.tool.name}"`, kind
INTERNAL [2]. **Caveat:** the entire `gen_ai.*` namespace is still *Development* stability — the
only Stable attributes on these spans are `error.type`, `server.address`, `server.port`, inherited
from core conventions [1]. There are also acknowledged gaps for agent/MCP telemetry specifically
[open issue] [1].

**OpenInference** (Arize's convention, also built on OpenTelemetry, and what powers Phoenix). It
adds a required `openinference.span.kind` with **twelve kinds** — LLM, CHAIN, TOOL, AGENT,
RETRIEVER, EMBEDDING, RERANKER, GUARDRAIL, EVALUATOR, DECISION, PROMPT, UNKNOWN — though most apps
use four: LLM, CHAIN, AGENT, TOOL [4][5]. Its tool/LLM attributes are more output-oriented than
OTel's: `tool.id` (correlated to the LLM's tool-call id), `tool.name`, `tool.description`,
`tool.parameters` (JSON), `tool.json_schema`; and `llm.input_messages` / `llm.output_messages` /
`llm.invocation_parameters` for model calls [4]. The trace model is a **tree**: a root span for an
agent turn or pipeline, with child spans for each LLM call, tool invocation, and retrieval [5].

**Takeaway for GlassBox:** these two schemas are the interoperability surface. An agent's
"process" is, on the wire, a **tree of spans** where TOOL/`execute_tool` spans carry
`tool.name` + `arguments` + `result` — a near-perfect match for GlassBox's signal interpreter,
which already keys off `(tool, command, output)`.

---

## Finding 3 — For *live* process signalling, MCP already defines a streaming vocabulary

GlassBox is live-first, and the Model Context Protocol — which it already speaks in the PentestFlow
context — provides the matching real-time primitives. All MCP messages are **JSON-RPC 2.0** [8].
Two notification types are directly relevant [6][7]:

- **`notifications/progress`** — for long-running operations. Carries a `progressToken` (tying it
  to the originating request), a monotonically increasing `progress` number, an optional `total`,
  and an optional human-readable `message` [6]. This is exactly the data a progress bar or a
  "scanning…" beam needs.
- **`notifications/message`** — server→client **logging** at RFC-5424 levels, gated by a
  client-set `logLevel` [6][7].

This matters because it means **a standards-based live tap already exists**: an MCP client can
subscribe to an agent/tool server and receive progress + log notifications as they happen, without
inventing a bespoke protocol. GlassBox's SSE stream is conceptually the same shape (server-pushed
JSON events); aligning its event vocabulary with MCP notifications would let it ingest from any MCP
server for free.

---

## Finding 4 — The proven production visualization patterns are tree, timeline/flame, and graph

Across the leading agent-observability tools, three visual encodings recur — and their
co-occurrence across independent products is the strongest signal of what works [11][12][13]:

1. **Trace tree (hierarchical span view).** The default everywhere. LangSmith shows "the full
   agent execution tree, from the initial call to tool use, LLM responses, and final output,"
   and is described as best-in-class for multi-step agents [12]. Phoenix "records each run as a
   trace of spans and shows the span tree" [12]. Langfuse offers an explicit **Tree** view [11].
   Strength: faithful to the nested reason/act structure; weakness: poor for *at-a-glance* state.

2. **Timeline / waterfall / flame.** For *where time goes* and concurrency. Langfuse ships
   Timeline and Log views and has an open proposal for a **flame-graph** view "to visualize where
   time goes in a trace" [11]. AgentOps renders an **interactive timeline with branching decision
   nodes** [15]. ReTrace (research) found a **sequential timeline** the easiest-to-read encoding
   (median 6/7) [17].

3. **Agent/interaction graph (DAG).** For multi-agent and tool topology. Langfuse has a **Graph**
   view and an **Agent Graph** that visualizes multi-agent interactions as a DAG of agents and
   tools [11]; LangSmith "surfaces graph state at each node for LangGraph workflows" [12];
   LangGraph can render the workflow as a diagram [26]. AgentOps visualizes "LLM calls, tool
   invocations, and multi-agent interactions as a graph, not a flat log," with **session replay**
   / time-travel debugging [14][15]. A research prototype, ATSMATRIX, renders agents as particle
   nodes in a **force-directed graph** [26].

**Implication for GlassBox:** the live attack-map (hosts as nodes, tools as beams, findings as
sub-nodes) is a **domain-specialized graph view** — it sits in the proven "graph" family but is
differentiated by *interpretation* (it shows security meaning, not spans). The gap it should not
try to fill: GlassBox is not a replacement for a trace tree debugger. The complementary feature
most worth borrowing is **session replay / time-travel** [14] — scrubbing a recorded engagement.

---

## Finding 5 — HCI research validates "interpret, don't dump," and adds reusable encodings

A distinct and fast-growing academic literature studies *how humans understand agent/LLM
reasoning*, and its findings directly endorse GlassBox's thesis that raw output must be interpreted:

- **ReTrace** (2025) builds two interactive views over reasoning traces — **space-filling nodes**
  (a treemap of nested, colored blocks) and a **sequential timeline** — organized by a validated
  **four-phase taxonomy** (problem definition → exploration → iterative refinement → final
  decision). In the study, **17 of 18 participants preferred the visualizations over raw traces**;
  structured views improved comprehension, cut cognitive load, and surfaced redundancies/
  inefficiencies [17].
- **Interactive Reasoning** (2025) visualizes chain-of-thought as a **hierarchy of topics** and
  lets users review/interrupt/steer; a 16-person study found users could quickly identify and
  interrupt erroneous generations [16].
- **Diagnosis-oriented tools** — "When the Chain Breaks" (interactive diagnosis of CoT errors)
  [18] and **Vis-CoT** (human-in-the-loop CoT intervention) [19] — plus overview tools like
  **Landscape of Thoughts** and **ReasonGraph** — establish that *structured, navigable,
  drill-downable* representations beat linear text for finding flaws.

**Three transferable design principles for GlassBox:** (1) **progressive disclosure** — phase
summary → step → raw output on demand (ReTrace) [17]; (2) **a phase/stage taxonomy** gives the
visualization its skeleton — GlassBox already has recon→enum→exploit, the security analogue of
ReTrace's reasoning phases; (3) **interpretation + severity beats raw logs for comprehension and
flaw-spotting**, the empirical core finding across these studies [16][17].

---

## Finding 6 — In offensive security, two visual languages dominate; autonomous-pentest research is converging on structured attack-path state

The security domain has its own established visualization vocabulary that GlassBox should speak:

- **MITRE ATT&CK Navigator.** The de-facto way to visualize attacker behaviour: colored
  **layers/heatmaps** over the tactics×techniques matrix, driven by **layer JSON** files [20][21].
  It is used for coverage analysis, threat-actor TTP mapping, and detection-gap analysis [20][21].
  Crucially, its **layer JSON is a documented interchange format** — a natural GlassBox export.
- **Attack graphs.** Node-link graphs of hosts, privileges, and exploit steps (the MulVAL lineage
  and its many extensions) are the classic academic representation of multi-step compromise [30].
  GlassBox's host/endpoint/finding graph is a live, lightweight cousin of this.

The newest wave — **autonomous LLM pentest agents** — is independently arriving at
graph/tree-structured state as the key to keeping agents coherent over long horizons, which is
exactly the data a live map wants:

- **ARTEX** is built around a **dual-graph architecture (asset graph + exploration graph)** with
  event-driven planning and shared execution traces for "traceable, multi-step attack chains" [22].
- **"Staying on the Attack Path"** argues for **structured state** (attack-path/attack-tree) for
  long-horizon automated pentesting, often derived from MITRE ATT&CK, to stop hallucinatory or
  wasteful behaviour [24][23].
- **PentestGPT** (USENIX Security '24) and **CAI** (bug-bounty-ready cybersecurity AI) organize
  work by **kill-chain stages** and support **MCP** for external tool integration [22]; surveys
  catalogue the rapid proliferation (MazeRunner, PentestAgent, ExploitAgent, Automation-Exploit)
  [23][25].

**Implication:** GlassBox is well-positioned to be the **visual layer these agents lack**. None of
the cited systems ship a polished live operator view; they focus on the agent's internal state.
GlassBox can consume that state (asset/exploration graph, kill-chain stage, ATT&CK technique) and
render it — and export back to Navigator-layer JSON for the defensive side.

---

## Synthesis & insights

**1. The pipeline is standardized; the interpretation is not.** There is broad consensus on *how
to represent* agent process (OTel/OpenInference spans; MCP notifications; typed content blocks) and
*how to draw traces* (tree/timeline/graph). What remains unstandardized — and therefore
defensible — is **turning raw tool output into domain meaning**. GlassBox's interpreter is the
scarce component; the ingest and draw layers are commodity and should reuse standards.

**2. "Interpret, don't dump" is empirically validated.** The HCI studies [16][17] and the
industry shift from "flat logs" to "structured graphs" [14] are the same finding from two
directions: humans comprehend, trust, and debug structured+interpreted views far better than raw
text. This is GlassBox's core bet, and the evidence supports it.

**3. GlassBox sits in a real gap between three mature neighbours.** Observability tools (Langfuse/
Phoenix/LangSmith) visualize *generic* traces but know nothing about security meaning. ATT&CK
Navigator visualizes *coverage* but is static and not live. Attack-graph tools visualize *topology*
but are not agent-driven or real-time. GlassBox = **live + interpreted + security-aware** — a
combination none of the three provide.

**4. The strongest architecture is "standard ingest, unique interpret, standard export."**
Standards reduce integration cost to near-zero on both ends while preserving the differentiator in
the middle.

---

## Limitations & caveats

- **Spec volatility.** `gen_ai.*` conventions are Development-stability [1]; any OTel adapter will
  need maintenance. OpenInference is more settled in practice but is a vendor-originated convention.
- **Some security-agent details are from secondary summaries.** ARTEX's dual-graph and several
  pentest frameworks were captured from search summaries and abstracts; one primary PDF ("Staying
  on the Attack Path") could not be machine-read in this pass, so its specifics are cited at
  abstract level [24]. These should be verified against the papers before building on them.
- **Rapidly moving field.** The LLM-pentest literature is months-old and pre-print-heavy; expect
  churn. Treat framework names as a snapshot, not a stable taxonomy.
- **No primary user-research on GlassBox itself.** Recommendations transfer general HCI findings;
  they are not validated on GlassBox's specific operator audience.

---

## Recommendations for GlassBox

**Ingest — adopt the standard wire formats as optional adapters (keep the core stdlib):**

1. **Add an OpenTelemetry/OpenInference span tap.** Accept OTLP (or OpenInference JSON) and map
   `execute_tool` / TOOL spans → GlassBox `observe`: `gen_ai.tool.name`→tool,
   `gen_ai.tool.call.arguments`→command, `gen_ai.tool.call.result`→output [2][4]. This lets any
   instrumented agent (LangChain, CrewAI, OpenAI Agents SDK, LangGraph) feed GlassBox unchanged.
   Isolate the volatile `gen_ai.*` names behind this one adapter.
2. **Add an MCP-notification tap.** Subscribe to `notifications/progress` (drive the "running"
   beam + a progress value) and `notifications/message` (log stream) from any MCP server [6][7].
   This reuses the protocol GlassBox already speaks and makes it a drop-in observer for MCP agents.
3. **Keep the raw `observe` endpoint** as the zero-dependency path for shells/CI; the two taps are
   thin translators onto it.

**Interpret — this is the moat; deepen it:**

4. **Add a stage/phase taxonomy as first-class structure** (recon → enumeration → exploitation →
   post-ex), mirroring ReTrace's phase skeleton [17] and kill-chain staging [22]. GlassBox already
   groups by phase; make it explicit in the data model and the layout.
5. **Tag signals with MITRE ATT&CK technique IDs** at interpretation time (the embedded
   PentestFlow prototype already did this per tool). It is the security domain's shared vocabulary
   [20].

**Visualize — the live attack-map is the differentiator; add two proven companions:**

6. **Add a timeline/replay view** alongside the map — session replay / time-travel scrubbing is
   the single most-validated feature across AgentOps and the HCI timeline studies [14][15][17].
7. **Apply progressive disclosure** — map → step → raw output on click — rather than showing
   everything at once [17].
8. **Keep the map in the "graph" family but stay interpreted** — hosts/endpoints/findings as
   nodes, not spans. Do *not* try to become a trace-tree debugger; that space is saturated
   [11][12].

**Export — speak the security lingua francas:**

9. **Export a session to ATT&CK Navigator layer JSON** (techniques observed as a heatmap) [20][21]
   and to a **node-link attack-graph JSON** [30]. Cheap to implement, instantly interoperable with
   every SOC/red-team toolchain, and a strong adoption hook.

**Positioning:** market GlassBox as *"the live, interpreted operator view that agent-observability
tools and ATT&CK Navigator don't give you"* — standard on the edges, unique in the middle.

---

## Bibliography

1. OpenTelemetry — GenAI agent spans & README (semantic-conventions-genai). https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/gen-ai-agent-spans.md · https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/gen-ai/README.md · gaps issue: https://github.com/open-telemetry/opentelemetry-demo/issues/4502
2. OpenTelemetry — Execute Tool span conventions. https://raw.githubusercontent.com/open-telemetry/semantic-conventions-genai/main/docs/gen-ai/execute-tool.md
3. OpenTelemetry GenAI Semantic Conventions explained (Dash0 / OpenObserve, 2026). https://www.dash0.com/knowledge/opentelemetry-genai-semantic-conventions-explained · https://openobserve.ai/blog/opentelemetry-genai-semantic-conventions/
4. OpenInference — Span Kinds (Arize Phoenix docs). https://arize.com/docs/phoenix/tracing/concepts-tracing/otel-openinference/span-kinds
5. OpenInference — tracing spec (traces.md). https://github.com/Arize-ai/openinference/blob/main/spec/traces.md
6. Model Context Protocol — Progress utility. https://modelcontextprotocol.io/specification/2025-06-18/basic/utilities/progress
7. Model Context Protocol — Schema Reference (logging / notifications). https://modelcontextprotocol.io/specification/2025-06-18/schema
8. MCP Message Types — JSON-RPC reference guide (Portkey, DEV). https://dev.to/portkey/mcp-message-types-complete-mcp-json-rpc-reference-guide-3gja
9. Anthropic — Tool use (content blocks: text/tool_use/tool_result/thinking) & streaming. https://docs.anthropic.com/en/docs/agents-and-tools/tool-use/implement-tool-use · https://dev.to/gabrielanhaia/streaming-tool-calls-with-anthropics-api-the-buffer-pattern-nobody-documents-27f8
10. Yao et al. — ReAct: Synergizing Reasoning and Acting in Language Models (ICLR 2023, arXiv:2210.03629). https://arxiv.org/abs/2210.03629
11. Langfuse — trace views (Tree/Timeline/Graph/Log) & flame-graph proposal. https://github.com/langfuse/langfuse/issues/16219
12. Agent Observability compared: LangSmith, Langfuse, Arize Phoenix (Analytics Vidhya, 2026). https://www.analyticsvidhya.com/blog/2026/06/agent-observability-with-langsmith-langfuse-arize/
13. Top agent observability tools 2026 (MLflow). https://mlflow.org/top-5-agent-observability-tools/
14. AgentOps — Python SDK for agent monitoring (GitHub). https://github.com/agentops-ai/agentops
15. AgentOps — Visual session flow. https://theneuralbase.com/agentops/learn/intermediate/visual-session-flow/
16. Interactive Reasoning: Visualizing and Controlling Chain-of-Thought Reasoning in LLMs (2025, arXiv:2506.23678). https://arxiv.org/abs/2506.23678
17. ReTrace: Interactive Visualizations for Reasoning Traces of Large Reasoning Models (arXiv:2511.11187). https://arxiv.org/html/2511.11187v1
18. When the Chain Breaks: Interactive Diagnosis of LLM Chain-of-Thought Reasoning Errors (arXiv:2603.21286). https://arxiv.org/pdf/2603.21286
19. Vis-CoT: Human-in-the-Loop Interactive Visualization & Intervention in LLM CoT (arXiv:2509.01412). https://arxiv.org/pdf/2509.01412
20. MITRE ATT&CK Navigator — layers & heatmaps (MITRE). https://github.com/mitre-attack/attack-navigator · usage: https://kravensecurity.com/attack-navigator/
21. Working with ATT&CK Navigator 101: heatmaps (Wennekers, Medium). https://j-wennekers.medium.com/working-with-mitre-att-cks-navigator-101-identifying-threat-areas-by-creating-heatmaps-c50c0bfea8d9
22. Automation-Exploit / ARTEX: Multi-Agent LLM framework with dual-graph (asset+exploration) architecture (arXiv:2604.22427). https://arxiv.org/pdf/2604.22427
23. A Survey of LLM-Driven Penetration Testing: Taxonomy, Co-Evolution, Open Challenges (arXiv:2607.02605). https://arxiv.org/pdf/2607.02605
24. Staying on the Attack Path: Structured State for Long-Horizon Automated Penetration Testing (arXiv:2609.07344). https://arxiv.org/abs/2609.07344
25. MazeRunner: Nonlinear Task and Clue Orchestration for LLM-driven Black-Box Pentesting (arXiv:2608.14216). https://arxiv.org/pdf/2608.14216
26. ATSMATRIX — force-directed multi-agent visualizer; LangGraph graph rendering. https://starlog.is/articles/ai-agents/anyel1to-atsmatrix-agent-visualizer-anyel1to
27. PentestGPT: Evaluating and Harnessing LLMs for Automated Penetration Testing (USENIX Security '24).
28. MITRE ATT&CK applications in cybersecurity (arXiv:2502.10825). https://arxiv.org/pdf/2502.10825
29. From Assistant to Agent: Understanding Failures in LLM-Based Systems for Penetration Testing (arXiv:2611.35039). https://arxiv.org/pdf/2611.35039
30. A Survey of MulVAL Extensions and Their Attack Scenarios Coverage (attack graphs) (arXiv:2208.05750). https://arxiv.org/pdf/2208.05750

---

## Methodology appendix

- **Pipeline:** deep-research skill, 8-phase (scope → plan → retrieve → triangulate → outline
  refine → synthesize → critique → package). Mode: deep.
- **Retrieval:** multi-angle parallel web search (OTel/OpenInference/MCP/Anthropic specs; ReAct;
  Langfuse/LangSmith/Phoenix/AgentOps; HCI CoT-visualization papers; MITRE ATT&CK Navigator;
  LLM-pentest agents; multi-agent visualization). Primary specs fetched directly to quote exact
  attribute names (OpenInference span-kinds; OTel execute-tool; ReTrace).
- **Triangulation:** standards claims verified against primary spec documents; visualization-pattern
  claims corroborated across ≥2 independent tool comparisons [11][12][13][14]; HCI claims taken from
  the papers' own reported study results [16][17].
- **Source mix:** ~30 sources — primary specs (OTel, OpenInference, MCP, Anthropic), industry docs/
  comparisons, and arXiv/peer-reviewed research. Recency skew intentional (2024–2026) given the
  field's pace, with ReAct (2022) and MulVAL-lineage (attack graphs) as foundational anchors.
- **Known gaps:** one pentest PDF (arXiv:2609.07344) was not machine-readable this pass and is cited
  at abstract level; `gen_ai.*` attributes are Development-stability and may change.
