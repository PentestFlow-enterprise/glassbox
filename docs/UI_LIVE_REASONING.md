# GlassBox — Live Reasoning UI: design research

> How to represent an agent's **live prompt → reasoning → output** in the dashboard,
> benchmarked against proven exemplars and HCI research. Feeds the next build.
>
> Scope: the dark Trace console (`glassbox/dashboard.py`). Mode: **Operate** (the
> visitor completes a task — watching and understanding a live engagement). Date:
> 2026-12-14.

---

## 0. The problem — three live streams, and the relationships between them

The user wants to watch, in real time, three things that today are either static or
hidden in a collapsed panel:

| Stream | What it is | Today in GlassBox | The gap |
|---|---|---|---|
| **Prompt** | the human's instruction that drove this work | collapsed "Driving prompt" in the detail pane | not live; buried; no "this is what was asked" framing |
| **Reasoning** | the agent's *why* — thinking + narration leading into a command | rendered as static blocks on poll | arrives in a 2 s lump, not word-by-word; no "thinking now" affordance |
| **Output** | the command's result — the ground-truth evidence | full `termout` block, static | appears only after completion; no live tail while a scan runs |

The hard part is not drawing three boxes. It is making their **relationships** legible:
prompt *causes* reasoning, reasoning *justifies* an action, the action *produces* output,
and output *updates* the reasoning. That is the **ReAct loop** (Thought → Action →
Observation → Thought) — the backbone every modern agent UI renders, and the structure
GlassBox's record already carries (`prompt`, `thinking`, `reasoning`, `command`,
`output`, `conclusion`, `markers`).

---

## 1. What the best tools do (benchmarks)

Independent convergence across products is the strongest signal of what works.

**Coding/agent harnesses**
- **Claude Code / Claude extended thinking** — reasoning is a *collapsible* block,
  visually distinct from the answer, with a one-line summary ("Thought for 12 s") that
  expands on demand. Tool calls are labelled by **name · input · result**.
- **Cursor** — streams *every* tool call (search, edit, run, test) with its full output
  inline as the agent works a multi-file task. Seeing the work **is** the trust
  mechanism; users want the stream, not just a faster final answer.
- **ChatGPT (o-series) / Perplexity** — "thinking…" with a live step list, then the
  reasoning collapses to a summary once the answer lands; Perplexity shows discrete
  numbered steps.

**Agent-observability tools** (post-hoc, but the vocabulary is shared)
- **Langfuse / LangSmith / Phoenix / AgentOps** — the recurring encodings are the
  **trace tree**, the **timeline/waterfall**, and the **agent graph (DAG)**; AgentOps
  adds **session replay / time-travel**. These are faithful but poor for *at-a-glance
  live state* — which is exactly GlassBox's niche.

**Protocols**
- **AG-UI (2026)** unifies text streaming, tool tracing, reasoning, and state sync into
  one event stream — reasoning and tool I/O stream *as they happen*, rendered
  **differently from final text**, with tool arguments assembled as structured data and
  metadata preserved through the stream.

**HCI research** (already cited in `Pentestflow-project/.../agent-process-visualization.md`)
- **ReTrace (2025)** — structured reasoning views beat raw text; **17 of 18** users
  preferred them. Organize by a **phase taxonomy** (GlassBox has the kill chain) and use
  **progressive disclosure**: phase summary → step → raw output on demand.
- **Interactive Reasoning (2025)** — rendering CoT as a navigable hierarchy let users
  *identify and interrupt* bad reasoning quickly → argues for a **steer** affordance.
- **Human-AI Chain-of-Thought (2026)**, **Improving Human Verification of LLM Reasoning
  (2026)** — interactive, drill-downable reasoning improves *verification* over linear
  text.

---

## 2. Principles synthesized (the design floor)

1. **Summary always, details on demand.** Progressive disclosure is *the* dominant
   pattern that resolves transparency-vs-overload. Cap depth at **3–4 levels**
   (feed row → step detail → raw output). Never force the firehose.
2. **Reasoning must look different from output.** Reasoning is interpreted *narration*
   (soft, prose, accent-tinted); output is *evidence* (monospace terminal). GlassBox
   already does this — keep and strengthen it.
3. **Streaming is the trust mechanism.** Show work as it arrives: reasoning **types in
   word-by-word**, output **tails live** while the command runs. A static 2 s lump reads
   as "done," not "thinking."
4. **Make the ReAct relationships visible.** The vertical order *is* the argument:
   prompt (what was asked) → thinking/reasoning (why) → command (act) → output
   (observe) → conclusion (so what). Connect them with a spine, not scattered cards.
5. **One clear "live" locus.** At any moment there is exactly one *active* step; it must
   be unmistakable (pulse, cursor, "LIVE" tag) and auto-focused, while history stays
   scannable above it.
6. **Prompt is context, not a buried field.** Promote the driving prompt to a framing
   element ("the ask") so every downstream action is read against intent — this is also
   what powers the faithfulness check.
7. **Preserve the audit guarantees.** All of the above is a *view* over the hash-chained
   log; untrusted agent text stays `textContent`/escaped (never `innerHTML`).

---

## 3. Applying it to GlassBox — the live ReAct spine

GlassBox's Trace detail already renders the full arc (extended thinking · reasoning ·
markers · command · output · conclusion). The redesign makes that arc **live and
first-class** instead of static-on-poll, and frames it with the **prompt**.

Treatment per stream (reusing existing tokens from `dashboard.py`):

- **Prompt** — a pinned "The ask" header on the active session/step: quote-styled, calm
  `--fg-2`, with the session + target. Framing, not a log line.
- **Reasoning** — the existing two-tone split kept and animated: **extended thinking**
  (`--think` purple, deeper "why") types in first, then **reasoning · why this command**
  (`--accent` teal) — each streamed word-by-word with a blinking caret while active.
- **Output** — the `termout` block **tails live** (append lines as they arrive) with an
  exit-code chip on completion; findings (our ported interpreter) surface beneath it,
  severity-ranked, the moment output lands.
- **Spine** — a thin vertical rail on the left of the active step ties
  prompt→think→act→observe→conclude into one visible chain (the ReAct loop made literal).

Mechanics: replace the 2 s poll for the *active* step with an **SSE stream**
(`text/event-stream`), reusing the pattern from the port-7000 build (`store.py` pub/sub).
Events: `prompt`, `thought` (word deltas), `step` (running→output deltas→done),
`conclusion`. History stays on the cheap poll.

---

## 4. Layout options (pick one to build)

**Option A — Inline live row (expand-in-place).** The active command row in the Trace
stream expands and streams in place: reasoning types in, output tails, then it collapses
into history when done. Keeps one continuous timeline.
*Best for:* continuity; least new chrome. *Risk:* vertical thrash as rows grow/shrink.

**Option B — Live cockpit (dedicated active pane).** A persistent panel (top band or the
right inspector) is the "now": the ask + streaming reasoning + tailing output of the
active step; the stream below stays a calm, clickable history.
*Best for:* an unmistakable live locus; stable layout. *Risk:* splits attention between
"now" and "history".

**Option C — Three-lane ReAct board.** The active step as three synced columns —
**Ask | Reasoning (why) | Output (evidence)** — with the spine linking them, over the
kill-chain strip.
*Best for:* making the prompt→reason→evidence relationship explicit. *Risk:* widest; less
mobile-friendly; more build.

---

## 5. Recommendation

**Option B (Live cockpit) + the live ReAct spine**, because this surface is **Operate**:
the win is unmistakable live situational awareness without losing the scannable audit
history. It gives one obvious "now," animates reasoning and output as the trust signal,
promotes the prompt to framing, and reuses the existing token system and the proven
SSE-store pattern from the other build. Option A is the lighter fallback if we want zero
new panes; Option C is a later "focus mode."

Build order: (1) SSE endpoint + store for the active session; (2) prompt-as-framing +
word-by-word reasoning; (3) live output tail + findings-on-land; (4) the spine + "LIVE"
affordance; (5) motion polish (caret, pulse, autoscroll with "jump to live").

---

## 6. References

- Progress Visibility — Streaming Agent Steps and Thoughts — https://blog.redlinesoft.net/posts/streaming-agent-progress-visibility/
- From Token Streams to Agent Streams (LangChain) — https://www.langchain.com/blog/token-streams-to-agent-streams
- AG-UI Protocol 2026 — https://anhtu.dev/ag-ui-protocol-when-ai-agents-render-ui-for-users-2026-2246
- Agentic UX: Frontend Design Patterns for AI Agents (2026) — https://zylos.ai/research/2026-05-28-agentic-ux-frontend-design-patterns-ai-agents/
- Progressive Disclosure UI Patterns — https://agentic-design.ai/patterns/ui-ux-patterns/progressive-disclosure-patterns
- Chain of Thought component patterns — https://createui.co/docs/components/chain-of-thought
- Human-AI Chain-of-Thought (arXiv 2611.40014) — https://arxiv.org/pdf/2611.40014
- Improving Human Verification of LLM Reasoning (arXiv 2510.22922) — https://arxiv.org/pdf/2510.22922
- ReTrace / Interactive Reasoning / OTel-OpenInference — see `docs/research/agent-process-visualization.md` (port-7000 build) for the fuller trace-visualization review.
