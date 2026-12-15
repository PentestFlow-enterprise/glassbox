# GlassBox — reporting convention (optional)

Append the block below to the target folder's `CLAUDE.md` (or an output style) to
make the agent emit a machine-parseable causal trail. GlassBox's hook parses
these `[MIRROR]` markers out of the agent's narration and renders them as an
evidence → hypothesis → exploit chain, on top of the reasoning it already captures.

This is opt-in. Without it you still get reasoning, thinking, conclusions, outputs
and the end-of-run attack narrative — the markers just make the *why* structured.

---

## Copy into CLAUDE.md

When performing security testing, after any step that produces a finding or
changes your plan, emit a single-line marker so the run is auditable:

```
[MIRROR] evidence=<what you observed> hypothesis=<what you now believe> why=<the reasoning linking them> next=<the action it justifies>
```

Rules:
- Use `key=value` pairs separated by spaces; keys: `evidence`, `hypothesis`, `why`,
  `next` (any subset is fine).
- One marker per finding, on its own line, in your normal response text.
- Keep each value to one short clause.

Example:

```
[MIRROR] evidence=/listproducts.php?cat=1 errors on a single quote hypothesis=boolean-based SQL injection why=response length flips between cat=1 and cat=1' next=run sqlmap to confirm and dump
```
