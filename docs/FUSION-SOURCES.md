# Fusion sources — similar open-source AI pentesting projects

Survey of comparable projects and what ARTEX takes from each. Star counts
are GitHub API figures as of 2026-12-29 and will drift; licenses were
checked against each repo at survey time. ARTEX itself is AGPL-3.0.

Ground rules for fusion:

- **Distill, don't transplant wholesale.** Methodology and checklists are
  rewritten for ARTEX tools (`record_fact` / `report_finding` /
  `bind_finding_traffic` / `traffic_search`) with attribution in each
  file. Pipeline-coupled prompt text from other projects is not copied.
- **License compatibility is checked per source** (table below). AGPL-3.0
  and permissive (MIT / Apache-2.0 / BSD-2) sources can be adapted into
  this AGPL-3.0 codebase with attribution preserved.
- **No bypass/evasion-oriented content** is ported, regardless of source.
- External tool bridges stay **opt-in and disabled by default**; scope
  and approval enforcement remains ARTEX's job, never the bridge's.

## Survey table

| Project | Stars | License | Stack / shape | Fusion status |
|---|---|---|---|---|
| [usestrix/strix](https://github.com/usestrix/strix) | ~83k | Apache-2.0 | Python, autonomous agents + Docker sandbox, consumer skills | **Fused (batch 1):** OWASP coverage skill. More skills are candidates. |
| [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) | ~55k | AGPL-3.0 | TypeScript, white-box pipeline: recon → vuln analysis → per-class exploit agents → report | **Fused (batch 1):** six proof-based exploit-verification skills. |
| [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) | ~37k | MIT | Go multi-agent (primary/coder/pentester/reflector/memorist…), pgvector long-term memory | **Reflector landed** as write-back correction (`agent/reflector.go`); memorist/pgvector design borrowing only (see below); no code ported. |
| [0x4m4/hexstrike-ai](https://github.com/0x4m4/hexstrike-ai) | ~17k | MIT | Python MCP bridge exposing 100+ security tools to an LLM client | **Documented as optional external MCP** (below); not bundled, not enabled by default. |
| PentestGPT | ~17k | MIT | Python, interactive pentest assistant / benchmark harness | Surveyed; interaction model noted, nothing ported yet. |
| Decepticon | ~28.5k | Apache-2.0 | Autonomous red-team agent framework | Surveyed; candidate for later methodology review. |
| RedAmon | ~4k | MIT | AI red-team / attack-surface automation | Surveyed; nothing ported yet. |
| Nebula | ~1.2k | BSD-2-Clause | LLM-assisted pentest CLI | Surveyed; nothing ported yet. |

## What was fused in batch 1

### Shannon → `skills/whitebox-exploit-*` (AGPL-3.0 → AGPL-3.0)

Shannon's per-class exploit agents run on a strict proof standard:
assume false until proven, level-3 demonstrated impact is the reporting
threshold, a working defense is a false positive (not "blocked"), and
"blocked" is reserved for external operational constraints. That
methodology — proof levels, stage workflow, evidence checklist,
exhaustion-before-classification — is distilled into six skills
(injection, auth, authz, ssrf, xss, misc), rewritten around ARTEX's
fact/finding/traffic tools. Shannon's pipeline mechanics (queues,
deliverable files, template includes, its own task-agent scripting
protocol) were deliberately not carried over. Each skill carries its
attribution header.

### Strix → `skills/owasp-top10-coverage` (Apache-2.0 → AGPL-3.0)

Strix's OWASP Top 10 skill contributes the 2025 taxonomy framing and,
most valuably, its **coverage-honesty table**: which categories an agent
can strongly test (A01/A02/A05/A07), which only partially
(A03/A04/A06/A08/A10), and which not at all from outside (A09 logging &
alerting). Rewritten as a planner/worker checklist with ARTEX skill
routing; all Strix product commands removed. Apache-2.0 attribution is
in the skill header; note Apache-2.0 patent grant terms travel with the
adapted material.

## Documented, not bundled: HexStrike as an external MCP

HexStrike is an MCP server (`hexstrike_mcp.py`) fronting a local HTTP
tool server (`hexstrike_server.py`, default port 8888) that shells out
to 100+ installed security tools. ARTEX already has an MCP client
(stdio / HTTP / SSE, servers managed in the UI/DB), so integration is
configuration, not code. In ARTEX's MCP server management, add:

```json
{
  "name": "hexstrike-ai",
  "transport": "stdio",
  "command": "python3",
  "args": ["/path/to/hexstrike_mcp.py", "--server", "http://127.0.0.1:8888"],
  "enabled": false
}
```

Risks and required posture:

- **Tools execute on the host running `hexstrike_server.py`**, outside
  ARTEX's per-task sandbox. Whoever can call the MCP tools effectively
  gets shell-adjacent execution on that host. Run it on a disposable,
  isolated machine/VM, bind it to localhost only, and never expose
  port 8888.
- **HexStrike has no scope concept.** Target restrictions, approval
  gates, and rules of engagement must be enforced on the ARTEX side
  (scope rules + intercept/guard approval) before any tool call is
  allowed through. Treat every HexStrike tool as untrusted-input
  execution.
- **Default off.** Ship `enabled: false`; an operator enables it per
  engagement, with the target scope written down first. Tool output is
  `tool_output` evidence at best — findings still require ARTEX-side
  proof and traffic binding.
- MIT license permits this use; the risk is operational, not legal.

## PentAGI: reflector landed, memorist still design-only

PentAGI (Go, MIT) is architecturally the closest cousin. Its roles are
borrowed as *design*, not code:

- **Reflector — landed** (`agent/reflector.go`). PentAGI's reflector is a
  tool-call corrector: when an agent answers in plain text instead of
  structured tool calls, it drags the agent back. ARTEX already re-ran
  thinking-only idle turns, but a worker finishing normally with zero
  write-backs still had its intent marked done and its text conclusion
  lost. Now such a run gets up to 2 correction rounds on the same session
  (`shouldReflect`/`reflectorPrompt`), forcing a `record_fact` /
  `insert_assets` / `report_finding` write-back or an explicit negative
  conclusion. Deliberate difference: the correction is honestly labeled
  【写回纠偏】 as a system message, never impersonating the operator.
  Human-message replies are exempt (pure text can be legitimate there).
- **Memorist + pgvector long-term memory** — a specialist agent owning
  retrieval from a vector store of past engagement knowledge, so
  executors query memory instead of carrying it all in context. ARTEX
  already runs on Postgres; a pgvector-backed fact/finding recall layer
  is the natural equivalent if cross-task memory is ever wanted.

No PentAGI code or prompt text is ported; its template system and agent
graph differ enough that borrowing the roles is cleaner than adapting
the implementation. Memorist/pgvector remains design borrowing only.

## License compatibility summary

| Source license | Into AGPL-3.0 ARTEX | Obligation |
|---|---|---|
| AGPL-3.0 (Shannon) | Yes | Same license; keep attribution + source availability. |
| Apache-2.0 (Strix, Decepticon) | Yes | Keep copyright/license notices; patent grant noted. |
| MIT (PentAGI, HexStrike, PentestGPT, RedAmon) | Yes | Keep copyright/license notice. |
| BSD-2-Clause (Nebula) | Yes | Keep copyright/license notice. |

Anything copyleft-incompatible, unlicensed, or of unclear provenance is
survey-only: read for ideas, never adapted into the tree.
