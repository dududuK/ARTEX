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
| [usestrix/strix](https://github.com/usestrix/strix) | ~83k | Apache-2.0 | Python, autonomous agents + Docker sandbox, consumer skills | **Fused:** OWASP coverage skill (batch 1) + analysis methodology 4-pack + framework/technology selection + threat_model tools + SARIF export (below). |
| [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) | ~55k | AGPL-3.0 | TypeScript, white-box pipeline: recon → vuln analysis → per-class exploit agents → report | **Fused (batch 1):** six proof-based exploit-verification skills. |
| [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) | ~37k | MIT | Go multi-agent (primary/coder/pentester/reflector/memorist…), pgvector long-term memory | **Reflector landed** as write-back correction (`agent/reflector.go`); memorist/pgvector design borrowing only (see below); no code ported. |
| [0x4m4/hexstrike-ai](https://github.com/0x4m4/hexstrike-ai) | ~17k | MIT | Python MCP bridge exposing 100+ security tools to an LLM client | **Documented as optional external MCP** (below); not bundled, not enabled by default. |
| PentestGPT | ~17k | MIT | Python, interactive pentest assistant / benchmark harness | Surveyed; interaction model noted, nothing ported yet. |
| Decepticon | ~28.5k | Apache-2.0 | Autonomous red-team agent framework | Surveyed; candidate for later methodology review. |
| RedAmon | ~4k | MIT | AI red-team / attack-surface automation | Surveyed; nothing ported yet. |
| Nebula | ~1.2k | BSD-2-Clause | LLM-assisted pentest CLI | Surveyed; nothing ported yet. |
| [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) | ~41k | MIT (code) / CC BY 4.0 (content) | 88 Claude Code skills, hunt-* per vulnerability class | **Fused (batch 2):** 12 selected skills distilled (below). |
| [xalgorix/xalgorix](https://github.com/xalgorix/xalgorix) | ~1.8k | Apache-2.0 | Go agent, 330 skills in 17 categories, independent verifier re-exploits findings | **Verifier landed:** auto-verify switch + `skills/finding-verification` + 5 deterministic verify_* tools (below). Skill categories still pending. |
| [openhackai/OpenHack](https://github.com/openhackai/OpenHack) | ~6.5k | AGPL-3.0 | TypeScript harness; second agent reproduces each finding, proof script executed | **Verifier landed** (independent reproduction + three-state verdict, below); proof-script execution not ported. Self-reported benchmark vs ARTEX/Strix is not reproducible (scoring harness unpublished) — figures discounted. |
| [1clawAI/redclaw](https://github.com/1clawAI/redclaw) | ~23 | AGPL-3.0 | Rust, Ed25519-signed scope enforced at planner / tool gate / egress / target gate; agent red-team suite | Design note only (signed scope); too new/small to port. |
| [aels/redcat](https://github.com/aels/redcat) | ~419 | NOASSERTION | Hypothesis-driven harness, 1,687 skills aggregated from 112 upstream repos | **Not ported:** license unclear and aggregated provenance uncontrolled; methodology noted only. |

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

### Strix analysis → `skills/{counterevidence,severity-calibration,fix-verification,source-aware-discovery}` (Apache-2.0 → AGPL-3.0)

Strix grew to ~79 internal skills; its four analysis-methodology skills
fill gaps ARTEX's verifier stack did not cover, distilled and rewritten
around ARTEX tools (record_fact / report_finding / bind_finding_traffic,
verify_* tools, finding_auto_verify, retester three-state verdict):

- **counterevidence** — refutation pass before filing; three closure
  states (confirmed / ruled out by named control / open proof gap
  recorded as a fact, never silently dropped).
- **severity-calibration** — grade anchors for report_finding's
  severity field across impact scope, reachability, preconditions, and
  data sensitivity; downgrade-don't-delete; high/critical checklist.
- **fix-verification** — after-the-fix judgment: original-PoC replay,
  benign control, bounded bypass variants, sibling/regression surface,
  reproduced/fixed/inconclusive standard; plus gates for proposing a
  concrete patch in a report.
- **source-aware-discovery** — white-box enumeration order
  (entrypoints → root controls → sinks), instance discipline, and
  per-family sweeps; owns ordering, not per-class proof.

Not ported from Strix: vulnerability-class skills (overlap hunt-* /
whitebox-exploit-*), tooling skills (already covered), finding dedupe
(ARTEX finding_cases is finer), telemetry.

### Strix frameworks/technologies → `skills/{framework-*,tech-*}` (Apache-2.0 → AGPL-3.0)

Nine per-stack check-surface skills distilled from Strix's
`skills/frameworks/` and `skills/technologies/`, rewritten around
ARTEX tools (traffic_search / record_fact / verify_* /
bind_finding_traffic / report_finding) with a uniform structure:
fingerprint, dangerous defaults, reachability-ordered checklist,
tooling, false positives. They own each stack's seams and default
traps; generic per-class methodology stays with hunt-* /
whitebox-exploit-* / api-security. Visibility: pentest/worker only.

- **framework-springboot** — Actuator/H2 exposure, filter-chain
  ordering and coverage, method-security proxy gaps, DTO
  over-binding, Spring Data REST exports, Jackson polymorphism, SpEL.
- **framework-django** — DEBUG/settings leakage, DRF permission-class
  gaps, serializer mass assignment, ORM raw-query escapes, admin,
  Channels parity, SECRET_KEY/session issues.
- **framework-nextjs** — middleware-only authorization bypass,
  Server Actions as public endpoints, RSC/flight leakage, cache
  boundaries, `__NEXT_DATA__` over-fetching, image-optimizer SSRF,
  Edge/Node divergence.
- **framework-nestjs** — guard decorator-stack gaps, `@Public()`
  metadata overreach, ValidationPipe whitelist/nested bypass,
  serialization leaks, transport parity (HTTP/WS/microservice).
- **framework-fastapi** — dependency-injection auth gaps (Depends vs
  Security, token presence as auth), production docs exposure,
  Pydantic extra-field/coercion abuse, mounted sub-app bypass.
- **tech-auth0** — callback/origin allowlists, audience/scope/
  permissions non-enforcement, Rules/Actions claim injection,
  Organizations boundary, MFA step-up bypass, Management API exposure.
- **tech-firebase** — Firestore/Realtime/Storage rules gaps, both
  Storage front doors (rules vs GCS IAM/ACL), Functions trusting
  client identity, App Check is not authorization.
- **tech-supabase** — RLS per-operation gaps, PostgREST over-fetch,
  SECURITY DEFINER RPCs, secret/service_role key exposure, Edge
  Functions, Realtime/GraphQL parity.
- **tech-grafana-prometheus** — anonymous/default-cred access,
  data-source proxy SSRF pivots, backend credential harvesting,
  Prometheus inventory leakage, version→CVE matching, silencing.

Skipped from Strix technologies: electron (ARTEX has electron-fuses),
llm_applications (ai-app-security), active_directory
(ad-network-audit).

### Strix threat_model → `set/get/amend_threat_model` tools + `skills/threat-modeling` (Apache-2.0 → AGPL-3.0)

Strix's run-scoped shared threat model, landed as real tools rather
than a prompt convention: `task_threat_models` table keyed by
(task_id, normalized target identity — `scheme://host:port` or cleaned
path), four required sections (overview / trust boundaries / attack
surface / severity calibration, English or Chinese headings), 400-char
floor / 512KB cap, overwrite refused unless `replace=true`, amendments
append-only with author+time (80-char floor, cap 40, row-locked).
Bound to planner/worker/mainagent by default via the tool catalog;
assembly injects the baseline guidance only when the agent holds the
tools. The `threat-modeling` skill teaches section content and the
division of labor with severity-calibration / counterevidence.
Parity follow-up: git repository identity (checkout path, subdirectories
and every clone spelling — scp/ssh/https, `.git` suffix — converge on
one key), snapping agent spellings onto the task's declared targets
(`task_scope` manual/agent rows; empty target defaults to a sole
declared target, errors listing several), amendments reading note on
get, and the mandatory closing review (fold amendments into the body
via `replace=true` before finishing) in both guidance and skill.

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

## What was fused in batch 2

### Claude-BugHunter → `skills/hunt-*` + hygiene/triage (CC BY 4.0 → AGPL-3.0)

Twelve of its 88 skills, distilled and rewritten for ARTEX tools
(attribution in each file; Claude Code and bug-bounty-platform workflow
removed):

- Hunting methodology per class: `hunt-idor`, `hunt-jwt-crypto`,
  `hunt-oauth`, `hunt-race-condition`, `hunt-http-smuggling`,
  `hunt-graphql`, `hunt-ssti`, `hunt-xxe`, `hunt-file-upload`,
  `hunt-business-logic`. These cover the black-box hunting surface;
  batch 1's `whitebox-exploit-*` skills cover white-box proof. Both
  share the same standard: no exploit, no report.
- `evidence-hygiene` (evidence quality: redaction, minimality,
  freshness, cleanup) and `triage-validation` (pre-report verdict:
  true/false positive, duplicate, impact) complement the existing
  `finding-evidence` skill, which owns binding evidence to findings.

### Noted for later evaluation

- **Xalgorix / OpenHack verifier pattern — landed:** ARTEX already had
  manual retests (retester agent, reproduced/fixed/inconclusive); the gap
  was findings counting as confirmed without independent re-verification.
  Now: `finding_auto_verify` setting (default off) auto-launches a retest
  session on every `report_finding`, `skills/finding-verification` carries
  the control/probe + proof-definition methodology, and planner/reporter
  guidance requires labelling unverified findings 未复核. OpenHack's
  proof-script execution not ported.
- **Deterministic verify_* tools — landed:** five marker-level
  confirmation tools in `agent/verify_tools.go` (`verify_sqli`,
  `verify_ssti`, `verify_path_traversal`, `verify_xxe`,
  `verify_authbypass`), distilled from Xalgorix's verifier design:
  bounded baseline/control/probe sequences (≤6 requests), verdict
  confirmed / not_confirmed / inconclusive, requests traverse the
  recording proxy (netguard direct fallback), covered by intercept
  defaults. Not implemented, by design: `verify_csrf` (state-changing),
  `verify_xss` (needs a browser to prove execution), `verify_oob`
  (callback infrastructure), `verify_timing` (jitter-prone).
- **RedClaw signed scope:** Ed25519-signed authorization enforced at
  four points. Recorded as a design reference for scope hardening.
- **RedCat:** not ported — NOASSERTION license over content aggregated
  from 112 repos is uncontrolled provenance.

## License compatibility summary

| Source license | Into AGPL-3.0 ARTEX | Obligation |
|---|---|---|
| AGPL-3.0 (Shannon) | Yes | Same license; keep attribution + source availability. |
| Apache-2.0 (Strix, Decepticon, Xalgorix) | Yes | Keep copyright/license notices; patent grant noted. |
| MIT (PentAGI, HexStrike, PentestGPT, RedAmon) | Yes | Keep copyright/license notice. |
| BSD-2-Clause (Nebula) | Yes | Keep copyright/license notice. |
| CC BY 4.0 content (Claude-BugHunter) | Yes | Attribution in each adapted file; indicate changes. |
| NOASSERTION / aggregated (RedCat) | **No** | Survey only; provenance uncontrolled. |

Anything copyleft-incompatible, unlicensed, or of unclear provenance is
survey-only: read for ideas, never adapted into the tree.

### Strix SARIF → findings export `format=sarif` (Apache-2.0 → AGPL-3.0)

SARIF 2.1.0 export on the existing findings-export endpoint
(`server/finding_sarif.go`, design distilled from Strix
`strix/report/sarif.py`): one rule per VulnClass (CWE tag inferred from a
keyword table, never guessed), one result per finding with severity→level
mapping, asset-URL locations (logical-location fallback), stable
`partialFingerprints` for GitHub code-scanning dedup, and properties
carrying disposition status plus the latest retest verdict — findings
without a verdict are labeled `unverified`, never confirmed. Report
bodies and traffic evidence are not embedded (truncated message,
reference ids only). Export dialog gains a SARIF format option.
