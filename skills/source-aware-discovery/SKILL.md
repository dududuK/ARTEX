---
name: source-aware-discovery
description: "Invoke at the start of white-box/grey-box work when source is available, to decide discovery order and candidate granularity: enumerate entrypoints, root controls, and sinks; keep reachable instances separate; sweep whole families instead of stopping at the loudest issue. Owns what to enumerate and in what order; codeaudit/greybox-source own audit mechanics and whitebox-exploit-* own per-class proof."
---

> Distilled from usestrix/strix
> `skills/analysis/source_aware_discovery.md` (Apache-2.0), rewritten
> for ARTEX tools. Authorized targets / own environments only; nothing
> here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Source-aware discovery (enumerate before you exploit)

Reading code for bugs fails two ways: collapsing many real instances
into one candidate, or stopping at the loudest issue and never sweeping
the family around it. This skill decides *what to enumerate and in what
order*; proving exploitation is `whitebox-exploit-*` / hunt-* work.

## Division of labor

- **This skill**: discovery order, candidate granularity, family sweeps,
  location labeling. Output is a ranked candidate list with evidence
  preserved, recorded via `record_fact` as you go.
- **`codeaudit` / `greybox-source` / `third-party-code-review`**: audit
  mechanics for a codebase or dependency in hand.
- **`whitebox-exploit-*`**: per-class proof once a candidate is chosen
  (proof levels, reporting threshold).
- **`counterevidence`**: how each candidate is eventually closed.
  Severity comes later still (`severity-calibration`) — discovery
  decides plausibility, not grade.

## Discovery order

1. **Entrypoints first.** Routes, handlers, resolvers, mutations, jobs,
   webhook/callback endpoints, import/restore paths, protocol parsers.
   For each: who can reach it (unauthenticated / user / role / internal)
   and what input they control. An unreachable sink is a fact, not a
   candidate.
2. **Root controls next.** The reusable guard, filter, resolver,
   allowlist, or validator each entrypoint relies on. The most common
   discovery error is anchoring on the dramatic sink and missing the
   broken control behind it: when the filter is what's wrong, that line
   is the candidate; the transport reaching it proves reachability, it
   does not replace it.
3. **Sinks last.** Query execution, command runners, file writes,
   outbound requests, deserialization, template evaluation, state
   changes. Trace entrypoint → control → sink per candidate; a sink
   with no traced entrypoint is inventory, not a finding.
4. **Rank by reachability × impact**, hand candidates to per-class
   skills in that order, and record the full enumeration (clean families
   included) as facts — reviewed-and-clean must differ from unvisited.

## Instance discipline

- **One root cause is not one candidate.** A dangerous helper with six
  call sites, four independently reachable, is four candidates — each
  with its own source, closest control, and line. A reader must be able
  to fix them individually.
- **Do not collapse distinct proof tuples sharing a route.** Command
  execution, SSRF, path write, parser abuse, and authz bypass on one
  endpoint are separate findings when sink, broken control, or impact
  differ. Sharing a URL is not sharing a bug.
- **Keep wrapper and helper both visible.** The wrapper proves
  reachability; the helper is where the fix goes. Losing either makes
  the finding unactionable.
- **A safe sibling proves nothing about the others.** A parameterized
  query three lines above a concatenated one proves the developer knew
  better, not that the concatenated one is safe.
- **Label every location**: entrypoint, root control, sink, or concrete
  implementation. Unlabeled multi-location findings force the reader to
  re-derive your analysis.
- **Duplicated controls are separate candidates.** The same filter
  copied across packages: fixing one leaves the others live. Same for
  branch transforms (append, wildcard, fallback, copy-from,
  default-value) narrowing a shared validator — the branch predicate is
  its own location. Read the specialized helper in subclasses, not just
  the top-level override.

## Family sweeps — find one, sweep all

- **Deserialization / XML parsers**: every registered codec, converter,
  container handler, parser factory/reader/validator independently. A
  top-level parser finding does not close a codec that recursively
  re-invokes type resolution; best-effort hardening (secure-processing
  flag, swallowed `setFeature` failure) suppresses nothing.
- **Archive extraction / import / restore**: per operation keep member
  name, destination join, containment check, and write call visible.
  Containment must be per-entry *before* the write, including symlink,
  hardlink, and recursive-copy paths. "The stdlib normalizes paths" is
  not containment evidence.
- **Path-sensitive file operations & static serving**: restore, import,
  export, backup, copy, move, download, open — each separately, with
  decode/join/normalize/canonicalize lines visible. For static serving
  the candidate is the allow/match/canonicalize line, not a safer
  sibling handler.
- **Outbound requests**: URL importers, webhook/callback clients,
  preview fetchers, redirect-following clients. Enumerate each
  attacker-controlled destination and its closest allow/deny/redirect
  control; "intended feature" and "operator-configured filter" do not
  drop the row.
- **Command/action runners**: every attacker-controllable argument type
  and execution mode; a denylist covering three types says nothing
  about no-op branches still rendering into a shell string. Frontend
  widget constraints are not controls.
- **Query APIs** (SQL/NoSQL/LDAP/XPath) and **structured patch/edit
  APIs**: user-facing, insert-only, or a later business check suppresses
  nothing (record the check as counterevidence); enumerate patch
  operations (add/remove/replace/move/copy/test) individually.
- **Auth state machines**: the line installing/reusing a principal,
  credential, token, or session after a transition (pre-auth →
  authenticated, TLS upgrade, redirect, assertion consumption, IdP
  handoff). Missing rebind authenticates the wrong identity.
- **SSO/SAML/federation**: response/assertion validators distinct from
  claims authorizers; assertion selection, indexing, DOM access,
  cloning, signed-object lookup, subject confirmation, recipient,
  audience, destination, ACS URL, issuer binding each decide *which*
  assertion is trusted. Watch the validated-vs-consumed mismatch: a
  validation loop setting a `foundValid` flag, then a separate
  fixed-index/clone/re-serialization path consuming a different object.
- **Realms/authenticators**: enumerate concrete implementations (LDAP,
  Kerberos, PAM, SAML, OAuth/OIDC, custom) before promoting a generic
  auth finding; bind/rebind lines stay visible.
- **Self-service update routes**: the guard comparing requested vs
  persisted object; missing checks on identity/role/tenancy/recovery
  scalars let users rewrite their own security properties.
- **Protocol utilities & public callbacks**: version/capability/
  negotiation helpers (downgrade/confusion bugs), and webhook/status
  endpoints reading protected objects or mutating state — enumerate
  independently of nearby credential bugs.

## Cross-boundary inputs

Stored client/tenant/IdP/imported-config values are attacker-controlled
when later rendered, evaluated, parsed, or used for authorization —
given a plausible runtime path. Do not suppress because the writer
lives outside this repository; that requires evidence the value is
trusted-only. Deprecated/opt-in/documented-dangerous APIs likewise stay
candidates with the precondition recorded.

## The candidate bar

Worth opening: authz bypass, confused deputy, SSRF, path traversal,
injection with a real sink, cross-tenant exposure, unenforced sensitive
state change, trust-boundary escape. Not worth it: "could use more
validation" with no path, style complaints, cosmetic variants. Keep
reading until no distinct plausible candidate remains.
