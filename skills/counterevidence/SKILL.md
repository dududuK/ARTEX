---
name: counterevidence
description: "Invoke before report_finding and whenever closing a candidate, to actively hunt for the evidence that would refute it: alternative explanations, the named control that would make it safe, and whether the candidate is confirmed, ruled out, or an open proof gap. Complements triage-validation (worth reporting?) and finding-verification (independent re-check); this skill owns the refutation pass and closure discipline."
---

> Distilled from usestrix/strix `skills/analysis/counterevidence.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# Counterevidence (try to kill your own finding first)

Proving a bug is real is half the job. The other half — proving a
candidate is *not* real, or honestly admitting you could not settle it —
is where false positives and false negatives both come from. Run this
pass on every candidate you open, from a scanner, a code read, a crawl,
or a hunch, **before** `report_finding`.

## Division of labor

- **`triage-validation`** decides whether a candidate is worth reporting
  at all (usable impact, real victim, duplicate, chain-required).
- **`finding-verification`** owns independent re-checking: the verify_*
  deterministic tools, `finding_auto_verify`, the retester verdict.
- **`evidence-hygiene` / `finding-evidence`** own the artifacts and
  proof binding (`bind_finding_traffic`, verbatim quotes).
- **This skill** owns the refutation attempt and how a candidate is
  closed. Triage asks "is it worth it?"; counterevidence asks "what
  would make it false, and did I actually look?"

## Three closure states — no fourth

Every candidate ends in exactly one. "I moved on" is not one of them.

1. **Confirmed** — working PoC, or a complete source → control → sink →
   impact trace plus evidence the path is reachable. File it with
   `report_finding`, bind the traffic, state what counterevidence you
   checked and why it does not neutralize the finding.
2. **Ruled out** — you can name the *specific control* that makes it
   safe, at a specific location, and you checked it runs on the
   attacker's path: "safe because `<control>` at `<file:line or
   observed behavior>` `<does what>` before `<sink>`, on every reachable
   path." Cannot complete that sentence? Not ruled out.
3. **Open proof gap** — plausible, not confirmed, no named control
   rules it out. Record it with `record_fact` (candidate, what is
   missing, what would settle it) so the planner and later workers
   inherit it instead of rediscovering or silently dropping it. Never
   relabel a proof gap as ruled out to tidy the worklist — that is how
   real bugs get missed.

## The refutation pass (before filing)

1. **Argue the other side.** Build the strongest case that this is not
   exploitable, or not as severe as you think: the guard you may have
   missed, the deployment context that constrains it, the precondition
   you assumed. Spend real effort; a token glance finds nothing.
2. **Name the falsifier.** Write down the one observation that would
   kill the finding ("if the ownership check runs in middleware X, this
   is dead") and go look for exactly that.
3. **Alternative explanations.** For every observed effect, list at
   least one benign cause (caching, your own session state, a generic
   error page, rate limiting, the control working as designed) and the
   test that distinguishes it from exploitation.
4. **Control/probe discipline.** Where a verify_* tool exists
   (`verify_sqli`, `verify_ssti`, `verify_path_traversal`,
   `verify_xxe`, `verify_authbypass`), its baseline/control/probe
   sequence *is* the refutation attempt: baseline shows normal behavior,
   control shows the benign variant succeeds, probe shows the attack
   variant differs. A probe hit without a clean control is a candidate,
   not a confirmation. No verify_* tool for the class? Build the same
   three requests by hand and keep them in traffic for
   `bind_finding_traffic`.
5. **Record what you checked.** In the finding summary, state the
   counterevidence examined — "no validation, WAF, or authz check found
   on this path; tested authenticated and unauthenticated" — not just
   "none". If a real constraint exists, say what it is and why the
   finding survives it (or downgrade per `severity-calibration`).

## What does NOT rule out a candidate

- **Generic trust in a library/framework.** "The ORM handles it / the
  framework escapes this" is not counterevidence. Confirm *that* call,
  with *those* arguments, in *that* context. Escapers are
  context-specific: HTML escaping does nothing in a JS or attribute
  context; a SQL identifier quoter is not a value quoter; a path joiner
  is not a containment check.
- **A control on a different path.** Middleware or a guard on the common
  route does not protect a sibling route, internal caller, batch/async
  job, or admin alias reaching the same sink. Check the specific path.
- **A control at the wrong time.** Validation before a redirect,
  canonicalization after the path is materialized, ownership check after
  the object was fetched and returned — ordering bugs, not controls.
  The control must run before the dangerous effect.
- **A control that can fail open.** Flags set inside a try/except that
  swallows failure, parser features a caller can override, allow-lists
  empty by default. The candidate stays alive.
- **A safe sibling.** One correctly guarded call site says nothing about
  the others. Never let a safe instance close a vulnerable one, and
  never collapse reachable instances into one candidate (see
  `source-aware-discovery`).
- **Missing information.** "Couldn't find a caller / tell if deployed /
  get credentials / stand up the service" is an open proof gap, not
  proof of safety. Absence of evidence is not evidence of absence.
- **Operator configurability.** "Could be configured away / documented
  feature / off by default" is not a control. What ships and is
  reachable is what matters.
- **Being internal / authenticated-only.** That reduces severity; it
  does not make the finding unreal. Downgrade, don't delete.

## What DOES rule out a candidate

- You executed the attack, it demonstrably failed, and you understand
  *why* (not merely "got a 403").
- You can point at the control and show it runs on every
  attacker-reachable path, before the effect, with no fail-open branch.
- The sink is inert in this context and you can say what makes it inert.
- The input is not attacker-controlled, traced to a trusted origin —
  not assumed.

Negative controls strengthen a ruled-out: the payload that *should*
work if the bug were real is blocked, while a benign variant succeeds.
That separates "the control works" from "the endpoint is broken for
unrelated reasons". Keep both exchanges in traffic; `traffic_search`
should find them when the planner audits the closure.

## Confidence honesty

- Working PoC against the live target: high confidence.
- Complete static trace you could not execute: at best medium, and the
  summary must name the missing runtime proof. A static-only finding is
  still reportable when you can name input, path, missing/broken
  control, and effect — with the gap stated, and the planner labeling
  it unverified until `finding_auto_verify` / retester settles it.
- Scanner hit with no trace, "this pattern is usually dangerous", or no
  identified attacker-controlled input: not a proof gap — a non-finding.
  `record_fact` at most.

State what would move the severity ("unauthenticated internet exposure
confirmed → critical") so `severity-calibration` and the retester know
what evidence to look for.
