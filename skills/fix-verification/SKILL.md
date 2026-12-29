---
name: fix-verification
description: "Invoke when retesting a finding after a fix (retester role or manual re-check) and when proposing a concrete code fix in a report. Covers original-PoC replay, bypass-variant checks, sibling/regression surface, legitimate-behavior preservation, and the reproduced/fixed/inconclusive verdict standard. Complements finding-verification (independent re-check of a fresh finding); this skill owns the after-the-fix judgment."
---

> Distilled from usestrix/strix `skills/analysis/fix_verification.md`
> (Apache-2.0), rewritten for ARTEX tools and the retester flow.
> Authorized targets / own environments only; nothing here overrides
> scope, the intercept/guard approval layer, or target-safety rules.

# Fix verification (is it actually fixed?)

A fix claim is a hypothesis. "The patch merged", "the vendor says
fixed", and "my one payload now gets a 403" are three different claims,
and only the last one is evidence — and even it is not enough. This
skill governs the judgment after a fix: retest methodology, the
three-state verdict, and what a proposed fix in a report must establish.

## Division of labor

- **`finding-verification`** owns independent re-checking of a *fresh*
  finding (verify_* tools, `finding_auto_verify`).
- **This skill** owns the *after-the-fix* judgment: same finding, later
  state of the target, verdict `reproduced` / `fixed` / `inconclusive`.
- **`counterevidence`** owns closure discipline; a "fixed" verdict is a
  closure and must meet its named-control standard.

## Judge in this order

1. The current state is correctly classified — still vulnerable, fixed,
   or unproven.
2. The fix closes the whole broken boundary, not just your payload.
3. Legitimate behavior still works.
4. Siblings and regression surface were checked.

Never trade an earlier property for a later one. A tidy patch that
leaves the boundary open is not fixed; a working fix that breaks the
feature will be reverted, and the vulnerability comes back with it.

## Retest procedure

1. **Replay the original PoC exactly.** Same request, same account
   position, same preconditions as the bound evidence
   (`traffic_search` / finding traffic). If the original effect still
   occurs → `reproduced`, bind the new traffic, done. Do not improvise
   a weaker variant and call its failure a fix.
2. **Run the control.** The benign variant that succeeded before must
   still succeed. If both attack and benign requests now fail, the
   endpoint may be down, moved, or rejecting everyone — that is
   `inconclusive`, not `fixed`. Where a verify_* tool covers the class,
   re-run it: its baseline/control/probe sequence distinguishes "control
   works" from "endpoint broken".
3. **Try bypass variants of the same class.** A fix that blocks your
   specific payload but not the input class is not a fix. Encoding
   variants, alternate parameter positions, sibling routes reaching the
   same sink, the same helper's other call sites. Keep it bounded:
   variants of the proven class, not a fresh hunt. Any variant that
   reproduces the effect → `reproduced` (note the variant; the root
   cause is the same finding, not a new one).
4. **Check the sibling surface.** Every route/handler/job that loads
   the same resource or writes the same state: does the invariant hold
   there too? Authentication on the mount is not authorization on the
   object. A sibling still open means the boundary is not closed —
   `reproduced` with the sibling named, or a separate finding if the
   sink/impact genuinely differs (see `source-aware-discovery`).
5. **Preserve legitimate behavior.** Exercise the legitimate workflow
   through the same boundary and check the final result, not just the
   status code. Note changed error shapes: a refusal that now
   distinguishes "exists but not yours" from "does not exist" leaks
   enumeration — record it as a regression fact even if the main fix
   holds.

## Verdict standard (retester three states)

- **`reproduced`** — this session actually observed the original
  vulnerability's key behavior (original PoC or a same-class variant),
  with traffic evidence bound. One success is enough; do not keep
  probing to make it "more reproduced".
- **`fixed`** — all of: original PoC fails *and you understand why*
  (named control, observed behavior), benign control still succeeds,
  bounded bypass variants fail, sibling surface checked. "Fixed"
  auto-updates the finding's disposition — it is the strongest claim
  the retester makes, so it carries the highest evidence bar.
- **`inconclusive`** — anything short of the above: missing credentials
  or login state, target unreachable, WAF blocking the retest itself,
  environment mismatch, evidence insufficient. One failed request never
  proves a fix. State exactly what is missing and what would settle it,
  so the next retest starts from your gap, not from zero.

When in doubt between `fixed` and `inconclusive`, choose
`inconclusive`. A wrong `fixed` closes a live vulnerability; a wrong
`inconclusive` costs one more retest.

## If you propose the fix in the report

A concrete patch suggestion is code a reviewer may apply verbatim.
Before attaching one, establish from the source, not assumption:

- The source → sink path and the attacker-controlled input.
- **The security invariant** in one sentence ("only the owning tenant
  may read this record"). Cannot state it? Cannot tell whether the
  patch enforces it — propose remediation in prose instead.
- The narrowest enforcement point, using the codebase's own validators
  and helpers before inventing new ones.
- The legitimate callers and what each sends today. Classify the
  change: *refuses only the attacker* (attach the patch), *needs an
  operator step* such as config/migration/rotation (attach, with the
  step first and its absence consequence stated), or *a legitimate
  caller must change* what it sends (do not attach a patch you cannot
  ship both sides of; write the migration plan instead). Cannot tell
  the class? Treat it as the last one.
- Coverage inventory: every entry in the sibling surface, each with
  the line that enforces the control after the patch. An entry without
  an enforcing line is named as left unfixed, with why.

Disqualifiers — withhold the patch and explain: closes the payload not
the class; sanitizes after the value was used, or in a helper other
callers bypass; relies on a caller flag or operator config; fails open
(check inside a swallowing try/except, allow on error); weakens auth,
authz, tenant isolation, validation, sandboxing, or logging; reads a
caller-controlled value where the stored record's value matters;
refusal leaks existence; drops a metric/log/audit event the old code
emitted. Also withhold when the fix needs a product/API compatibility
decision, or depends on an unverified claim about a system outside the
repository (client capability, proxy header, firmware) — that claim is
a question for the owner, not a foundation.

## Recording the outcome

- Bind retest traffic to the finding (`bind_finding_traffic`); verdict
  without traffic is an opinion.
- `record_fact` the closure basis: named control or observed behavior,
  variants tried, siblings checked, legitimate workflow result. The
  planner must be able to audit a `fixed` without re-running it.
- A fix that holds on the original route but leaves a sibling open is
  reported as such — partial closure stated plainly, never rounded up
  to fixed.
