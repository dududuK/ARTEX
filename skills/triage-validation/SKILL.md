---
name: triage-validation
description: "Invoke before reporting any candidate finding, and before labeling severity, to decide whether it is a true positive worth reporting, a false positive, a duplicate/known behavior, or a primitive that needs a chain. Runs the gate questions, the layer-ordering and two-account checks, and the pre-severity test. Binding proof to the finding is finding-evidence's job; redacting the artifacts is evidence-hygiene's."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Triage validation (kill weak findings before they cost credibility)

Most candidates should die here. A primitive, status code, or
plausible story is not a vulnerability until attacker-usable impact
is demonstrated. This is the decision layer — true positive, false
positive, duplicate/known, chain-required, not worth reporting, and
at what severity — run before `report_finding`, never after it.

## Division of labor

- **`finding-evidence`** owns proof mechanics: `record_fact` vs
  `report_finding`, binding real traffic with `bind_finding_traffic`
  (located via `traffic_search`), verbatim quotes, goal proof.
- **`evidence-hygiene`** owns the artifacts: redaction, minimization,
  freshness, cleanup.
- **This skill** owns the verdict and the grade. Passing triage does
  not create evidence; clean evidence does not pass triage.

## The gate questions — in order, one failure stops the finding

1. **Usable right now?** Write the attack as concrete steps: setup
   (no account / own account / second account), the exact request,
   the exact data or state obtained, the real-world consequence, the
   cost in time and money. If step two cannot be written as a real
   request you have actually sent, it is a hypothesis — `record_fact`,
   not a finding.
2. **Real impact, real victim?** Name what the attacker walks away
   with and who loses it: another user's data, money, entitlement,
   account control. "Technically possible", self-only effects, and
   non-sensitive disclosure without a use are downgrades or kills.
3. **In scope, right asset?** Root cause in an authorized asset —
   not a third-party service the target merely uses, not an
   out-of-scope environment. Out of scope kills it however real;
   record the observation and stop.
4. **Realistic preconditions?** "Admin can do X" is not a flaw;
   "non-admin can do what only admin should" is. Physical access,
   a compromised victim, or more than two simultaneous unlikely
   preconditions kill or sharply downgrade.
5. **Already known or intended?** Check the engagement's prior
   findings, disclosed/known-issue material available to you,
   changelogs, and docs. Documented behavior and exact duplicates
   are killed as findings (note the duplicate relationship in a
   `record_fact`); a variant with new impact is a new candidate.
6. **Impact proven beyond the primitive?** Status-code change,
   reflection, DNS callback, error message, or field presence alone
   proves a primitive. Reporting requires the demonstrated effect:
   the other account's data in your response, the internal response
   body, the state actually changed. No exploit, no report.
7. **Known-invalid class without a chain?** Missing headers/flags,
   banners, introspection alone, wildcard CORS without credentialed
   exfiltration, open redirect alone, self-XSS, clickjacking without
   a sensitive action, logout CSRF: not findings standalone. They
   count only with a demonstrated chain (redirect → OAuth code
   theft, CORS → credentialed PII read, rate-limit bypass → OTP
   brute force) — prove the chain, grade its end impact.

## Two traps that manufacture false positives

- **Layer ordering.** A validation error to a malformed body does not
  prove auth was passed: parsers, sanitisers, WAFs, and CDNs often
  reject input before auth runs. Re-send the simplest well-formed
  body; only that response locates the auth layer. Input-shape errors
  mean a parser; a domain-field error persisting on a well-formed
  body is a real signal. A body byte-identical to baseline under a
  different status code is policy, not a leak — diff bodies, not
  codes, and use unique markers so collisions cannot fake a hit.
- **One-account access claims.** Broken-access-control at high
  severity needs two test identities: from attacker A, read or modify
  victim B's test object and show B's marker in A's response. "I
  changed the id and got no 403" is a primitive. Unauthenticated
  endpoints are the exception — the public is the attacker.

## Pre-severity gate

Before writing high or critical, answer in one line each: full chain
validated, or one primitive in the middle? What exactly does the
attacker walk away with? Reproduced end to end at least twice
(discovery + evidence capture)? Any check — signature, audience,
inheritance, approval — still gating the chain? For blind classes, a
conclusive non-destructive proof (callback to your listener, internal
data returned, bounded safe output)? Any "not yet" caps severity at
what was demonstrated. Grade the proof you have, state the reasoning,
not just a score.

## Kill-fast and retraction discipline

- Cannot fill in question 1 in a few minutes, or thirty minutes of
  proof attempts with no reproducible effect: park it as a
  `record_fact` and move on. More evidence is the only way back
  through the gate.
- A candidate that stops reproducing is retracted explicitly, never
  silently dropped: original signal, disproving observation, why it
  looked real (marker collision, policy oracle, single-sample
  timing, status-only confidence). Negative conclusions get the same
  `record_fact` care as positive ones.
- Do not merge separate bugs into one inflated report or borrow a
  sibling finding's credibility: every candidate runs the gate fresh.

## Verdicts

- **Report:** all gates pass, impact demonstrated, severity graded
  on proof — hand to `finding-evidence` for `report_finding` and
  `bind_finding_traffic`.
- **Primitive / chain-required:** real but incomplete — `record_fact`
  naming the missing step or chain link.
- **False positive / known / duplicate / out of scope:** killed, with
  disproving or matching evidence recorded.
- **Downgrade:** real, but only a lower grade is supported — report
  at the honest grade or not at all.

## Pre-report checklist

- [ ] Attack written as sent requests; impact and victim named
- [ ] Scope, preconditions, known/duplicate status checked
- [ ] Well-formed-body and body-diff checks done where relevant
- [ ] Two-account proof for access-control claims; chain proven
      end to end for conditionally-valid classes
- [ ] Severity justified by demonstrated impact, reproduced twice
- [ ] Retractions and negative results recorded, not dropped
