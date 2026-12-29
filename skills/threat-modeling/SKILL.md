---
name: threat-modeling
description: "Invoke at task start before planning or testing a target, and whenever trust boundaries or severity calibration are disputed mid-task. Writes the shared per-target threat model (set_threat_model) that planner, workers, and mainagent all read (get_threat_model) and amend, so parallel agents judge reachability and severity against one baseline instead of re-deriving it."
---

> Distilled from usestrix/strix `tools/threat_model` design (Apache-2.0),
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Threat modeling (one baseline per target, shared by the task)

Parallel agents drift: each worker privately decides what counts as
crossing a boundary and what counts as critical, then findings arrive
with inconsistent reachability claims and severity grades. The fix is a
single written baseline per target, derived once and read by everyone.

- **Planner** (or the first worker on a target): `set_threat_model`
  before fanning out intents.
- **Every worker**: `get_threat_model` before testing; judge against
  the baseline, not a private re-derivation.
- **Anyone who learns better**: `amend_threat_model` with the evidence.
  Never overwrite the baseline to win an argument; `replace=true` is
  for a baseline that is wholesale wrong, and it clears amendments.

## The four required sections

Headings must be Markdown heading lines; English or Chinese both match
(`overview`/`概述`, `trust boundaries`/`信任边界`,
`attack surface`/`攻击面`, `severity calibration`/`严重度校准`).
Minimum 400 characters total — a baseline of platitudes is worse than
none, because it looks like alignment.

### Overview

What the target is, who operates it, what it is for, and who the
attacker in scope is (unauthenticated internet user? low-privilege
tenant? insider?). Name the assets that matter: data classes, money
movement, admin control, availability. If the attacker model is wrong,
every later judgment is wrong with confidence.

### Trust boundaries

Where trust changes hands: anonymous → authenticated, tenant → tenant,
user → admin, app → internal services, client-supplied → server-trusted.
For each boundary state what is supposed to enforce it (session check,
tenant scoping in queries, signature verification, network policy) and
what crossing it would prove. This section is what `counterevidence`
checks findings against: a "bypass" that crosses no named boundary is
usually a non-finding.

### Attack surface

Entry points grouped by boundary: public endpoints, authenticated APIs,
admin surfaces, file upload/import, webhooks/callbacks, background jobs
consuming untrusted input, third-party integrations. Note what is
deliberately out of scope. Order by reachability so planner intents
follow the same order workers would choose. For white-box tasks this
feeds `source-aware-discovery` ordering.

### Severity calibration

What critical/high/medium/low mean **for this target**, concretely:
which data or control, at which boundary, earns which grade in
`report_finding`. Anchor with examples ("unauthenticated read of any
tenant's invoices = high; authenticated self-only profile leak = low").
This is the per-target input to `severity-calibration`; without it,
grades are vibes. State preconditions that downgrade (needs victim
interaction, needs rare config) and facts that upgrade (internet-facing,
no auth, bulk data).

## What makes a model good

- **Falsifiable**: boundaries name their enforcement mechanism, so a
  worker can test the mechanism, not the slogan.
- **Specific to this target**: if the text would fit any web app, it
  aligns nothing. Names, roles, data classes, and endpoints belong in.
- **Honest about unknowns**: mark assumed boundaries as assumed.
  An amendment later upgrades them; a silent assumption poisons
  findings built on it.
- **Short enough to be read**: workers read it every run. Dense beats
  exhaustive; the cap is 512KB but the useful size is 1–4KB.

## Amendments

Append when evidence changes the picture: a boundary turns out to be
enforced elsewhere, a new surface appears (admin subdomain, mobile API),
calibration examples need a ruling. Each amendment (≥80 chars) states
what changed and the evidence — a traffic ID, a fact node, a verified
finding. Cap is 40 per model; hitting it means the baseline is stale
enough to re-derive with `replace=true`.

## Closing review (mandatory)

Before the planner declares the task complete or writes the final
report — every time, after workers have stopped — `get_threat_model`
each target and read the body **and its amendments** against what the
task actually established. The saved body is what people read after the
task; amendments left outside it are not shown to them.

- If any amendment exists, or the body is wrong, incomplete, or still
  calls something "inferred" that testing confirmed or disproved,
  rewrite the affected sections and `set_threat_model(replace=true)`
  with the full corrected document (this clears the amendments — make
  sure what they said survives in the new body).
- If the body already matches what was established, leave it as is.
- An amendment saying a boundary you called trusted is
  attacker-reachable is a finding about the model, not a footnote:
  fold it in and check whether findings graded against the old
  boundary need re-grading.

Target identity: web targets key by origin, repositories by their
remote — a checkout path (any subdirectory), `git@host:org/repo.git`,
`ssh://…` and `https://host/org/repo` spellings all resolve to one
model, and spellings snap onto the task's declared targets
(`task_scope`). With exactly one declared target, `target` may be
omitted on all three tools.

## Division of labor

- This skill owns the shared baseline. `severity-calibration` owns
  grading a specific finding against it; `counterevidence` owns
  trying to kill a finding before reporting, using the boundaries
  named here; `triage-validation` owns report-or-drop.
- The model is task-scoped and target-keyed (normalized origin or
  repository identity): a new task against the same host derives its
  own baseline rather than inheriting stale assumptions.
