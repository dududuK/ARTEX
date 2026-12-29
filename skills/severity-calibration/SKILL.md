---
name: severity-calibration
description: "Invoke when setting the severity field on report_finding (critical|high|medium|low), after reachability is established and the counterevidence pass is done. Calibrates the grade against impact scope, reachability, preconditions, and data sensitivity; prevents both inflation (rating the imagined worst case) and deflation (deleting constrained findings instead of downgrading them)."
---

> Distilled from usestrix/strix `skills/analysis/severity_calibration.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# Severity calibration (rate what you proved)

Severity is a conclusion, not an opening position. Calibrate **after**
reachability is established and the `counterevidence` pass is done —
never while the candidate is still a hunch. `triage-validation` decides
whether to report; this skill decides the grade written into
`report_finding`'s `severity` field (`critical|high|medium|low`).

## The test that matters

Before rating anything high or critical, ask: would this be accepted as
high/critical in serious audit or bug-bounty triage, by a team putting
its reputation on the line? If the honest answer is "only if you accept
a chain of assumptions", it is not high. **Rate the weakness you
proved, not the worst case you can imagine reaching from it.**

## The four calibration axes

Score the finding on each axis from evidence, not assumption:

1. **Impact scope** — one record, one user, one tenant, or all tenants?
   Read, write, or full control? Demonstrated breadth counts; "could
   iterate IDs" counts only if you showed iteration works (two-account
   check, second tenant, sample of records via bound traffic).
2. **Reachability** — internet-exposed, internal-only, or lab-only?
   Evidence of exposure (the route answered from your position) beats
   assumptions about deployment. Unknown exposure lowers *confidence*,
   not the severity floor — do not treat "couldn't confirm it's
   internet-facing" as "internal-only".
3. **Preconditions** — unauthenticated, any registered user, a common
   non-privileged role, a privileged role, admin/shell already held?
   User interaction required? A stolen secret required first? Each real
   precondition you confirmed moves the grade down; each one you merely
   assumed does not.
4. **Data sensitivity** — public data, internal metadata, other users'
   PII, credentials, signing keys, control-plane access? What the
   attacker actually walks away with, per the bound evidence.

## Grade anchors

**Critical** — realistic attacker gets decisive control or mass data
access, with evidence: unauthenticated RCE; RCE reachable by any user
on internet-exposed surface; full auth bypass or trivially forgeable
auth (unsigned tokens accepted, `alg: none`, signature unverified);
mass extraction of other users'/tenants' sensitive data; signing-key or
control-plane credential compromise; complete cross-tenant isolation
failure. Push factors: no auth, internet reachable, zero interaction,
wormable, all tenants rather than one.

**High** — authenticated RCE or RCE via a common role; privilege
escalation crossing a real trust boundary (user → admin, tenant →
tenant, read → write on protected objects); object-level authz failure
exposing/modifying other users' sensitive data at scale; injection
reaching real data; SSRF demonstrably reaching internal services, cloud
metadata, or credentials; reachable sensitive credential/PII exposure.

**Medium** — stored XSS in a limited context, reflected XSS needing
interaction; CSRF on a meaningful state change; authz gaps on
lower-value objects; information disclosure that materially aids a
further attack; the high-impact version blocked by a *confirmed*
constraint (internal-only, privileged role, narrow precondition).

**Low** — missing headers, cookie flags, verbose errors; self-XSS;
open redirect without credential/token leakage; rate-limiting or
enumeration without demonstrated impact; defense-in-depth gaps with no
reachable exploitation path. (ARTEX has no `info` grade: if it is below
low, it is a `record_fact`, not a finding.)

## Usually NOT high or critical

Each needs unusual, demonstrated circumstances to exceed medium:
self-XSS and clickjacking on non-sensitive actions; header/cookie/TLS
nits; open redirect alone; theoretical memory-safety with no reachable
attacker input; "could matter if chained with several unproven
assumptions"; anything already requiring admin, shell, or physical
access (the finding adds little); session weaknesses requiring the
attacker to already hold a victim secret — acquiring that secret is not
free, unless the *same* finding shows how to obtain it; enumeration
that only confirms an account, domain, or version exists.

## Downgrade, don't delete

A constrained finding gets a lower grade, not a silent drop.
Internal-only reachability, a required privileged role, a narrow
precondition: reduce severity and say so in the summary. Withholding a
real, proven, constrained bug helps no one; inflating it destroys
credibility for the next report. The planner aggregates grades across
the task — one inflated critical devalues every honest high beside it.

## Acceptance checklist for high / critical

All must hold; any failure drops a level:

- [ ] Attack path realistic and in scope — not lab-only, not dependent
      on an unproven prior compromise.
- [ ] Required attacker position is actually obtainable, and stated
      honestly in the summary (auth level, role, interaction).
- [ ] Impact material and demonstrated — broad/systemic read or write
      shown in evidence, not one record extrapolated.
- [ ] Counterevidence pass found no meaningful constraint, or the
      summary explains why the constraint does not hold.
- [ ] Reachability evidenced, not assumed from deployment guesses.
- [ ] You would defend this grade in a client debrief, with the bound
      traffic (`bind_finding_traffic`) open on the table.

## Writing it into the report

- Set `severity` from the anchors above; if your gut grade and the
  checklist disagree, re-examine the axes — usually impact scope or
  preconditions were scored optimistically. Fix the axis, not the
  conclusion.
- In the summary, state the grade's basis in one or two lines: attacker
  position, scope demonstrated, constraint found (if any), and what
  evidence would move the grade up or down. The retester and
  `finding_auto_verify` re-check existence, not grade — a wrong grade
  survives verification unless you wrote its basis down.
- Unverified findings keep their grade but must be labeled unverified
  by the planner until independently re-checked; do not pre-discount
  the grade for lack of verification — discount confidence instead
  (see `counterevidence`).
