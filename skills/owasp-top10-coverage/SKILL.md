---
name: owasp-top10-coverage
description: "Invoke when planning or reporting an OWASP Top 10 assessment in ARTEX: map work to OWASP Top 10:2025 categories, plan per-category coverage with the whitebox-exploit-* and audit skills, and state coverage honestly (strong / partial / not externally testable) instead of claiming a clean sweep. For planner coverage checks and worker task framing; findings still require live proof."
---

> Adapted from usestrix/strix `owasp-top-10-testing` skill (Apache-2.0),
> rewritten as an ARTEX coverage checklist. Authorized targets / own
> environments only.

# OWASP Top 10:2025 coverage checklist

The Top 10 is a taxonomy of risk categories, not a test suite. "Covering"
a category means exercising it against the real application and reporting
what was actually proven — plus, just as explicitly, what could not be
assessed. A report claiming all ten categories passed, with no caveats,
is misleading by construction.

**Use the current edition: OWASP Top 10:2025.** Label every report with
the edition. Versus 2021: SSRF is folded into A01, A03 (Software Supply
Chain Failures) expands the old vulnerable-components category, A10
(Mishandling of Exceptional Conditions) is new, and Security
Misconfiguration moved up to A02. If a compliance checklist demands the
2021 edition, confirm that with the operator before mapping to it.

## Coverage honesty table

Plan and report against this table. "Strong" means an agent with the
right accounts can exploit-validate the category; "partial" means only
the reachable half is testable at runtime; A09 cannot be assessed from
outside at all.

| Category (2025) | Coverage | ARTEX route |
|---|---|---|
| A01 Broken Access Control (incl. SSRF) | **Strong**, given two accounts + a privileged one | `whitebox-exploit-authz`, `whitebox-exploit-ssrf` |
| A02 Security Misconfiguration | **Strong** — debug endpoints, verbose errors, permissive CORS, default credentials, exposed admin surfaces | recon + `api-security`, `cloud-k8s-audit` where relevant |
| A03 Software Supply Chain Failures | **Partial** — version fingerprinting and dependency review with source; build/distribution compromise is not runtime-testable | `third-party-code-review`, `codeaudit`; pair with SCA + provenance controls |
| A04 Cryptographic Failures | **Partial** — transport config, plaintext in transit, leaked secrets/tokens; at-rest crypto and key management need source/infra review | `codeaudit`, traffic review |
| A05 Injection | **Strong** — SQL/NoSQL/command/template injection and XSS, exploit-validated | `whitebox-exploit-injection`, `whitebox-exploit-xss` |
| A06 Insecure Design | **Partial** — reachable business-logic abuse (price/quantity tampering, workflow skipping, races); design intent needs human threat modelling | `whitebox-exploit-misc`, `whitebox-exploit-authz` (workflow shape) |
| A07 Authentication Failures | **Strong** — bypass, session/token handling, reset and MFA flaws | `whitebox-exploit-auth` |
| A08 Software or Data Integrity Failures | **Partial** — insecure deserialization, unsigned update paths where reachable; CI/CD trust boundaries are not runtime-testable | `whitebox-exploit-misc`, `codeaudit` |
| A09 Security Logging & Alerting Failures | **Not testable from outside** — requires reviewing the logging/alerting pipeline. State this; never report as passed | operator-side review only |
| A10 Mishandling of Exceptional Conditions | **Partial** — probe error handling and fail-open behavior (malformed input, forced errors, race/timeout); exhaustive internal paths need source | `whitebox-exploit-misc`, fuzzing-style probes |

For APIs, run the same exercise against the **OWASP API Security Top 10
(2023)** — especially API1 BOLA, API3 broken object property level
authorization, API5 broken function-level authorization — via
`api-security` plus `whitebox-exploit-authz`.

## Planning rules (planner)

- Maximum coverage needs **source + running instance + credentials at
  two privilege levels** (peer accounts in different tenants/orgs, plus
  a privileged account). Without a second account, A01 is structurally
  incomplete — write that into the plan, not just the final report.
- Prioritize the strong categories first (A01, A02, A05, A07), then the
  reachable halves of the partial ones (A10 probes, A06 logic abuse).
- Every category gets a planned disposition before work starts:
  *test*, *partial-test with named limits*, or *not assessable* (A09
  always, unless log pipeline access is explicitly provided).
- Budget honesty: a run cut short by budget/time is not a completed
  assessment. Record which categories were actually reached.

## Execution rules (worker)

- A category is covered by **attempts with verdicts**, not by browsing.
  Each lead ends proven (`report_finding`, level ≥3 per the relevant
  whitebox skill), false-positive, blocked, or UNPROVEN — recorded via
  `record_fact` when not reported. Silence on a category means it was
  not tested.
- Map each finding to its 2025 category id at report time; a finding
  without a category, or a category claimed without attempts, both fail
  this checklist.
- Negative results are coverage evidence: "A05: 6 injection leads, 5
  false positives (parameterized), 1 UNPROVEN pending DB account" is a
  covered category. "A05: no issues found" with no attempts is not.

## Reporting rules

Per category, state three things: **what was attempted, what was
proven, what could not be assessed** (A09 always; A03/A04/A06/A08/A10
partially, naming the untested half). Label the edition. Verify each
proof-of-concept against bound traffic before it reaches the operator.
Zero proven findings means nothing exploitable was proven *in what was
analyzed* — scope, accounts, and budget limits belong in the same
paragraph as that zero.
