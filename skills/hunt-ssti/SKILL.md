---
name: hunt-ssti
description: "Invoke when user input on an authorized target may be composed into a server-side template before rendering — email/PDF/report generators, CMS template editors and previews, name/bio/subject fields reflected in rendered output, error pages echoing input. Covers engine fingerprinting (Jinja2, Twig, Freemarker, Velocity, ERB, Thymeleaf, Mako, Smarty), sandbox-escape assessment, and proof. Complements whitebox-exploit-injection, which owns generic injection methodology; this skill is the template-engine layer."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Server-side template injection (fingerprint first, then prove)

SSTI occurs when input is concatenated into the template *source* and
rendered, instead of passed as a data variable. The engine then executes
attacker syntax — from sandboxed arithmetic to full command execution.
Division of labor: `whitebox-exploit-injection` covers injection
methodology generally; this skill covers engine identification, escape
surfaces, and proof.

## Where it hides

- Fields rendered into composed documents: display name / bio / subject
  lines flowing into confirmation emails, invoices, PDFs, reports.
- CMS and product/email template editors with preview — authenticated,
  and the preview action is your fast, non-persisting feedback loop.
- Search/error pages and URL path segments reflected through a template,
  notification templates, and uploaded documents the server re-renders
  (mail-merge over office formats).
- Note the sink may not be the HTTP response: evaluated output often
  lands in an outbound email or a generated file. Check every rendering
  destination before calling a probe negative.

## Fingerprint before firing engine-specific payloads

Send the syntax matrix and see which dialect evaluates; each engine
ignores the others' syntax, so a literal echo of one probe means "wrong
dialect", not "no injection":

| Probe | Evaluates to 49 in |
|---|---|
| `{{7*7}}` | Jinja2, Twig |
| `${7*7}` (and `#{7*7}`) | Freemarker, Velocity, Mako |
| `<%= 7*7 %>` | ERB |
| `*{7*7}` | Thymeleaf |
| `{7*7}` | Smarty |

Differentiate look-alikes: `{{7*'7'}}` yields `7777777` under Jinja2
(Python string repetition) but `49` under Twig. Errors naming the engine
are valid fingerprints too. Use distinctive operands (e.g.
`{{1337*7331}}`) so a coincidental `49` can't fake a positive, and confirm
the value replaces the probe. Input echoed in an HTML attribute may
render literally on the page while evaluating in another sink (email/
PDF) — check there before calling it negative.

Mind the transport: form endpoints ignore JSON bodies, so send
form-encoded where the real client does; template editors often take the
record id as a query parameter, with CSRF token, template, and action
(`preview` vs `save`) in the body. Re-fetch CSRF per attempt, iterate with
`preview`, `save` only on your own test object, clean up afterward.

## From evaluation to impact

Arithmetic evaluation proves injection, not impact. Escalate in order,
stopping at the first level that proves the claim you will make:

1. **Context disclosure** — engine objects reachable from the template
   (config/settings objects, environment, request) read back. Often
   already sensitive; still not code execution.
2. **Sandbox assessment** — determine whether you are in a sandboxed
   environment (Jinja2 `SandboxedEnvironment`, Twig sandbox) and whether
   attribute access, dunder traversal, or filter registration is blocked.
   A sandboxed evaluation with no escape is a real but lower-severity
   finding; do not label it RCE.
3. **Command execution** — the engine's escape shape: Jinja2 class-walking
   through `__subclasses__` to an OS-capable class; Twig filter-callback
   registration; Freemarker `Execute` via `?new()`; ERB backticks;
   Velocity class inspection; Thymeleaf/Spring access to Java types.
   Prove with a benign unique marker (`id`, random token) and stop.
4. **Adjacent primitives** if execution is blocked: template include /
   file-read functions and URL fetchers give LFI/SSRF-shaped impact;
   rendered-output injection gives stored XSS to recipients. Report the
   primitive you proved, under its own name.

Length-capped fields (profile names, subjects) still work: a short
arithmetic probe fits, and class enumeration can be staged across
requests — dump the candidate list, pick the index, then send the short
final form. Read the result wherever the sink delivers it, including
your own mailbox.

## False positives to exclude

- Client-side template evaluation (Angular/Vue syntax evaluated in the
  browser) — that is CSTI/XSS territory, not server-side; verify the
  evaluated value is in the server response or server-generated artifact.
- Input stored and displayed literally, with `49` coming from unrelated
  page content — distinctive operands and before/after diffs settle it.
- A template editor that is *intended* to let privileged authors write
  templates: the finding, if any, is a privilege-boundary issue (who can
  reach the editor, what the sandbox permits), not SSTI per se. State
  which boundary failed.
- Evaluation inside a correctly sandboxed engine with no data exposure:
  record as a fact with the sandbox evidence, not a vulnerability.

## Proof standard and ARTEX recording

- **No exploit, no report.** `report_finding` requires demonstrated
  server-side evaluation plus the impact level claimed: marker command
  output for RCE, disclosed config values for information disclosure,
  recipient-visible script for stored XSS. Arithmetic alone supports a
  finding only at the severity arithmetic-in-sandbox warrants — otherwise
  it is a `record_fact` lead with the missing escalation step named.
- Record engine fingerprint, probe matrix results, sandbox posture, and
  negative surfaces via `record_fact`, including sinks checked (page,
  email, PDF) so "not vulnerable" is auditable.
- For a proven finding, include the exact field, encoding, and request
  shape; the fingerprint differential; and the marker output. Bind the
  probe and proof captures with `bind_finding_traffic` (locate them with
  `traffic_search`). Revert any saved template/test object after proof.

## Evidence checklist

- [ ] Engine fingerprinted by differential probes, not assumed
- [ ] All rendering sinks checked (response, email, generated files)
- [ ] Sandbox posture stated; severity matches proven level
- [ ] Benign unique marker for any execution claim; test objects reverted
- [ ] Traffic bound via `bind_finding_traffic`; negatives in `record_fact`
