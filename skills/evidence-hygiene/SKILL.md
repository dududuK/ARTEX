---
name: evidence-hygiene
description: "Invoke before capturing, quoting, exporting, or sharing any PoC artifact — screenshot, HAR, packet capture, proxy export, terminal transcript, or evidence quote — that may contain session secrets or another person's data. Governs the hygiene of the evidence itself: redaction, minimization, freshness, integrity, and cleanup. Binding evidence to a finding is finding-evidence's job; deciding whether a finding is worth reporting is triage-validation's."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Evidence hygiene (prove the bug, leak nothing else)

Evidence exists to convince a reviewer the flaw is real. Anything in
it beyond that — a live session cookie, a real user's personal data,
unrelated traffic from the same capture — is exposure you created.
Clean evidence is captured clean where possible, redacted where not,
and verified before it leaves your hands.

## Division of labor

- **`finding-evidence`** owns binding: which traffic proves which
  finding, `record_fact` vs `report_finding`, `bind_finding_traffic`
  roles, verbatim quotes, `evidence_version`. This skill does not
  restate those rules.
- **This skill** owns the artifact itself: what may appear in it, how
  much is enough, whether it is still fresh and intact, and when it
  is destroyed.
- **`triage-validation`** owns the decision to report at all, and what
  proof a claim needs. Hygiene never rescues a claim triage killed.

## Classify before you capture

- **Your secrets — always redact:** session cookies, bearer/JWT
  tokens, refresh tokens, API keys, session-bound CSRF tokens, in
  `Cookie`/`Authorization` request headers and `Set-Cookie` responses
  alike. Even in private attachments; even your own test account's,
  because a leaked live session outlives the report.
- **Other people's data — minimize, then mask:** names, emails,
  phones, addresses, dates of birth, government ids, faces, and
  account ids correlatable to a public profile. Prefer proving the
  flaw on test accounts so this category never arises; when a real
  record is unavoidable, show the field name and shape with the value
  masked (`"email": "<REDACTED>@example.com"`), and say in the report
  that masking was applied.
- **Reviewer-useful metadata — keep visible:** endpoint, method,
  status, your test account's id, trace/request ids, server
  timestamps, response shape. These let a reviewer correlate logs
  and reproduce; stripping them weakens proof without protecting
  anyone.
- **Non-secrets — leave alone:** bot-management/analytics cookies,
  framework headers.

## Capture clean beats redact later

- Prefer views that never render the secret: console/response output
  over a headers panel, a results table over request panes, the
  response body over a full proxy history. If the cookie is not in
  frame, it cannot leak.
- Capture the sequence that proves state change, in one sitting:
  pre-state, the action, post-state (negative and positive checks),
  and any out-of-band side effect (e.g. whether a notification was
  sent). One step per artifact, numbered in capture order, named for
  its step; do not reload between steps if reloads rotate the session
  and break continuity.
- Truncate long bodies to the decisive fields — shape plus the
  critical value — instead of dumping whole records.

## Sanitizing exports

- **HAR / saved proxy items:** strip `Cookie`, `Authorization`, and
  CSRF header values and cookie arrays before sharing; treat base64
  bodies as encoding, not redaction — decode and check. Then verify:
  search the sanitized file for the session cookie's name and for the
  first characters of its actual value; both must be absent.
- **Packet captures:** the leakiest artifact — unrelated hosts, DNS,
  background traffic, TLS SNI. Export only the relevant conversation
  (removed packets gone from the file, not merely filtered from
  view), trim to the PoC window, list every host present, and prefer
  a redacted screenshot unless timing/packet order is the evidence.
- **Whole-project exports:** never share raw. They contain every host
  and session the tool saw and cannot be eyeball-verified. Export
  only the specific request/response pairs, sanitized as above.
- After any redaction, reopen the artifact at full resolution/size
  and re-check; a black bar over a thumbnail that leaves the value
  legible, or a filter that missed a renamed cookie, is not redacted.

## Freshness, integrity, and honesty

- Evidence must be from this engagement, this target, and the current
  state of the flaw. Stale captures from before a fix, another
  environment, or a similar endpoint are not proof; re-capture or
  label the limitation via `record_fact`.
- Never edit evidence into saying more than it shows: no cropped-out
  denial, no reordered steps, no paraphrased "quote". Redaction
  removes secrets; it must not remove counterevidence. If a capture
  contains a result that weakens the claim, that belongs in the
  finding's counterevidence, not the trash.
- Keep the unredacted original only where the engagement requires it,
  access-controlled, and never send it over a less-trusted channel
  than the report itself. In ARTEX, prefer binding the real captured
  traffic (`traffic_search` to locate it, `bind_finding_traffic` to
  attach it) over pasting raw secrets into prose — the binding is the
  receipt; the narrative quotes only what proves the point.

## Cleanup and rotation

- After submission, rotate what evidence may have exposed: log out/in
  to kill shown sessions, change any test-account password that
  appeared, revoke shown tokens/keys. A value visible in evidence
  should be dead by the time anyone reads it.
- Delete uploaded markers, test objects, and extracted files created
  for the PoC; verify deletion where the product allows.
- Sweep local stores periodically: stale artifacts from finished
  engagements are encrypted-archived or deleted.
- Record hygiene actions that affect interpretation (masking applied,
  session rotated, artifact trimmed) as a `record_fact` so a later
  reader knows why the evidence looks the way it does. Confirmed
  vulnerabilities still go through `report_finding` per
  `finding-evidence`; hygiene alone never creates a finding.
  No exploit, no report, however clean the screenshot.

## Pre-share checklist

- [ ] No live cookie/token/key value anywhere, verified by search
- [ ] Other-person data masked to field-and-shape; masking disclosed
- [ ] Endpoint, test-account id, trace id, timestamps still visible
- [ ] Export contains only the target host and the PoC window
- [ ] Capture is current, unedited except redaction, counterevidence kept
- [ ] Rotation and artifact cleanup done or scheduled with the report
