---
name: hunt-file-upload
description: "Invoke when an authorized target accepts user files — avatar, attachment, import, document/archive processing, media conversion, or HTML-to-PDF/report export — and you must prove or refute unsafe storage, serving, parsing, or extraction. Proof-based standard: an accepted upload alone is not a finding; only a harmless marker shown executing, rendering in another origin context, being fetched server-side, or landing outside its intended directory counts."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# File-upload hunting (prove where the file lands and what acts on it)

An upload feature has four separate trust decisions: what is accepted,
where it is stored, how it is served back, and what parses it. A flaw in
any one is only a lead. The finding is the demonstrated consequence —
code executed, script run in a victim context, an internal URL fetched,
or a file written outside its sandbox. Test only in authorized
environments, with harmless marker files, and clean up everything you
place.

## The proof standard

- **No exploit, no report.** `report_finding` only after the marker's
  effect is observed in a captured response: an inert marker string
  returned by server-side execution, script firing on the serving
  origin, a callback from a server-side fetch you control, or the
  extracted marker readable at the traversed location.
- **Accepted is not exploitable.** A dangerous extension stored in a
  non-served, non-executed, non-parsed blob store is a write-only blob:
  record it as a `record_fact`, not a finding. Likewise a 200 on upload
  with the file renamed, re-encoded, or quarantined proves the control
  worked.
- **Harmless markers only.** Verify landing/execution with a unique
  inert token (e.g. a file that echoes a fixed marker string, or a
  text file with a unique name). Never leave a persistent shell,
  backdoor, or reusable access path; delete uploaded markers and any
  extracted copies when the test ends, and note the cleanup.
- **Record failures.** Each bypass class the server correctly rejects
  is a negative `record_fact` naming the enforcement point (extension
  allowlist, content sniffing, re-encode, non-executable storage).

## Map the surface first

Inventory every intake: avatar, attachments, import (CSV, ZIP, Office),
media, PDF/report generation from user HTML. For each, capture a
legitimate upload: returned URL/id, storage vs. app origin, retrieval
`Content-Type`/`Content-Disposition`, whether the name survives, and
what processes it (thumbnailer, converter, extractor). That map
decides which classes below are reachable.

## Bypass classes to vary, one variable at a time

- **Extension handling:** double extensions (`marker.php.jpg` and the
  reverse), case variants, alternate handler extensions for the stack
  (`.phtml`, `.php5`, `.phar`, `.aspx`/`.ashx`, `.jsp`), trailing
  dot/space, null-byte truncation on legacy stacks, and server-config
  files (`.htaccess`, `web.config`) that could re-enable a handler.
- **Type checks:** declared `Content-Type` spoofed against a real
  extension; magic-byte prefix (e.g. `GIF89a;` before marker code);
  polyglots valid as both image and script. Distinguish "checks the
  header" from "parses the whole file" — re-encoding pipelines usually
  destroy the payload, which is a control holding.
- **Active content served same-origin:** SVG or HTML carrying a script
  marker, uploaded then viewed at the app origin without sandboxing
  headers. Proof is the script executing in that origin's context,
  not the file merely downloading.
- **Parser-side effects:** Office/ZIP formats are XML in an archive —
  external entities in document parts (XXE); image/video processors
  that fetch URLs named inside the file (SVG/MVG references, playlist
  or concat inputs to media converters); HTML-to-PDF/screenshot
  renderers fetching internal URLs or local files. Prove with a
  callback to a listener you control or a bounded internal response,
  never by harvesting credentials or bulk data.
- **Archive extraction:** entry names with `../` traversal (zip slip),
  absolute paths, and symlink/hardlink entries pointing outside the
  extraction root. Use a uniquely named inert marker file; proof is
  the marker readable (or listed) at the escaped location.

## False-positive exclusions

- File served from a separate sandbox origin with
  `Content-Disposition: attachment` and `nosniff`: stored-XSS claim
  fails even if the SVG is intact.
- Upload accepted but immediately re-encoded/resized: check the served
  bytes, not the submitted ones, before claiming a polyglot survived.
- Traversal string reflected in an error or stored as a literal
  filename: no escape happened; require the marker at the target path.
- Server-side fetch that only resolves DNS, with no HTTP request to
  your listener and no internal data: a primitive, recorded as a fact,
  not yet SSRF impact.
- Extension blocked but error message differs: an oracle about policy,
  not evidence of execution.

## Workflow

1. Baseline: legitimate file, capture upload + retrieval traffic.
2. Vary one property per attempt (name, extension, declared type,
   magic bytes, archive entry path); keep the marker token constant
   so hits are unambiguous.
3. Follow the file: fetch the returned URL, check serving origin and
   headers, and trigger any processing step the product performs.
4. On a hit, stop at the minimum demonstration (marker echo, script
   marker, single callback), then delete the artifact and verify
   deletion.
5. Exhaust sibling intakes before a negative verdict: avatar often
   enforces what attachment import does not.

## Verdicts and evidence

- **Proven:** `report_finding` naming the intake, the single bypassed
  check, where the marker landed, and the observed effect;
  `bind_finding_traffic` to the baseline upload, the bypass upload,
  and the retrieval/callback captures found via `traffic_search`.
- **Primitive only:** accepted-but-inert, DNS-only fetch, intact file
  on a sandbox origin — `record_fact` with the missing step that
  would make it exploitable.
- **Held:** negative `record_fact` listing classes tried and the
  control that stopped each.
- **Blocked:** processing path unreachable or cleanup impossible in
  this environment — record the gap; do not imply the surface was
  cleared.

## Evidence checklist

- [ ] Intake, baseline behavior, and serving origin stated
- [ ] Single bypassed check identified; marker token unique
- [ ] Effect captured (execution echo / script origin / callback /
      escaped path), not just upload acceptance
- [ ] Traffic bound via `bind_finding_traffic`; markers deleted and
      deletion verified
- [ ] Sibling intakes checked or listed as untested
