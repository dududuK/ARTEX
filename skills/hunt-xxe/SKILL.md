---
name: hunt-xxe
description: "Invoke when an authorized target parses XML or XML-bearing containers — SOAP/WSDL services, SAML ACS endpoints, RSS/feed import, SVG and office-document (DOCX/XLSX/PPTX) upload or conversion, APIs that accept application/xml, or JSON endpoints that may also parse XML. Covers parser fingerprinting, in-band vs blind (OOB) proof, and file-read/SSRF impact. Complements whitebox-exploit-injection, which owns generic injection methodology; this skill is the XML-parser layer."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# XML external entity injection (parser as vulnerability)

XXE exists when an XML parser resolves attacker-defined entities —
especially external ones (`SYSTEM "file://…"`, `SYSTEM "http://…"`) —
instead of rejecting the DTD. Impact ranges from local file read to SSRF
into internal services. Division of labor: `whitebox-exploit-injection`
covers injection generally; this skill covers parser behavior, entity
mechanics, and blind-proof discipline.

## Map the XML surface

- Obvious: SOAP/WSDL endpoints, `/saml/acs` and SSO flows, feed/RSS
  import, XML-RPC, WebDAV, import/convert/parse features.
- Containers: SVG uploads (XML by definition) and office documents —
  DOCX/XLSX/PPTX are ZIPs of XML parts, and server-side thumbnailing,
  conversion, or indexing parses them. GPX/KML and similar formats too.
- Hidden: JSON APIs that also accept `Content-Type: application/xml`
  (content negotiation or a lenient framework), and internal conversions
  where JSON is re-serialized to XML before parsing. Swapping the
  content type with an equivalent XML body is a standard probe.
- Source signals when available: `DocumentBuilder`/`SAXParser`/
  `XMLInputFactory` (Java), `DOMDocument`/`simplexml_load_*` (PHP),
  `lxml`/`xml.sax` (Python), Nokogiri options (Ruby), and — decisively —
  the presence or absence of hardening calls (external-entity features
  disabled, `LIBXML_NONET`-style flags, resolver set to null).

## Fingerprint the parser before investing

Modern defaults are often safe (current .NET prohibits DTDs; ElementTree
and Nokogiri default to no external resolution; recent lxml drops SYSTEM
file content). Unhardened Java JAXP, PHP with entity-expansion flags,
older frameworks, and embedded/IoT stacks remain fertile. Cheap ordering:

1. **Inline-entity probe:** define `<!ENTITY hello "marker">` and
   reference `&hello;` in a node that is reflected or stored. If the
   marker does not expand, entity processing is off or DTDs are
   prohibited — external entities will not work either; record the
   negative and move on.
2. **External-entity probe:** if inline expands, reference an external
   entity pointing at a callback you control (unique subdomain/path per
   attempt). A DNS/HTTP hit proves the parser fetches — necessary for
   blind XXE, not yet impact.
3. **In-band read:** where output reflects, a `SYSTEM "file://…"` entity
   against a benign, known file (hostname, a canary file in a lab, OS
   banner file) proves file read directly. Prefer the least sensitive
   file that proves the point; do not harvest credentials or config
   secrets to size severity.

## Blind cases: OOB or it didn't happen

When nothing reflects, proof travels out-of-band or through errors:

- **Parameter-entity DTD chain:** an external DTD you host redefines
  entities so a local file's content is embedded in a callback URL. This
  is the standard blind-exfiltration shape; use a canary file or a
  truncated, non-sensitive value as the payload proof.
- **Error-based:** malformed-URI entities that embed file content in the
  parse error returned to you, including repurposing a DTD already on
  the target's disk when egress is blocked.
- **SSRF-shaped:** point the entity at an internal address you are
  authorized to test and distinguish reachable vs. unreachable by
  response, error, or timing. Metadata-endpoint access is an impact
  argument to make carefully and minimally — a single bounded request
  proving reachability, not credential collection.
- A lone DNS callback with no data and no internal reach proves only
  "this parser fetches external entities": a real but low-severity
  fact/finding. Severity requires demonstrated file content or internal
  HTTP effect. Do not inflate the callback into a critical.

Bypass awareness, when a defense is present: keyword blacklists fall to
case/encoding variation (UTF-16 documents) and parameter entities;
blocked `file://` may yield to language-specific wrappers (`php://filter`
for binary-safe read, Java `netdoc:`/`jar:`); DOCTYPE rejection may
yield to XInclude. Each bypass must still end in the same proof
standard. Entity-expansion DoS (billion laughs) is a different bug
class — do not demonstrate it against shared services to "prove" XXE.

## False positives to exclude

- Parser expands inline entities but refuses external ones (hardened
  correctly): fact, not finding.
- Callback hits caused by your own client, a link previewer, or an
  antivirus fetcher rather than the target parser — unique per-attempt
  tokens and timing correlation with the submitted request settle it.
- SVG/office upload accepted and stored but never parsed server-side;
  or parsed only in the victim's browser (that is stored XSS surface,
  not XXE).
- Error messages echoing your entity *definition* without resolving it.

## Proof standard and ARTEX recording

- **No exploit, no report.** `report_finding` requires demonstrated
  resolution with impact: file content returned or exfiltrated to your
  callback, or internal-service response obtained through the entity.
  Unproven parser suspicion, inline-only expansion, and bare callbacks
  are `record_fact` entries with severity argued honestly.
- Record per-endpoint verdicts via `record_fact`: surface tested, parser
  fingerprint, inline/external probe outcomes, egress behavior, and
  negatives — XML surfaces are numerous and re-testing hardened parsers
  wastes the next engagement.
- For a proven finding, include the exact document (or container part)
  submitted, where the entity sat, the callback/file evidence with
  unique tokens, and the parser/stack identification. Bind submission
  and response captures with `bind_finding_traffic` (find them via
  `traffic_search`); attach callback logs as evidence text. Redact any
  secret material that came back beyond the canary proof.

## Evidence checklist

- [ ] XML surface inventoried (endpoints, containers, content-type swap)
- [ ] Inline-entity gate passed before external-entity claims
- [ ] Blind proof via unique-token OOB or error channel, not assertion
- [ ] Impact shown with canary/least-sensitive file; secrets not harvested
- [ ] Traffic bound via `bind_finding_traffic`; negatives in `record_fact`
