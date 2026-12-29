---
name: hunt-http-smuggling
description: "Invoke when an authorized target sits behind a proxy/CDN/load-balancer chain and front-end/back-end request-boundary disagreement (CL.TE, TE.CL, TE obfuscation, HTTP/2 downgrade H2.CL/H2.TE) is in scope. Detection and proof only, in your own environment or on your own connections; a timing delta alone is a lead, not a finding."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# HTTP request smuggling (detect the disagreement, prove it safely)

Smuggling exists when two HTTP parsers in series disagree about where one
request ends and the next begins, so bytes one treats as a body are read
by the other as a new request. The danger is that leftover bytes sit on a
**shared, reused back-end connection** — proof technique matters here.

## Safety rule that governs everything below

- **Never poison a queue other people are using.** Do not leave a smuggled
  prefix waiting on a production keep-alive connection for an unrelated
  user's request to complete, or repeat attempts hoping to catch someone
  else's traffic. That harms third parties and is out of bounds regardless
  of scope wording about the target itself.
- Prefer, in order: (1) a lab/staging replica of the proxy chain;
  (2) a dedicated host/vhost/back-end pool only your traffic reaches;
  (3) self-contained probes whose effect lands on a follow-up request
  **you** send immediately on the same connection, harmless marker, stop.
- Keep probes minimal and single-shot. If a probe may have desynchronized
  a connection you cannot account for, stop, let it time out, and record
  what happened instead of probing again to "confirm" on live traffic.
- Cache-poisoning, credential-capture, and auth-bypass chains are impact
  arguments from a proven desync in a safe setting — not demonstrations
  to perform against shared infrastructure.

## First: is the topology even susceptible?

Classic CL/TE confusion is largely dead on modern RFC-strict front-ends
(recent nginx, Caddy, Envoy reject CL+TE together with 400). Fingerprint
before payloads:

- Identify each hop (CDN, WAF, load balancer, proxy, origin) and whether
  any downgrades HTTP/2 to HTTP/1.1 (the H2.CL/H2.TE surface, now
  dominant) or translates protocol (e.g. AJP).
- Legacy/custom proxies, old HAProxy/F5/Citrix/ATS, hand-rolled
  Python/Go proxies are where classic variants still live.
- A consistent strict 400 on combined CL+TE is a strong negative for that
  hop — record it and move to the downgrade question.

## The disagreement shapes

- **CL.TE** — front-end frames by `Content-Length`, back-end by
  `Transfer-Encoding: chunked`; the chunk terminator ends the request
  early at the back-end, leaving trailing bytes as a new request.
- **TE.CL** — the mirror image.
- **TE.TE obfuscation** — both honor TE, but one ignores a mangled variant
  (space before colon, vertical tab, duplicate/underscore headers,
  `Transfer-Encoding : chunked`, etc.), collapsing to one of the above.
- **H2.CL / H2.TE** — HTTP/2 front-end injects or forwards a
  `Content-Length`/`Transfer-Encoding` that only becomes meaningful after
  downgrade to HTTP/1.1 at the origin; also pseudo-header and header-name
  smuggling through the downgrade.
- **Expect / 100-continue and duplicate-CL** disagreements are rarer
  cousins; note them if the stack suggests them.

## Detection, in escalating order

1. **Parser-differential probe.** One benign request carrying both
   framings, harmless under either reading. A front-end 400, a hang, or a
   response explicable under only one framing each tells you something.
2. **Timing probe (self-contained).** Frame a request so that, under the
   hypothesized disagreement, the back-end waits for body bytes that never
   arrive, while under agreement it answers at once. A reproducible delay
   versus a matched control (same size, no ambiguity) indicates
   disagreement. Short bounded timeout — measure, don't hold connections.
3. **Differential response probe (own connection only).** Where you
   control both requests end-to-end, a smuggled marker request to a
   harmless path you own, answered in place of your follow-up, proves the
   leftover bytes were parsed as a request. This is the reporting bar.

Timing alone proves *parser disagreement*, not exploitable smuggling:
connection reuse and pooling decide impact. Per-client or multiplexed
back-end connections may mean a desync harms only the sender.

## False positives to exclude

- Slow responses from rate limiting, WAF inspection, cold back-ends, or
  your own network path — always run the matched control interleaved,
  several times, and compare distributions, not single samples.
- A front-end that rejects the probe (400/403) while the origin would have
  accepted it: that is the defense working, not a bypass, unless you show
  a variant that reaches the origin *and* desyncs it.
- Self-desync on a connection only you use, with no plausible sharing:
  record as a hardening fact, not a vulnerability finding.
- HTTP/2 behavior tested with an HTTP/1.1-only client (or vice versa):
  you tested the wrong hop.

## Proof standard and ARTEX recording

- **No exploit, no report.** `report_finding` requires demonstrated
  desync: in a lab/dedicated setting, your marker request answered from
  leftover bytes; or, on an authorized target, a self-contained
  differential that cannot be explained by timing noise, plus evidence
  the affected back-end connection is shared/reused across clients.
  Anything less is a `record_fact`.
- Record negative results too: front-end identity/version, probes tried,
  consistent 400s — a negative `record_fact` prevents re-testing the same
  hardened hop next engagement.
- For a proven finding, state topology, which hop frames which way, the
  byte-level difference, and why sharing makes it cross-user. Bind probe,
  control, and differential captures with `bind_finding_traffic` (locate
  via `traffic_search`); redact incidental third-party data — its
  presence means the test design failed and must be disclosed.
- Severity follows demonstrated reach argued from topology, not from
  performing chains on live users.

## Evidence checklist

- [ ] Hop-by-hop topology and framing behavior per hop
- [ ] Matched control vs. probe timing/response differential, repeated
- [ ] Proof obtained without endangering shared-connection users
- [ ] Connection-reuse/sharing evidence, or impact explicitly bounded
- [ ] Traffic bound via `bind_finding_traffic`; negatives in `record_fact`
