---
name: hunt-jwt-crypto
description: "Invoke when the target authenticates with a JSON Web Token (an eyJ... bearer token, cookie, or login response) and the question is whether the verifier can be made to accept a forged token — alg:none, RS256-to-HS256 key confusion, kid/jku/x5u/jwk header injection, weak HMAC secret. This skill owns black-box JWT forgery hunting; whitebox-exploit-auth owns proving the resulting session/identity impact. A token the server merely parses is not a finding."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Hunting forgeable JWTs (the verifier is the vulnerability)

A JWT is `header.payload.signature`, each part base64url. The payload is
readable by anyone; the signature is the only thing stopping a caller
from editing identity/role claims and replaying the token. Every attack
below is a way to make the *verifier* check the wrong thing — no check,
the wrong key, or a key the attacker supplies. Hunt the verifier's
behaviour, not the token's contents.

## Recon

- Tokens in `Authorization: Bearer eyJ...`, cookies, or login/refresh
  responses. Decode one real token first: note `alg`, claim names
  (`sub`, `role`, `isAdmin`, tenant/org claims), `kid`, `exp`/`nbf`.
- Key material locations: `/.well-known/jwks.json`, `/jwks`, a public key
  in the JS bundle. RS256 in the header means key confusion is on the
  table; HS256 means secret strength is the question.
- Keep the forged payload's shape identical to a real token — same claim
  names, only identity/role changed. A payload the app cannot parse
  fails for the wrong reason and tells you nothing.

## Forgery classes, in cheap-to-expensive order

1. **`alg:none`.** Set `alg` to `none`, empty signature (keep the
   trailing dot), edited claims. Try case variants (`None`, `NONE`)
   if the lowercase form is rejected — sloppy string comparison cuts
   both ways.
2. **RS256 → HS256 key confusion.** If the verifier lets the token pick
   the algorithm, it may verify HS256 using the RSA *public* key as the
   HMAC secret — and the public key is public. Obtain it as PEM from
   JWKS (convert JWK), client bundles, or recovery from two captured
   tokens; sign the edited payload with HS256 using that exact PEM
   bytes. Byte-exactness of the key encoding is the usual failure mode:
   try the PEM with/without trailing newline before concluding.
3. **`kid` injection.** When the verifier loads the HMAC key from a file
   or record named by the `kid` header, `kid` is attacker input reaching
   a sink: path traversal to a known-empty file (sign with the empty
   secret), or SQL/command/URL injection into the key lookup. Traverse
   out of the keys directory first; depth is a variable, not a verdict.
4. **`jku` / `x5u` injection.** Verifier fetches the verification key
   from a URL in the token header: host a JWKS for a keypair you control
   (on infrastructure in scope for the test), point the header at it,
   sign with your private key. If hosts are allowlisted, check whether
   an open redirect on an allowlisted host resolves to your JWKS.
5. **`jwk` self-signed injection.** Some verifiers trust a public key
   embedded in the header itself. Embed your RSA public key, sign with
   the matching private key; acceptance means key provenance is never
   checked.
6. **Weak HMAC secret (HS256).** Offline dictionary attack against a
   captured token with a JWT-aware cracker (hashcat mode 16500 or
   equivalent). Only against tokens from your own test accounts, and
   only within the engagement's rules for offline cracking.
7. **Claim-level abuse once any forge works.** Tenant/org claim swaps
   (cross-tenant access via claims the server trusts without an
   ownership re-check), removed/extended `exp`, backdated `nbf`. These
   amplify a forge; alone, without a signature bypass, they are inert.

Use a real JWT library/tool to encode and sign; hand-rolled base64url
padding mistakes manufacture false negatives.

## Drive to impact, not to a 200

A forged token that loads your own account page proves only the forge
mechanism. Escalate immediately and in order: forge a *different* test
identity (peer user, then admin-role test account if one exists) and
request a resource that identity owns and yours does not. Change one
variable per retry — claim name/value, `kid` depth, algorithm, key
encoding — and never retreat to unauthenticated requests, which only
re-prove that auth exists. Do not delete or modify real accounts to
demonstrate admin reach; a reversible action on a test resource, or
reading a test admin-only listing, is complete proof.

## False positives — exclude before escalating

- 200 returning only your own data, a generic shell page, or data the
  endpoint serves unauthenticated anyway.
- Acceptance by a parser/debug endpoint that never gates a real resource.
- A forge that works only because the server fell back to your still-valid
  session cookie — replay with cookies stripped to isolate the token.
- `alg:none` rejected means that one flaw is patched, not that the
  verifier is sound: work the list before writing a negative conclusion.

## Verdicts and ARTEX recording

- **Proven**: forged token accepted *and* cross-identity data read or a
  privileged test action performed. `report_finding` naming the forgery
  class, the exact header/claim edits, and the identity assumed; hand
  session-impact framing to `whitebox-exploit-auth`. Bind the baseline
  (real token), rejection control (garbage signature), and forged-token
  captures with `bind_finding_traffic`, located via `traffic_search`.
- **Mechanism only / partial** (forge accepted, no foreign data reached,
  claim mapping unknown): `record_fact` — no exploit, no report.
- **Refuted**: every class rejected with signature errors — negative
  `record_fact` listing classes tried, so coverage is auditable.

## Evidence checklist

- [ ] Decoded real token (alg, claims, kid) and forged token side by side
- [ ] Garbage-signature control rejected; forged token accepted
- [ ] Response contains another test identity's marker / admin-only data
- [ ] Cookies stripped on replay, so the token alone carried the access
- [ ] Traffic bound via `bind_finding_traffic`; no real-user token used
