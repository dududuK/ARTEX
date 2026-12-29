---
name: hunt-oauth
description: "Invoke when the target has OAuth 2.0 / OIDC surface — authorize/token/callback endpoints, social login, mobile deep-link handlers, .well-known discovery — and you need to hunt flow flaws: redirect_uri validation, state/nonce binding, PKCE, audience and identity-claim trust. This skill owns black-box flow hunting; whitebox-exploit-auth owns proving the resulting account/session impact. A redirect that leaks no code or token is not a finding."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Hunting OAuth / OIDC flow flaws (follow the code, then exchange it)

OAuth bugs pay when a code or token ends up somewhere it should not, or
when the relying party trusts an identity assertion it never verified.
Hunting means tracing one authorization code from issuance to exchange
and probing every binding along the way: where it may be delivered
(`redirect_uri`), whose browser session it belongs to (`state`), which
client may redeem it (PKCE, client auth, audience), and whose account it
becomes (identity claims).

## Map the flow first

- Enumerate entry points: `/oauth/authorize`, `/oauth/token`,
  `/auth/callback`, social-login buttons, mobile deep-link schemes.
  Fetch `/.well-known/openid-configuration` for endpoints, supported
  `response_type`s, and whether dynamic client registration is open.
- Capture one clean flow with a test account: `client_id`,
  `redirect_uri`, `state`, `nonce`, `response_type`, PKCE challenge,
  where code/token lands, and what the callback validates.
- Note the client type: confidential vs. public (SPA/mobile). A
  `client_secret` shipped in a JS bundle or app package makes the client
  public in practice, whatever the registration says.

## Checks, highest yield first

1. **`redirect_uri` validation.** Exact-match is the only safe rule;
   probe for prefix, suffix, substring, and domain-wide matching:
   suffix-extended hosts (`legit.example.evil.example`), userinfo
   confusion (`https://legit.example@evil.example`), fragment tricks,
   path traversal under an allowed path, parameter pollution (two
   `redirect_uri` values), encoded separators, Unicode/homograph hosts
   the validator compares without normalization. If exact-match holds,
   look for an open redirect *on the allowlisted host* and chain it —
   the validator approves the host, the redirect bounces the code out.
   Wildcard registrations (`*.example`) make any dangling subdomain a
   code receiver.
2. **Server-parse vs. browser-parse.** A validator passing your URL is
   only half the chain: confirm where a real browser actually navigates.
   Userinfo parsing happens only before the first `/` after `://`, so
   `https://legit.example/@evil.example` stays on the legitimate host
   despite looking hostile, while `https://legit.example@evil.example`
   leaves it. Verify final navigation before claiming code theft.
3. **`state` binding (login CSRF / account linking).** Remove `state`,
   fix it to a constant, replay another session's value. The dangerous
   shape: attacker starts a flow, captures their code, and a victim
   browser completing the callback links the attacker's identity
   provider account to the victim's session. Format/length checks are
   not session binding.
4. **`nonce` and ID-token validation.** Replay a nonce across flows;
   check it is verified against the ID token after exchange, on refresh
   as well as initial login, and server-side rather than in page JS.
5. **PKCE and code redemption.** Omit `code_challenge` — if tokens still
   issue, PKCE is decorative. Redeem a code twice, redeem another
   client's code, redeem without client authentication, swap
   `response_type` (`code` ↔ `token`, `web_message` modes) to move
   delivery into fragments or `postMessage` channels with loose origin
   checks.
6. **Audience / cross-client confusion.** Mint a token for client A and
   present it to client B's API or login endpoint. Relying parties that
   fetch the provider profile but never check the token's `aud`/`app_id`
   accept tokens issued to an attacker's own app — classic
   pass-the-token account takeover.
7. **Identity-claim trust.** Accounts keyed on mutable/unverified
   `email` claims, or on `sub` without issuer isolation across multiple
   IdPs, let one provider's attacker claim another's user. Check what
   the RP actually keys on and whether `email_verified` is enforced.
8. **Step ordering and leakage.** Token endpoint reachable before email
   verification or other prerequisite steps complete; codes/tokens in
   callback URLs leaking via `Referer` to analytics/language-switcher
   requests, or via page JS reading `location` into third-party calls;
   `prompt=none` silent re-auth enabling session fixation shapes.
9. **Mobile deep links.** Custom-scheme handlers and webview wrappers
   that load a caller-supplied URL without host validation turn a link
   into a token receiver; test encoding/double-encoding against the
   validator. (In-scope devices/test builds only.)

## False positives — exclude before escalating

- Open redirect that carries no code/token (state-only leakage is minor;
  say so, do not dress it as takeover).
- Validator accepts the URL but the browser lands on the legitimate
  host (check 2) — no delivery, no chain.
- Code delivered to a test receiver but not exchangeable (PKCE/client
  binding holds): that is a partial result, recorded as such.
- Self-XSS-grade flows requiring the victim's own credentials or
  developer console; a click on a link is the realistic ceiling.

## Verdicts and ARTEX recording

- **Proven**: complete the chain with test accounts — code/token
  delivered to a receiver you control *and exchanged*, or victim test
  session linked/logged in as the wrong identity. The exchange step is
  non-negotiable. `report_finding` with the exact authorize URL, the
  binding that failed, and the session obtained; identity-impact
  framing belongs to `whitebox-exploit-auth`. Bind authorize, callback,
  and token-exchange captures via `bind_finding_traffic`, found with
  `traffic_search`.
- **Partial** (delivery without exchange, state unbound but linking not
  demonstrated): `record_fact` with the missing link named — no
  exploit, no report.
- **Refuted**: exact-match redirects, bound state/nonce, enforced PKCE
  and audience across probes — negative `record_fact` listing checks run.

## Evidence checklist

- [ ] Clean-flow baseline captured (parameters, bindings, landing spot)
- [ ] Crafted authorize URL and the validator's accept, verbatim
- [ ] Browser's final navigation verified, not inferred from the string
- [ ] Code/token exchanged, or wrong-identity session shown, on test
      accounts only
- [ ] Traffic bound via `bind_finding_traffic`; no real user's flow used
