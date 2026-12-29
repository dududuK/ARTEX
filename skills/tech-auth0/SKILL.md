---
name: tech-auth0
description: "Invoke when authentication is identified as Auth0 (tenant domain in authorize redirects, auth0-js/@auth0 SDKs, audience parameter): callback/origin allowlist abuse, API audience/scope/permissions non-enforcement, Rules/Actions claim injection from user metadata, Organizations org_id boundary, MFA step-up bypass paths, Management API credential exposure. Owns the Auth0 tenant + downstream-validation check surface; generic OAuth/JWT methodology stays with hunt-oauth/hunt-jwt-crypto."
---

> Distilled from usestrix/strix `skills/technologies/auth0.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# Auth0 check surface

Auth0 failures split in two: tenant configuration (callbacks, MFA,
Rules/Actions, application settings) and downstream APIs that accept
Auth0-issued tokens without enforcing audience, scope, permissions,
or organization. A perfectly configured Universal Login still fails
if the API side is lax — test both.

## Division of labor

- **`hunt-oauth`** owns generic flow attacks (state, PKCE, redirect
  handling); **`hunt-jwt-crypto`** owns token forgery/confusion proof.
- **`api-security`** owns generic API authorization abuse once a token
  is in hand.
- **This skill** owns tenant fingerprinting, Auth0-specific
  configuration traps, and the token-acceptance matrix.

## Fingerprint

- Login redirect to `https://<tenant>.auth0.com/authorize?client_id=...`
  (or custom domain); capture the full authorize URL — `audience` and
  `scope` reveal API targets.
- `auth0-js`, `@auth0/auth0-spa-js`, `@auth0/auth0-react` in bundles;
  `client_id`, domain, audience in app config or mobile apps.
- OIDC discovery: `/.well-known/openid-configuration`,
  `/.well-known/jwks.json` on the tenant domain.
- Decode access tokens: `aud`, `iss`, `scope`, `permissions`,
  `org_id`, namespaced role claims (`https://.../roles`).
- Dev/stage tenants are separate targets with often weaker callback
  rules — inventory them, test within scope.

## Dangerous defaults and configuration traps

- **Callback/origin allowlists**: wildcard or over-broad Allowed
  Callback URLs (`https://app.com/*`, `http://localhost:*`), loose
  logout URLs, Web Origins, CORS origins; native-app custom scheme
  hijacking (`com.app://callback`).
- **ID token as API token**: audience/scope confusion where the API
  accepts the OIDC ID token, or any valid access token regardless of
  required `scope`/`permissions`.
- **RBAC configured but not enforced**: permissions enabled in Auth0,
  API never validates the `permissions` claim; token for audience A
  accepted by API B (wrong `aud`).
- **Rules/Actions claim injection**: post-login logic copying
  user-writable `user_metadata`/`app_metadata` into role claims;
  signup actions not blocking role self-assignment; social account
  linking without verified email → takeover. During Rules→Actions
  migration, checks that only mutate event data do not enforce —
  compare claim assignment, MFA, and denial behavior per connection.
- **Organizations**: API missing `org_id` validation (Org A user reads
  Org B data), invitations accepting attacker domains, membership not
  re-checked after role change.
- **MFA gaps**: not enforced on Management API or high-risk apps,
  remember-browser cookie skipping step-up for sensitive actions,
  password grant (if enabled) bypassing Universal Login MFA entirely.
- **Management API exposure**: M2M credentials with
  `read:users`/`update:users`/`delete:users`/
  `update:users_app_metadata` in frontend JS, mobile apps, CI logs;
  Management API callable from browser origins.
- **Custom database scripts**: SQL injection in login lookup,
  `get_user` returning excessive fields, hardcoded credentials.
- **Token lifetime**: refresh rotation disabled, over-long TTL,
  reset links not invalidated after use, password change without
  re-auth/MFA.

## Checklist (reachability order)

1. **Tenant inventory** — domain, client IDs per application type
   (SPA/web/native/M2M), audiences, scopes, connections, orgs.
2. **Callback/origin matrix** — fuzz allowed callback/logout/origin
   patterns within the allowlist grammar; check scheme and subdomain
   edges, not just obvious wildcards.
3. **Token acceptance matrix** — swap audiences across APIs, strip
   scopes/permissions, expired tokens, ID token vs access token,
   token from dev tenant against prod API (and reverse).
4. **Metadata → claim path** — set role-ish fields via signup/profile
   APIs, re-login, inspect issued claims and API decisions.
5. **Org boundary** — two org users against each other's org-scoped
   resources; invitation and membership-change edges.
6. **MFA policy** — sensitive actions without step-up; alternate grant
   paths (password grant, refresh) that skip the challenge.
7. **Management API** — hunt leaked M2M creds in bundles/artifacts;
   test scope boundaries with read-only calls first.
8. **Account recovery** — reset token reuse/predictability, email
   verification not required before sensitive actions, social linking
   with unverified matching email.

## ARTEX tooling

- `traffic_search` for authorize redirects, token responses,
  `/userinfo` calls already captured; `record_fact` tenant, client
  IDs, audiences, and claim shapes (redact token values).
- Token-swap and org-boundary claims are differential: same request,
  two token contexts — bind both with `bind_finding_traffic`.
- `report_finding` must name the root-cause setting (application
  config, API RBAC, Rule/Action, MFA policy) and include the
  authorize → callback → API chain, not just the final 200.

## False positives

- Callback fuzzing consistently rejected by exact-match validation.
- API validating `aud`, `iss`, and `scope`/`permissions` on every
  request — verify per endpoint, not just the happy path.
- `app_metadata` writable only via Management API admin, not signup.
- MFA enforced by Action on every login for the sensitive app,
  including alternate grants.
- Public `client_id`/domain in bundles: identifiers, not credentials.
