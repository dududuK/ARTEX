---
name: tech-supabase
description: "Invoke when the target is identified as Supabase (*.supabase.co endpoints, sb_publishable_/sb_secret_ or anon/service_role keys in bundles): Row Level Security gaps per operation, PostgREST filter/embedding over-fetch, SECURITY DEFINER RPCs, Storage bucket policies, Edge Functions trusting headers, service_role/secret key exposure, Realtime/GraphQL parity with REST. Owns the Supabase check surface; generic IDOR/auth methodology stays with hunt-*."
---

> Distilled from usestrix/strix `skills/technologies/supabase.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# Supabase check surface

Supabase exposes Postgres directly through PostgREST; Row Level
Security is the authorization layer, and `service_role` bypasses it
completely. Findings are RLS policies scoped for one operation but
not its siblings, definer-rights RPCs, and secret keys shipped to
clients.

## Division of labor

- **`hunt-idor` / `hunt-graphql` / `whitebox-exploit-authz`** own
  cross-principal and GraphQL proof standards.
- **`api-security`** owns generic REST abuse; this skill owns
  PostgREST/RLS-specific shapes.
- **This skill** owns fingerprinting, key/role traps, and the
  principal × resource × action matrix across REST/GraphQL/Realtime.

## Fingerprint

- Endpoints: `<ref>.supabase.co/rest/v1/<table>`, `/rest/v1/rpc/<fn>`,
  `/storage/v1`, `/graphql/v1`, `/auth/v1`,
  `<ref>.functions.supabase.co`, `wss://<ref>.supabase.co/realtime/v1`.
- Keys: opaque `sb_publishable_` (public by design) vs `sb_secret_`
  (service_role, bypasses RLS); legacy JWT `anon`/`service_role` keys
  may coexist — creating new keys does not disable legacy ones, test
  whether old credentials are still accepted after migration.
- Headers: `apikey` identifies the app component, **not** the user;
  `Authorization: Bearer <JWT>` binds user context (`sub=uid`,
  `role`, `aud=authenticated`). `auth.uid()` comes from the JWT —
  policies must never trust client-supplied IDs over it.
- JWKS at `/auth/v1/.well-known/jwks.json` for asymmetric signing keys.

## Dangerous defaults and configuration traps

- **RLS disabled or permit-all** on a non-public table: bulk exposure
  via PostgREST. Policies checking `auth.uid()` for SELECT but
  forgetting INSERT/UPDATE/DELETE; missing tenant constraint
  (`org_id`/`tenant_id`); policy trusting payload `user_id`.
- **`service_role`/`sb_secret_` in client bundle**, mobile app, or
  Edge Function responses. A browser 401 for a leaked secret key is
  a User-Agent restriction, not revocation — server-side use still
  works.
- **`SECURITY DEFINER` RPCs** bypass RLS unless coded defensively:
  missing owner checks, `search_path` left at public, trusting
  client `user_id`/`tenant_id` instead of `auth.uid()`.
  `SECURITY INVOKER` respects the caller — know which you are calling.
- **Edge Functions** initializing a service_role client and trusting
  `Authorization`/`apikey` headers without verifying the user JWT
  (issuer/audience) first. Passing a platform `verify_jwt` check with
  a publishable key does not establish a signed-in user; conversely
  `verify_jwt=false` with explicit webhook/secret verification is not
  automatically public — trace the handler.
- **Storage**: public buckets holding private files, list allowed on
  private prefixes, signed URLs reusable across tenants/paths,
  HTML/SVG served as active content, path normalization differences
  (case, encoding, `..`) between UI validation and API.
- **PostgREST over-fetch**: `select=*,profile(*)` embeddings,
  generous `ilike` search without RLS, `Prefer: count=exact`
  exposure via counts, PATCH mass assignment of restricted columns,
  `Accept-Profile`/`Content-Profile` schema selection.
- **Realtime/GraphQL drift**: channel names derived from
  table/filter leaking other users' changes; broadcast/presence
  rooms joinable without auth; pg_graphql nested relations skipping
  per-row checks that REST enforces.

## Checklist (reachability order)

1. **Key inventory** — publishable vs secret vs legacy keys in
   bundles, responses, repos; which role each actually maps to.
2. **Principals** — anon key only, user A, user B, admin if available.
3. **RLS matrix** — per table × SELECT/INSERT/UPDATE/DELETE ×
   principal; row-count comparison (`Prefer: count=exact`),
   cross-tenant probes (`org_id=eq.<other>`,
   `or=(org_id.eq.other,org_id.is.null)`), write-path PATCH/DELETE/
   POST with foreign owner IDs.
4. **RPC audit** — call each function as different users with foreign
   IDs, and with no JWT; verify ownership checks inside the function.
5. **Storage** — public-object reads, unauthenticated list, signed
   URL reuse across paths/tenants, upload content-type handling.
6. **Edge Functions** — with/without Authorization, foreign resource
   IDs, whether user/tenant is re-derived from the JWT before the
   privileged client runs; SSRF via function fetch; CORS reflection.
7. **Parity** — same data via REST vs GraphQL vs Realtime
   subscription; protections usually drift, fetch via the weaker path.
8. **Auth tokens** — replay across services, expired/wrong-audience
   tokens against custom validators, stale JWKS cache after rotation.

## ARTEX tooling

- `traffic_search` for PostgREST/RPC/Storage requests and key shapes
  already captured; `record_fact` project ref, key types found
  (never the secret value), RLS posture per table.
- Claims are principal differentials with count/content deltas —
  bind both sides with `bind_finding_traffic`; blind enumeration via
  counts/ETags is evidence only when paired with a concrete row or
  a reproducible count delta.
- `report_finding` names the policy/RPC/function at fault and the
  exact role context of each request.

## False positives

- Publishable/anon key in the client: intended public identifier;
  impact depends entirely on RLS behind it.
- Public bucket serving genuinely public assets with writes denied.
- `SECURITY DEFINER` function with explicit `auth.uid()` ownership
  checks and pinned `search_path`.
- Edge Function with `verify_jwt=false` that verifies a webhook
  secret/signature before privileged work.
- Count-only differences explained by legitimately public rows.
