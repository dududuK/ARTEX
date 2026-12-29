---
name: framework-nextjs
description: "Invoke when the target is identified as Next.js (App Router and/or Pages Router): middleware-only authorization bypass, Server Actions invoked outside UI flow, RSC/flight data leakage, cache-boundary failures, __NEXT_DATA__ over-fetching, next/image SSRF, NextAuth callback issues, Edge vs Node runtime divergence. Owns the Next.js-specific check surface; generic vuln methodology stays with hunt-*/whitebox-exploit-*."
---

> Distilled from usestrix/strix `skills/frameworks/nextjs.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# Next.js check surface

The recurring failure is authorization drift: middleware, Server
Actions, Route Handlers, API routes, and two runtimes (Edge/Node) each
enforce a slightly different policy, and the weakest one wins.

## Division of labor

- **`codeaudit` / `source-aware-discovery`** own enumeration; this
  skill names the Next.js seams: `middleware.ts`/`proxy.ts`, `app/`
  vs `pages/`, Server Actions, cache configuration.
- **`hunt-idor` / `hunt-oauth` / `whitebox-exploit-authz`** own
  object-level and OAuth proof once a seam is found.
- **`api-security`** owns generic REST abuse; this skill owns
  framework-specific bypass shapes.
- **This skill** owns fingerprinting, dangerous defaults, checklist.
  Establish the deployed build (lockfile/package metadata/runtime
  evidence) first; advisory applicability is version- and
  hosting-dependent — mark unverified when evidence is unavailable.

## Fingerprint

- `/_next/static/<buildId>/` assets, `_buildManifest.js`,
  `_ssgManifest.js`; chunk filenames map to routes (`admin.js` →
  `/admin`). `__BUILD_MANIFEST.sortedPages` in the browser console.
- `__NEXT_DATA__` JSON in page source (Pages Router props);
  streamed RSC/flight payloads and `Next-Action` POST headers
  (App Router).
- Source maps under `/_next/static/` leaking route structure, Server
  Action IDs, internal function names.
- `NEXT_PUBLIC_*` values in client bundles; grep bundles for
  `API_KEY`/`SECRET`/`TOKEN`/`PASSWORD` and hidden admin/preview flags.
- `/sitemap.xml`, `/robots.txt` advertising internal/preview paths.

## Dangerous defaults and configuration traps

- **Middleware as the only authorization layer**: anything that skips
  or mis-matches middleware reaches handlers unguarded. Known shape:
  `x-middleware-subrequest` header crafting on affected versions —
  resolve installed branch and whether external headers reach the
  origin before claiming; destination-side authz decides impact.
- **Server Actions are public POST endpoints**: action IDs in bundles
  and flight data; authorization assumed from UI state is not
  enforcement. Invoke outside UI flow, alternate content-types,
  foreign object references in payloads.
- **Cache boundaries**: user-bound data in shared cache/CDN without
  identity in the key; missing `Vary` on auth cookie/headers;
  ISR stale responses carrying tenant data; weak secrets on
  on-demand revalidation endpoints, tokens leaked via Referer.
- **`__NEXT_DATA__`/props over-fetching**: full user objects, internal
  IDs, admin-only fields serialized to the client but never rendered.
  Verify cross-user and confirm fields are absent from the DOM.
- **Image optimizer**: broad `images.domains`/`remotePatterns`,
  custom loaders with redirect chains — SSRF and cache poisoning via
  URL normalization. URL allowlisting does not make image *contents*
  trusted; native decoders and SVG handling are separate input paths.
- **Draft/preview mode**: secret URLs/cookies, preview secrets in
  client bundles, preview cookies settable from subdomains.
- **RSC decoder exposure**: App Router can expose the React Server
  Components decoding path without explicit Server Actions; identify
  the bundled `react-server-dom-*` implementation and patched branch
  before treating decoder advisories as applicable. Client-only
  React and Pages-only apps differ.

## Checklist (reachability order)

1. **Route inventory** — build manifest, source maps, sitemap/robots,
   bundle mining; verify each discovered route is deployed (200/403),
   not just a build artifact (404).
2. **Middleware bypass differentials** — path variants (`/api/users`,
   `/api/users/`, `/api//users`, `/api/./users`, case, encoded
   segments), duplicate params (middleware reads first, handler last),
   `x-nextjs-data` probing, 307 + `x-middleware-rewrite` inspection.
   Proof is 403-vs-200 content differential; redirects do not count.
3. **Role matrix** — unauth/user/admin × SSR, API routes, Route
   Handlers, Server Actions; compare App Router vs Pages Router
   enforcement for the same resource.
4. **Server Actions** — replay captured actions with foreign IDs and
   reduced privilege; hunt hidden actions via source maps.
5. **Cache probing** — authenticated response replayed without/with
   another identity's cookies; ETag collisions; `use cache`
   arguments and closed-over values for user/tenant separation where
   Cache Components are enabled.
6. **Flight/props leakage** — serialized sensitive fields in RSC
   payloads and `__NEXT_DATA__`, cross-user comparison.
7. **NextAuth** — `callbackUrl` open redirect / allowed-host scope,
   state/nonce/PKCE per provider, JWT audience/issuer enforcement
   across routes, cross-service token reuse.
8. **Image/loader SSRF** — internal hosts, IPv4/IPv6 variants,
   redirect chains, DNS rebinding against the optimizer.
9. **Runtime divergence** — same route on Edge vs Node: Node-only
   defenses skipped on Edge, `x-forwarded-*` trust differences.
10. **Client side** — `dangerouslySetInnerHTML`, markdown renderers,
    user-controlled `href`/`src`, CSP/Trusted Types coverage across
    SSR/CSR/hydration.

## ARTEX tooling

- `traffic_search` for `Next-Action` POSTs, flight payloads,
  `__NEXT_DATA__` blobs, middleware redirect chains already captured;
  `record_fact` build ID, router mix, runtime per route.
- `verify_authbypass` for middleware path-variant differentials
  (canonical denied baseline first); SSRF claims go through
  `whitebox-exploit-ssrf` proof standards with bounded callbacks.
- Cache and cross-user claims need paired traffic from two identities:
  `bind_finding_traffic` both sides before `report_finding`.
  Leaked credentials: minimal read-only validation, filter
  placeholders, redact in evidence.

## False positives

- Route present in build artifacts but 404 in deployment.
- Middleware bypass shape on a patched version, or where the handler
  enforces authorization independently.
- Personalized response with `no-store` that never enters a shared
  cache; missing header alone is not a cache-boundary failure.
- `NEXT_PUBLIC_*` values that are public by design (publishable keys,
  analytics IDs) without a privileged capability behind them.
- Props containing the *caller's own* data that the UI legitimately
  needs; over-fetching needs cross-user or unused-sensitive proof.
