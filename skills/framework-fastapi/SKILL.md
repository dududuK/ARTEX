---
name: framework-fastapi
description: "Invoke when the target is identified as FastAPI/Starlette: dependency-injection auth gaps (Depends vs Security, token presence treated as auth), production /docs and /openapi.json exposure, Pydantic extra-field/coercion abuse, mounted sub-app middleware bypass, WebSocket parity, proxy/host header trust. Owns the FastAPI-specific check surface; generic vuln methodology stays with hunt-*/whitebox-exploit-*."
---

> Distilled from usestrix/strix `skills/frameworks/fastapi.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# FastAPI / Starlette check surface

FastAPI has no built-in auth or CSRF; security is whatever the
dependency graph and middleware stack actually enforce, per router,
per route, per channel. Drift between routers and channels is the
finding class.

## Division of labor

- **`codeaudit` / `source-aware-discovery`** own enumeration; this
  skill names the seams: `Depends`/`Security` graph, `APIRouter`
  prefixes, mounted sub-apps, middleware order.
- **`hunt-jwt-crypto` / `hunt-idor` / `whitebox-exploit-ssrf`** own
  per-class proof; **`api-security`** owns generic REST abuse.
- **This skill** owns fingerprinting, dangerous defaults, checklist.
  Resolve Starlette's version independently of FastAPI, plus the ASGI
  server and front proxy; parser/host advisories are build-specific.

## Fingerprint

- `/openapi.json`, `/docs`, `/redoc` (also under API prefixes) —
  paths, parameters, `securitySchemes`, scopes, server URLs.
- Validation error shape: `{"detail": [{"loc": [...], "msg": ...}]}`.
- Source markers: `FastAPI()`, `APIRouter`, `Depends`, `Security`,
  `OAuth2PasswordBearer`, Pydantic models, `app.mount(...)`.
- Routes with `include_in_schema=False` never appear in OpenAPI —
  fuzz from discovered prefixes and admin/debug names.

## Dangerous defaults and configuration traps

- **Docs in production**: `/docs` + `/openapi.json` hand over the full
  attack-surface map. Inventory value, but impact needs a route that
  actually misbehaves.
- **`OAuth2PasswordBearer` only yields a token string.** Routes that
  treat token *presence* as authentication, or decode without
  signature verification, are unauthenticated in practice.
- **`Depends` instead of `Security`**: scope enforcement silently
  skipped; any valid token accepted where scopes were intended.
- **Pydantic extra fields**: `extra = "allow"` (v1 `Extra.allow`)
  lets callers inject control fields (`role`, `ownerId`, `scope`);
  coercion turns strings into ints/bools and empty strings into
  `None`, feeding truthiness bugs; union/`Annotated` shapes can land
  in unintended validation branches.
- **No built-in CSRF**: cookie-authenticated apps need explicit
  Origin/SameSite discipline; `SessionMiddleware` with a weak
  `secret_key` makes sessions forgeable.
- **Mounted sub-apps** (`/admin`, `/static`, `/metrics`, storage
  browsers) may bypass global middleware — auth parity per mount is
  not automatic.
- **Proxy/host trust**: `ProxyHeadersMiddleware` without a network
  boundary lets callers spoof `X-Forwarded-For/Proto` into IP gating
  and URL generation; absent `TrustedHostMiddleware`, Host poisoning
  reaches password-reset links and cache keys. Malformed Host can
  also desync reconstructed `request.url` from actual routing —
  compare middleware authorization against the routed path.
- **Form parsing asymmetry**: urlencoded vs multipart limits differ;
  upload spooling thresholds and parser caps are separate surfaces.

## Checklist (reachability order)

1. **OpenAPI mining + hidden routes** — schema diffed against
   404-fuzzing for `include_in_schema=False` and admin/debug routes;
   feature-flagged and versioned routers included.
2. **Dependency map** — per route: router-level vs route-level
   dependencies, which enforce auth vs merely parse input, scope
   requirements. Routes missing the security dependency siblings have.
3. **Token validation** — unsigned/attacker-signed tokens, HS/RS
   confusion without algorithm pinning, `kid` injection into key
   lookup, missing issuer/audience, cross-service reuse. OAuth
   device/PKCE: strict S256, state/nonce enforcement.
4. **Object/tenant binding** — path/query IDs checked against caller;
   tenant headers trusted without binding to the authenticated user;
   BackgroundTasks and export/import pipelines re-validating ownership
   at execution time, not just enqueue time. Job/result endpoints
   (`/jobs/{id}`) are IDOR favorites.
5. **Input differentials** — content-type switching
   (JSON ↔ form ↔ multipart) across validators, duplicate parameters
   and DI precedence, header/cookie case variants,
   `X-HTTP-Method-Override` respected upstream but not by the app.
6. **CORS/CSRF** — over-broad `allow_origin_regex`, origin reflection
   with credentials, preflight vs actual-request deltas; cookie auth
   without Origin validation or SameSite.
7. **Files/templates** — `UploadFile.filename` traversal and storage
   root enforcement, symlink following, served-URL checks;
   Jinja2Templates autoescape and custom globals/filters
   (`{{7*7}}` oracle only where user input reaches template source
   or unsafe rendering).
8. **SSRF surface** — user URLs in imports/previews/webhooks; client
   library redirect/header-forwarding behavior; protocol smuggling
   via custom clients.
9. **WebSocket parity** — per-connection auth, Origin validation,
   topic/channel IDOR, per-message (not just handshake) authorization.
10. **Mounted/GraphQL/SQLModel** — resolver-level authz and global-ID
    IDOR if Strawberry/Graphene is mounted; raw-query and row-level
    gaps if SQLModel/SQLAlchemy present.

## ARTEX tooling

- `traffic_search` for OpenAPI documents, token-bearing requests,
  WebSocket handshakes already captured; `record_fact` the dependency
  map and which routes lack enforcement.
- `verify_ssti` for the Jinja2 oracle, `verify_path_traversal` for
  download/static mounts, `verify_authbypass` for mount/prefix
  variants against a denied canonical route.
- IDOR/scope claims need owner-vs-non-owner differential traffic;
  bind both sides with `bind_finding_traffic` before
  `report_finding`, and name the exact dependency path that missed
  enforcement.

## False positives

- `/docs` reachable but every route enforces auth and the schema
  reveals nothing beyond the public API contract.
- Extra fields accepted by Pydantic but dropped before persistence
  and never read by business logic.
- CORS reflection without credentials or without a sensitive
  readable response.
- Token accepted across services where audience separation was never
  part of the design and privileges are identical — state the model.
- `{{7*7}}` reflected as literal text: autoescaped output, not SSTI.
