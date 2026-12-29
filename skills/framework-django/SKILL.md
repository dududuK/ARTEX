---
name: framework-django
description: "Invoke when the target is identified as Django / Django REST Framework: DEBUG and settings leakage, DRF permission-class gaps, serializer mass assignment, ORM raw-query misuse, admin surface, Channels WebSocket parity, session/SECRET_KEY issues. Owns the Django-specific check surface; generic vuln methodology stays with hunt-*/whitebox-exploit-*."
---

> Distilled from usestrix/strix `skills/frameworks/django.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# Django / DRF check surface

Django's defaults help (CSRF middleware, template auto-escape,
parameterized ORM). The findings live in DRF permission wiring,
serializers, raw SQL escapes, deployment settings, and channels that
drift from HTTP authorization.

## Division of labor

- **`codeaudit` / `source-aware-discovery`** own enumeration order;
  this skill names the Django seams: `urls.py`, middleware stack,
  ViewSets, serializers, settings.
- **`hunt-idor` / `whitebox-exploit-authz`** own object-level proof;
  **`whitebox-exploit-injection`** owns SQLi/SSTI proof standards.
- **`api-security`** owns generic REST abuse; this skill owns where
  DRF defaults silently permit.
- **This skill** owns fingerprinting, dangerous settings, checklist.

## Fingerprint

- `sessionid` + `csrftoken` cookies, `X-Frame-Options` on responses,
  `/admin/login/` page shape.
- `/api/`, `/api/schema/`, `/swagger/` — DRF schema maps endpoints,
  authentication classes, and permission classes per route.
- Yellow debug page or stack traces = `DEBUG=True` or misconfigured
  error handling; settings, installed apps, paths leak there.
- Source markers: `settings.py`, `urls.py`, `MIDDLEWARE` order,
  `REST_FRAMEWORK` defaults, ASGI vs WSGI entrypoint.

## Dangerous defaults and configuration traps

- **`DEBUG=True`** in production: settings/`SECRET_KEY`/DB credentials
  on the debug page, static/media served by Django itself.
- **`ALLOWED_HOSTS = ['*']`** or loose subdomain patterns: Host-header
  poisoning of password-reset links and cached pages.
- **Weak/leaked `SECRET_KEY`**: forge signed-cookie sessions
  (`signed_cookies` backend) and other `django.core.signing` values.
  The session-RCE path additionally needs a pickle-backed serializer;
  JSON sessions do not provide it. Reset tokens use a different
  generator — do not conflate the two.
- **DRF permissive inheritance**: `@api_view`/ViewSet without explicit
  `permission_classes` inherits project defaults, which are often
  `AllowAny` in older or hastily configured projects.
- **Serializer exposure**: `fields = '__all__'` or missing
  `read_only_fields` makes `is_staff`, `is_superuser`, `role`,
  `balance` writable; nested writes move foreign keys across tenants.
- **`@csrf_exempt`** on state-changing views; session-authenticated
  DRF endpoints without CSRF enforcement; over-broad
  `CSRF_TRUSTED_ORIGINS`.
- **Cookie flags**: `SESSION_COOKIE_SECURE=False` on HTTPS, missing
  HttpOnly, session key not rotated on login (fixation).

## Checklist (reachability order)

1. **Settings leakage** — debug page, verbose errors, `/static/`
   listings; record exact leaked fields, not just "DEBUG on".
2. **Auth matrix** — unauthenticated/user/staff × every endpoint and
   method, from the DRF schema plus fuzzed prefixes. ViewSets often
   protect `list` but forget `retrieve`/`destroy`/custom `@action`;
   `APIView` subclasses missing `permission_classes` are the classic.
3. **Object ownership** — `get_object()` / `queryset = Model.objects.all()`
   without filtering by `request.user`; swap IDs across two accounts
   on every CRUD route, including nested routes.
4. **Serializer audit** — writable sensitive fields, nested relation
   writes, `django-filter` exposing unintended lookup columns
   (`?username__icontains=`), `?ordering=` without a field whitelist.
5. **ORM escapes** — `.raw()` / `.extra()` / `RawSQL` with string
   interpolation; GeoDjango spatial lookups fed by user strings;
   ASGI header normalization collisions for proxy-injected identity
   headers (resolve installed branch/advisories before claiming).
6. **Template surface** — `mark_safe(user_input)`, `|safe` on
   untrusted data, `Template(user_input)` (true SSTI), Jinja2 backend
   without autoescape. Django templates auto-escape: `{{7*7}}` in a
   field is not SSTI unless the user controls template source.
7. **Admin** — default `/admin/` path, weak credentials, custom
   `has_*_permission` logic bugs, sensitive `list_display`/export
   fields, import/export actions. Admin auth is separate from API auth.
8. **JWT (simplejwt)** — algorithm pinning (RS256→HS256 confusion),
   blacklist on logout, refresh rotation enforcement.
9. **Files** — `MEDIA_ROOT` served directly, traversal in download
   views, SVG/HTML uploads served with script-enabling content types.
10. **Channels parity** — WebSocket consumers accepting connections
    without HTTP-equivalent auth, group names derived from user input,
    missing Origin validation on handshake.
11. **Outbound/tasks** — `requests.get(user_url)` in webhooks/previews,
    Celery tasks fetching URLs or acting on user IDs without ownership
    re-checks; versioned APIs (`/api/v1/` vs `/api/v2/`) with weaker
    auth on the older version.

## ARTEX tooling

- `traffic_search` for `sessionid`/`csrftoken` flows, schema
  documents, debug pages already captured; `record_fact` the settings
  posture (DEBUG, ALLOWED_HOSTS shape, DRF defaults) with evidence.
- `verify_sqli` only against a raw-query sink you have located;
  `verify_ssti` only where template source or Jinja2 rendering is
  user-influenced; `verify_path_traversal` for download views.
- IDOR/mass-assignment proof is two-account differential traffic:
  bind both sides with `bind_finding_traffic` before `report_finding`.
  CSRF proof needs a state change under the victim session, not just
  a missing token field.

## False positives

- `queryset.filter(user=request.user)` applied consistently,
  including nested routes and custom actions.
- Object-level permission class correctly checking ownership on all
  actions, not just `retrieve`.
- `mark_safe` only on server-generated trusted content.
- CSRF absent on token-authenticated APIs with no ambient cookie auth.
- DEBUG-looking error page from a staging host that is not the
  production deployment in scope.
