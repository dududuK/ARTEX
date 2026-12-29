---
name: framework-nestjs
description: "Invoke when the target is identified as NestJS: guard decorator-stack gaps, @Public() metadata overreach, ValidationPipe whitelist/nested-validation bypass, serialization leaks without ClassSerializerInterceptor, WebSocket/microservice transport parity, Swagger exposure, TypeORM/Prisma/Mongoose injection seams. Owns the NestJS-specific check surface; generic vuln methodology stays with hunt-*/whitebox-exploit-*."
---

> Distilled from usestrix/strix `skills/frameworks/nestjs.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# NestJS check surface

NestJS security is decorator wiring: guards, pipes, interceptors, and
metadata compose per method across HTTP/WebSocket/GraphQL/microservice
transports — gaps are where one handler missed its siblings' stack.

## Division of labor

- **`codeaudit` / `source-aware-discovery`** own enumeration; this
  skill names the seams: `main.ts` global setup, guard/pipe/interceptor
  stacks, module boundaries, transport gateways.
- **`hunt-idor` / `hunt-jwt-crypto` / `hunt-graphql`** own per-class
  proof; **`api-security`** owns generic REST abuse.
- **This skill** owns fingerprinting, dangerous defaults, checklist.
  Resolve the adapter (Express vs Fastify) and installed versions
  first: query-parser behavior and schema enforcement differ, and
  decorator metadata without its enforcing pipe/interceptor is inert.

## Fingerprint

- Swagger/OpenAPI at `/api`, `/api-docs`, `/api-json`, `/swagger`,
  `/docs` — paths, DTO schemas, auth schemes, hidden admin routes.
- Error shape: `{statusCode, message, error}` JSON; validation errors
  as message arrays.
- GraphQL playground/sandbox at `/graphql`; health/metrics from
  `@nestjs/terminus` (`/health`, `/metrics`).
- Source markers: `@Controller`, `@UseGuards`, `@Public()`,
  `ValidationPipe` options in `main.ts`, `@Module` graph,
  `@WebSocketGateway`, `@MessagePattern`/`@EventPattern`.

## Dangerous defaults and configuration traps

- **No global guard by default**: protection exists only where
  `APP_GUARD` or `@UseGuards` was wired. A method missing the guard
  its siblings have is the #1 finding; new methods on old controllers
  are the usual source.
- **`@Public()` / skip metadata** applied too broadly, or composed
  decorators (`applyDecorators`) overriding stricter guards; guard
  reading `roles` metadata while decorator sets `role` — no metadata,
  default allow.
- **ValidationPipe half-configured**: `whitelist: true` without
  `forbidNonWhitelisted` silently strips extras (which earlier
  middleware may already have processed); `@ValidateNested()` without
  `@Type(() => ChildDto)` never validates the nested payload;
  `@IsArray()` does not validate elements; `transform: true` implicit
  coercion (`"true"` → `true`, `"null"` → `null`) feeding truthiness
  assumptions downstream. Schema decorators without
  `StandardSchemaValidationPipe` attach metadata only.
- **Serialization**: no global `ClassSerializerInterceptor` means
  `@Exclude()` fields (passwords, internal IDs) ship in responses;
  `@Expose()` groups not enforced per-request leak admin fields;
  eager-loaded relations expose the whole object graph.
- **Passport/JWT**: `ignoreExpiration`, unpinned `algorithms`
  (none/HS-RS confusion), weak `secretOrKey`, missing audience/issuer
  (cross-service token reuse); `validate()` returning the full DB
  record into `req.user`; "optional auth" guards returning `true`.
- **CacheInterceptor** without user/tenant in the key: authenticated
  response served to the next anonymous caller.
- **Throttler**: `@SkipThrottle()` on login/reset/OTP; in-memory
  storage resets, does not span instances; proxy trust mis-set.

## Checklist (reachability order)

1. **Swagger/GraphQL exposure** — inventory every controller, resolver,
   gateway from the spec; note internal/deprecated/admin paths.
2. **Guard audit** — per method: global → controller → method stack,
   `@Public()` reach, Reflector metadata key agreement. Test admin
   controllers with user-level tokens.
3. **Transport parity** — same business logic via HTTP, WebSocket,
   microservice. HTTP guards do not auto-apply to gateways; auth
   deferred from `handleConnection` to handlers allows unauthenticated
   messages; room/namespace joins need per-message authorization.
   `@MessagePattern` handlers are "internal" by assumption — if the
   transport (Redis/NATS/Kafka/TCP) is network-reachable, messages
   inject past all HTTP security, and HTTP-only ValidationPipe does
   not run there.
4. **Validation probing** — extra fields, wrong types, nested objects,
   arrays, conditional-validation (`@ValidateIf`, groups) paths;
   `@Param('id')` without `ParseIntPipe`/`ParseUUIDPipe` reaching ORM.
5. **ORM seams** — TypeORM QueryBuilder/`.query()` interpolation,
   relation-loading via query params; Prisma `$queryRawUnsafe` and
   interpolated `$queryRaw` (tagged template is safe); Mongoose
   operator injection (`{"password": {"$gt": ""}}`), `$where`/`$regex`
   from input. Express `qs` nested-object parsing only counts when
   the effective parser actually builds nested objects — probe first.
6. **CRUD generators** — auto-generated endpoints may not inherit
   manual guards; bulk create/update bypass per-entity authorization;
   `filter`/`sort`/`join`/`select` query params expose extra data.
7. **Module boundaries** — `@Global()` providers everywhere,
   `ConfigService` secrets injectable in any module, request-scoped
   providers registered as singletons leaking context across requests.
8. **Uploads** — `FileInterceptor`/`FilesInterceptor` type/size/storage
   handling; version routing where v1 stays registered without the
   guard added to v2; content-type switching around JSON-only
   validation; `X-HTTP-Method-Override` processed before guards.

## ARTEX tooling

- `traffic_search` for Swagger documents, guard-denied vs allowed
  pairs, WebSocket handshakes already captured; `record_fact` the
  guard map per controller/method and adapter/version facts.
- `verify_authbypass` for path/version variants against a denied
  canonical route; `verify_sqli` only at a located raw-query sink.
  NoSQL operator injection and mass assignment need differential
  traffic, bound via `bind_finding_traffic`.
- Cross-transport claims need the same action attempted on both
  transports with the same principal — bind both attempts before
  `report_finding`.

## False positives

- Swagger exposed but every documented route enforces auth; exposure
  alone is inventory, not impact.
- `@Exclude()` present *and* serializer interceptor applied globally
  or per-route — check actual response fields, not decorators.
- Extra-field stripping with `whitelist` where nothing upstream
  consumed the extras and no privileged field took effect.
- Microservice handlers on a transport that is genuinely unreachable
  from the test position; state the network assumption.
- Verbose validation errors without bypass/data effect.
