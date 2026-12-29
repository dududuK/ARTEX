---
name: framework-springboot
description: "Invoke when the target is identified as Spring Boot (MVC or WebFlux): Actuator/H2 exposure, SecurityFilterChain ordering, method-security wiring, DTO over-binding, Spring Data REST exports, Jackson polymorphism, SpEL, session/remember-me. Owns the Spring-specific check surface and default traps; generic vuln methodology stays with hunt-*/whitebox-exploit-*."
---

> Distilled from usestrix/strix `skills/frameworks/springboot.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# Spring Boot check surface

First resolve what is actually deployed: MVC vs WebFlux (filter chains
and method-security wiring differ), active profiles, context path,
management port, and resolved dependency versions. A source marker does
not prove a feature is active in the deployed build.

## Division of labor

- **`codeaudit` / `source-aware-discovery`** own white-box enumeration
  order and sink tracing; this skill says which Spring sinks and
  configuration seams to look at first.
- **`whitebox-exploit-*` / `hunt-*`** own per-class proof (injection,
  auth, authz, SSRF, XSS). Route a confirmed Spring seam there.
- **`api-security`** owns generic REST abuse; this skill owns the
  Spring-specific ways authorization silently disappears.
- **This skill** owns fingerprinting, dangerous defaults, and the
  ordered checklist below.

## Fingerprint

- `JSESSIONID`/`SESSION` cookies, `/actuator`, `/actuator/mappings`,
  `/v3/api-docs`, `/h2-console` (GET/HEAD only; never invoke
  write-capable Actuator operations).
- Error shape: Whitelabel Error Page, `server.error.*` fields
  (`timestamp`/`status`/`error`/`path` JSON).
- Source markers: `@RestController`, `SecurityFilterChain`
  (WebFlux: `SecurityWebFilterChain`), `application.properties`/`.yml`,
  `pom.xml`/`build.gradle` versions.
- Resolve context path and management port before reading 404s as
  "not exposed".

## Dangerous defaults and configuration traps

- **Actuator widening**: only a minimal endpoint set is web-exposed by
  default; `/env`, `/beans`, `/heapdump`, `/mappings` reachable means
  `management.endpoints.web.exposure.include` was widened. `/env`
  values may be masked by release — compare the real response;
  `/heapdump` can still carry credentials. `/mappings` inventories
  every route, verb, and media type: start there when reachable.
- **H2 console / devtools** outside a development profile: SQL console
  and restart endpoints in production clothing.
- **Default auth**: generated `user` password written to the log;
  `NoOpPasswordEncoder`/`{noop}` stores plaintext. `InMemoryUserDetailsManager`
  alone proves nothing — inspect configured passwords and encoder.
- **`csrf.disable()`** or broad `ignoringRequestMatchers`: replay
  state-changing verbs with a session cookie and no token.
- **CORS**: MVC rejects literal `allowedOrigins("*")` with credentials,
  but `allowedOriginPatterns("*")` can reflect any origin — send a
  foreign `Origin`, look for it echoed with
  `Access-Control-Allow-Credentials: true`.
- **Error leakage**: `include-stacktrace=on_param` serves traces on
  `?trace=true`; bare `@RequestMapping` accepts every verb, and
  `hiddenmethod.filter` lets POST `_method` masquerade as PUT/DELETE.

## Checklist (reachability order)

1. **Management surface** — Actuator endpoints per identity
   (unauth/user/admin), H2 console, Data REST root. A 401 for one role
   says nothing about other roles, routes, or the management port.
2. **Filter-chain coverage** — read every chain bean in order:
   `securityMatcher`, `requestMatchers`, first match wins, an early
   `permitAll()`/`/**` overrides later rules. A route outside every
   chain gets **no** Spring Security filtering. `hasRole("ADMIN")`
   checks `ROLE_ADMIN`; authority mismatch = rule that never matches.
3. **Method security** — starter alone does not enable it; look for
   `@EnableMethodSecurity`. `@PreAuthorize` runs through proxies:
   private methods, non-proxied beans, and self-invocation are
   unprotected. `permitAll()` does not bypass `@PreAuthorize`; look
   for missing annotations or proxy-bypassing calls.
4. **Path matching differentials** — trailing slash, `;` parameters,
   `%2F`, case, `%0a` against matchers vs dispatcher; JSON ↔ XML ↔
   form content-type switching to reach alternate converters.
5. **DTO over-binding** — JPA `@Entity` as `@RequestBody` exposes every
   writable setter; compare `@JsonIgnore` /
   `@JsonProperty(access = READ_ONLY)`. Test: low-privilege PUT with
   `{"role":"ADMIN"}`, then read the record back.
6. **Spring Data REST** — exports every public repository, write verbs
   included; controller-only security does not cover it. Test writes
   as a low-privilege principal.
7. **Validation gaps** — nested objects need `@Valid` on the field;
   plain `@Valid` does not validate `Collection`/`Map` bodies;
   `BindingResult` after a validated argument suppresses rejection.
8. **Expression injection** — attacker text parsed as SpEL
   (`SpelExpressionParser`, `@Value`/`@Query`, Thymeleaf view names),
   or input interpolated into a Hibernate Validator message template.
   Oracle: `${7*7}` / `#{7*7}` returning `49`.
9. **Deserialization** — Jackson `@JsonTypeInfo(use = Id.CLASS)`,
   `activateDefaultTyping()`, weak `PolymorphicTypeValidator`;
   remoting exporters (`HttpInvokerServiceExporter`, RMI), reachable
   `ObjectInputStream`; Spring Session Redis/JDBC defaults to JDK
   serialization unless a JSON serializer is set.
10. **Sessions** — fixation (ID before/after login, old cookie still
    valid), `maximumSessions()` unlimited by default, remember-me
    `key` review (`TokenBasedRememberMeServices` derives cookie from
    shared key), cookie flags, logout replay.
11. **Outbound calls** — user-controlled URLs into
    `RestTemplate`/`WebClient`: loopback/internal ranges, redirects.

## ARTEX tooling

- `traffic_search` for captured `/actuator/*`, `/v3/api-docs`, error
  bodies before probing live; `record_fact` the resolved stack
  (MVC/WebFlux, profile, versions, exposed endpoints per identity).
- `verify_ssti` for the SpEL/Thymeleaf oracle; `verify_authbypass` for
  matcher-vs-dispatcher path variants; `verify_sqli` only where a
  query sink is actually reachable (JPA criteria usually is not).
- Two-principal comparisons for every authorization claim; bind the
  decisive request/response pair with `bind_finding_traffic`, redact
  cookies/tokens/secrets, then `report_finding`.

## False positives

- CSRF exclusions on bearer-only APIs with no ambient authentication.
- Path variant with no handler: 404 is not an authorization bypass.
- `@JsonTypeInfo`/Jackson on classpath without attacker-controlled
  type IDs or a reachable sink.
- Advisory-matching version whose configuration prerequisites are
  absent; version match is a lead, prove impact at the endpoint.
- Reflected `Origin` header alone: CORS proof needs a credentialed
  cross-origin read of a sensitive response.
