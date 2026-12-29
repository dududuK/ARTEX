---
name: hunt-graphql
description: "Invoke when an authorized target exposes a GraphQL endpoint (discovered via /graphql-style paths, JS bundles, or query/mutation traffic) and you must test schema exposure, field- and object-level authorization, mutation scoping, batching/aliasing abuse, and REST/GraphQL state disagreement. Introspection alone is recon, not a finding. Complements api-security, which covers the general API surface; this skill is the GraphQL-specific layer."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# GraphQL hunting (one endpoint, the whole data model)

GraphQL concentrates risk: one endpoint exposes the full object graph,
and authorization must be re-decided at every field and resolver. Most
findings are authorization failures — node ids resolved without ownership
checks, mutations scoped to "admin somewhere" not "owns this object",
sensitive fields readable by anyone authenticated. Division of labor:
`api-security` owns generic API concerns; this skill owns schema,
resolver, and operation-level behavior.

## Recon: find it, then map it

- Candidate paths: `/graphql`, `/api/graphql`, `/v1/graphql`, `/query`,
  `/gql`, internal-looking variants. JS bundles are the reliable source:
  grep `query {`, `mutation {`, `__typename`, `operationName`,
  Apollo/Relay artifacts, hardcoded query strings.
- Probe `{ __typename }`, then introspection (`__schema` → types/fields/
  args). If disabled, field-suggestion errors ("Did you mean …?") and
  bundle-mined names still enumerate much of the schema; note the channel.
- Shortlist: mutations touching ownership, membership, roles, billing,
  deletion; PII-bearing types; `node(id:)`/global-id resolvers;
  subscriptions; anything mirroring a REST operation on the same resource.

## Authorization testing (the core of the skill)

Use two or more test identities (owner, peer, other tenant, low-privilege,
unauthenticated) and your own test objects throughout.

- **Object level:** take a global/relay id from the owner's session
  (`base64("Type:123")`-style or `gid://…`) and resolve it as the peer and
  as another tenant. Decoded-and-trusted ids without re-authorization are
  the classic cross-tenant read. Try id swaps across object types too.
- **Field level:** request the full field set of a user/org type as a
  peer — email, phone, backup/recovery fields, internal flags. A type
  added during a migration often ships without the field-level checks the
  REST serializer had.
- **Mutation scoping:** replay each shortlisted mutation as peer,
  other-tenant admin, low-privilege, and unauthenticated. Check the scope
  is the *object's* owner/tenant, not merely some role the caller holds
  somewhere. Destructive mutations (delete/destroy) on your own test
  objects prove the point safely.
- **Subscriptions:** subscribe to another test user's channel/room id and
  see whether events arrive; per-connection auth often forgets
  per-channel scoping.
- **Arguments as injection surface:** URL-typed arguments dereferenced
  server-side (SSRF), string arguments reaching SQL/LDAP/template sinks,
  ids inside nested input objects that skip the top-level check. Hand
  confirmed sink behavior to the relevant injection skill; the GraphQL
  part is finding the argument.

## Batching, aliasing, and cost

- **Alias batching** repeats one mutation in a single request
  (`v1: verifyOtp(...) v2: verifyOtp(...) …`), defeating per-request rate
  limits on OTP/coupon/redemption operations. Whether aliases race
  depends on the resolver model: concurrent/DataLoader execution can
  amplify a race in one round trip; serial execution cannot (then parallel
  HTTP is the vehicle). Test, don't assume — count successes.
- **Array batching** (JSON array of operations) multiplies enumeration
  and brute-force throughput if accepted.
- **Depth/complexity:** nested fragments test depth limits; pagination
  args test cost accounting — negative `first:` has historically
  *refilled* leaky-bucket budgets. Use bounded counts; never DoS a shared
  endpoint to prove missing limits.

## REST/GraphQL state disagreement

Where both APIs write the same resource, they often enforce different
rules and cascades. Test orderings with test objects: revoke via REST,
then re-assert/read via GraphQL (and reverse); transfer an object, then
invoke the old owner's mutation on its id; compare state via both APIs
after each step. Persistent privilege after revocation — invisible in a
UI showing the member removed — is the high-impact shape. Only
deterministic, repeatable sequences count as findings.

## False positives to exclude

- Introspection enabled, by itself: recon value only. It becomes relevant
  when it reveals a mutation you then prove is unscoped.
- Schema fields that return data the caller legitimately owns, or public
  data by design — compare against the REST equivalent's behavior.
- Errors that leak field names but no data and no reachable sensitive
  operation: hardening fact.
- Rate-limit "bypass" measured only as more requests sent, without more
  *successful* protected operations than the limit intends.

## Proof standard and ARTEX recording

- **No exploit, no report.** `report_finding` requires demonstrated
  cross-boundary effect with test identities: another tenant's object
  read, a mutation executed on an object you don't own, privilege
  persisting after revocation, or a protected operation succeeding past
  its limit. Schema visibility and suspicious resolver shapes are
  `record_fact` leads.
- Record the schema map (or its source: introspection, suggestions,
  bundles), shortlisted operations, and per-operation verdicts —
  including negatives, naming the enforcement that held — via
  `record_fact`, so coverage is auditable.
- For a proven finding, give the identity pair, the exact operation and
  variables, the owner baseline and the cross-boundary response, and bind
  them with `bind_finding_traffic` (find captures with `traffic_search`).
  Never enumerate real users' objects to size the impact; one test object
  across the boundary is complete proof, and breadth is argued from the
  resolver's missing scope.

## Evidence checklist

- [ ] Endpoint and schema source documented; shortlist rationale stated
- [ ] Identity matrix (owner/peer/tenant/low-priv/anon) per operation
- [ ] Cross-boundary response with the other test object's marker
- [ ] Batching/cost claims backed by success counts, not request counts
- [ ] Traffic bound via `bind_finding_traffic`; negatives in `record_fact`
