---
name: hunt-idor
description: "Invoke when black-box recon shows object references a caller can name — ids in paths, query, body, headers, GraphQL arguments, file/download names, org/tenant ids — and you need to map the IDOR/BOLA hunting surface before proving anything. This skill owns surface discovery and candidate ranking; whitebox-exploit-authz owns the two-identity proof. A guessable or leaked id is a lead, never a finding."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Hunting IDOR / BOLA (map the surface, then hand off the proof)

An IDOR exists when the server authenticates the caller but never checks
that the named object belongs to them. Hunting is therefore a mapping
exercise: find every place a client supplies an object reference, rank by
what crossing that boundary would expose, then prove the best candidates
with the differential in `whitebox-exploit-authz`. Do not blur the two
jobs — this skill produces ranked leads; that skill decides findings.

## Where to look first

Prioritize references whose objects carry money, identity, or tenancy:

- Financial/billing documents, invoices, orders, refunds, vouchers.
- Private content: messages, files, exports, reports, repositories.
- Membership and administration: org/team member lists, invites, role
  changes, account-management endpoints.
- Anything keyed by `org_id` / `account_id` / `business_id` / tenant id —
  cross-tenant breaks outrank same-tenant ones.

Surface signals in traffic and client code:

- Paths like `/users/{id}`, `/orders/{id}`, `/invoices/download?id=`,
  `/admin/orgs/{org_id}/members`; JSON APIs accepting raw ids.
- GraphQL fields/mutations taking an `id` argument, especially Relay-style
  global `node(id:)` resolvers whose nested relations may skip re-checks.
- Ids interpolated in JS bundles, leaked in list/dashboard responses,
  `Location` headers, error bodies, webhooks, or notification links.
- Mobile/legacy API versions and batch/export/report siblings of a web
  endpoint — authorization is often enforced on one and forgotten on the
  other.

## Hunting method

1. **Inventory references.** Walk every feature as test user A; collect
   requests carrying ids (path, query, body, headers). Note id type:
   sequential integer, UUID, hash/base64 wrapper, global GraphQL id.
   Sequential ids suggest neighbours; UUIDs are only useful if they leak
   somewhere reachable — hunt the leak, not the UUID space.
2. **Seed two identities.** Create owner A and peer B at the same
   privilege; if tenancy exists, put them in different orgs. Create A's
   objects with recognizable marker values so a cross-boundary read is
   unambiguous. Never probe with real users' objects.
3. **Replay across the boundary.** Send A's exact requests under B's
   session, swapping only the session. Cover every verb the resource
   supports — a protected GET beside an unprotected PATCH/DELETE is a
   classic incremental-development gap.
4. **Vary the carrier.** If the direct swap is denied, try the id in body
   vs. path vs. header, nested JSON wrappers, duplicated parameters
   (`?id=own&id=foreign`), and name variants (`user_id`/`userId`/`uid`).
   Check sibling surfaces: other API versions, mobile endpoints, batch
   and export paths, indirect references through an accessible parent
   object that embeds a private child id.
5. **Test state and time.** Expired/revoked invites or tokens still
   accepted, access checked at creation but not at use, removed members
   whose session/PAT still resolves objects.
6. **Ask the chain question.** For any confirmed read, ask what
   state-change accepts the same id: email/profile change (→ password
   reset → takeover), refund/withdraw/transfer, membership-add with a
   mass-assigned `role` field. The chain is usually one endpoint away
   and shares the same missing check; test it on test objects only.

## Root causes to recognize (and name in the fact)

- ORM lookup by id without owner scoping (`findById` instead of
  `findOne({id, userId})`); route-level auth with no object-level check.
- Client-supplied `org_id`/tenant id trusted from the request body.
- GraphQL resolvers (often auto-generated) fetching by id with no
  field-level authorization.
- Per-user check present, per-tenant check absent (or the reverse).
- Authorization inconsistent across verbs, versions, or clients.

## False positives — exclude before escalating

- **200 with no data**: empty array, redacted fields, or an error body
  under a 200 status is not a leak. Read the body, not the status.
- Objects that are public by design, or shared with B through a
  legitimate grant you forgot you made. Verify B truly has no path.
- Your own object echoed back because the server ignored the supplied id
  and used the session — check the marker, not the shape.
- Denial that is merely slow/rate-limited: enumeration resistance is not
  authorization, but neither is it a finding.

## Verdicts and ARTEX recording

- **Lead only** (id guessable/leaked, endpoint untested or partially
  denied): `record_fact` with the reference, carrier, and the test still
  owed. Unproven stays a fact — no exploit, no report.
- **Proven**: hand the candidate to `whitebox-exploit-authz` for the
  two-identity differential; only demonstrated access to another test
  principal's object (read, modify, delete, or membership change) earns
  `report_finding`. State attacker capability, victim loss
  (confidentiality / integrity / availability), and a from-scratch
  reproduction with two fresh test accounts.
- **Refuted**: denials held across verbs, carriers, and siblings —
  negative `record_fact` naming the enforcement behaviour observed.

## Evidence checklist

- [ ] Owner/peer (and tenant) identities stated; marker object used
- [ ] Legitimate baseline, expected-denial baseline, cross-boundary result
- [ ] Response body shows the other principal's marker, not just a 200
- [ ] Traffic located via `traffic_search`, bound with
      `bind_finding_traffic`; no real-user data touched
- [ ] Sibling verbs/versions/GraphQL paths checked or listed untested
