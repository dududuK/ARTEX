---
name: tech-firebase
description: "Invoke when the target is identified as Firebase (firebase config in bundles, firestore.googleapis.com / *.firebaseio.com / firebasestorage.googleapis.com traffic): Firestore/Realtime/Storage security-rules gaps, both Storage front doors, Cloud Functions trusting client uid/orgId, ID-token aud/iss validation, App Check treated as authorization. Owns the Firebase check surface; generic IDOR/auth methodology stays with hunt-*."
---

> Distilled from usestrix/strix `skills/technologies/firebase.md`
> (Apache-2.0), rewritten for ARTEX tools. Authorized targets / own
> environments only; nothing here overrides scope, the intercept/guard
> approval layer, or target-safety rules.

# Firebase check surface

Firebase security is rules plus Functions code. The client config
(apiKey, projectId) is public by design; everything depends on
Firestore/Realtime/Storage rules and on whether Functions re-derive
identity server-side. Admin SDK bypasses rules entirely, so every
ownership check must exist in code.

## Division of labor

- **`hunt-idor` / `whitebox-exploit-authz`** own cross-principal proof
  standards; **`api-security`** owns generic REST abuse.
- **`cloud-k8s-audit`** owns GCP IAM posture; this skill owns the
  Firebase rules engines and client-trust seams.
- **This skill** owns fingerprinting, rules traps, and the
  principal × resource × action matrix.

## Fingerprint

- Client bundle config: `apiKey`, `authDomain`, `projectId`, `appId`,
  `storageBucket`, `messagingSenderId` (`firebase.apps[0].options`,
  `NEXT_PUBLIC_FIREBASE_*`).
- Endpoints: Firestore REST
  `firestore.googleapis.com/v1/projects/<project>/databases/(default)/documents/<path>`,
  Realtime DB `<project>.firebaseio.com/.json`, Storage rules door
  `firebasestorage.googleapis.com/v0/b/<bucket>/o`, GCS door
  `storage.googleapis.com/storage/v1/b/<bucket>`.
- ID tokens: issuer `securetoken.google.com/<project>`, audience =
  project; identity in `sub`/`uid`, custom claims in the token.
- Source markers: `firebase.json`, `firestore.rules`,
  `storage.rules`, Functions `onCall`/`onRequest` handlers. Absent
  rules files in IaC means live rules are unmanaged — force the live
  probe matrix; absence is itself a finding.

## Dangerous defaults and configuration traps

- **`allow read, write: if request.auth != null`** — any authenticated
  (or anonymous-auth) user reads/writes everything. Rules are not
  filters: a query must constrain results so the rule holds for every
  returned document; per-doc checks with an open `list` rule still leak.
- **Missing field validation** on writes: clients add
  `isAdmin`/`role`/`tenantId`; ownership taken from client-supplied
  `ownerId`/`orgId` instead of `resource.data.ownerId == request.auth.uid`
  (and the same check on `request.resource.data` for writes).
- **Test-mode time gate** left in production:
  `allow read, write: if request.time < timestamp.date(...)`;
  `{allPaths=**}` catch-alls; claim-presence checks
  (`roles.size() > 0`) without role/tenant validation. Storage rules
  are OR-across-matches: a later permissive match reopens a path an
  earlier match denied.
- **Two Storage front doors, two engines**: GCS URLs enforce IAM/ACLs,
  the Firebase Storage API enforces security rules. A 403 from one
  door proves nothing about the other — test both, including
  unauthenticated list (`/o?prefix=`), read, and write.
- **Legacy object ACLs**: `allUsers`/`allAuthenticatedUsers` grants and
  Admin SDK `makePublic()` persist after rules are tightened; bucket
  IAM and Uniform Bucket-Level Access state are separate checks.
  CDN-cached public objects need cache-busting to verify revocation.
- **Functions trusting the body**: `onRequest` must verify ID tokens
  explicitly (aud/iss/signature/expiry); trusting client `uid`/`orgId`
  instead of `context.auth`; triggers granting roles from
  client-controlled document content; over-broad credentialed CORS.
- **App Check is not authorization**: direct REST calls with an ID
  token succeed regardless of attestation; never accept App Check
  presence as a privilege signal.
- **Signed URLs**: long TTL, replayable across tenants/paths, no
  content-disposition control; HTML/SVG uploads served without
  `nosniff`.

## Checklist (reachability order)

1. **Principals** — unauthenticated, anonymous (if enabled), user A,
   user B, staff if available; capture ID tokens per principal.
2. **Firestore matrix** — identical queries as A/B, diff counts and
   IDs; cross-tenant `where orgId == otherOrg` and unfiltered list;
   `collectionGroup` queries; write-path set/patch with foreign
   `ownerId`/`orgId` and privilege-flag flips. Use REST to avoid SDK
   client-side constraints.
3. **Realtime Database** — root and high-level nodes `/.json` with and
   without auth; write attempts on role/membership nodes.
4. **Storage both doors** — unauthenticated/anonymous/low-privilege
   list, read, write on known prefixes; clean up only test objects
   you created; ACL/IAM sweep for public grants on old prefixes.
5. **Functions parity** — onCall vs onRequest with varied tokens
   (none, foreign project aud/iss, expired); crafted documents
   triggering privilege-granting triggers; SSRF via Functions fetch.
6. **Tenant isolation** — vary org header/subdomain/query with token
   fixed; export/report Functions executing under caller scope.
7. **Rules source review** (white-box) — correlate rule files with
   the deployed project/bucket; a rules file for another project
   establishes nothing.

## ARTEX tooling

- `traffic_search` for Firestore/Storage/Functions requests and ID
  token shapes already captured; `record_fact` project ID, bucket,
  principal set, and rules posture per store (redact tokens).
- Every claim is a principal differential: same resource, two
  identities — bind both sides with `bind_finding_traffic`.
- `report_finding` names the exact rule expression or Function check
  that failed, with minimal reproducible requests per principal.

## False positives

- Public apiKey/projectId in the bundle: identifiers, not credentials.
- 403 from the GCS door reported as "Storage is locked down" without
  testing the Firebase rules door (or the reverse).
- Rules requiring auth where anonymous sign-in is disabled and
  registration is invite-only — state the principal assumption.
- Public read on genuinely public assets (marketing media) with
  writes denied and no sensitive prefixes listable.
- App Check enforcement present *and* rules correctly scoped:
  attestation is defense-in-depth, not the finding.
