---
name: hunt-race-condition
description: "Invoke when a target enforces a one-time or limited-use rule — coupon/gift-card redemption, balance or credit spend, vote/claim quotas, trial or invite limits, OTP attempt caps, single-use tokens — or builds objects through multi-step state transitions, and you need to hunt TOCTOU/concurrency flaws. Synchronized parallel requests are the method; a single anomalous response is noise, not a finding."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Hunting race conditions (check-then-act is the window)

A race condition lives in the gap between reading state and writing it:
the server checks "unused / under limit / attempts remaining", then acts,
in two non-atomic steps. Two requests inside that gap both pass the
check. Hunting means finding rules enforced that way, then delivering
requests tightly enough in time to land inside the gap — sequentially
sent requests never win, however many you send.

## Where to look

- **Money and credit**: coupon/promo redemption, gift-card spend,
  wallet/balance deduction, referral or activation bonuses, refunds.
- **Quotas**: one-per-user claims, free-tier resource counts, invite or
  API-key limits, vote/like/follow counters with real value.
- **Attempt caps**: OTP/PIN verification, password-reset and
  email-activation token consumption, rate limits counted asynchronously.
- **Partial construction**: registration/confirmation, email change,
  role assignment — objects usable mid-creation, before verification
  tokens or permissions are fully written.
- Signals: client-side button-disabling as the only duplicate guard,
  optimistic UI state, counters incremented after fulfillment, async
  jobs completing what a synchronous check approved, microservice splits
  where validation and execution share no transaction.

For each candidate, write down the state machine: what is read, what is
written, what validation sits between. If you cannot name the gap, you
are spraying, not hunting.

## Two firing shapes

1. **Identical copies (limit overrun).** Fire N copies of the *same*
   request in one synchronized window. Success is two or more responses
   granting what only one should. Start around N=20–30; scale to the
   endpoint's speed (faster endpoint, larger batch).
2. **Different requests (partial construction / TOCTOU).** Fire a list
   of *different* requests together, over repeated rounds: e.g. register
   an account and confirm it with a blank token in the same window,
   before the real token is persisted; or race two email changes so a
   verification token issued for one address validates the other.
   Refresh CSRF/session prerequisites per round.

## Synchronization is the technique

Network jitter spreads naively parallel requests over milliseconds —
usually wider than the server's check-then-act gap. Tighten delivery:

- **HTTP/2 single-packet**: pre-stage N requests on one connection,
  withholding each stream's final byte, then release all final bytes in
  one write so the server dispatches them in the same tick. This is the
  default when the target speaks HTTP/2 and bodies are small.
- **Last-byte sync over HTTP/1.1** or pre-connected parallel clients:
  wider window, viable mainly against slow endpoints.
- Verify your tooling actually synchronizes (one packet / one flush)
  before blaming the target; a "send in parallel" mode that pipelines
  with millisecond spread manufactures false negatives.

Estimate the window first: time one request, then two concurrent. If
concurrent time ≈ single time, the server truly parallelizes and sync
helps; if it ≈ double, requests serialize and the race is unlikely.

## Method

1. **Baseline singly.** Perform the action once, legitimately, on a test
   account; confirm the rule bites (second sequential attempt denied).
   Without this, duplicate success proves nothing.
2. **Fire synchronized batches** against fresh test state (new coupon,
   new account, reset quota) so each round is independent.
3. **Verify state, not status codes.** Check the resulting balance,
   count, or entitlement. Multiple 200s with one actual credit is a
   last-line defense holding; one 200 plus a database error with double
   fulfillment is a win wearing an error costume.
4. **Measure reliability.** Repeat across several independent rounds and
   record success rate and batch size needed; then shrink N (30 → 5 → 2)
   to characterize the window. A race that won once in fifty rounds is
   a weaker claim than one winning 3 of 5 — report the number honestly.
5. **Vary conditions** before concluding: account age/tier, endpoint
   variant (API vs. web), load. Locks may exist on one path only.

Respect target safety throughout: test accounts and test instruments
only, modest batch sizes, no hammering shared production counters, and
stop once the duplicate effect is demonstrated — volume past proof is
abuse, not evidence.

## False positives — exclude before escalating

- Duplicate 200s where the underlying state moved once (idempotency key
  or unique constraint caught it downstream).
- Counter increments with no real-world value, or self-only effects the
  user could achieve legitimately by repeating the action later.
- Success explained by caching/stale reads in your own client rather
  than server state — re-read state through a fresh session.
- One anomalous round never reproduced: noise until repeated.

## Verdicts and ARTEX recording

- **Proven**: the one-time rule demonstrably granted twice (or the cap
  was exceeded) on test state, reproduced across independent rounds
  with a stated success rate. `report_finding` naming the rule, the
  check-then-act gap, batch size/sync method, and before/after state;
  bind baseline-denial and winning-batch captures via
  `bind_finding_traffic`, located with `traffic_search`.
- **Suspected** (single win, unreproduced, or state unverifiable):
  `record_fact` with round counts — no exploit, no report.
- **Refuted**: synchronized batches consistently yield exactly one
  grant, state verified — negative `record_fact` naming batch size and
  sync method, so the negative is as auditable as a positive.

## Evidence checklist

- [ ] Single-action baseline and sequential-denial baseline captured
- [ ] Batch size, synchronization method, rounds attempted/won stated
- [ ] Before/after server state (balance/count/entitlement), re-read fresh
- [ ] Test accounts/instruments only; effect stopped at demonstration
- [ ] Traffic bound via `bind_finding_traffic`
