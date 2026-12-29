---
name: hunt-business-logic
description: "Invoke when an authorized target has money, entitlement, quota, verification, or multi-step workflow logic — checkout, coupons/credits, subscriptions, callbacks/webhooks, approval or verification gates — and you must prove or refute that the server trusts the client or skips a state check. Proof-based standard: only a completed state change with measured loss or unearned entitlement is a finding; a tamperable field the server ignores is not."
---

> Adapted from elementalsouls/Claude-BugHunter (CC BY 4.0), distilled and
> rewritten for ARTEX tools. Authorized targets / own environments only;
> nothing here overrides scope, the intercept/guard approval layer, or
> target-safety rules.

# Business-logic hunting (the server must recompute, not believe)

Logic flaws are broken invariants, not broken syntax: the price, the
entitlement, the one-time allowance, or the verification state is
decided somewhere the attacker controls, or decided twice, or never
decided at all. State the invariant before testing ("a coupon credits
once", "total = sum of catalog prices", "monitoring requires a
verified address") — without it, odd behavior is just odd.

## The proof standard

- **No exploit, no report.** `report_finding` only after the invariant
  is shown broken end to end on test accounts: goods/entitlement
  granted at the wrong price, credit applied more than once, a gate
  passed without its verification. A modified request that returns
  200 but changes nothing server-side is a lead, not a finding.
- **Answer three questions first:** what can the attacker now do, what
  does the victim/operator concretely lose, and can it be reproduced
  from a fresh account in minutes with the written steps? Vague loss
  ("could abuse the flow") means keep testing or record a fact.
- **Own accounts, reversible effects.** Use test identities and the
  smallest amounts that prove the point; revert grants, cancel orders,
  and never move real money or consume another user's allowance.
- **Record failures.** Server-side recomputation, idempotency keys, or
  state checks that hold are negative `record_fact` entries naming the
  invariant and where it is enforced.

## Where invariants usually break

- **Client-trusted amounts:** price, total, currency, discount, or
  per-unit price accepted from the request body, hidden form fields,
  or the redirect to a payment provider, instead of recomputed from
  the catalog/plan. Variants: zero/negative amounts, negative or
  fractional quantities that floor the total, currency swapped to a
  low-value one, price/plan id swapped mid-flow to an archived or
  cheaper tier while provisioning keeps the expensive one.
- **One-time things used many times:** coupon, gift-card, fee-credit,
  trial, or quota redemption without idempotency or a uniqueness
  constraint — replay the acceptance, including in parallel, and check
  whether balance/entitlement credits each time. Sequential replay
  failing does not clear the race; parallel replay succeeding once
  does not need repetition at scale.
- **Step-skipping and state confusion:** verification (email, phone,
  payment, approval, age) enforced in the UI but not the API — call
  the post-verification endpoint with an unverified session; replay a
  token against a different account; reverse a completed step
  (cancel-then-deliver), act on an object in a forbidden state, or
  submit steps out of order.
- **Callback/webhook trust:** payment or provider callbacks accepted
  without signature validation, or with validation that passes on a
  missing/empty signature; replay an unmodified captured callback to
  test idempotency separately from forgery.
- **Mass assignment of server-owned fields:** `price`, `verified`,
  `role`, `balance`, `discount_percent` honored when added to an
  otherwise legitimate update.
- **Rate limits keyed on spoofable identity:** limits bound to
  `X-Forwarded-For`-style headers rather than the connection or
  account, mattering only when the protected action is itself
  sensitive (OTP, reset token, coupon attempts) — bypass alone on a
  trivial form is not impact.
- **Unlisted-but-live surfaces:** internal/employee/draft-channel
  pages reachable without auth that still perform real actions
  (ordering, data access). Obscurity is the only control; proof is
  completing the action unauthenticated on a test basis.

## Method

1. Map the flow as states and transitions, marking where each
   money/entitlement/verification decision is made and what data it
   trusts.
2. Capture the legitimate flow as baseline traffic.
3. Tamper one variable per attempt: amount, quantity sign/fraction,
   currency, plan/price id, step order, token owner, extra fields,
   callback signature, replay count/timing.
4. Verify the effect in server state, not the response: re-read the
   order, balance, subscription, or entitlement from a fresh request
   and confirm the wrong value persisted.
5. Check siblings: the same invariant in the API, mobile, and
   alternate checkout paths often diverges.

## False-positive exclusions

- Display-only tampering: the page shows your price, the charge/order
  uses the catalog price. No loss, no finding.
- Test-mode/sandbox artifacts: provider test keys, seeded discounts,
  or staging-only bypasses do not transfer to production claims.
- Self-inflicted loss: paying more, locking your own account, or
  discounting only yourself within intended promotions.
- Theoretical race: parallel requests sent but the ledger credited
  once — the constraint held; record it, do not claim the race.
- Verification skipped for data the account could already see, or a
  gate that is documented as advisory.

## Verdicts and evidence

- **Proven:** `report_finding` with the invariant, the single tampered
  variable, before/after server state, and quantified loss or
  unearned entitlement; `bind_finding_traffic` to baseline flow,
  tampered request, and the confirming re-read found via
  `traffic_search`.
- **Primitive only:** field accepted but recomputed, callback parsed
  but not acted on, race window without double-credit — `record_fact`
  with the missing step.
- **Held:** negative `record_fact` per invariant tested.
- **Blocked:** payment/verification path cannot be exercised with
  test accounts — record the coverage gap explicitly.

## Evidence checklist

- [ ] Invariant stated in one sentence; baseline flow captured
- [ ] Single tampered variable; effect verified in re-read state
- [ ] Loss/entitlement quantified; reproduction from fresh account
- [ ] Traffic bound via `bind_finding_traffic`; test effects reverted
- [ ] Sibling flows checked or listed as untested
