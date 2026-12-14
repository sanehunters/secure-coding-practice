# Business logic and race conditions

Scope: flaws in how the application enforces its own rules: workflow order, limits, prices, quantities, money arithmetic, concurrency (TOCTOU, double-spend), idempotency and transactional integrity. Scanners rarely find these; design and tests must.

## TL;DR rules
- **BIZ-01** The **server owns every business-critical value**: price, total, discount, currency, role, balance, status. Recompute them from server-side data; never accept them from the client.
- **BIZ-02** **Check-and-act must be atomic**: conditional updates (`UPDATE … WHERE balance >= ?`), DB constraints, row locks (`SELECT … FOR UPDATE`), or serializable transactions. No read-check-write across separate statements.
- **BIZ-03** Make non-idempotent operations **idempotent** (idempotency keys and unique constraints) so that retries, double clicks and replays cannot double-charge or double-redeem.
- **BIZ-04** Wrap multi-step state changes in **one DB transaction** (all or nothing). Across services, use sagas or outbox patterns with compensations.
- **BIZ-05** Enforce **workflow state machines** server-side: each step checks that the current state allows the transition (no skipping to `/checkout/confirm`).
- **BIZ-06** Enforce **limits** server-side per user and globally: quantity bounds (1..max), coupon uses, withdrawals per day, invites, free-trial counts.
- **BIZ-07** Validate numeric input: integers, ranges, **no negatives** where they make no sense, no `NaN`/`Infinity`, no overflow. Check sign and magnitude after every arithmetic step.
- **BIZ-08** Money uses **integer minor units or decimal types**, never binary floating point. Round explicitly and consistently (banker's or half-up, per business rule) at defined points.
- **BIZ-09** Single-use resources (coupons, gift cards, invite and reset tokens, OTPs) are consumed with an atomic **compare-and-set** and a unique constraint.
- **BIZ-10** Re-check authorization and state **at commit time**, not just when the form loads.
- **BIZ-11** Use **unique constraints** in the database for every invariant "there can be only one" (email, username, one active subscription, one redemption per user).
- **BIZ-12** Throttle sensitive business flows (signup, checkout, booking, referral) against automation (API6:2023).
- **BIZ-13** Require **multi-party approval** and step-up auth for high-value or irreversible actions.
- **BIZ-14** Write **abuse-case tests**: concurrent requests (parallel N=20+), negative numbers, step skipping, replay, currency switching, rounding edges.
- **BIZ-15** Log business-rule violations as security events (→ LOG-01) and alert on anomalies (refund rates, coupon velocity).

## Don't / Do
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| BIZ-01 | `POST /checkout {"items":[…], "total": 1.00}` and charge `total` | Recalculate the total from the catalogue price × server-validated quantity, plus server-side discounts | CWE-602, CWE-472 · ASVS 5.0 V2.2.3 · A06:2025 |
| BIZ-01 | Price, discount or role in a hidden field or unsigned cookie | Server-side cart state; signed (HMAC) only if it must round-trip | CWE-642, CWE-565 |
| BIZ-02 | `if acct.balance >= amt: acct.balance -= amt; save()` | `UPDATE accounts SET balance = balance - :amt WHERE id=:id AND balance >= :amt` and check `rowcount == 1` | CWE-362, CWE-367 · ASVS 5.0 V15.4.2 |
| BIZ-02 | `if not exists(username): insert(...)` | A unique index; insert, then handle the duplicate-key error | CWE-367 · ASVS 5.0 V15.4.2 |
| BIZ-03 | Retry on timeout causes a second charge | `Idempotency-Key`, stored with the result; same key returns the same result (→ API-13) | CWE-837 |
| BIZ-04 | Debit in one call, credit in another, no transaction | One transaction; or a saga with an outbox and compensations; reconciliation jobs | CWE-662 · ASVS 5.0 V2.3.3 |
| BIZ-05 | Steps trusted by URL order; `step=4` parameter | A persisted state machine: `allowed = {CART:{ADDRESS}, ADDRESS:{PAYMENT}, …}` | CWE-841 · ASVS 5.0 V2.3.1 · A06:2025 |
| BIZ-06 | Quantity `-5` gives a refund; `0.0001` units; `9999999` | Integer `1 ≤ qty ≤ max_per_order`; stock check inside the transaction | CWE-1284, CWE-20 · ASVS 5.0 V2.3.2 |
| BIZ-07 | `int32` totals overflowing to negative; `parseFloat` accepting `1e309` | Checked arithmetic (`Math.addExact`, Rust `checked_add`, Python `int`), range validation | CWE-190, CWE-191 · ASVS 5.0 V1.4.2 |
| BIZ-08 | `0.1 + 0.2` in `float`/`double` money; rounding per line vs per total inconsistently | `Decimal`/`BigDecimal`/`decimal.js`, or integer cents; one documented rounding rule | CWE-1339, CWE-681 |
| BIZ-08 | Currency conversion trusts a client-sent rate or currency | Server-side rates; store amount + currency; no mixing currencies in a sum | CWE-472 |
| BIZ-09 | Coupon checked, then marked used in a separate request | `UPDATE coupons SET used_by=:u WHERE code=:c AND used_by IS NULL` (rowcount 1) or a unique (coupon_id, user_id) | CWE-362 · ASVS 5.0 V2.3.4 |
| BIZ-10 | Permission checked when the edit form loads, not on save | Authorize on the mutating request, inside the transaction where feasible | CWE-367 · ASVS 5.0 V8.3.2 |
| BIZ-12 | Unlimited referral signups or reservation holds | Per-account, device and IP velocity limits; hold expiry; CAPTCHA or proof-of-work where needed | CWE-799 · ASVS 5.0 V2.4.1 · API6:2023 |
| BIZ-13 | One operator can issue large refunds | Four-eyes approval above a threshold; step-up re-auth | ASVS 5.0 V2.3.5, V7.5.3 |

## Concurrency patterns
| Pattern | Use when | Notes |
|---|---|---|
| **Conditional (atomic) update** | Counters, balances, single-use flags | Simplest; check affected rows |
| **Unique constraint** | Exactly-once invariants | Let the DB reject duplicates; translate the error |
| **Pessimistic lock** `SELECT … FOR UPDATE` | Read-modify-write on few rows | Lock in a consistent order to avoid deadlocks (ASVS 5.0 V15.4.3); short transactions |
| **Optimistic lock** (`version` column) | Low contention, user edits | `UPDATE … WHERE id=? AND version=?`; retry or conflict on 0 rows |
| **SERIALIZABLE isolation** | Complex invariants across rows | Retry on serialization failures; READ COMMITTED does *not* prevent write skew |
| **Distributed lock** (Redis or etcd lease) | Cross-service, non-DB resources | Use fencing tokens; leases expire; never the only guard for money |
| **Single-writer queue** | Hot resources (inventory for a flash sale) | Serialise through one consumer per key |

```sql
-- Seat booking: cannot double-book even under parallel requests
BEGIN;
UPDATE seats SET held_by = :user, held_until = now() + interval '10 minutes'
 WHERE id = :seat AND (held_by IS NULL OR held_until < now())
RETURNING id;            -- 0 rows => someone else has it
COMMIT;
-- plus: UNIQUE (event_id, seat_no) on bookings
```

```java
// Money: integer minor units + exact arithmetic
long totalCents = Math.multiplyExact(unitPriceCents, quantity);   // throws on overflow
BigDecimal tax = BigDecimal.valueOf(totalCents)
        .multiply(TAX_RATE).setScale(0, RoundingMode.HALF_EVEN);   // documented rounding
```

## In-process races (threads, async)
- Shared mutable state (caches, singletons, static fields) needs synchronisation or immutable or thread-local designs. ASVS 5.0 V15.4.1. CWE-362.
- Do not store per-request data (current user, tenant) in globals or singletons in async servers. Use request-scoped context.
- Async check-then-act (`await exists(); await create();`) is a race. Use atomic operations.
- Prevent thread starvation: bounded pools, timeouts, fair queues. ASVS 5.0 V15.4.4.
- Filesystem TOCTOU → FILE-10.

## Workflow and state machines (BIZ-05)
- Store the workflow state server-side (DB) per order or session, never as a client parameter.
- Each endpoint asserts `current_state in allowed_from` and transitions atomically (`UPDATE … WHERE state = :expected`).
- Expire abandoned states (holds, carts, pending verification) and release resources.
- Treat payment-provider callbacks as signals: verify the signature (→ API-15), re-fetch the payment status, and match the amount, currency and order ID before marking it paid.

## Abuse-case test checklist (BIZ-14)
- Fire the same coupon, transfer or redeem request 20–50× in parallel (HTTP/2 single-packet style); expect exactly one success.
- Negative, zero, fractional, huge and `NaN` quantities and amounts; currency switching mid-flow.
- Skip, repeat or reorder workflow steps; replay old step tokens.
- Modify price, discount, `userId` and `status` fields in requests.
- Rounding edge cases: many small items, refunds of partial amounts, split payments.

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Business_Logic_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Business_Logic_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Transaction_Authorization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Transaction_Authorization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Abuse_Case_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Abuse_Case_Cheat_Sheet.md), [Bot_Management_and_Anti-Automation_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Third_Party_Payment_Gateway_Integration_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Third_Party_Payment_Gateway_Integration_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md](../vendor/owasp-asvs-5.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md), [0x24-V15-Secure-Coding-and-Architecture.md](../vendor/owasp-asvs-5.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md) (V15.4)
- [../vendor/owasp-top10/2025/docs/en/A06_2025-Insecure_Design.md](../vendor/owasp-top10/2025/docs/en/A06_2025-Insecure_Design.md)
- [../vendor/owasp-api-top10-2023/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows.md](../vendor/owasp-api-top10-2023/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows.md)
- PortSwigger research on single-packet race conditions: https://portswigger.net/research/smashing-the-state-machine
