# DECISION 2026-12-04 (session 19): questions 13 and 14 (store identity-row expiry, caller ASSUMPTIONs)

Source: the user, answering the orchestrator in chat (session 19). Both as recommended. Quote as "user decision 2026-12-04 (Q13/Q14)".
Questions 11 and 12 (IAM SMTP guard on `IAM_SMTP_HOST` only; in-place ADR-009 Consequences correction) were answered earlier: `IAM-DECISION-2026-12-04-run24-q11-q12.md`.

## Q13 (mnd-store-api, store run 52 question): expire superseded identity rows
- APPROVED in principle: superseded rows of `customer_account_holder_identity` (V111, ADR-101 D5 amendment, E15-T14) that have not been seen for N days are expired (removed or marked expired; the store's choice), so that after the IAM cutover a message no longer goes to an old local identity id next to the new `sub`.
- N and the build are DEFERRED until the IAM cutover date is known. Now: docs and markers only. The store records a backlog task (prerequisite: the IAM cutover date; it includes a last-seen timestamp if the table has none, a forward-only migration, the expiry job behind configuration, tests) and replaces the "superseded identity id stays recorded (no expiry yet)" ASSUMPTION with this decision.

## Q14 (callers of mnd-notification-api): remaining ASSUMPTIONs, all CONFIRMED
- mnd-iam-api client: connect timeout 1 s (`PT1S`), total timeout 4 s (`PT4S`, including same-key retries, inside the 5 s delivery bound). CONFIRMED.
- mnd-iam-api: audience name `notification-api`. CONFIRMED.
- mnd-iam-api: one template `otp.phone` for every OTP purpose. CONFIRMED.
- Central API gateway rows for mnd-notification-api (store E10-T01 route matrix §2, notification E07-T03 request): upstream connect 2 s / response 10 s. CONFIRMED.
- The service ignores the storefront's publishable-key header (the gateway forwards `Authorization` unchanged and injects no credential or identity header). CONFIRMED.

## Effect
- Replace the matching "ASSUMPTION (needs user confirmation)" markers with "CONFIRMED by user decision 2026-12-04 (Q13/Q14)". No code change in any module (Q13 build deferred).
- Still with the user (unchanged): Zalo Mini App key rotation (blocks E02-T08 and any push), the IAM sign-in cutover (date also sets N for Q13), mnd-notification-api release approval (E08).
