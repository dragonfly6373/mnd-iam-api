# DECISION 2026-12-04 ~20:00: notification-api run-9 (E07) findings, all as recommended

Source: the user, answering the orchestrator in chat (session 17).
1. IAM retry vs no-code-at-rest (IAM request section 7.4, question 1): IAM retries the same send (same idempotency key) ONLY inside a 5-second bound while the user waits; if it still fails, the user is told to try again and requests a new code. Once notification-api has accepted (`202`) it holds the encrypted code and retries / fails over itself. IAM never keeps the OTP code at rest (the 2026-12-03 rule stands). This is how N1's "IAM keeps its OTP outbox and retries" is read.
2. Dashboard counts: ADD a small staff counts route to mnd-notification-api before the cutover task E08-T04; after cutover the store's `GET /system/dashboard/summary` notifications section reads it (store side is part of the cutover, not now).
3. Contract defect: `/contracts/openapi-notification.yaml` follows the code: provider rows carry `isEnabled` (store parity), as with `meta.cursor`. No app change.
