# ADR-009: One exception to ADR-003 D0: IAM sends OTP and verification messages through mnd-notification-api

- **Status:** approved by user decision N1 (option A), 2026-12-04, file `IAM-DECISION-2026-12-04-notification-api-otp-delivery.md` (copy in `.rules/input/`); the retry reading by user decision 2026-12-04 ~20:00, file `IAM-DECISION-2026-12-04-notification-otp-retry.md`. Autopilot run 23 only records them.
- **Date:** 2026-12-04
- **Amends:** [ADR-003](003-store-directory.md) D0, in one place (D1). ADR-003 itself is not edited.
- **Requested by:** mnd-notification-api, `IAM-REQ-2026-12-04-notification-client.md` (copy in `.rules/input/`).

## Context
The user decided (N1-N3) that every outbound message channel moves into the independent service mnd-notification-api (port 8082, internal network). IAM keeps the decision of when to send a code, the challenge state, the code HMAC, expiry, resend limits, the code-less outbox, and the audit. IAM stops carrying provider credentials. ADR-003 D0 says IAM calls no other mnd service, so the call needs an explicit exception. The user's 2026-12-03 rule that IAM never keeps an OTP code at rest still stands.

## Decision
- **D1. The exception.** D0 stays in force for every other mnd service. IAM may call mnd-notification-api **only to send messages**: `POST /messages`, and the status reads `GET /messages/{id}` and `GET /messages?idempotencyKey=`. The call is one way: mnd-notification-api never calls IAM (it verifies IAM tokens offline against a static JWK set). The exception is void for any other purpose; widening it needs a new ADR.
- **D2. Independence.** IAM starts and stays healthy with the notification service down: no startup check, no readiness dependency, no health probe. The call exists only on the two send paths (phone OTP, email verification code). The status reads are for diagnostics only and no code path in this release calls them.
- **D3. Switch, default OFF (user decision N3).** `iam.notification.client.enabled` (`IAM_NOTIFICATION_API_ENABLED`, default `false`). OFF = byte for byte today's behaviour (`SmtpEmailDelivery`, `DevOtpSink`, `DevEmailSink`, the outbox, the sweep job; no HTTP call; no new required configuration). ON replaces the delivery adapters: exactly one path sends a given kind of message; dual-run and shadow sending are forbidden. No profile and no test configuration sets it ON. It is flipped only by the operator at release, after the user's explicit approval (a later task, E08); the old senders and the switch are removed later, after 14 days ON without rollback (E08).
- **D4. Configuration.** `iam.notification.client.base-url` (`IAM_NOTIFICATION_API_URL`), `iam.notification.client.api-key` (`IAM_NOTIFICATION_API_KEY`, sent as `Authorization: Bearer`), `iam.notification.client.connect-timeout` (default `PT1S`), `iam.notification.client.total-timeout` (default `PT4S`). ON with an empty URL or key stops startup (`CRITICAL config.startup.failed`-style error naming the variable). The key lives only in the environment or the secret store; it is never logged, returned, or put in an exception message.
- **D5. Adapters.** `PhoneOtpDelivery` (`channel()` stays `ZALO_ZNS`, `adapter()` = `notification_api`) sends template `otp.phone`; `EmailDelivery` (`adapter()` = `notification_api`) sends `otp.email`. `recipient.ref` is the IAM identity id; `data` = `code` and `ttlMinutes`; `resource` = `{otp_challenge|email_verification, <id>}`. Locale `vi`.
- **D6. Idempotency key.** Built once from the stable id of the thing delivered, never from the code or a time: `otp:<challengeId>` (phone) and `otp-email:<verificationId>` (email). A resend is a new challenge and so a new key.
- **D7. Retry rule (user decision 2026-12-04 ~20:00).** IAM retries the same send, with the **same key and body**, only inside the delivery bound (the outer limit is 5 s; the client's own total is 4 s) while the user waits, and only on connection refused, a timeout before a response, or `5xx`. `400`, `401`, `403`, `409`, `413`, `429` do not retry and fail the delivery now. If no `202` arrives in the bound, the delivery fails as today (`OtpDeliveryUnavailableException`; the person asks for a new code). Once the service answers `202` it holds the encrypted code and retries and fails over by itself. IAM **never keeps the OTP code at rest**; the outbox stays code-less, `SENT` means "answered 202", and `data.id` is stored as the provider message id. A `202` with `deduplicated:true` counts as sent.
- **D8. Logging.** The code, the phone, the email, and the API key never appear in a log line, an exception message, or `resource`. Logs carry the template, the challenge or verification id, and the HTTP status. `400`/`409`/`413` at `ERROR`; `401`/`403` (a configuration fault the operator must fix) at `ALERT`; `429` and exhausted retries at `WARNING`.
- **D9. No schema change.** `otp_delivery_outbox.adapter` already carries free text (`notification_api`); the service's message id goes where the provider message id goes today.
- **D10. No new dependency.** The client uses the JDK `java.net.http.HttpClient`, as the Zalo adapters do.

## Consequences
- Exception to D0 is narrow and one way; a notification-api outage degrades only code delivery (the person asks again), never sign-in of existing sessions or token issuance.
- A phone OTP fallback to email inside the service needs `recipient.email`. IAM passes it only for a verified email; in this release no verified-email lookup is built, so no fallback exists (ASSUMPTION, see the answer file).
- Operator steps (audience, JWK export, rotation order) are in `.rules/docs/E07-T06_NOTIFICATION_CLIENT_RUNBOOK.md`.

## Rejected
- Keeping the code encrypted at rest in IAM and re-sending from the outbox (reverses the 2026-12-03 rule; the service already holds the code).
- A readiness dependency on the notification service (would take IAM down with it).
