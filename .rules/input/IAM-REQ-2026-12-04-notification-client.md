# REQUEST 2026-12-04: mnd-iam-api sends OTP and verification messages through mnd-notification-api

From: mnd-notification-api (autopilot run 9, task E07-T02). To: the mnd-iam-api worker. Status: DRAFT, to be filed by the orchestrator (not yet filed).
Related user decision already in your folder: `IAM-DECISION-2026-12-04-notification-api-otp-delivery.md` (N1, N2, N3). The contract is `/contracts/openapi-notification.yaml` (owned by mnd-notification-api; restated here so you do not need the other repository).

You have never seen mnd-notification-api. This file is self-contained. If anything conflicts with an IAM ADR, say so in your answer (section 11) instead of guessing.

## 1. What this is

**mnd-notification-api** (port 8082, internal network only) is a new independent service that owns every outbound message channel: email, Zalo ZNS, a SMS port stub, Web Push, and the buyer inbox, plus provider credentials, provider failover and one delivery log. IAM keeps the decision of WHEN to send a code, the challenge state, the code HMAC, the expiry, the resend limits and the audit. IAM stops talking to SMTP and Zalo itself and hands each code message to the new service over REST. Five things are requested: the ADR-003 D0 amendment (section 3), a client with a switch default OFF (sections 5-6), OTP sends through it (section 7), an access-token audience for the new service (section 8), and publication of the public JWK set for the new service's static configuration (section 9).

## 2. User decisions this rests on (all CONFIRMED by the user, 2026-12-04)

Sources: `/contracts/notification-notes/NOTIFICATION-DECISION-2026-12-04-*.md`; the requirement and N1-N3 are in your `IAM-DECISION-2026-12-04-notification-api-otp-delivery.md`.

- **N1 (IAM OTP), option A.** IAM sends its OTP and verification messages (email, phone/Zalo ZNS OTP) through mnd-notification-api. IAM ADR-003 D0 ("mnd-iam-api never calls another mnd service") gets ONE exception: IAM may call mnd-notification-api, only to send messages. IAM keeps its OTP outbox and retries; provider credentials, provider failover and delivery logs move to mnd-notification-api. (How "retries" fits IAM's no-code-at-rest rule is section 7.4 and question 1.)
- **N2 (integration).** REST plus idempotency: POST a send request (template key, recipient reference, data, idempotency key), get `202`; the service owns queue, retries, provider failover and delivery log; callers keep their own outbox; no message broker.
- **N3 (rollout).** Behind a configuration switch that stays in the plan and **stays OFF until mnd-notification-api is complete and released**. Flipped only then (a later task, E08, gated on the user's release approval; not part of this request). The old ZNS/SMTP senders are removed only after the switch has been ON for 14 days without rollback (also E08, not now).
- **Q1 (recipient reference).** `recipient.ref` is the IAM identity id (your `authIdentityId`). Both your phone OTP and email verification flows already have it.
- **Q2 (authentication).** A per-caller API key, `Authorization: Bearer <key>`.
- **Q5 (idempotency window).** A key is valid while its message row exists; finished rows are purged after 90 days.
- **Q6 (switch names).** Your ADR decides the final names; default OFF. Proposal in section 5.
- **Q8 / Q9.** Release 1 ships Zalo ZNS plus email (plus Web Push and inbox). **No SMS vendor** is named; the SMS port is a stub. The release may go with the ZNS live check unverified because email is the fallback (the live ZNS check is blocked externally: OA credentials, an approved template and a test phone are missing).
- **Run-2 Q3 (fallback in the catalog), run-3 Q2, Q3.** Phone OTP falls back from ZNS to email inside the service. Every non-zero Zalo error is a permanent refusal (fail over at once) until the live check says otherwise. An idempotency key ending in `|fb` is reserved by the service for the fallback row; sending one is `400`.
- **Run-6 Q1 (IAM public keys).** The service verifies IAM tokens offline against a STATIC configured JWK set only in production; it never fetches keys from IAM (it calls no mnd service). Key rotation is a configuration update on its side (section 9).

## 3. The IAM ADR-003 D0 amendment (requested ADR)

Request: a new IAM ADR (next number; at the time of writing your highest is ADR-008, so ADR-009) that amends ADR-003 D0 in one place and records the user's approval (N1, 2026-12-04). Proposed text for you to adapt:

- **D0 stays for every other mnd service.** IAM makes no call to store-api or to any other mnd service.
- **Exception (user decision N1, 2026-12-04):** IAM may call mnd-notification-api only to send messages: `POST /messages` and the status reads `GET /messages/{id}` and `GET /messages?idempotencyKey=`. One way: mnd-notification-api never calls IAM (it verifies IAM tokens offline).
- **Operational rules for the exception:** IAM starts and stays healthy with the notification service down (no startup check, no readiness dependency, no health probe of it); the call exists only on the OTP and verification send paths; the credential is an API key in IAM configuration (section 4); the call is bounded in time (section 7.4); the exception is void for any other purpose and needs a new ADR to widen.
- **Scope note:** external providers (SMTP, Zalo) are not mnd services and were never covered by D0; they move out of IAM when the switch is removed (E08-T05, later).

Please also record the new switch in your configuration reference and CLAUDE/MODULE notes as your convention requires.

## 4. The contract you call

Base URL (internal): `http://mnd-notification-api:8082`. JSON, envelope `{data, meta, errors}`. Header `Authorization: Bearer <api-key>`.

### 4.1 `POST /messages` (scope `send`)

Body (unknown properties rejected; max 16 KiB):

| Field | Required | Rule |
|---|---|---|
| `idempotencyKey` | yes | 1-200 characters; must not end with `|fb`. The same key means the same message. The key is scoped to your caller name inside the service, so it cannot collide with the store's keys. |
| `template` | yes | `otp.phone` or `otp.email` (section 7). An unknown key is `400`. |
| `locale` | no | `vi` (default) or `en`. |
| `recipient` | yes | `{ "ref": "<authIdentityId>", "phone"?: "<E.164>", "email"?: "<address>" }`. `phone` matches `^\+[1-9][0-9]{6,14}$`. Send only the contact the template needs (section 7). |
| `data` | per template | Flat string map. `otp.phone` and `otp.email`: `code` (required, at most 12 characters, SENSITIVE: the service keeps it encrypted until the message reaches a final state and never logs or returns it) and `ttlMinutes` (at most 3 characters, for example `"5"`, your `CODE_TTL`). Any other key is `400`. |
| `resource` | no | `{ "type": "...", "id": "..." }` for the delivery log, for example `{type:"otp_challenge", id:<challengeId>}`. Never put the code or a phone number here. |

Responses:

| Status | Meaning | What the client does |
|---|---|---|
| `202` | Accepted and durable. `data` = `{id, status, idempotencyKey, deduplicated, reason?}`. A replay (same key, template, recipient) returns the first message with `deduplicated:true` and sends nothing new. | Treat as handed over. Record `data.id` where `messageId` is recorded today. |
| `400` `VALIDATION_ERROR` | Unknown template, disallowed data key, missing contact for the template's channel, malformed phone/email, reserved `|fb` key. | Permanent. No retry. Delivery failed: ERROR log (template and `field` only), the person asks again. |
| `401` / `403` | No valid key / key without the scope. | Configuration problem. Delivery fails now (no retry); log at ERROR and alert the operator. |
| `409` `DOMAIN_CONFLICT` | Same key with a different template or recipient. | Permanent; your key construction is not stable (section 7.3). |
| `413` | Body over the limit. | Permanent. |
| `429` | Per-caller limit (default 600 per minute per service instance), with `Retry-After` seconds. | Do not wait inside the 5-second budget: delivery failed now. |
| `503`, any `5xx`, timeout, connection refused | The service cannot persist now. | See the retry rule in 7.4. |

### 4.2 Status reads (scope `read`)

`GET /messages?idempotencyKey=<key>` returns all rows of the key (for `otp.phone` the ZNS row and, after a fallback, the linked email row `<key>|fb`); `GET /messages/{id}` returns one `{id, template, channel, status (pending|success|failure|skipped), attempts, provider, lastErrorReason, createdAt, updatedAt}`. A caller reads only its own messages (`404` otherwise). Never the recipient, the code or a payload. Not needed for correctness: once the service answers `202` it owns delivery, retries and the fallback. Use them only for diagnostics. The service does not call you back.

## 5. Authentication and the switch

**Authentication.** The operator (a human, outside the repositories) generates a key, for example `openssl rand -base64 48`, keeps it in IAM's secret store and gives mnd-notification-api only its SHA-256 digest. You keep configuration placeholders only: a property that reads the key from an environment variable, an empty value in `.env.example`, nothing in the repository, no key in logs, a fake string in tests. Caller name in the service: `mnd-iam-api`, scopes `send` and `read`. Rotation by the operator uses two digests alive at once; your side only re-reads the key on restart.

**Switch** (proposal; your ADR decides, Q6):

| Property | Env | Default |
|---|---|---|
| `iam.notification.client.enabled` | `IAM_NOTIFICATION_API_ENABLED` | `false` |
| `iam.notification.client.base-url` | `IAM_NOTIFICATION_API_URL` | empty (refuse to start if enabled and empty) |
| `iam.notification.client.api-key` | `IAM_NOTIFICATION_API_KEY` | empty (refuse to start if enabled and empty; never logged) |
| connect / total timeout | | ASSUMPTION (needs user confirmation): 1 s connect, total call within your existing 5 s delivery bound |

- **OFF (default):** IAM behaves byte for byte as today: `SmtpEmailDelivery`, `DevOtpSink`/`DevEmailSink` and the existing in-process path; no HTTP call; no new required configuration.
- **ON:** the client adapters of section 7 replace the delivery adapters. Exactly one path sends a given kind of message at any time. **Dual-run and shadow sending are forbidden** (a person would receive two codes).
- Flipped only at release by the operator, after the user's explicit approval (N3), after the ADR of section 3 is approved in IAM, and after the store switch (the planned order is: service live, data copy, gateway routes with the store switch, then the IAM switch). Nothing in this request may turn it ON in any environment with real users, and no profile may default it to ON.

## 6. What must NOT change yet (E08 removes it)

- `SmtpEmailDelivery`, the `spring-boot-starter-mail` dependency (your ADR-007), the SMTP settings (`iam.smtp.*`, `iam.verification.email.from`), `DevOtpSink`, `DevEmailSink`, the sweep job and every OTP rule (limits, expiry, HMAC, audit) stay exactly as they are. The old senders are removed only in E08-T05, after 14 days ON without rollback and with the user's approval.
- `auth_otp_challenge.channel` keeps its allowed values (`ZALO_ZNS`, `LOCAL_MAIL`, V015). No schema change is required by this request unless you choose to add a column (question 4).
- Adding the client code, the adapters and the switch, merged with the switch OFF, is allowed and wanted now. The switch flip, the removal of the old code and the removal of the switch are not part of this request.
- No new dependency beyond what you already use: the call is a plain HTTP client (your existing stack's `RestClient` or JDK client; a new library needs your own ADR).

## 7. OTP sends through the client

### 7.1 What exists in IAM today (read 2026-12-04)

- `OtpChallengeService.issue(authIdentityId, purpose, phoneE164, binding)`: a first transaction writes the challenge (code HMAC only) and a `PENDING` row in `otp_delivery_outbox`; the adapter `PhoneOtpDelivery.send(phoneE164, code, challengeId)` is then called outside any transaction with a five-second limit; a second transaction records the outcome (`SENT` with the provider message id, or `FAILED`). A crash in between leaves a `PENDING` row that `OtpOutboxSweepJob` abandons after 2 minutes. The only implementation of `PhoneOtpDelivery` is the dev sink; there is no Zalo ZNS sender in IAM (production phone OTP is not deliverable today).
- `EmailVerificationService.request(authIdentityId, email)`: calls `EmailDelivery.send(email, code, verificationId)` (SMTP or the dev sink).
- The outbox row **never holds a code**, and there is no scheduled re-delivery (your 2026-12-03 decision: re-delivery would need the code at rest).

### 7.2 Templates (the service catalog; texts are product content owned there)

| Template | Channels in the service | Recipient | `data` |
|---|---|---|---|
| `otp.phone` | `zalo_zns`, then `email` as fallback (one hop, ADR-005) | `phone` required; **`email` optional but needed for the fallback to work** | `code`, `ttlMinutes` |
| `otp.email` | `email` | `email` required | `code`, `ttlMinutes` |

A phone OTP is sent to the phone through Zalo ZNS. When the ZNS provider chain is spent (the OTP retry budget is 3 attempts; every non-zero Zalo error is a permanent refusal) the service creates one email row to `recipient.email` if the request carried it. Without `recipient.email` the failure stands (no fallback). `sms` is not used.

### 7.3 The adapters and the key

- `PhoneOtpDelivery` adapter for the switch ON, `channel()` stays `ZALO_ZNS`, `adapter()` = `notification_api`: `POST /messages` with `template: otp.phone`, `recipient: {ref: authIdentityId, phone: phoneE164, email: <see question 3>}`, `data: {code, ttlMinutes: "5"}`, `resource: {type: "otp_challenge", id: challengeId}`. The `send(...)` return value (provider message id) is the `data.id` of the `202`.
- `EmailDelivery` adapter for the switch ON, `adapter()` = `notification_api`: `template: otp.email`, `recipient: {ref: authIdentityId, email}`, same `data`, `resource: {type: "email_verification", id: verificationId}`.
- **Idempotency key:** built once from the stable id of the thing being delivered, never from the code or a timestamp: `otp:<challengeId>` for a phone OTP and `otp-email:<verificationId>` for email. Within 200 characters; never ending in `|fb`. A resend is a new challenge and so a new key (this keeps your rule "a resend is a new challenge").
- **Locale:** `vi` unless IAM knows the person's locale.
- **Never** put the code, the phone or the email in a log line, an exception message, the `resource`, or any field other than the ones above. Log the template, the challenge id and the HTTP status only.

### 7.4 Retry and the outbox (the conflict to settle)

N1 says IAM keeps its OTP outbox and retries. Your own decision (2026-12-03) forbids keeping the code at rest, so IAM cannot re-send later. Conservative reading, ASSUMPTION (needs user confirmation):

- IAM keeps its code-less outbox and its two-transaction flow. `SENT` now means "the notification service answered `202`" (the service holds the code encrypted, retries toward the providers itself, and falls back to email), and `data.id` is stored as the provider message id.
- "Retries" means inside the existing 5-second delivery bound only: on connection refused, timeout before a response, or `503`/`5xx`, retry once (or twice while time remains) with the SAME key. Because the service answers a replay with `202` and `deduplicated:true`, a retry after a lost response cannot send a second code. If no `202` arrives within the bound, the delivery fails exactly as today (`OtpDeliveryUnavailableException`, the person asks again with a new challenge).
- `400`, `401`, `403`, `409`, `413`, `429` do not retry; they fail the delivery now and log at ERROR (`401`/`403` mean a configuration fault and need an operator alert).
- No sweep job change: a `PENDING` row abandoned after a crash means the code may or may not have been handed over; the challenge is soft-deleted as today.
- Alternative (needs a user decision, not assumed): keep the code encrypted at rest in IAM for a few minutes and retry from the outbox. This reverses your 2026-12-03 decision and is not recommended: the service already holds the code encrypted and retries.

## 8. Access-token audience for mnd-notification-api

The service verifies IAM access tokens for the buyer inbox and the staff delivery log (`/me/**` and `/system/notifications*`, browsers via the gateway at cutover). It accepts a token only if its issuer matches, it is not expired, `claims_version` is 1, `sub` is non-blank, there is no `client_kind` (machine tokens are refused), and `aud` holds one of its configured audiences.

Request: add an audience for this service to the person access tokens through your existing setting `iam.sso.access-token-extra-audiences` (`IAM_ACCESS_TOKEN_EXTRA_AUDIENCES`, ADR-008, comma-separated), next to `store-api`. Proposed value: `notification-api` (ASSUMPTION (needs user confirmation): the name is the operator's to set; the service reads it from `NOTIFICATION_JWT_AUDIENCES`). So the operator value becomes `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api,notification-api` and `NOTIFICATION_JWT_AUDIENCES=notification-api`. No code change should be needed (the setting is a list). Confirm the list form is supported and that adding an audience does not break store-api (which checks one accepted audience, its own). Token claims the service relies on: `sub` (the identity id, which is also `recipient.ref`), `platform_permissions` (the staff permission is `platform.notifications.read`, which already exists in your `PlatformPermission`). The service does not use `store_id`, `store_permissions` or `account_holder`.

Timing: the audience is harmless while the gateway routes are not switched; add it before the cutover rehearsal so tokens issued from then on carry it.

## 9. Publishing the public JWK set for the static configuration

User decision (run-6 Q1): in production the service verifies tokens against a **static public JWK set in its configuration** (`NOTIFICATION_JWT_JWK_SET`, JSON or a file path) and never calls IAM; its JWK-URI mode is refused under `prod`. It needs from IAM:

1. **The public JWK set** the operator copies: the content that `SigningKeyService.publishedKeys()` serves at `GET /oauth2/jwks`, public keys only (never a private key or a symmetric key). Please confirm that this endpoint returns every published key (the active one and any retired key still published) and nothing secret, and add a short operator step to your runbook: "export the set with `curl <issuer>/oauth2/jwks`" (an operator action, not a service-to-service call).
2. **A rotation order the operator can follow.** The service's runbook says: the new key must be accepted by the service BEFORE IAM signs with it. So IAM's rotation should (a) publish the new key while still signing with the old one, (b) wait until the operator confirms the service has the new set, (c) only then switch the signing key, (d) keep the old key published until the longest access-token lifetime has passed. Please confirm that `SigningKeyService` can do this (a published-but-not-active key exists today) and write the steps into your runbook. If your rotation cannot hold (a)-(c), say so (question 6): the alternative is a short window of `401` on the notification routes.
3. The **issuer** string the service must match (`NOTIFICATION_JWT_ISSUER`, equal to your issuer URI) and the audience of section 8. State them in your answer as operator values (placeholders; no secret).

## 10. Test expectations

- Adapter tests with a **stub HTTP server** (your existing tooling; no new dependency without your ADR): `202` -> sent, id recorded; `202` with `deduplicated:true` -> sent; `400`, `409`, `413`, `429` -> delivery fails, no retry; `401`/`403` -> fails, ERROR logged; `503`, timeout and connection refused -> one more try with the SAME key and the same body, then fails at the 5-second bound; the key, template and recipient are identical across tries.
- Switch OFF: existing tests pass unchanged and no call is made; switch ON in a slice test: the dev sink and `SmtpEmailDelivery` are not called.
- Log assertions: no log line, exception message or recorded field contains the code, the phone, the email or the API key.
- No real call to mnd-notification-api, Zalo or an SMTP server in any test.

## 11. Order of work and acceptance

1. The ADR of section 3 (approved by you, based on the user's N1).
2. The client, the two adapters and the switch (OFF), with the tests of section 10.
3. Configuration reference and runbook: the switch, the audience (section 8), the JWK export and rotation order (section 9).
Acceptance on your side: your verify command exits 0 with the switch OFF, the old senders untouched, and the ON path covered by stub-server tests.

## 12. Open questions for mnd-iam-api (answer in your answer file under `/contracts/notification-notes/`)

1. **Retry versus no-code-at-rest (section 7.4).** Confirm the conservative reading (same-key retries inside the 5-second bound; the service holds the code), or ask the user to reverse the 2026-12-03 decision. Recommendation: the conservative reading.
2. Final switch and variable names, and the ADR number (section 3, section 5).
3. **Fallback email for phone OTP.** May the adapter pass the identity's VERIFIED email in `recipient.email` for the email fallback? Does IAM know it at phone-OTP time, and is passing it to the service acceptable for your data rules? Recommendation: pass it only when verified; otherwise no fallback exists and a failed ZNS fails the delivery.
4. Should `otp_delivery_outbox.adapter` carry `notification_api` and should a new column hold the service's message id, or is the existing provider message field enough? Recommendation: no schema change.
5. Timeouts (1 s connect, total within 5 s) are an ASSUMPTION; confirm or give your usual values.
6. Can IAM publish a new signing key before activating it, and keep the old one published until the access-token lifetime has passed (section 9)? If not, what is the 401 window?
7. Is the `notification-api` audience name acceptable, and does the list form of `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES` already work with two entries?
8. Which purposes of `OtpChallengeService.issue` exist (login, step-up, phone verification, ...), and do all use the same template `otp.phone`? If a purpose needs different text, it needs a new catalog key (a request back to the notification service).

## 13. References

- `/contracts/openapi-notification.yaml`; decision notes in `/contracts/notification-notes/`; your `IAM-DECISION-2026-12-04-notification-api-otp-delivery.md`.
- mnd-notification-api (its `.rules/`): ADR-002 (send API), ADR-003 (boundaries; D2 is this exception), ADR-004 (cutover and switch), ADR-005 (fallback), ADR-006 (IAM token verification), `RELEASE.md` section 2 (key and JWK rotation). Sections 2-10 repeat what you need.
