# Notification client: configuration reference and runbook (run 23, ADR-009)

IAM sends phone OTP and email verification codes through mnd-notification-api (port 8082, internal) when the switch is ON. Default OFF: IAM behaves as before (`SmtpEmailDelivery`, `DevOtpSink`, `DevEmailSink`, outbox, sweep job). Flipping the switch is the operator's act at release, after the user's explicit approval (N3); it is not part of any IAM task before E08.

## 1. Configuration reference

| Property | Environment variable | Default | Notes |
|---|---|---|---|
| `iam.notification.client.enabled` | `IAM_NOTIFICATION_API_ENABLED` | `false` | Never ON in a profile or a test configuration. |
| `iam.notification.client.base-url` | `IAM_NOTIFICATION_API_URL` | empty | Required when ON (startup fails naming the variable), for example `http://mnd-notification-api:8082`. |
| `iam.notification.client.api-key` | `IAM_NOTIFICATION_API_KEY` | empty | Required when ON; a secret (environment or secret store only); sent as `Authorization: Bearer`; never logged. |
| `iam.notification.client.connect-timeout` | none | `PT1S` | ASSUMPTION (needs user confirmation), request section 5. |
| `iam.notification.client.total-timeout` | none | `PT4S` | Whole call including same-key retries; below the 5 s outer delivery bound in `OtpChallengeService`. ASSUMPTION (needs user confirmation). |

Behaviour (ADR-009): `otp:<challengeId>` / `otp-email:<verificationId>` idempotency keys; retry with the same key and body only on connection failure, timeout, or `5xx`, and only inside the total timeout; no retry on `400/401/403/409/413/429`; `202` (also `deduplicated:true`) = handed over; the code is never kept at rest. IAM has no startup call, health probe, or readiness dependency on the service.

Log lines to watch (logger `com.mnd.iam.domain.mfa.service.NotificationApiClient`): `mfa.notification.credentialRefused` (`ALERT`, status 401/403: the key is wrong or lacks scope `send`; fix `IAM_NOTIFICATION_API_KEY` or the digest on the service side), `mfa.notification.rejected` (`ERROR`, 400/409/413), `mfa.notification.rateLimited` and `mfa.notification.unavailable` (`WARNING`), `mfa.notification.accepted` (`INFO`).

## 2. Enabling (operator, at release only)

1. The service is live and released; the user has approved the flip.
2. The operator generates a key (`openssl rand -base64 48`), stores it as `IAM_NOTIFICATION_API_KEY` in IAM's secret store, and gives the service only its SHA-256 digest (caller name `mnd-iam-api`, scopes `send` and `read`).
3. Set `IAM_NOTIFICATION_API_URL`, then `IAM_NOTIFICATION_API_ENABLED=true`; restart IAM. Do not run the old SMTP/dev sender alongside: with the switch ON the notification adapter is chosen first for email and is the primary phone adapter, but `IAM_SMTP_HOST` should be unset to keep one path (no dual-run).
4. Rollback: set `IAM_NOTIFICATION_API_ENABLED=false` and restart.
5. Key rotation by the operator: two digests alive on the service side; IAM re-reads the key on restart.

## 3. Access-token audience for mnd-notification-api (request section 8)

`IAM_ACCESS_TOKEN_EXTRA_AUDIENCES=store-api,notification-api` (ADR-008) and, on the service, `NOTIFICATION_JWT_AUDIENCES=notification-api` and `NOTIFICATION_JWT_ISSUER=<IAM issuer URI>` (equal to `IAM_ISSUER_URI`). The list form with several entries already works (`TokenClaimsCustomizerTest`; the new case `theNotificationApiAudienceFollowsStoreApiInTheConfiguredListOrder` covers this exact value): the person access token carries `aud = [<client id>, store-api, notification-api]`. store-api accepts a token whose `aud` contains its own configured audience, so an additional value does not affect it (it checks one audience, ADR-008 D1/D3). Add it before the cutover rehearsal; it is harmless until the gateway routes switch. Machine tokens are unchanged, as the service refuses them anyway.

## 4. Exporting the public JWK set (request section 9.1)

Operator step, not a service-to-service call: `curl -s <issuer>/oauth2/jwks > notification-jwks.json`, then put the content into `NOTIFICATION_JWT_JWK_SET`. The endpoint serves every published key: the `active` one, a `next` key already published, and a `retired` key until its `expiresAt`; public keys only (`SigningKeyEndpointsPostgresTest` asserts there is no private member). Repeat after every rotation (section 5).

## 5. Rotation order (request section 9.2)

Current behaviour of `SigningKeyService` (E03-T02): a rotation first creates a `next` key that is **published but never signs**; the `active` key keeps signing until `publishAhead` (`iam.sso.signing-keys.publish-ahead`, default `PT24H`) has passed since the `next` key was published and the rotation is due; then the maintenance job promotes it, and the old key becomes `retired` and stays published for `retired-retention` (default `PT24H`, at least the access-token lifetime plus a margin; access tokens live at most 1 h, 5 min by default).

Steps for the operator:
1. Start the rotation (`rotation-interval` reaching its time, or `rotateNow` with `immediate=false`; there is no HTTP route for it, E03-T08). The new key is published at once.
2. Within the publish-ahead window, run section 4 again and update `NOTIFICATION_JWT_JWK_SET` on the service; confirm a token of the old key still verifies and the set holds the new key.
3. IAM promotes the new key when the window ends (this is the "switch the signing key" moment).
4. The old key stays published until retention ends; the service must keep it until then (the next export drops it).

**Gap, reported, not changed (question 6):** the promotion is time-based. IAM cannot hold the switch until the operator confirms, so the confirmation must arrive inside `publish-ahead`. If more time is needed, raise `iam.sso.signing-keys.publish-ahead` before the rotation (Spring relaxed binding: environment variable `IAM_SSO_SIGNING_KEYS_PUBLISH_AHEAD=PT72H`, for example; it should stay well below the rotation interval). With an `immediate=true` rotation, or when the active key is revoked, the new key signs at once and the service would answer `401` on its routes until it has the new set (window = time until the operator updates the set). A "hold until confirmed" gate would be a new feature and is left for a user decision.

## 6. What is not built (E08, later)

Switch flip, removal of `SmtpEmailDelivery`, `DevOtpSink`, `DevEmailSink`, the mail dependency and the switch itself; the status reads (`GET /messages...`) have no caller; a verified-email lookup for the phone-OTP fallback (see the answer file, question 3).
