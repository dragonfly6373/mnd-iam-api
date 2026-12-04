# DECISION 2026-12-04 (session 18): notification-api clients, iam run 23, notification run 10, store run 51 questions

Source: the user, answering the orchestrator in chat (session 18). All ten answers follow the recommendation.

## IAM (iam run 23)
1. Phone-OTP email fallback: option (a). BUILD a small verified-email lookup before the IAM switch is ever turned ON. The phone-OTP adapter passes `recipient.email` only when the identity has a VERIFIED email; with no verified email there is no fallback (unchanged). Rationale (user): a Zalo ZNS failure must not lock a person out.
2. Signing-key rotation: option (a). No hold/confirm gate in IAM. The operator raises `IAM_SSO_SIGNING_KEYS_PUBLISH_AHEAD` before a rotation so the new public key is published well before it signs. Orchestrator note: mnd-notification-api does NOT fetch keys (run-6 Q1: static JWK set in prod), so the runbook step must say: export `GET <issuer>/oauth2/jwks` after the new key is published and update `NOTIFICATION_JWT_JWK_SET` before the publish-ahead period ends.
3. Startup guard: option (a). IAM refuses to start when `IAM_NOTIFICATION_API_ENABLED=true` while the legacy SMTP sending is still configured (name the offending settings, never values).

## mnd-notification-api (notification run 10)
4. Counts route: option (a). An API-key caller with scope `read` may read `GET /system/notifications/counts` (ADR-007 D1 CONFIRMED). (The user wrote `notification.status.read`; the service's scope name is `read`.)
5. Counts: option (a). Row-level counts: a failed primary (ZNS) row is counted even when the email fallback row succeeded (ADR-007 D2 CONFIRMED). The fallback success stays visible in the delivery log.

## mnd-store-api (store run 51)
6. Customer -> IAM identity: option (b). The store records the buyer's IAM identity id (token `sub` / `authIdentityId`) on the customer link when the buyer signs in with an IAM token, and the notification adapter resolves from it. Build it BEFORE the store switch is ever turned ON (after the IAM sign-in cutover the `provider_identity` lookup would find nothing). Column/table name is the store's choice (the user wrote `iam_user_id` as an example). The current `provider_identity` lookup may stay as a fallback for a non-production rehearsal.
7. Timeouts and backoff: option (a). 2 s connect / 5 s read, backoff `min(15 min, 30 s * 2^(n-1))` with jitter, no attempt cap, ALERT after 1 hour unsent and on 401/403 (ADR-101 D2, D4 CONFIRMED).
8. Gateway clients: CONFIRMED. All clients (buyer-web, buyer Zalo Mini App, admin-webapp, system-webapp) reach the API only through the central API gateway; there is no other host. At cutover the notification rows of `NOTIFY-REQ-2026-12-04-gateway-routes.md` section 3 apply to every gateway ingress rule set in use. The full row set is the request's table (`/api/me/notifications*`, `/api/me/push-subscriptions*`, `/api/me/notification-preferences`, `/api/notifications/web-push/vapid-public-key`, `/api/system/notifications*` incl. `/counts` and `/{id}/attempts`), not only the two prefixes the user named.
9. ADR-101 (store notification client): APPROVED as written (with 6 = b, 7 = a).
10. ADR-098 D4: CONFIRMED. A wallet refund entry keeps its `orderId` visible to the buyer.

## Still open (not answered in this batch; keep as ASSUMPTION)
- IAM: timeouts 1 s connect / 4 s total; audience name `notification-api`; one `otp.phone` template for every OTP purpose.
- Store gateway rows: upstream timeouts 2 s connect / 10 s response; the service ignores the publishable-key header.
