# DECISION 2026-12-04 (~16:00): mnd-notification-api, an independent messaging service

Decided by the user. Addressed to mnd-notification-api (new module), mnd-store-api and mnd-iam-api.

## Requirement (user, verbatim)
"notification-api is used to split all message service (email, sms, zalo-otp, notification) to independent service.
Then remove all old notification out of store-api and call request to notification-api."
Orchestrator job: init the notification-api `.rules` from the sandbox template; fulfil the requirement with specs, plans
and tasks; copy the notification module from mnd-store-api into the new repository.

## Decisions
- **N1 (IAM OTP), option A:** mnd-iam-api sends its OTP and verification messages (email, phone/Zalo ZNS OTP) through
  mnd-notification-api. IAM ADR-003 D0 ("mnd-iam-api never calls another mnd service") gets ONE exception: IAM may
  call mnd-notification-api, only to send messages. IAM keeps its OTP outbox and retries; provider credentials,
  provider failover and delivery logs move to mnd-notification-api.
- **N2 (integration), REST + idempotency:** callers POST a send request (template key, recipient reference, data,
  idempotency key) and get `202`; mnd-notification-api owns the queue, retries, provider failover and the delivery log.
  Callers keep their own outbox so an outage of mnd-notification-api loses nothing. No message broker.
- **N3 (rollout):** staged, behind a store-api (and IAM) configuration switch that stays in the plan and stays OFF
  until mnd-notification-api is complete and released ("keep switching in plan until notification-api completed done
  for release"). Only then the switch is flipped and the old store-api notification code is removed (final task).

## Scope inventory (orchestrator, 2026-12-04, store `main` `7fb9fdc2`, iam `main` `d03b0a2`)
- store-api `com.mnd.store.modules.system`: `Notification*` (contract, service, dispatch job, retention, channel
  sender, staff query), `WebPush*` (config, crypto, sender, templates, controller), `PushSubscription*`,
  `BuyerInbox*` (service, controller, message), `NotificationPreference*`, `NotificationProvider*`, `EventDelivery*`,
  `BookingBuyerMessageService`; DTOs `BuyerInbox*`, `NotificationLog*`, `NotificationPreference*`,
  `NotificationProviderView`, `PushSubscription*`; migrations V009 (part), V073, V074, V075 (part), V091 (part), V094.
  Routes: `/me/notifications*`, `/me/notification-preferences`, `/notifications/web-push/*`, push subscriptions,
  `GET /system/notifications` (staff delivery log, admin TASK-013).
- store-api callers: `oms.OrderBuyerNotifier`, `checkout.BookingBuyerMessageContract`, `feedback` survey messages
  (`SystemSurveyMessageAdapter`, `SurveyMessagePort`), `chat.ChatService`, `system.SystemRetentionJob`.
- store-api `com.mnd.store.modules.iam` delivery: `SmtpVerificationCodeDelivery`, `LocalMailOtpDelivery`,
  `ZaloZnsOtpDelivery`, `PhoneOtpDelivery`, `VerificationCodeDelivery`, `ZaloOaTokenStore` (ZNS OA token).
- mnd-iam-api `com.mnd.iam.domain.mfa`: `SmtpEmailDelivery`, `EmailDelivery`, `PhoneOtpDelivery`, `DevOtpSink`,
  `OtpDeliveryOutbox` + sweep job.
- Blocked externally (unchanged): Zalo ZNS live delivery (store E02-T12: OA credentials, approved template, test phone).
