# Processing summary: notification-api client (run 23, 2026-12-04)

| Input | Disposition |
|---|---|
| `IAM-DECISION-2026-12-04-notification-api-otp-delivery.md` (N1-N3, user) | [ADR-009](../adr/009-notification-api-exception-to-d0.md) D1-D3: one exception to ADR-003 D0; switch OFF until release. |
| `IAM-DECISION-2026-12-04-notification-otp-retry.md` (user) | ADR-009 D7: same-key retries only inside the 5 s bound; no code at rest. Request section 7.4 and question 1 settled (confirmed, not an assumption). |
| `IAM-REQ-2026-12-04-notification-client.md` sections 3-10 | ADR-009; E07-T06 code ([brief](../tasks/completed/E07-T06-notification-client.md)); [runbook](E07-T06_NOTIFICATION_CLIENT_RUNBOOK.md) (switch, audience, JWK export, rotation). Section 12 answered in `/contracts/notification-notes/IAM-ANSWER-2026-12-04-notification-client.md`. |

Originals moved to `/contracts/iam-requests/processed/`.

## Run 24 intake (2026-12-04)

| Input | Disposition |
|---|---|
| `IAM-DECISION-2026-12-04-notification-client-run23-answers.md` item 1 (verified-email lookup, option a) | Built: `NotificationRecipientEmailContract` and the `recipient.email` field of the phone-OTP adapter ([E07-T06 ledger](../tasks/completed/E07-T06-notification-client.md)). |
| item 2 (rotation, option a, no hold gate) | Docs only: [runbook](E07-T06_NOTIFICATION_CLIENT_RUNBOOK.md) section 5. |
| item 3 (startup guard, option a) | Built: `NotificationClientStartupGuard`. |
| items 4-10 | Other modules; information only. |

Original moved to `/contracts/iam-requests/processed/`.

## Run 25 addendum (2026-12-04)

| Source | Disposition |
| --- | --- |
| `IAM-DECISION-2026-12-04-run24-q11-q12.md` (user) | Q11: guard on `iam.smtp.host` only, CONFIRMED. Q12: ADR-009 in-place correction ACCEPTED (change note in the ADR), no superseding ADR. |
| `IAM-DECISION-2026-12-04-q13-q14-caller-assumptions.md` (user) | Q14: timeouts `PT1S`/`PT4S`, audience `notification-api`, one `otp.phone` template CONFIRMED (runbook, ADR-009, E07-T06 brief). Q13 and gateway items: store-side, information only. |

Originals moved to `/contracts/iam-requests/processed/`.
