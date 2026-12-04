# DECISION 2026-12-04 (session 18): iam run-24 questions 11 and 12

Source: the user, answering the orchestrator in chat (session 18). Both as recommended.
11. The startup guard (switch `IAM_NOTIFICATION_API_ENABLED=true` + legacy SMTP configured -> refuse to start) checks ONLY `iam.smtp.host` (`IAM_SMTP_HOST`). Without a host SMTP cannot send, whatever credentials or from-address are set. CONFIRMED.
12. The in-place correction of the approved ADR-009 Consequences bullet (verified-email lookup now built, per decision 1a) is ACCEPTED; no superseding ADR.

Still open with the user: Q13 (store: expire superseded identity rows), Q14 (IAM timeouts 1 s / 4 s, audience `notification-api`, one `otp.phone` template; gateway timeouts 2 s / 10 s, publishable-key header ignored).
