# Input

Unprocessed proposals and product specifications. **Not authority** (CONTEXT §3).

Each file here is evaluated and dispositioned into an ADR, spec updates in `.rules/docs/`, and task briefs; a `*_PROCESSING_SUMMARY.md` in `.rules/docs/` records the mapping. A file is removed only after its spec, ADR, and implementation plan exist.

| File | Status |
| --- | --- |
| [IAM-SSO-SADD-2026-11-20.md](IAM-SSO-SADD-2026-11-20.md) | Processed 2026-11-20 ([summary](../docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md)); kept by conflict decision CD1 |
| [SYSTEM-REQ-2026-12-03-register-system-webapp-client.md](SYSTEM-REQ-2026-12-03-register-system-webapp-client.md) | Processed 2026-12-03 (run 17, [summary](../docs/SYSTEM-REQ-2026-12-03-register-system-webapp-client_PROCESSING_SUMMARY.md)) |
| [IAM-DECISION-2026-12-04-system-iam-me-alias-logout-uri.md](IAM-DECISION-2026-12-04-system-iam-me-alias-logout-uri.md) | Processed 2026-12-04 (run 20; D4 alias `GET /system/iam/me`, D6 end-session docs; [ledger](../tasks/07-cutover.md)) |
| [IAM-DECISION-2026-12-04-notification-api-otp-delivery.md](IAM-DECISION-2026-12-04-notification-api-otp-delivery.md) | Processed 2026-12-04 (run 23; N1-N3 -> [ADR-009](../adr/009-notification-api-exception-to-d0.md)) |
| [IAM-DECISION-2026-12-04-notification-otp-retry.md](IAM-DECISION-2026-12-04-notification-otp-retry.md) | Processed 2026-12-04 (run 23; retry reading -> ADR-009 D7) |
| [IAM-REQ-2026-12-04-notification-client.md](IAM-REQ-2026-12-04-notification-client.md) | Processed 2026-12-04 (run 23; [E07-T06](../tasks/completed/E07-T06-notification-client.md), [runbook](../docs/E07-T06_NOTIFICATION_CLIENT_RUNBOOK.md), answer in `/contracts/notification-notes/`) |
| [IAM-DECISION-2026-12-04-notification-client-run23-answers.md](IAM-DECISION-2026-12-04-notification-client-run23-answers.md) | Processed 2026-12-04 (run 24; items 1-3 -> [E07-T06 ledger](../tasks/completed/E07-T06-notification-client.md), [summary](../docs/IAM-REQ-2026-12-04-notification-client_PROCESSING_SUMMARY.md)) |
| [IAM-DECISION-2026-12-04-run24-q11-q12.md](IAM-DECISION-2026-12-04-run24-q11-q12.md) | Processed 2026-12-04 (run 25; Q11/Q12 -> [ADR-009](../adr/009-notification-api-exception-to-d0.md), runbook, E07-T06 ledger) |
| [IAM-DECISION-2026-12-04-q13-q14-caller-assumptions.md](IAM-DECISION-2026-12-04-q13-q14-caller-assumptions.md) | Processed 2026-12-04 (run 25; Q14 -> runbook, ADR-009, E07-T06 ledger; Q13 store-side) |
| [IAM-DECISION-2026-12-04-cutover-checklist-answers.md](IAM-DECISION-2026-12-04-cutover-checklist-answers.md) | Processed 2026-12-04 (run 27; Q1-Q12 -> checklist §9, per-client self-registration, Mini App note; [ledger](../tasks/07-cutover.md)) |
| [IAM-DECISION-2026-12-05-c5-admin-bootstrap-flyway.md](IAM-DECISION-2026-12-05-c5-admin-bootstrap-flyway.md) | Processed 2026-12-04 (run 27; C5 first-admin bootstrap through Flyway, supersedes Q10) |
| [IAM-DECISION-2026-12-05-pending-batch-answers.md](IAM-DECISION-2026-12-05-pending-batch-answers.md) | Processed 2026-12-05 (run 28; items 1, 2, 7, 8 confirm assumptions; 11 -> refresh tokens for `market-web` ([E07-T04 ledger](../tasks/07-cutover.md)); 13a -> store-directory owner update check) |
| [IAM-DECISION-2026-12-05-stack-apply-adr103-lifetimes.md](IAM-DECISION-2026-12-05-stack-apply-adr103-lifetimes.md) | Processed 2026-12-05 (run 29; items 3, 8 confirm client ids and refresh lifetimes; 9 corrects batch item 11: `system-web` keeps refresh tokens; 1, 2, 4 -> checklist "Host layer" pointer; [ledger](../tasks/07-cutover.md)) |
