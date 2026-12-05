# Epic Implementation Index

## Purpose

This index and its epic briefs are the implementation roadmap. They do not claim that any implementation is complete. Product epics E01–E07 come from the [extraction plan](../plans/iam-sso-extraction-plan.md) and [ADR-001](../adr/001-stack-and-extraction-model.md); the user confirmed them on 2026-11-20 (E00-T04).

## Read First

- [CONTEXT.md](../../CONTEXT.md): governance, invariants, logging rules.
- [RULES.md](../RULES.md): the same protocol with `.rules/`-relative links, a reference map, and the directory tree as of E03-T01 (added 2026-11-21); `CONTEXT.md` governs.
- [Project charter](../docs/00_Project_Charter.md): confirmed 2026-11-20.
- [Input: IAM & SSO SADD](../input/IAM-SSO-SADD-2026-11-20.md): processed; see the [processing summary](../docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md).
- [ADR index](../adr/INDEX.md): approved decisions ([ADR-001](../adr/001-stack-and-extraction-model.md) stack and extraction model; [ADR-002](../adr/002-mock-upstream-oidc-provider.md) mock upstream OIDC provider for development and tests).
- [IAM & SSO extraction plan](../plans/iam-sso-extraction-plan.md): confirmed 2026-11-20; milestones M1–M4, critical path, decisions P1–P7.
- [Static login test plan](../plans/static-login-test-plan.md): draft 2026-11-20; E03-T09; TL1–TL4 answered; ADR-002 approved.

## Epics

| Phase | Epic | Owner | Entry Dependencies |
| --- | --- | --- | --- |
| 0 | [00 Bootstrap](completed/00-bootstrap.md) | project | None |
| 1 | [01 Identity Core](01-identity-core.md) | identity | E00 |
| 1 | [02 Authorization](02-authorization.md) | rbac | E01-T02, E01-T03; HTTP routes need E03-T08 |
| 2 | [03 SSO Authorization Server](03-sso-authorization-server.md) | sso, authentication | E01-T01, E01-T02; T05 needs E02-T03 |
| 3 | [04 MFA, OTP, Verification, Step-Up](04-mfa-otp-step-up.md) | mfa | E03-T03 |
| 3 | [05 API Keys](05-api-keys.md) | apikey | E01-T02, E03-T08; T02 needs E03-T06 |
| 1–4 | [06 Operations and Hardening](06-operations.md) | common | E00-T03 |
| 4 | [07 Cutover from mnd-store-api](07-cutover.md) | project | E03-T04, E07-T02 for M1; M3 for retirement |

The input's "Epic 17" tasks map to E00–E07 (plan §6); its "Epic 2 (Refactored)" tasks belong to `mnd-store-api` and become the E07-T01 proposal for an ADR there.

**Critical path to M1 (issuer first):** E00-T01 → E00-T02 → E00-T03 → E01-T01 → E01-T02 → E03-T01 → E03-T02 → E03-T03 → E03-T04 → E07-T02 → E07-T03.

## Dependency Rules

- No product epic starts before E00-T01 (input processed) and E00-T02 (ADR-001 approved).
- No code, build file, or dependency is added before ADR-001 is approved.
- Next tasks in order: E00-T03 (scaffold), then E01-T01 (baseline schema). E06-T01 and E06-T02 may run in parallel after the scaffold. Each task is activated only on the user's approval.

## Conflict Decisions

Record each decision that resolves a conflict between normative documents here, with its date and the approving person.

- **CD1 (2026-11-20, approved by the user in E00-T04).** CONTEXT §3 says to remove a processed input file, but the approved, immutable ADR-001 links to the IAM & SSO SADD. The file is kept in `.rules/input/`, marked processed, with a link to its [processing summary](../docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md). It is not authority.

## Status

- **2026-11-20:** repository initialized with governance only, adapted from `mnd-store-api` (structure and protocol; no store-specific specs, ADRs, or tasks). The input SADD was received; E00-T01 is active and waits for the user's decisions (OD1–OD9).
- **2026-11-20:** at the user's request, the [extraction plan](../plans/iam-sso-extraction-plan.md) was drafted from the input and the source-system references, then draft epics E01–E07 and backlog briefs for E00-T02 to E00-T04. E00-T01 gained F16 and OD10–OD11. Still waiting for OD1–OD11.
- **2026-11-20:** the user approved the recommended answers to OD1–OD11. Charter confirmed, processing summary written; E00-T01 is ready for review. Next: E00-T02 (ADR-001).
- **2026-11-20:** ADR-001 approved. E00-T01 and E00-T02 ready for review; next E00-T04 and E00-T03.
- **2026-11-20:** roadmap confirmed by the user (E00-T04); epics E01–E07 and the plan are CONFIRMED; E03-T08 added; conflict decision CD1 recorded. E00-T01, E00-T02, E00-T04 ready for review. Next: E00-T03 on the user's approval.
- **2026-11-20:** scaffold built (E00-T03, ready for review). All E00 tasks ready for review. Next: E01-T01 on the user's approval.
- **2026-11-20:** E03-T09 static HTML login test client added to E03 (user request), backlog; decisions TL1–TL4 open. Does not change the next task (E01-T01).
- **2026-11-20:** E03-T09 decisions answered (all recommended); ADR-002 (mock upstream OIDC provider) proposed.
- **2026-11-20:** ADR-002 approved. Next task unchanged: E01-T01.
- **2026-11-20:** E01-T01 baseline schema ready for review (parity with store-api `d2e6085`). Next: E01-T02 on the user's approval.
- **2026-11-20:** E01-T02 identity domain ready for review. Next: E01-T03 on the user's approval.
- **2026-11-21:** ADR-003 approved (D0: iam-api calls no other mnd service). E01-T03 store directory ready for review; all of E01 is ready for review. Next: E02-T01 or E03-T01 on the user's approval.
- **2026-11-21:** E01-T03 approved and retired to `completed/`. Next: E02-T01 or E03-T01 on the user's approval.
- **2026-11-21:** E02-T01 activated ([brief](completed/E02-T01-store-roles.md)); waiting for the user's approval and OD1–OD4 before implementation.
- **2026-11-21:** E02-T01 service slice ready for review (catalog and template parity, provisioning with store registration, role and grant service, startup verifier). Routes wait for E03-T08. Next: E02-T02 or E03-T01 on the user's approval.
- **2026-11-21:** the user verified E02-T01's service slice. Next: E03-T01 (critical path to M1) or E02-T02, on the user's approval.
- **2026-11-21:** E03-T01 activated ([brief](completed/E03-T01-authorization-server-foundation.md)); waiting for the user's approval and OD1–OD6 before implementation.
- **2026-11-21:** E03-T01 authorization-server foundation ready for review. Next: E03-T02 (signing keys and JWKS, critical path to M1) on the user's approval.
- **2026-11-21:** E03-T02 activated ([brief](completed/E03-T02-signing-keys-and-jwks.md)); waiting for the user's approval and OD1–OD7 before implementation.
- **2026-12-02:** AUTOPILOT run 1 ("user decision 2026-12-02": every approval gate is pre-approved for this module on branch `sandbox/main`, except anything on `main`). Review backlog approved and retired to `completed/`: E00-T01..T04 (epic 00 archived), E01-T01, E01-T02, E03-T01. Evidence: `./run.sh test` with the PostgreSQL group on a scratch database of the sandbox server (PostgreSQL 16.15; no Docker here), 222 tests, 0 failures. Host-only pending: `BaselineSchemaPostgresTest` (needs `pg_dump` in a container) and a PostgreSQL 18 run of `./run.sh verify`. E02-T01 stays in `active/` for its routes (E03-T08); its service slice is approved.
- **2026-12-02:** E03-T02 (signing keys and JWKS) approved by autopilot and archived; critical path continues with E03-T03 after the store-api drift inventory.
- **2026-12-02:** store-api drift inventory written ([STORE_API_IAM_DRIFT_2026-12-02](../docs/STORE_API_IAM_DRIFT_2026-12-02.md)); plan amended (autopilot): new E01-T04, E02-T05, E03-T10 (blocked on OD-Z1/OD-Z2), E03-T11, E04-T07; E07-T02 also needs E01-T04 and E02-T05. M1 critical path otherwise unchanged.
- **2026-12-02:** E03-T03 (primary sign-in) approved by autopilot and archived; Apple and Zalo web split into E03-T12/E03-T13 (blocked on provider secrets). Next on the critical path: E03-T04.
- **2026-12-02:** E03-T04 (browser and mobile clients) approved by autopilot and archived. Next on the critical path: E07-T02 (needs E01-T04 and E02-T05 first), then E07-T03.
- **2026-12-02:** E02-T05 (store catalog refresh) done; E07-T01..T03 blocked (see [07-cutover](07-cutover.md)).
- **2026-12-02 (autopilot run 2):** host evidence of run 1 recorded; store-api answered the IAM request (see [07-cutover](07-cutover.md)). Done and approved by autopilot: E02-T02 (platform roles), E02-T03 (permission resolution), E03-T05 (claims contract v1; unblocks store-api E20-T01), E03-T06 (machine clients). Next on the critical path: E03-T07 (revocation and logout), E03-T08 (REST chain; store-api E20-T03 waits on it). E07-T02/T03 still blocked on the open user decisions (P6, data-copy path, OD-Z1).
- **2026-12-02 (autopilot run 3):** run 2 merged to `main` (`83f8a03`); host `./run.sh verify` PASSED there (344 run, 0 failures, 0 skipped, PostgreSQL 18); evidence recorded in the ledgers of E02-T02, E02-T03, E03-T05, E03-T06. assumptions (confirmed by user decision 2026-12-03) of runs 1 and 2 remain unconfirmed.
- **2026-12-02 (autopilot run 3):** E03-T07 (revocation and logout; `V012`) done and approved. Next: E03-T08.
- **2026-12-02 (autopilot run 3):** E03-T08 (REST chain, `/iam/me`, role routes, store-directory push) done and approved; E02-T01 routes done, brief archived; store-api told that E20-T03 can start (`/contracts/iam-requests/IAM-REQ-2026-12-02-store-directory-push-ready.md`). Next: E02-T04.
- **2026-12-02 (autopilot run 3):** E04-T01 service slice (TOTP, recovery codes, lockout, store-api-compatible storage) and the three MFA enrollment routes done; the sign-in step is an open decision (OD3 in the [brief](completed/E04-T01-totp-and-recovery-codes.md)).
- **2026-12-02 (autopilot run 4):** run 3 merged (`d5d6746`), host verify PASSED (375/0/0). User decisions F14 = A, E04-T01 OD3 = A, E04-T02 = YES recorded in [ADR-004](../adr/004-sign-in-mfa-step-and-invite-acceptance.md). E04-T01 done and approved: MFA step in the sign-in flow (`/login/mfa`), `amr` `["fed","otp"]`, `acr`, platform codes need an MFA session. Next: E02-T04 (F14), E04-T02.
- **2026-12-02 (autopilot run 4):** E02-T04 (invitations; F14 = A: acceptance inside the authorization flow with `invite_token`) done and approved; proposal for the admin app and store-api in `/contracts/iam-requests/IAM-REQ-2026-12-02-invite-acceptance-in-authorization-flow.md`. Next: E04-T02.
- **2026-12-02 (autopilot run 4):** E04-T02 (OTP engine, dev sink, delivery ledger `V013`) done and approved; Zalo ZNS adapter and OA token refresh remain host-only (credentials). Outbox is a ledger, not a re-delivery queue (confirmed by user decision 2026-12-03, [brief](completed/E04-T02-otp-engine.md)).
- **2026-12-02 (autopilot run 4):** E04-T05 (step-up proofs; `UnavailableStepUpService` replaced; `/auth/step-up/**` and `POST /system/step-up/consume`, plan P4-A) done and approved; store-api told in `/contracts/iam-requests/IAM-REQ-2026-12-02-step-up-consume.md`. Run 4 stopped at its task cap (E04-T01, E02-T04, E04-T02, E04-T05).
- **2026-12-03 (autopilot run 5):** run 4 host evidence recorded (verify at `5628c49`: 411/0/0/0); convention added: every new migration goes in `ApplicationPostgresTest`'s expected list. E04-T03 phone part (account and contact phone verification, `/auth/phone-verification/**`, machine lookup) done and approved; its email part is blocked (no mail library in any ADR).
- **2026-12-03 (autopilot run 5):** E04-T04 (new-device login, trusted devices, `/auth/devices`) done and approved. Open: a TOTP success does not register a device (confirmed by user decision 2026-12-03, [brief](completed/E04-T04-new-device-login.md)).
- **2026-12-03 (autopilot run 5):** E05-T01 (API keys: issuance, storage, `/keys`, chain-3 key authentication) done and approved. Digest and `redacted` format were corrected in run 6 from store-api's test vectors (`/contracts/iam-requests/IAM-REQ-2026-12-03-api-key-test-vector.md`).
- **2026-12-03 (autopilot run 5):** E05-T02 (API-key introspection for downstream services, plan P5-A taken from the recommendation) done and approved. Run 5 stopped at its task cap (E04-T03 phone part, E04-T04, E05-T01, E05-T02). Next: E05-T03, E03-T09, E06.
- **2026-12-03 (autopilot run 6):** run 5 host evidence recorded (verify at `12b6c43`: 441/0/0/0). E05-T01 corrected from store-api's test vectors (URL-safe digest and salt, `redacted`, split at the first two underscores). E05-T03 (store-permission publishable keys, `/iam/stores/{storeId}/api-keys`) done and approved; platform route left open.
- **2026-12-03 (autopilot run 6):** E03-T09 (static login test page, dev-only `login-test` client, `dev` profile with the `mock` upstream) built and approved; the manual browser checklist is deferred to the host. Fixed a chain-1 gap: CORS preflights on token/UserInfo/JWKS paths now get the CORS answer instead of `401`.
- **2026-12-03 (autopilot run 6):** E06-T01 (startup validation of MFA/OTP secrets, `IAM_DB_PASSWORD` and upstream client secrets with `prod`) done and approved.
- **2026-12-03 (autopilot run 6):** E06-T02 (`UNAUTHORIZED`/`FORBIDDEN` codes for 401/403) done and approved; clients told in `/contracts/iam-requests/IAM-REQ-2026-12-03-error-codes-401-403.md`.
- **2026-12-03 (autopilot run 7):** run 6 host evidence recorded (verify at `659c23e`: 462/0/0/0). User decisions A (API keys stored as digest), B (TOTP does not trust a device), C (device trust needs an explicit, unticked-by-default choice) recorded: [ADR-005](../adr/005-trusted-device-needs-explicit-choice.md), E04-T04 changed accordingly.
- **2026-12-03 (autopilot run 7):** E06-T03 (PostgreSQL rate limits, `V014`) done and approved.
- **2026-12-03 (autopilot run 7):** E06-T04 (compose file, 3 s DB connection timeout, test pool sizing; `docker compose up` is host-only) and E06-T05 security review written (finding F1 needs a user decision); its load test is DEFERRED.
- **2026-12-03 (autopilot run 8):** F1 (trusted-proxy gate), ADR-006 (Zalo Mini App by token exchange, OD-Z1 = A), E03-T10 and E03-T11 done and approved; E04-T07 parked on the phone token and the `IDENTITY_LINK` CHECK (see its line). P6 = no production users: E07-T02/T03 rewritten for an empty database. All run 1-7 assumptions confirmed by user decision 2026-12-03. Host `./run.sh verify` at `c58e695` recorded.
- **2026-12-03 (autopilot run 10):** E04-T07 (Mini App phone recorded as verified, `accountLinkAvailable`, `/auth/identity-link`, `V016`) built; host evidence of run 9 recorded; flaky `PlatformRolePostgresTest` race test fixed; E07-T02 first-owner path built (Q14 = B, store push carries `ownerIdentityId`), proposal to store-api written.
- **2026-12-03 (autopilot run 11), flaky `PlatformRolePostgresTest` race-test fix:** **Host evidence (2026-12-03, run 11):** PASSED on host `./run.sh verify` at `ef1fe08` (orchestrator, 2026-12-03): 535 run, 0 failures, 0 errors, 0 skipped (BaselineSchemaPostgresTest 12/0/0 on PostgreSQL 18 incl. the hand-patched snapshot with `IDENTITY_LINK` and `stepUpActionAcceptsIdentityLinkFromV016AndNothingUnknown`; PlatformRolePostgresTest green).
- **2026-12-03 (autopilot run 11):** E07-T01 done: store-api integration proposal written (`/contracts/iam-requests/IAM-REQ-2026-12-03-store-api-integration-proposal.md`). Two findings need user decisions: the account holder is not in the token (customer/fulfillment authorization in store-api), and the owner reference in the store push cannot match under P6 (no data copy). Host evidence of run 10 recorded.
- **2026-12-03 (autopilot run 12, intake):** user decisions 18-23 recorded ("user decision 2026-12-03", file `processed/IAM-DECISION-2026-12-03-q18-q23-user-decisions.md`): 18 MFA reset (E04-T06 UNPARKED; permission `platform.iam.mfa.reset`), 19 `spring-boot-starter-mail` approved ([ADR-007](../adr/007-mail-dependency.md); E04-T03 email part UNBLOCKED), 20 restricted platform route with step-up for service/POS/Mini App client credentials (secret shown once), 21 `platform.workflows.operate`, 22 store-api omits the store owner until the IAM sign-in cutover (E07-T02/T03 runbooks updated; the run 11 conflict is resolved), 23 additive `account_holder` claim. Plan: 21 + 23, then E04-T06, E04-T03 email, client provisioning route.
- **2026-12-03 (autopilot run 12):** built under the decisions above: `platform.workflows.operate` + `platform.iam.mfa.reset` + `platform.iam.clients.manage` (catalog 18), `account_holder` claim (Q23), E04-T06 MFA reset (Q18), E04-T03 email verification (Q19, ADR-007), client provisioning routes `/system/iam/clients/**` (Q20). Evidence on a PostgreSQL 16 scratch database (no Docker): common 44, health 6, identity 14, apikey 19, rbac 77, mfa 69, sso 234, authentication 70, `ApplicationPostgresTest` 6, `test-fast architecture` 7; all 0 failures. Host-only: `BaselineSchemaPostgresTest`, `MigrationTest`, PG 18, a real SMTP send. ASSUMPTIONs (needs user confirmation) are listed in the E04-T06 and E04-T03 briefs and the E03 epic's run 12 line.
- **2026-12-03 (run 13):** run 12 merged (`main` = `sandbox/main` = `1b10b65`); host `./run.sh verify` PASSED at `1b10b65` (orchestrator): 558 run, 0 failures, 0 errors. Recorded in the ledgers of E04-T06, E04-T03 (email part), E03-T06 (client provisioning), E02-T02 and E03-T05.
- **2026-12-03 (autopilot run 14, intake):** run 13 merged (`main` = `sandbox/main` = `23e796a`), host scoped gate PASSED (12/0). User decisions recorded (files moved to `/contracts/iam-requests/processed/`): decision 25 = A (gateway route `/api/system/iam/**` -> mnd-iam-api, rewrite to `/system/iam/**`; steps added to the E07-T02 and E07-T03 runbooks), 26b `platform.ui.defaults.manage` approved, 26a/26g noted, D and E (assumptions of runs 9-13 confirmed; markers replaced), F (admin TASK-032 approved).
- **2026-12-03 (autopilot run 14):** catalog 22 codes (`platform.ui.defaults.manage`, `platform.chat.moderate`); E02-T07 (platform role permissions, catalog read, permission audit; `V017`) built for admin TASK-032 slice c; answers in `/contracts/iam-requests/processed/`. Remaining IAM work is host-only (real sign-ins, SMTP, runbooks, gateway route) or waits on the cutover.
- **2026-12-04 (autopilot run 15):** host scoped gate at `e36b3e3` passed (40 run, 0 failures; orchestrator). User decisions 2026-12-04 recorded (`processed/IAM-DECISION-2026-12-04-followups-1-9.md`, `...-G-assumptions-confirmed.md`): follow-up 4 (`account_holder` = UUID-formatted strings in a `string[]`, claims SAD §9), follow-up 5 (new `platform.workflows.read`, built in this run), follow-up 7 (keep `platform.pricing.manage`), follow-up 3 (non-production cutover tested on the host); (G) confirms the E02-T07 assumptions and the `platform.chat.moderate` name (markers replaced). Gap closed: the `aud` of IAM access tokens is the client id (claims SAD §11; one `STORE_IAM_AUDIENCE` cannot accept two clients; fix proposed as an ASSUMPTION).
- **2026-12-05 (autopilot run 32, docs only):** run 31 merged at `33d5982`, host scoped gate green (47/0 plus related PostgreSQL 54/0). User decision "Q14(a), Q15(a)" recorded (`.rules/input/IAM-DECISION-2026-12-05-q14-q15-token-lifetime-api-key-creator.md`): ADR-001 D16 and plan R3 amended to per-client access-token lifetimes (browser 10 min, service/POS 5 min, Mini App 15 min), question 14 ANSWERED; question 15 ANSWERED with backlog brief [E07-T08](active/E07-T08-api-key-migration-created-by.md) (API-key migration with `created_by` mapping; tool not built). No code change.
- **2026-12-05 (autopilot run 33):** run 32 (docs only) merged at `e821aa2`. User decision "do all as recommended" recorded (`.rules/input/IAM-DECISION-2026-12-05-e07-t08-api-key-migration.md`): E07-T08 built as shell + psql under `tools/api-key-migration/` (brief now [active](tasks/active/E07-T08-api-key-migration-created-by.md)); script test 34 checks passed on PostgreSQL 16 at `postgres-db`; host run pending; checklist step 8.0 points to the tool; no Java change, full suite not run (scoped per testing plan).
