# Epic 07: Cutover from mnd-store-api

**Status:** CONFIRMED (2026-11-20, by the user through E00-T04) from the [extraction plan](../plans/iam-sso-extraction-plan.md) and [ADR-001](../adr/001-stack-and-extraction-model.md). Assumes OD8 (strangler, issuer first) and OD9.

## Scope

Move every client and service from store-api's in-process IAM to `mnd-iam-api` without data loss and with a rehearsed rollback. Master index: [README](README.md).

**Excluded:** changing other repositories from here. Tasks that need code in `mnd-store-api` or a web app deliver a proposal, runbook, or configuration list; the change is made in that repository under its own ADR and task.

**Source evidence:** E00-T01 F9 (56 dependent files in 8 store-api modules), F12–F15; input §7 "Epic 2".

## Tasks

- [ ] **E07-T01: store-api integration proposal.** A proposal for store-api ADR-042: a JWT resource-server path that maps the claims contract (E03-T05) to `IamSecurityPrincipal`; `requirePermission` on claims; step-up through E04-T05; phone verification through E04-T03; API keys through E05-T02; the input's "Epic 2" tasks restated against these contracts; store-api emits store lifecycle changes (created, deactivated, reactivated) through its outbox to `PUT /system/store-directory/{storeId}` ([ADR-003](../adr/003-store-directory.md) D1-B, D5), since IAM never calls store-api (D0). **Acceptance:** each of the six main IAM types imported by store-api (F9) has a mapped replacement; handed to the user for store-api. Needs E03-T05. **Blocked (2026-12-02):** the store-api side is written as /contracts/iam-requests/IAM-REQ-2026-12-02-store-api-iam-extraction.md (store-api is read-only here); the claims-dependent items wait for E03-T05.
- [ ] **E07-T02: Empty-database start (replaces the data copy; user decision 2026-12-03, P6 = no production users).** The cutover starts from an EMPTY `iam_db`: no copy of store-api's IAM tables, no mapping of old `oidc` subjects, no `zalo_mini_app` row carry-over, no checksum comparison. Deliverable: a runbook (`.rules/docs/E07-T02_EMPTY_DATABASE_START.md`) for the first start: Flyway on an empty database, required secrets, the first platform administrator and the first store owners (bootstrap path), store registration by store-api's push to `PUT /system/store-directory/{storeId}`, and a check list. **Acceptance:** a fresh database reaches a working state by the runbook alone; the bootstrap gap, if any, is named. No longer needs E01-T04 or E02-T05 (those stay open for parity, not for this task).
- [ ] **E07-T03: Issuer first (M1).** Runbook to set store-api `IAM_OIDC_ISSUER_URI`/`IAM_OIDC_AUDIENCE` and the admin app's `VITE_OIDC_ISSUER`/`VITE_OIDC_CLIENT_ID` to this service. P6 is resolved (user decision 2026-12-03): no production users, so no subject continuity work; people sign in again and are provisioned in the empty IAM database. **Acceptance:** a person signs in through this service and store-api accepts the token in a non-production environment; rollback by restoring the old values is written down. Needs E03-T04, E07-T02.
- [ ] **E07-T04: Client onboarding.** Register and configure the market and system web apps, mobile apps, and POS terminals (E03-T06), with a configuration list for each repository. **Acceptance:** each client signs in through this service in a non-production environment. Needs E07-T03.
- [ ] **E07-T05: Write-master switch and retirement (M4).** Plan decision **P7**: store-api remains the write master until parity (E02, E04, E05); then a one-way switch per table group, a final copy, and removal of store-api's IAM module there. **Acceptance:** rollback rehearsed and recorded; store-api runs without its IAM module in a non-production environment. Needs E07-T01 (executed in store-api), E07-T04, and M3.

## Verification Gates

- **Exit:** M1–M4 reached in a non-production environment; rollback rehearsal recorded.

## Session Notes

- **2026-11-20:** epic drafted from the extraction plan. Not started.
- **2026-11-20:** roadmap confirmed by the user (E00-T04). No task activated.
- **2026-11-21:** ADR-003 approved: E07-T01 gains the store-api store-lifecycle push; E07-T02 copies stores into `store_directory`.
- **Amendments (2026-12-02, [drift inventory](../docs/STORE_API_IAM_DRIFT_2026-12-02.md)):** E07-T01 also lists the store-api items of §4; **E07-T02 needs E01-T04 and E02-T05** (V062 constraint and the 28-code store catalog) before any copy. E06-T01 documents `iam.cors.allowed-origins`, `iam.self-registration.enabled`, and `iam.otp.local-sink.enabled` (`06-operations.md`).
- **2026-12-02:** autopilot run 1 stopped on the critical path: E07-T01 (store-api side, written as /contracts/iam-requests/IAM-REQ-2026-12-02-store-api-iam-extraction.md), E07-T02 (needs E01-T04 on the host, a store-api read path, the P6 answer, E02-T02), and E07-T03 are blocked.
- **2026-12-02 (autopilot run 2): store-api answered** the request (`/contracts/iam-requests/processed/IAM-REQ-2026-12-02-store-api-iam-extraction.ANSWER.md`; store-api ADR-076, Epic 20). Outcome: (1) JWT resource-server path accepted for later as store-api E20-T01, after our E03-T05; (2) issuer switch accepted for later as E20-T02 (`IAM_OIDC_ISSUER_URI`, `IAM_OIDC_AUDIENCE`, non-production first), blocked on E20-T01 and on P6; (3) store lifecycle push accepted for later as E20-T03 (outbox plus retry, `PUT /system/store-directory/{storeId}`), after our E03-T08; `IamStoreDirectory` retires in E20-T05 (needs a user decision); (4) the Zalo Mini App exchange is unchanged (OD-Z1 stays a user decision); (5) header rules unchanged until E20-T05; (6) permission catalog: a new store permission code is reported to us before cutover (standing rule; E20-T04 adds a count test there).
  - **P6 facts (moot after user decision 2026-12-03):** `provider_identity.provider` holds only `oidc` (invitee acceptance, self-registration, dev seed; `entity_id` = old issuer's `sub`) and `zalo_mini_app` (`entity_id` = Zalo user id). No issuer column; only self-registered rows keep `issuer` in `auth_identity.app_metadata`. Unique key `(entity_id, provider)`. Real row counts are NOT available; the operator must supply them. V062 is applied in store-api (migrations run to V081).
  - **Still open with the user (not decided here):** P6 subject continuity (map old `sub` to new subjects, or confirm no production users); the data-copy access path (read-only role or dump; our confirmed by user decision 2026-12-03 that the running service never connects to store-api's database is unconfirmed); OD-Z1; whether copied `zalo_mini_app` rows keep their provider value.
- **2026-12-03 (autopilot run 8, user decision 2026-12-03):** P6 = no production users. The cutover starts from an empty `iam_db`; E07-T02 becomes the empty-database start runbook and E07-T03 loses its P6 step. The "still open" items above (P6, data-copy path, `zalo_mini_app` carry-over) are closed. OD-Z1 = A (Zalo Mini App by token exchange; ADR-006).
