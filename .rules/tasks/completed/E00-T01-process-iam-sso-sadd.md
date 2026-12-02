# E00-T01 Process the IAM & SSO SADD

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [00 Bootstrap](00-bootstrap.md); master index [README](../README.md)
- **Canonical References:** [input SADD](../../input/IAM-SSO-SADD-2026-11-20.md) (not authority); [draft charter](../../docs/00_Project_Charter.md)
- **Source-system evidence:** snapshot in [reference/mnd-store-api](../../reference/mnd-store-api/README.md) (IAM SAD, ADR-002/025/026/028/029/036/038/039, OTP plan; commit `6d16d42`); otherwise read-only in `../mnd-store-api`: IAM migrations under `src/main/resources/db/migration`; `modules/iam` (`IamSecurityContract`, `StorePermission`, `PlatformPermission`, `StepUpContract`, `PhoneVerificationContract`); ADR-025 (unified identity), ADR-028 (store-scoped RBAC), ADR-029 (Zalo OTP and step-up), ADR-036 (platform roles), ADR-038 (staff API access; D8 secret keys)
- **Local Specs & ADRs:** none yet (ADR-001 follows this task)
- **Prerequisites:** none
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective

Decide how the input's IAM & SSO microservice design becomes this repository's charter and ADR-001, given what `mnd-store-api` actually implements today. Deliver: answered decisions, the confirmed charter, and `.rules/docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md` mapping each input section to an ADR decision, a spec section, a task, or a rejection.

**Excluded:** any code or build file (E00-T03); any change to `mnd-store-api` (its side needs its own ADR there, next free number ADR-042).

## Findings (2026-11-20, input vs source system)

- **F1. Table set.** The input lists 14 tables. The source system has 22 IAM tables: `account_holder`, `user`, `auth_identity`, `provider_identity`, `api_key`, `user_rbac_role`, `invite`, `invite_rbac_role`, `auth_mfa_factor`, `auth_mfa_recovery_code`, `auth_verification`, `user_preference`, plus `store_role`, `store_role_permission` (ADR-028), `platform_role`, `platform_role_assignment`, `platform_role_permission` (ADR-036), `auth_otp_challenge`, `auth_step_up_proof`, `auth_trusted_device` (ADR-029), `auth_password_reset_token`, and `iam_zalo_oa_token`. The input omits the last ten and adds two that do not exist (`auth_recovery_token`, which matches `auth_password_reset_token`, and `iam_token_blacklist`).
- **F2. Authorization model.** The input's `user_rbac_role` holds one of six fixed role names (`ROLE_SUPER_ADMIN` … `ROLE_CUSTOMER`) with an optional `store_id`. The source system uses per-store roles that stores can edit, made of permission codes (`store_role` + `store_role_permission`; 20 `StorePermission` codes such as `order.read`, `customer.read`, `payment.manage`), and platform roles made of platform codes (`platform.*`, effective only with MFA). Every staff route in the source system checks a permission code (`requirePermission`), not a role name. Adopting the input's model would discard ADR-028, ADR-036, and ADR-038 D4.
- **F3. Key types.** The input uses `UUID` keys; the source system uses `text` ids everywhere (for example `account_holder.id text`, `"user".id text`). Other modules store these ids as scalar references (`customer_account_holder.account_holder_id`, `order_change.*_by`, `store_role.store_id`). The input has no data-migration plan.
- **F4. Account holder meaning.** In the source system `account_holder` is a `(provider_id, external_id)` identity anchor that customers link to (`customer_account_holder`). In the input it is a typed record (`CUSTOMER`, `STORE_STAFF`, `SYSTEM_ADMIN`) that `user` references. These are different concepts; the customer module depends on the first.
- **F5. Infrastructure.** The input adds Redis 7.2 (sessions, rate limits, revocation), Redis Streams (events), an API Gateway, and a `com.mnd.notification` service. None exists. The source system's rules forbid adding a broker or gateway without an approved ADR and use a database outbox with scheduled retry for workflows and notifications.
- **F6. Secret API keys.** The input scopes secret keys to a store and issues them to POS terminals. The source system's ADR-038 D8 (approved 2026-11-18) says secret keys have no store scope and stay operator-provisioned; a store permission never creates one. Publishable keys are bound to sales channels.
- **F7. Migration name.** `V25__iam_standalone_schema.sql` collides in meaning with the source system's `V025` (COD risk score). This repository starts its own sequence at `V001`.
- **F8. OTP channel.** The input sends SMS OTP through a notification service. The source system sends OTP through Zalo OA (ADR-029, `iam_zalo_oa_token`, `auth_otp_challenge`) and uses OTP for step-up proofs (`STORE_SETTINGS_CHANGE`, `PAYMENT_REFUND`), which the input does not mention.
- **F9. Downstream coupling.** In the source system, 56 main-code files in 8 modules (cart, catalog, customer, feedback, oms, payment, pricing, storeconfig) import IAM types, chiefly `IamSecurityPrincipal`, `StorePermission`, `PlatformPermission`, `IamSecurityContract`, `StepUpContract`, and `ApiKeyPrincipal`. The input's "Epic 2" (remove IAM entities, add a gateway filter and header injection) does not cover step-up proofs, phone verification for customer addresses, permission checks, or API-key principals.
- **F10. Revocation vs statelessness.** The input wants both stateless JWT checks without calls to IAM and immediate revocation through a blacklist. Downstream services can have both only with short access-token lifetimes or a shared revocation store; the input does not choose.
- **F12. The admin app already speaks OIDC (`../mnd-admin-webapp` at `a1c4989`, read with the user's permission 2026-11-20).** It signs in with Authorization Code + PKCE through `oidc-client-ts` 3.5.0 against a configured external issuer (`VITE_OIDC_ISSUER`, `VITE_OIDC_CLIENT_ID`), then exchanges the ID token at store-api `POST /auth/login`. store-api verifies it against `IAM_OIDC_ISSUER_URI`/`IAM_OIDC_AUDIENCE` and returns `AUTHENTICATED`, `MFA_PENDING`, or `DEVICE_VERIFICATION_PENDING` with its own IAM session token (15 minutes, no refresh, no logout endpoint). Which IdP is configured is still open on the admin side. Tokens stay in memory; only the trusted-device token is persisted (`localStorage`). (`src/features/iam/api/id-token-sources.js`, `.env.example`, `.rules/specs/identity-and-routing.md`.)
- **F13. The admin app reads permissions, not roles.** Route rules use store and platform permission codes fetched from `GET /iam/me` (TASK-020) and refetched after each `403`; it defines no role names. This supports OD2-A and means OD3 must keep `GET /iam/me` (or an equivalent) working whatever the token carries.
- **F14. Invitations ride the OIDC token.** `POST /invites/accept` takes the raw OIDC ID token and provisions a new invitee (store-api ADR-039); the admin app still signs in first, so brand-new invitees are rejected (its TASK-020 follow-up).
  - **Answered (user decision 2026-12-02): option A.** A brand-new invitee accepts inside the authorization flow; see [ADR-004](../../adr/004-sign-in-mfa-step-and-invite-acceptance.md) (note added in run 4; this archived brief is otherwise unchanged).
- **F15. A separate gateway is excluded by the source roadmap.** store-api Epic 10 (`.rules/tasks/10-api-gateway.md`, open) puts authentication and context injection in in-process Spring Security filters and says "Do not deploy a new gateway service"; ADR-040 notes deployed environments sit same-origin behind a gateway *path*. The input's standalone API Gateway contradicts this.
- **F16. The source system has no local sign-in (IAM SAD §9).** store-api trusts one external OIDC issuer and stores no local password ("do not add a password grant"); `PasswordResetContract` hands off to that provider and has no consumer (SAD §14 #5). ADR-029 forbids OTP as a passwordless credential. If `mnd-iam-api` becomes the issuer (OD8), it must authenticate people itself, which neither the source nor the input settles: the input's `auth_identity.credential_hash_data` implies local passwords, its §4 lists only OIDC endpoints.
- **F11. Stack versions.** The input asks for Spring Boot 3.4+; the source system runs 3.3.4. Java 21 is shared. A separate repository can use 3.4 independently.

## Decisions Needed

- **OD1. Repository and package.** `mnd-iam-api`, package `com.mnd.iam`, on `main`; commit only when asked. Recommended.
- **OD2. Data and authorization model (F1–F4).**
  - **A.** Faithful extraction: carry over the source system's applied IAM schema and semantics (text ids, the 22 tables, store and platform roles with permission codes, step-up, Zalo OTP), then add Spring Authorization Server tables and features on top. The input's DDL is used only where it adds something missing.
  - **B.** Adopt the input's schema (UUID ids, fixed role names) and write a data migration from the source system, rewriting every permission check downstream.
  - Recommended: **A**. It keeps the approved ADRs and the downstream contracts, and makes cutover a move rather than a redesign.
- **OD3. Token contents and permission checks (F2, F10).**
  - **A.** Access tokens carry identity claims only (`sub`, account holder, MFA level). Downstream services ask IAM for a principal's store permissions through a cached introspection-style call, as `requirePermission` does in-process today.
  - **B.** Access tokens also carry permission codes per store; short lifetime (5 minutes), refresh rotation, no per-request call.
  - **C.** As B for platform codes and store memberships only; store permission codes fetched and cached per store.
  - Recommended: **B**, with a size check: one store membership list per token, re-issued when the user switches stores.
- **OD4. Infrastructure (F5, F10).**
  - **A.** PostgreSQL only at first: revocation via short token lifetimes plus a database revocation table checked by IAM on refresh; events via a database outbox, as in the source system. Redis follows only with its own ADR when measurements need it.
  - **B.** Adopt Redis and Redis Streams now, as the input says.
  - Recommended: **A**.
- **OD5. Secret API keys (F6).** **A.** Keep ADR-038 D8: secret keys stay operator-provisioned with no store scope; POS terminals use OAuth2 client credentials bound to a store. **B.** The input's store-scoped secret keys. Recommended: **A**.
- **OD6. OTP and step-up (F8).** Keep Zalo OA OTP and step-up proofs as they are; SMS is a later channel behind the same contract. Recommended.
- **OD7. Gateway and notification service (F5, F15).** Out of scope for this repository: downstream services verify JWTs themselves through JWKS (Spring Resource Server) until a gateway ADR exists; OTP delivery stays inside IAM until a notification-service ADR exists. Recommended.
- **OD8. Cutover (F9, F12).** Strangler pattern. Cheapest first step (F12): `mnd-iam-api` becomes the OIDC issuer that store-api already trusts (`IAM_OIDC_ISSUER_URI`) and that the admin app already redirects to (`VITE_OIDC_ISSUER`), with no code change in either; then the new service issues tokens while `mnd-store-api` keeps its IAM module; `mnd-store-api` adds a JWT resource-server path that maps claims to `IamSecurityPrincipal`, then moves data and removes its IAM module last. The `mnd-store-api` side is planned through its own ADR (ADR-042 there). Recommended.
- **OD9. Roadmap mapping.** The input's "Epic 17" becomes this repository's epics after E00 (E00-T04 assigns IDs). Its "Epic 2 (Refactored)" is recorded as a proposal for `mnd-store-api`, not executed here. Recommended.

- **OD10. Primary sign-in at the new issuer (F16).**
  - **A.** Federated only: `mnd-iam-api` brokers sign-in to upstream providers (Google, Apple, Facebook through OIDC; Zalo through a custom OAuth2 adapter) and stores provider identities; no local passwords.
  - **B.** Local email and password (hashed credentials, lockout, reset by email) plus the upstream providers.
  - **C.** A first, B later through its own ADR.
  - Recommended: **C**. It keeps the source system's "no local password" rule and the smallest attack surface for M1.
- **OD11. Sign-in UI.** Spring Authorization Server needs sign-in, consent, MFA, and device-verification pages.
  - **A.** Server-rendered pages inside `mnd-iam-api` (one template engine, approved in ADR-001).
  - **B.** A separate sign-in SPA calling IAM APIs.
  - Recommended: **A**. The pages stay on the issuer's origin, so no cross-origin session or CSRF design is needed.

## Approval Record (2026-11-20)

The user answered "do as recommendation", approving the recommended option of every decision:

| Decision | Answer |
| --- | --- |
| OD1 Repository and package | `mnd-iam-api`, `com.mnd.iam`, on `main`; commit only when asked |
| OD2 Data and authorization model | **A.** Faithful extraction of the source schema and semantics; Spring Authorization Server tables added on top |
| OD3 Token contents | **B.** Identity, MFA level, platform codes, and one active store's permission codes; 5-minute access tokens; refresh rotation; size check; re-issue on store switch |
| OD4 Infrastructure | **A.** PostgreSQL only; database revocation table; database outbox; Redis only through a later ADR |
| OD5 Secret API keys | **A.** store-api ADR-038 D8 kept; POS terminals use client credentials bound to a store |
| OD6 OTP and step-up | Zalo ZNS OTP and step-up proofs as in store-api ADR-029; SMS later behind the same contract |
| OD7 Gateway and notification | Out of scope; downstream verifies JWTs through JWKS; OTP delivery stays inside IAM |
| OD8 Cutover | Strangler, issuer first; store-api side through its ADR-042 |
| OD9 Roadmap mapping | Input "Epic 17" → E00–E07 here; input "Epic 2" → proposal for store-api |
| OD10 Primary sign-in | **C.** Federated only now (Google, Apple, Facebook, Zalo); local passwords only through a later ADR |
| OD11 Sign-in UI | **A.** Server-rendered pages inside `mnd-iam-api` |

## Planning Output (2026-11-20)

At the user's request, a draft [extraction plan](../../plans/iam-sso-extraction-plan.md) and draft epics E01–E07 were written on the recommended answers, plus backlog briefs for E00-T02, E00-T03, and E00-T04. The plan's §6 input mapping is the starting point for the processing summary. If an answer differs from a recommendation, plan §2 lists the epics to adjust.

## Acceptance Criteria
- [x] OD1–OD11 answered by the user and recorded here (2026-11-20).
- [x] Charter in `CONTEXT.md` §1 and `.rules/docs/00_Project_Charter.md` updated to the answers (CONTEXT change on explicit instruction).
- [x] `IAM_SSO_SADD_PROCESSING_SUMMARY.md` maps every input section (1–7) to an outcome.
- [x] Local links checked; no code added.

## Implementation Steps
- [x] Save the input in `.rules/input/` (2026-11-20).
- [x] Compare the input with the source system's applied schema, imports, and IAM ADRs (2026-11-20; findings F1–F11).
- [x] Draft the extraction plan and epics on the recommended answers (2026-11-20, user request).
- [x] Receive answers to OD1–OD11 (2026-11-20: all recommended).
- [x] Update the charter and write the processing summary.
- [x] Hand over to E00-T02 (ADR-001).

## Session Notes & Progress Ledger
### 2026-11-20 (Session 1)
- **Verified:** documentation only; no build exists. Source-system evidence gathered read-only from `../mnd-store-api`: `CREATE TABLE` statements in its migrations (22 IAM tables), id types in V001, the absence of Redis in its `pom.xml`, its ADR list (025, 028, 029, 034, 036, 038; latest 041), and imports of `com.mnd.store.modules.iam` outside the IAM module (56 files in 8 modules).
- **References Consulted:** the input SADD; source-system `CONTEXT.md`, ADR-038 (D4, D8), migrations, module import graph.
- **Changes:** repository renamed from the provisional `mnd-notebook`; `CONTEXT.md` §1 charter and invariants, `CLAUDE.md`, `README.md`, charter, roadmap, bootstrap epic, this brief; input saved.
- **Blockers/Decisions:** OD1–OD9 open.
- **Next:** user answers OD1–OD9.

### 2026-11-20 (Session 1, continued)
- **Changes:** at the user's request, copied the source system's IAM documents into `.rules/reference/mnd-store-api/` (IAM SAD, the IAM phone-OTP processing summary, store-api ADR-002, 025, 026, 028, 029, 036, 038, 039, and the international OTP delivery plan) from commit `6d16d42`, with a README marking them read-only evidence; `CONTEXT.md` §3 tree lists `reference/`. Nothing committed (user instruction).
- **Next:** wait for the user's next step; OD1–OD9 still open.

### 2026-11-20 (Session 1, admin web app)
- **Verified:** read-only look at `../mnd-admin-webapp` (user permission 2026-11-20; HEAD `a1c4989`): `package.json`, `.env.example`, `src/features/iam/api/id-token-sources.js`, `.rules/specs/identity-and-routing.md`; and store-api `.rules/tasks/10-api-gateway.md`. No files changed outside this repository.
- **Changes:** findings F12–F15; OD7 and OD8 cite them; OD8 gains the "issuer first" step.
- **Next:** wait for the user's next step; OD1–OD9 still open.

### 2026-11-20 (Session 2, planning)
- **Verified:** documentation only; no build exists. Local Markdown links outside `reference/` checked with a Python script: none broken except the `NNN-<slug>.md` placeholder in the ADR template. Read the input SADD, the reference IAM SAD §3–§6, §9, §11–§14, and the headers of store-api ADR-026, ADR-029, the phone-OTP processing summary, and the OTP delivery plan.
- **Changes:** new [extraction plan](../../plans/iam-sso-extraction-plan.md); draft epics `01-identity-core.md` to `07-cutover.md`; backlog briefs E00-T02, E00-T03, E00-T04; roadmap index and bootstrap epic updated; this brief gains F16, OD10, OD11. Nothing committed.
- **Blockers/Decisions:** OD1–OD11 open. Plan decisions P1–P7 belong to later tasks.
- **Next:** user answers OD1–OD11; then the charter update and processing summary.

### 2026-11-20 (Session 2, decisions)
- **Verified:** documentation only; local Markdown links outside `reference/` checked with a Python script.
- **Changes:** approval record above; `CONTEXT.md` §1 (preamble, runtime baseline, two invariants) and `.rules/docs/00_Project_Charter.md` updated to the answers, under the user's instruction to proceed as recommended; new `.rules/docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md`; plan §2 records the answers; roadmap, bootstrap epic, `CLAUDE.md`, and `README.md` status lines updated. Nothing committed.
- **Blockers/Decisions:** none. The input file stays in `.rules/input/` until ADR-001 is approved (CONTEXT §3 lifecycle).
- **Next:** user review of this task; then activation of E00-T02 (ADR-001) on the user's approval.

### 2026-12-02 (Autopilot review, run 1)
- **Decision:** approved under the "user decision 2026-12-02" autopilot rule (pre-approved gates, branch `sandbox/main` only).
- **Verified:** documentation task; every criterion ticked in the brief; the last step (hand over to E00-T02) is done: ADR-001 is approved and E00-T02 is retired in the same step. Local links are checked at the end of this commit.
- **Next:** none; the brief moves to `completed/`.
