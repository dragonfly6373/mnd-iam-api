# Input Processing Summary: IAM & SSO Microservice SADD

- **Input file:** [`.rules/input/IAM-SSO-SADD-2026-11-20.md`](../input/IAM-SSO-SADD-2026-11-20.md) (received 2026-11-20, pasted from a NotebookLM notebook)
- **Processed by:** E00-T01 ([brief](../tasks/completed/E00-T01-process-iam-sso-sadd.md)), 2026-11-20
- **Decisions:** OD1–OD11, all answered with the recommended option by the user on 2026-11-20 ([approval record](../tasks/completed/E00-T01-process-iam-sso-sadd.md#approval-record-2026-11-20))
- **Outputs:** [charter](00_Project_Charter.md); `CONTEXT.md` §1; [extraction plan](../plans/iam-sso-extraction-plan.md); draft epics [01](../tasks/01-identity-core.md)–[07](../tasks/07-cutover.md); ADR-001 to follow (E00-T02)
- **Input file status:** processed and kept, because the approved ADR-001 links to it (roadmap conflict decision CD1, 2026-11-20).

## 1. Outcome Key

- **Adopted:** taken as written.
- **Adapted:** the intent is kept; the design follows the source system or a decision.
- **Rejected:** not taken; the reason is cited.
- **Deferred:** not now; a later ADR may add it.
- **Moved:** belongs to another repository; recorded as a proposal.

## 2. Section Mapping

| Input section | Item | Outcome | Where / why |
| --- | --- | --- | --- |
| §1 | Extraction of `com.mnd.store.modules.iam` into `com.mnd.iam` | Adopted | Charter §1 (OD1) |
| §1 diagram | API Gateway between IAM and downstream services | Rejected | OD7; F15 (store-api Epic 10 excludes a gateway service). Downstream verifies JWTs through JWKS. |
| §1 diagram | Standalone notification service | Deferred | OD7. OTP delivery stays inside IAM (E04-T02). |
| §1.1 | Centralized SSO for every client | Adopted | E03-T04, E07-T03, E07-T04 |
| §1.1 | OAuth2/OIDC: code with PKCE, client credentials, refresh rotation, JWKS | Adopted | E03-T01, E03-T02, E03-T04, E03-T06 |
| §1.1 | Isolated `iam_db` with no joins to commerce data | Adopted | E01-T01; store ids stay scalar references (store-id validation: E01-T03, plan P1) |
| §1.1 | Stateless downstream verification | Adopted | OD3-B: 5-minute access tokens with claims (E03-T05); revocation delay bounded (plan R3) |
| §1.2 | 14 extracted tables | Adapted | OD2-A, F1: the source system's 22 tables (E01-T01, E02-T01, E02-T02, E04) |
| §1.2 | `auth_recovery_token` | Adapted | Same as the source's `auth_password_reset_token` (E01-T01). Its use is open while sign-in is federated (source SAD §14 #5). |
| §1.2 | `iam_token_blacklist` | Adapted | A database revocation table for refresh tokens and sessions (E03-T07; OD4-A) |
| §2 | Java 21, Spring Boot, Spring Authorization Server, Spring Security, PostgreSQL, Flyway | Adopted | ADR-001 fixes the exact versions (E00-T02) |
| §2 | Redis 7.2 (sessions, rate limits, revocation) | Deferred | OD4-A, F5: PostgreSQL only (E03-T07, E06-T03) |
| §2 | Redis Streams events | Deferred | OD4-A: database outbox with scheduled retry (E04-T02) |
| §2.1 | Five-slice package layout and domains `authentication`, `sso`, `identity`, `rbac`, `mfa`, `apikey` | Adopted | Plan §3; ADR-001 confirms the list; E00-T03 scaffolds it |
| §2.1 | Redis configuration in `common/config` | Rejected | OD4-A |
| §3 | Isolated database | Adopted | E01-T01, E06-T04 |
| §3 | Migration name `V25__iam_standalone_schema.sql` | Rejected | F7: this repository starts at `V001` |
| §3 | `UUID` keys | Rejected | OD2-A, F3: the source's `text` ids are kept, because other store-api modules store them |
| §3 | `account_holder.type` (`CUSTOMER`, `STORE_STAFF`, `SYSTEM_ADMIN`) | Rejected | OD2-A, F4: in the source an account holder is a `(provider_id, external_id)` anchor that customers link to |
| §3 | `user_rbac_role` with six fixed role names | Rejected | OD2-A, F2: store and platform roles made of permission codes (store-api ADR-028, ADR-036; E02) |
| §3 | `auth_identity.credential_hash_data`, `salt_value_data`, `failed_login_attempts`, `locked_until` | Deferred | OD10-C: no local passwords until a later ADR |
| §3 | `provider_identity` for Google, Apple, Facebook, Zalo | Adopted | E03-T03 (Zalo through a custom adapter, plan R4); table shape from the source (E01-T01) |
| §3 | `invite`, `invite_rbac_role` | Adapted | Source shape and ADR-039 provisioning (E02-T04) |
| §3 | `api_key` with `store_id` on secret keys | Adapted | OD5-A, F6: secret keys have no store scope (E05-T01); publishable keys bound to sales channels |
| §3 | `auth_mfa_factor` (TOTP, SMS OTP, WebAuthn) | Adapted | TOTP only, as in the source (E04-T01); SMS later behind the OTP contract; WebAuthn deferred |
| §3 | `auth_mfa_recovery_code`, `auth_verification`, `user_preference` | Adapted | Source shapes (E01-T01, E04-T01, E04-T03) |
| §3 | Indexes | Adapted | The source's indexes, including partial unique indexes (E01-T01) |
| §4.1 | Discovery, JWKS | Adopted | E03-T01, E03-T02. The JWKS path follows the server's published `jwks_uri`. |
| §4.1 | `/oauth2/authorize`, `/oauth2/token` | Adopted | E03-T04, E03-T06 |
| §4.1 | `/oauth2/userinfo` returning roles | Adapted | E03-T05: profile claims; permissions as codes, not roles (F2, F13) |
| §4.1 | `/oauth2/revoke` into a Redis blacklist | Adapted | E03-T07: database revocation table |
| §4.1 | `/auth/logout` single log-out across SPAs | Adapted | E03-T07: OIDC RP-initiated logout; back-channel only through an ADR (plan P3) |
| §4.2 | Claims: `sub`, email, account holder, `store_id`, roles, permissions | Adapted | OD3-B: one active store and its permission codes, platform codes, MFA level; size budget (E03-T05, plan R2) |
| §5.1 | Publishable keys bound to a store and sales channel | Adapted | Source rules and ADR-038 D8 (E05-T01, E05-T03) |
| §5.1 | Secret keys scoped to a store, issued to POS terminals | Rejected | OD5-A, F6: POS terminals use client credentials bound to a store (E03-T06) |
| §5.2 | TOTP enrollment with a code | Adopted | E04-T01 with the source's values (SAD §12) |
| §5.2 | SMS OTP through Redis Streams and a notification service | Adapted | OD6: Zalo ZNS through a database outbox (E04-T02); step-up proofs added (E04-T05), which the input omits (F8) |
| §6 | Gateway caches the JWKS keys | Adapted | OD7: each downstream resource server caches JWKS (E07-T01) |
| §7 | Epic 2 (refactored): remove store-api IAM, gateway filter, header injection | Moved | OD9, F9: proposal for store-api ADR-042 (E07-T01), restated against claims, step-up, phone verification, and API-key contracts |
| §7 | Task 17.1 initialize the project | Adopted | E00-T03, E03-T01 |
| §7 | Task 17.2 run `V25__…` | Adapted | E01-T01 (`V001`, source schema) |
| §7 | Task 17.3 OIDC endpoints | Adopted | E03-T01 to E03-T05 |
| §7 | Task 17.4 MFA and social federation | Adopted | E03-T03, E04 |
| §7 | Task 17.5 Redis revocation and single log-out | Adapted | E03-T07 (database revocation) |

## 3. Additions Not in the Input

Found while comparing with the source system (F8, F9, F12–F16):

- Step-up proofs, new-device login, trusted devices, and contact-phone verification (store-api ADR-029): E04-T03 to E04-T05.
- Platform roles that need MFA (store-api ADR-036): E02-T02.
- `GET /iam/me` with the source response, which the admin app depends on (F13): E02-T03.
- Brand-new invitees accepting through the sign-in flow (F14): E02-T04. **User decision 2026-12-02: option A** (accept inside the authorization flow; [ADR-004](../adr/004-sign-in-mfa-step-and-invite-acceptance.md)). The MFA step of sign-in (E04-T01 OD3) is also decided there (option A).
- Issuer-first cutover with no code change in store-api or the admin app (F12): E07-T03; subject continuity checked first (plan P6).
- The source's known issues (SAD §14), each marked kept or fixed in E06.

## 4. Follow-Up

- E00-T02: [ADR-001](../adr/001-stack-and-extraction-model.md) approved 2026-11-20.
- E00-T04: plan and epics confirmed 2026-11-20; input file kept (CD1).
- 2026-12-05 (run 28): [IAM-DECISION-2026-12-05-pending-batch-answers](../input/IAM-DECISION-2026-12-05-pending-batch-answers.md) intake: IAM items 1, 2, 7, 8 confirm earlier assumptions (markers replaced with "confirmed by user decision 2026-12-05 (batch)"); item 11 (refresh tokens for `market-web`) becomes task A of run 28; item 13a (Q11 owner re-send) a verification test. Original moved to `/contracts/iam-requests/processed/`.
