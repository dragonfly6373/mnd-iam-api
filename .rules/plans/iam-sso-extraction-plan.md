# Plan: IAM & SSO Extraction (mnd-iam-api)

**Status:** CONFIRMED (2026-11-20) by the user through E00-T04, on [ADR-001](../adr/001-stack-and-extraction-model.md) and the E00-T01 answers. Planning does not authorize implementation (CONTEXT §5.6); each task is activated separately.

## 1. Scope & References

- **Owner:** not assigned and Claude Code
- **Parent Roadmap/Epic:** [Epic Implementation Index](../tasks/README.md); [00 Bootstrap](../tasks/completed/00-bootstrap.md) (E00-T04 owns the confirmation of this plan)
- **Objective:** Replace the in-process IAM module of `mnd-store-api` with `mnd-iam-api`, a standalone OAuth2/OIDC authorization server and identity service, without losing data, identifiers, permission codes, or security behavior, and with a reversible cutover.
- **Boundaries:**
  - In this repository: the `com.mnd.iam` service, its schema (`V001` onward), its specs, and the *proposal* for store-api changes.
  - Not here: any change to `mnd-store-api` or the web apps. Those are executed in their own repositories under their own ADRs (store-api ADR-042 is the next free number there).
  - Not in scope until an ADR adds them: Redis, Redis Streams, a message broker, an API gateway service, a notification service (input §1–2, §5.2, §6; E00-T01 F5, F15).
- **Canonical References:**
  - Input (not authority): [IAM & SSO SADD](../input/IAM-SSO-SADD-2026-11-20.md)
  - Findings and decisions: [E00-T01 brief](../tasks/completed/E00-T01-process-iam-sso-sadd.md) (F1–F16, OD1–OD11)
  - Source-system evidence: [reference/mnd-store-api](../reference/mnd-store-api/README.md): [IAM SAD](../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) (§9 login, §10 roles, §11 API keys, §12 MFA, §13 route matrix, §14 known issues, §15 logging), store-api ADR-025, 026, 028, 029, 036, 038, 039
- **Associated ADRs:** [ADR-001](../adr/001-stack-and-extraction-model.md) stack and extraction model (approved 2026-11-20).

## 2. Planning Assumptions

The user chose the recommended answer for every decision on 2026-11-20. The last column shows what ADR-001 would change if it departs from them.

| Decision (E00-T01) | Answer (2026-11-20) | Epics affected if different |
| --- | --- | --- |
| OD1 Repository and package | `mnd-iam-api`, `com.mnd.iam` | none |
| OD2 Data and authorization model | **A.** Faithful extraction: source schema, `text` ids, store and platform roles of permission codes | E01, E02, E07 (B needs an id and role-model migration and a rewrite of every downstream permission check) |
| OD3 Token contents | **B.** Access tokens carry identity, MFA level, platform codes, and one store's permission codes; 5-minute lifetime; refresh rotation | E03-T05, E07-T01 |
| OD4 Infrastructure | **A.** PostgreSQL only; outbox and scheduled retry; revocation table | E03-T07, E04-T02, E06-T03 |
| OD5 Secret API keys | **A.** ADR-038 D8 kept; POS terminals use client credentials bound to a store | E03-T06, E05 |
| OD6 OTP and step-up | Zalo ZNS OTP and step-up proofs as in ADR-029 | E04 |
| OD7 Gateway and notification | Out of scope; downstream verifies JWTs through JWKS | E05-T02, E07 |
| OD8 Cutover | Strangler, issuer first | E07 |
| OD9 Roadmap mapping | Input "Epic 17" → E01–E07 here; input "Epic 2" → store-api proposal | §6 |
| OD10 Primary sign-in (new, F16) | **C.** Federated now (upstream social and OIDC providers); local passwords only through a later ADR | E01-T01, E03-T03 (local passwords, when an ADR adds them, bring credential, reset, and lockout tasks) |
| OD11 Sign-in UI (new) | **A.** Server-rendered pages inside `mnd-iam-api` | E00-T03, E03-T03 |

## 3. Target Shape

- **Domains (ADR-001 confirms):** `identity` (account holder, auth identity, provider identity, user, preferences), `authentication` (sign-in flow, upstream providers, sessions), `sso` (authorization server, clients, signing keys, tokens, revocation, logout), `rbac` (store and platform roles, grants, invitations, permission resolution), `mfa` (TOTP, recovery codes, OTP engine, verification, trusted devices, step-up), `apikey`. Plus `common` and `health`.
- **Data:** an isolated `iam_db`. Source tables keep their names, `text` ids, and semantics. Spring Authorization Server tables (registered clients, authorizations, consents) and a revocation table are added in this repository's own migrations.
- **Tokens:** `sub` = auth identity id. Signed with keys that rotate and are published at the JWKS endpoint. Claims are a versioned contract written down in E03-T05.
- **Downstream:** `mnd-store-api` becomes a resource server that maps claims to its existing `IamSecurityPrincipal`. Its 56 dependent files (F9) keep their types through that adapter.

## 4. Dependency Graph & Critical Path

```text
E00-T01 decisions ─► E00-T02 ADR-001 ─► E00-T03 scaffold ─► E00-T04 roadmap confirmed
                                              │
                                              ▼
                     E01-T01 schema ─► E01-T02 identity ─► E01-T03 store directory
                            │                 │
                            │                 ├─► E02-T01 store roles ─► E02-T03 permission resolution, /iam/me
                            │                 │   E02-T02 platform roles ─┘        │
                            │                 │                                    ├─► E02-T04 invitations
                            ▼                 ▼                                    ▼
                     E03-T01 auth server ─► E03-T02 keys ─► E03-T03 sign-in ─► E03-T04 PKCE clients ─► E03-T05 claims
                                                                  │                                       │
                                                                  ├─► E04-T01 TOTP ─► E04-T04 new device  ├─► E03-T06 machine clients
                                                                  │   E04-T02 OTP ─► E04-T03 verification ├─► E03-T07 revocation, logout
                                                                  │                └► E04-T05 step-up      │
                                                                  └─► E05-T01 keys ─► E05-T02 validation ─► E05-T03 publishable keys
E03-T04 ─► E03-T08 REST-API chain ─► HTTP routes of E02-T01…T04 and E05-T01 (services and contracts can come first)
E06 (operations) runs beside E01–E05; E06-T01/T02 start with the scaffold.
E07: T01 (proposal) after E03-T05 · T02 (data copy) after E01-T02 · T03 (issuer first) after E03-T04 + E07-T02
     · T04 (clients) after E07-T03 · T05 (retirement) after E02–E05 parity and the store-api side of ADR-042
```

**Critical path to Milestone M1 (issuer first):** E00-T01 → E00-T02 → E00-T03 → E01-T01 → E01-T02 → E03-T01 → E03-T02 → E03-T03 → E03-T04 → E07-T02 → E07-T03.

| Milestone | Meaning | Exit tasks |
| --- | --- | --- |
| **M1 Issuer** | `mnd-iam-api` issues the ID tokens that store-api `POST /auth/login` already accepts (`IAM_OIDC_ISSUER_URI`) and that the admin app already requests (`VITE_OIDC_ISSUER`). No code change in either (F12). | E03-T04, E07-T03 |
| **M2 Token authority** | Access tokens carry the claims contract; store-api accepts them on a resource-server path (store-api ADR-042). | E03-T05, E03-T07, E07-T01 |
| **M3 Parity** | RBAC, invitations, MFA, OTP, step-up, and API keys are served by `mnd-iam-api` with the source system's behavior. | E02, E04, E05 |
| **M4 Retirement** | `mnd-iam-api` is the write master; store-api's IAM module is removed there; rollback rehearsed. | E07-T04, E07-T05 |

## 5. Work Breakdown Structure

Each epic brief holds the task details: [01](../tasks/01-identity-core.md), [02](../tasks/02-authorization.md), [03](../tasks/03-sso-authorization-server.md), [04](../tasks/04-mfa-otp-step-up.md), [05](../tasks/05-api-keys.md), [06](../tasks/06-operations.md), [07](../tasks/07-cutover.md).

- **Phase 0: Bootstrap** ([E00](../tasks/completed/00-bootstrap.md))
  - [ ] E00-T01 decisions OD1–OD11, charter, processing summary
  - [ ] E00-T02 ADR-001
  - [ ] E00-T03 scaffold
  - [ ] E00-T04 confirm this plan as the roadmap
- **Phase 1: Identity and authorization data** (E01, E02)
  - [ ] E01-T01 baseline schema (source DDL, `text` ids) · E01-T02 identity domain · E01-T03 store directory port
  - [ ] E02-T01 store roles · E02-T02 platform roles · E02-T03 permission resolution and `GET /iam/me` · E02-T04 invitations
- **Phase 2: Authorization server** (E03)
  - [ ] E03-T01 foundation · E03-T02 signing keys and JWKS · E03-T03 primary sign-in · E03-T04 PKCE clients and refresh rotation · E03-T05 claims and UserInfo · E03-T06 machine clients · E03-T07 revocation and logout · E03-T08 REST-API security chain · E03-T09 static HTML login test client ([plan](static-login-test-plan.md))
- **Phase 3: Strong authentication and keys** (E04, E05)
  - [ ] E04-T01 TOTP · E04-T02 OTP engine (Zalo ZNS) · E04-T03 phone and email verification (email: `spring-boot-starter-mail` approved, user decision 2026-12-03, Q19) · E04-T04 new-device login · E04-T05 step-up proofs · E04-T06 MFA reset (user decision 2026-12-03, Q18: phone-OTP self-service plus admin fallback `platform.iam.mfa.reset`)
  - [ ] E05-T01 API-key issuance · E05-T02 API-key validation for downstream · E05-T03 publishable-key management
- **Continuous: Operations** (E06)
  - [ ] E06-T01 configuration and secrets · E06-T02 error model · E06-T03 rate limits · E06-T04 container and compose · E06-T05 security review and load test
- **Phase 4: Cutover** (E07)
  - [ ] E07-T01 store-api proposal (ADR-042 there) · E07-T02 data copy · E07-T03 issuer first · E07-T04 client onboarding · E07-T05 write-master switch and retirement

## 6. Input Mapping

| Input section | Outcome in this plan |
| --- | --- |
| §1 Overview, objectives | Charter (E00-T01). SSO, OIDC, and isolation kept. The API Gateway and notification service are out of scope (OD7). |
| §1.2 14 tables | Replaced by the source system's 22 tables (OD2-A, F1). `auth_recovery_token` = `auth_password_reset_token`; `iam_token_blacklist` becomes the E03-T07 revocation table. E01-T01. |
| §2 Stack | ADR-001 (E00-T02). Redis and Redis Streams rejected for now (OD4-A). |
| §2.1 Package layout | ADR-001 domain list (§3 here); E00-T03. |
| §3 DDL `V25__…` | Rejected as written (UUIDs, fixed roles, F2–F4, F7). Useful additions (`failed_login_attempts`, `locked_until`) are reconsidered only when an ADR adds local passwords (OD10-C). E01-T01. |
| §4.1 OIDC endpoints | E03-T01 (discovery, JWKS), E03-T04 (authorize, token), E03-T05 (UserInfo), E03-T07 (revoke, logout). The JWKS path follows the authorization server's published `jwks_uri`, not a fixed path. |
| §4.2 Claims | E03-T05 (OD3-B). Role names replaced by permission codes (F2, F13). |
| §5.1 API keys | E05. Store-scoped secret keys rejected (OD5-A, F6); POS → E03-T06. |
| §5.2 MFA, SMS | E04-T01 (TOTP), E04-T02 (OTP through Zalo ZNS, not SMS through Redis Streams; OD6). |
| §6 Gateway validation | Downstream resource servers verify through JWKS (OD7); store-api side in E07-T01. |
| §7 Epic 2 (refactored) | Proposal for store-api (E07-T01, ADR-042 there). Not executed here. |
| §7 Epic 17 | 17.1 → E00-T03, E03-T01 · 17.2 → E01-T01 · 17.3 → E03-T01…T05 · 17.4 → E03-T03, E04 · 17.5 → E03-T07 (database revocation, not Redis). |

## 7. Decisions Owned by Later Tasks

Not needed for ADR-001; each is decided in its task, through a new ADR where it is durable.

- **P1 (E01-T03). Store-id validation.** Today storeconfig implements `IamStoreDirectory` in-process. Options: A. call a store-api endpoint with a short cache; B. a store-id table fed by store-api through a database outbox; C. accept store ids unchecked and let store-api reject unknown stores. **Decided 2026-11-20: B** ([ADR-003](../adr/003-store-directory.md)), under the user's rule D0 that `mnd-iam-api` never calls another mnd service. A would have needed a new store-api endpoint and made the two services depend on each other (E01-T03 finding F18).
- **P2 (E03-T03). Account linking.** How an upstream sign-in matches an existing `provider_identity` or account holder (exact `(provider, subject)` only, or also a verified email). Recommended: exact match only; linking by email needs an explicit, verified step.
- **P3 (E03-T07). Single log-out.** OIDC RP-initiated logout ends the IAM session; access tokens expire within 5 minutes. Back-channel logout to each client is not built into Spring Authorization Server. Recommended: RP-initiated logout plus refresh-token revocation first; back-channel only with an ADR.
- **P4 (E04-T05). Step-up proof verification.** Proofs are single-use (ADR-029). Options: A. downstream calls an IAM consume endpoint; B. a signed short-lived proof verified locally, with single use enforced by the consumer. Recommended: A, since step-up actions are rare and single use must be central.
- **P5 (E05-T02). API-key validation downstream.** Opaque keys cannot be checked through JWKS. Options: A. an introspection endpoint with a short downstream cache; B. keep publishable-key checks in store-api until retirement. Recommended: A, with the cache TTL bounding revocation delay.
- **P6 (E07-T03). Subject continuity.** If store-api already has provider identities from another issuer, switching `IAM_OIDC_ISSUER_URI` changes `iss` and `sub`. Fact (E01-T02 F17): store-api stores every OIDC identity as `provider = "oidc"` with `entity_id` = the old issuer's `sub`, no issuer, and customers link through `account_holder (provider_id, external_id)` = the same pair; federation here uses `google`, `apple`, … so the data copy needs an explicit mapping for `oidc` rows. Options: A. `mnd-iam-api` federates to the same upstream and the data copy maps old subjects to the new ones; B. no production users exist yet, so no mapping is needed. To be verified against store-api data before M1.
- **P7 (E07-T05). Write master during transition.** Recommended: store-api stays the write master until M4; `mnd-iam-api` holds a replayable copy until then; the switch is one-way per table group, with a rehearsed rollback.

## 8. Risks

- **R1. Hidden behavior in the source module.** The source SAD lists known issues (§14) that a faithful copy would also copy. Each epic records whether it keeps or fixes each one (for example #4 session model in E03, #6 MFA reset in E04-T06, #7 config in E06-T01, #8 error codes in E06-T02).
- **R2. Token size.** Store permission codes for a user with many stores can make tokens large. OD3-B limits a token to one store; E03-T05 sets a byte budget and tests it.
- **R3. Revocation delay.** Without a shared revocation store, a revoked access token stays valid until it expires: 10 minutes for browser clients, 5 minutes for service and POS clients, 15 minutes for Mini App clients (per-client lifetimes as built; amended 2026-12-05 by user decision Q14(a), ADR-001 D16; it was 5 minutes under OD3-B). E03-T07 documents this as the bound.
- **R4. Zalo is not standard OIDC.** Zalo login uses its own OAuth2 flow. E03-T03 needs a custom upstream adapter for it.
- **R5. Two writers.** Writes to both systems during the transition could diverge. P7 and E07-T02 checks (counts, checksums) cover it.

## 9. Phase Verification Gates

- **Entry (Phase 1):** OD1–OD11 answered; ADR-001 approved; scaffold builds; the boundary and logging tests pass; this plan confirmed by E00-T04.
- **Exit (Phase 1):** migrations apply on PostgreSQL from empty; a copy of the source IAM schema shape matches (table, column, type, constraint, index diff recorded); permission resolution returns the same sets as the source system for a fixture data set.
- **Exit (Phase 2, M1/M2):** an OIDC conformance check of discovery, authorization code with PKCE, refresh rotation, and JWKS rotation; store-api accepts an ID token from `mnd-iam-api` in a non-production environment.
- **Exit (Phase 3, M3):** each source contract (SAD §9–§13) has a parity test here; every security event logs at its §1 severity and is asserted by a log-capture test.
- **Exit (Phase 4, M4):** data copy verified; rollback rehearsed; store-api runs without its IAM module in a non-production environment.

## 10. Decisions & Progress

- **2026-11-20:** plan drafted from the input SADD, findings F1–F16, and the source-system references, at the user's request ("create plans first, then tasks"). Epic briefs E01–E07 and backlog briefs for E00-T02 to E00-T04 were created from it. Nothing is approved. Next: the user answers OD1–OD11 in E00-T01.
- **2026-11-20:** the user approved every recommended answer (OD1–OD11; OD10 = C, which means federated only for now). §2 updated. Next: E00-T02 (ADR-001) once activated.
- **2026-11-20:** ADR-001 approved; it matches §2, so no epic changes. Next: E00-T04 confirms this plan.
- **2026-11-20 (E00-T04 review):** ADR-001 matches §2. One gap fixed: no task owned security chain 3 (ADR-001 D13), which E02 and E05 HTTP routes need; added E03-T08 and the dependencies. Epics E03–E06 now name the ADR-001 libraries (RS256, Thymeleaf, Spring Session JDBC, OAuth2 Client, PostgreSQL 18). Waiting for the user to confirm the roadmap.
- **2026-11-20:** confirmed by the user (E00-T04). Order: E00-T03 (scaffold), then E01-T01 (baseline schema); E06-T01 and E06-T02 may follow the scaffold in parallel. The input file is kept, marked processed (roadmap conflict decision CD1).
- **2026-11-20:** E03-T09 added (user request): a static HTML OIDC test client for manual M1 smoke tests; its own plan `static-login-test-plan.md`; decisions TL1–TL4 open.
- **2026-11-20:** E01-T02 finding F17 added to P6.
- **2026-11-21:** P1 decided: B (ADR-003), with the standing rule D0 (iam-api calls no other mnd service; they call it). E01-T03 implemented the port and table.
