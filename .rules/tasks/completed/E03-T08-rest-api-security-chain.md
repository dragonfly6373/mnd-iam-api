# E03-T08 REST-API Security Chain

## Metadata
- **Owner:** not assigned and Claude (autopilot run 3)
- **Branch:** sandbox/main
- **Parent Plan:** [03-sso-authorization-server](../03-sso-authorization-server.md); master index [README](../README.md)
- **Canonical References:** [route matrix](../../docs/02-4_SAD_REST_Route_Matrix.md); [claims contract](../../docs/02-2_SAD_Token_Claims.md); [revocation spec](../../docs/02-3_SAD_Revocation_and_Logout.md); store-api SAD §10, §12, §13 (reference copy)
- **Local Specs & ADRs:** ADR-001 D13; ADR-003 D5
- **Prerequisites:** E03-T04, E03-T05, E03-T06, E03-T07, E02-T01..T03 (done)
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective
Chain 3 (`sso.config.RestApiSecurityConfiguration`, `@Order(3)`) for `/iam/**`, `/keys/**`, `/invites/**`, `/system/**`, `/auth/**` with bearer access tokens of this issuer; the routes that E02-T01, E02-T02, E02-T03, and E03-T06 left for it (`GET /iam/me`, store-role routes, platform-role routes, `PUT /system/store-directory/{storeId}`). Excluded: `/keys`, `/invites`, `/auth/**` routes (E05, E02-T04, E04), operator routes for machine clients and signing keys.

## Decisions
- **OD1.** Route rules separate persons from machines and check one machine scope; permission checks stay in the services (they take the token subject as actor), as in the source system.
- **OD2 (confirmed by user decision 2026-12-03).** Operator routes for `MachineClientContract` and `SigningKeyContract` are not built: no platform permission is assigned to them and adding a code to the 15-code catalog is a store-api change. They stay runbook-only.
- **OD3.** Chain 3 has its own decoder (published keys, this issuer, expiry, `claims_version`), not the shared bean, so an ID token cannot be used as a bearer credential. The revocation cutoff (E03-T07) is checked for person tokens.
- **OD4.** `phoneVerified` of `GET /iam/me` is `false` until E04-T03 (confirmed by user decision 2026-12-03 from E02-T03 OD1).
- **OD5.** An MFA-pending or device-challenge token does not exist until E04; the route matrix records the rule E04 must keep (such a token must lack `claims_version`).
- **OD6.** API keys join through `RestApiChainCustomizer` beans (E05-T01).

## Acceptance Criteria
- [x] Tokens from another key, another issuer, expired, damaged, or an ID token are `401` and `WARNING` (`RestApiChainPostgresTest.aBadTokenIsA401AndAWarning`); no credential is `401` `INFO`.
- [x] A revoked person's token is `401` (`aPersonTokenIssuedBeforeARevocationIsRefused`).
- [x] Route matrix covers every route and equals the controllers (`RestRouteMatrixPostgresTest`): `401` without credential, `403` for the wrong kind; unlisted paths under the prefixes are `403`.
- [x] `PUT /system/store-directory/{storeId}` only for a client-credentials token with scope `iam.store_directory.write`; idempotent replay; bad status `400`.
- [x] `GET /iam/me`, store-role and platform-role routes work through the services' checks.
- [x] CORS preflight for the allow-list on chain 3 (`iam.cors.allowed-origins`), no credentials.
- [x] Logging: `WARNING` on invalid token and on route denial, `INFO` on no credential; no token logged (asserted).
- [x] Build: full `./run.sh test` on scratch `app_test` (PostgreSQL 16): 360 run, 0 failures, 10 skipped (`BaselineSchemaPostgresTest`, host-only). `./run.sh verify` on PostgreSQL 18: PASSED on host `./run.sh verify` at `d5d6746` (orchestrator, 2026-12-02; PostgreSQL 18 Testcontainers): 375 run, 0 failures, 0 errors, 0 skipped (incl. `BaselineSchemaPostgresTest`); container `./run.sh test-fast` (JDK 25): 171/0.

## Session Notes & Progress Ledger
### 2026-12-02 (Session 1, autopilot run 3)
- **Verified:** `RestApiChainPostgresTest` 9, `RestRouteMatrixPostgresTest` 2, full `./run.sh test` 360 run, 0 failures, 10 skipped (host-only).
- **Changes:** `sso.config.{RestApiSecurityConfiguration, RestApiJwt, RestApiChainCustomizer, BrowserOriginConfiguration}`; `authentication.{api.CurrentIdentityController, service.CurrentIdentity*, dto.CurrentIdentityView}`; `rbac.api.{StoreRoleController, PlatformRoleController, StoreDirectoryController}`, `rbac.dto.{PlatformAssignmentRequest, StoreDirectoryPushRequest}`; spec `02-4_SAD_REST_Route_Matrix.md`.
- **Cross-module:** `/contracts/iam-requests/IAM-REQ-2026-12-02-store-directory-push-ready.md` tells store-api that E20-T03 can start (route, payload, auth, outcomes).
- **Blockers/Decisions:** OD2 and OD4 need user confirmation.
- **Next:** E02-T04 (invitations).

### 2026-12-02 (autopilot run 4)
- **Verified:** host `JAVA_HOME=openjdk-25.0.2 ./run.sh verify` at `d5d6746` (orchestrator, 2026-12-02; PostgreSQL 18 Testcontainers): 375 run, 0 failures, 0 errors, 0 skipped, incl. `BaselineSchemaPostgresTest`. Container `./run.sh test-fast` (JDK 25): 171/0. Run 3 is merged: `main` = `sandbox/main` = `d5d6746`.
