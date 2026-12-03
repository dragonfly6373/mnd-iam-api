# E06-T02 Error model

## Metadata
- **Owner:** not assigned and autopilot agent; **Branch:** sandbox/main
- **Parent Plan:** [06-operations](../06-operations.md); master index [README](../README.md)
- **Canonical References:** [route matrix, error codes section](../../docs/02-4_SAD_REST_Route_Matrix.md); store-api SAD §14 issue #8
- **Prerequisites:** E00-T03 (approved)
- **Status:** approved (autopilot run 6)

## Objective
`401` and `403` get their own envelope codes (`UNAUTHORIZED`, `FORBIDDEN`); `STEP_UP_REQUIRED` stays for step-up; OAuth2 endpoints keep RFC 6749 bodies.

## Acceptance Criteria
- [x] Contract test per code: `ApiExceptionHandlerTest.eachClientStatusHasItsOwnCode` (401, 403, step-up 403, 404, 409, 503, 500); the catch-all chain and chain 3 write `UNAUTHORIZED`/`FORBIDDEN` (`ApplicationPostgresTest`, `AuthorizationServerEndpointsPostgresTest`, `RestApiChainPostgresTest` green).
- [x] OAuth2 bodies untouched (`CodeFlowConformancePostgresTest`, `SigningKeyEndpointsPostgresTest` green; the disabled-endpoint test asserts no `error` field).
- [x] Logging unchanged (handler logs `4xx` at `INFO`, route denials `WARNING`).

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 6)
- **Changes:** `ApiErrorCode` (+`UNAUTHORIZED`, `FORBIDDEN`), `UnauthorizedException`, `ForbiddenException`, `LastSecurityChainConfiguration`, `RestApiSecurityConfiguration`; route-matrix doc section; proposal `/contracts/iam-requests/IAM-REQ-2026-12-03-error-codes-401-403.md`.
- **Verified (scratch `app_test`, PostgreSQL 16):** common 29/0 (fast); sso 206/0, apikey 19/0, rbac 72/0, mfa 51/0, authentication 43/0, identity 14/0, health 5/0, architecture 7/0. `./run.sh verify` (PostgreSQL 18): SKIPPED: host-only.
- **Decisions (confirmed by user decision 2026-12-03):** the names `UNAUTHORIZED`/`FORBIDDEN` and that they replace `VALIDATION_ERROR` on 401/403. This departs from store-api's wire shape on purpose (the roadmap task says so); any client still parsing `VALIDATION_ERROR` for 401/403 must change before cutover (proposal sent).
- **Next:** E06-T03.

- **Host verify:** PASSED on host `./run.sh verify` at 659c23e (orchestrator, 2026-12-03): 462 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18).
