# E03-T11 Zalo Location Token

## Metadata
- **Owner:** not assigned and autopilot run 8 (sandbox-autopilot)
- **Branch:** sandbox/main
- **Parent Plan:** [03-sso-authorization-server.md](../03-sso-authorization-server.md)
- **Local Specs & ADRs:** [ADR-006](../../adr/006-zalo-mini-app-token-exchange.md) D9; store-api ADR-054 (evidence)
- **Prerequisites:** E03-T10 (the Zalo port family), E03-T08 (REST chain)
- **Status:** approved (autopilot, run 8)

## Objective
`ZaloMiniAppLocationContract.resolveLocation(zaloAccessToken, locationToken)` returns transient coordinates; exposed to store-api as the machine route `POST /system/zalo-mini-app/location` (scope `iam.zalo_location.resolve`; confirmed by user decision 2026-12-04 (I3): route and scope names). Nothing is stored, cached, or logged.

## Acceptance Criteria
- [x] Route answers `{latitude, longitude}` to a machine with the scope (`ZaloTokenExchangePostgresTest.theLocationRouteAnswers…`); `401` without a credential, `403` without the scope; the route is in the REST route matrix (`RestRouteMatrixPostgresTest` equality with the doc).
- [x] `400` for a missing/oversize field or a refused token, `503 locationUnavailable` for an unreachable Zalo or the feature off.
- [x] Coordinates and tokens never appear in a log line; `ZaloLocation.toString` is redacted.
- [ ] **SKIPPED: host-only (needs Zalo Mini App credentials):** ADR-054 D9 live checks (a)–(c) against real Zalo.

## Session Notes & Progress Ledger
### 2026-12-03 (Session 1, autopilot run 8)
- **Changes:** `authentication.api.ZaloLocationController`, `ZaloMiniAppLocationContract/Service`, `dto.ZaloLocation(Request)`, chain-3 matcher, scope constant `SCOPE_ZALO_LOCATION_RESOLVE`, route-matrix row.
- **Next:** store-api calls the route from its localmarket code (a request for them: see the final report; no file written unless they ask).

### 2026-12-03 (autopilot run 9) — host evidence
- **Verified (host):** PASSED on host `./run.sh verify` at `91b7bfc` (orchestrator, 2026-12-03): 495 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18 and the two proxy HTTP tests).
