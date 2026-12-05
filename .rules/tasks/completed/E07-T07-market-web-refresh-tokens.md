# E07-T07 Refresh tokens for the `market-web` browser client

## Metadata
- **Owner:** not assigned and autopilot agent (run 28)
- **Branch:** `sandbox/main`
- **Parent Plan:** [07-cutover.md](../07-cutover.md); master index [README](../README.md)
- **Canonical References:** [revocation SAD §5](../../docs/02-3_SAD_Revocation_and_Logout.md), [client onboarding](../../docs/E07-T04_CLIENT_ONBOARDING.md)
- **Local Specs & ADRs:** ADR-004 (market-web has no post-logout URI), ADR-001; decision `.rules/input/IAM-DECISION-2026-12-05-pending-batch-answers.md` item 11
- **Prerequisites:** E03-T04, E03-T07, E07-T04 (done)
- **Status:** approved (autopilot; the decision is the user's, 2026-12-05)

## Objective
Give the grant `refresh_token` to a browser client only when its configuration says so (`IAM_CLIENTS_BROWSER_<n>_REFRESH_TOKENS`, default off), with idle and absolute limits in configuration. Exclusions: no change to the rotation, digest-at-rest, reuse detection, revoke, or logout code (reused as built); no `offline_access`.

## Acceptance Criteria
- [x] `market-web`-style client gets a refresh token, rotates it, reuse revokes the chain (`CodeFlowConformancePostgresTest`, 8 run).
- [x] A client without the setting gets none and the grant is refused (`CodeFlowConformancePostgresTest`, `BrowserClientPostgresTest`).
- [x] Revoke endpoint ends the chain; logout is covered by the unchanged `TokenRevocationPostgresTest` (5 run); taking the setting away refuses held tokens.
- [x] Absolute lifetime caps new tokens (`RotatingRefreshTokenGeneratorTest`); config applies to existing clients (`BrowserClientRegistrarTest`).
- [x] Logging: `NOTICE audit.sso.browser_client` for registration and a changed setting (asserted); no tokens logged (asserted).
- [x] Docs and market note written.

## Session Notes & Progress Ledger
### 2026-12-05 (run 28)
- **Verified:** `./run.sh test-fast -Dtest=RotatingRefreshTokenGeneratorTest,BrowserClientRegistrarTest,BoundaryTest` 16/0/0; PostgreSQL scratch DB (`postgres-db`): `BrowserClientPostgresTest` 6, `CodeFlowConformancePostgresTest` 8, `TokenRevocationPostgresTest` 5, `BrowserClientConfigPostgresTest` 1, `DevProfilePostgresTest` 2, `TokenClaimsPostgresTest` 7, `SignInSelfRegistrationPostgresTest` 4, `ZaloTokenExchangePostgresTest` 13; all 0 failures. Full suite: not run (scoped per testing plan).
- **Changes:** `BrowserClientContract/Service` (8-argument registration, `setRefreshTokens`, `REFRESH_TOKENS_SETTING`), `BrowserClientRegistrar` (`refresh-tokens`), `TokenGeneratorConfiguration` (absolute cap), `application.properties`, `.env.example`, docs, market note.
- **Behaviour change to flag:** browser clients used to get the grant by default (decision 2026-12-04 D1 for `system-web`). The default is now off; `system-web` needs `IAM_CLIENTS_BROWSER_1_REFRESH_TOKENS=true` if D1 stands. Open question in the report.
- **Assumptions:** idle `PT8H`, absolute `P7D` (confirmed by user decision 2026-12-05 (stack/ADR-103)).
