# E03-T07 Revocation and Logout

## Metadata
- **Owner:** not assigned and Claude (autopilot run 3)
- **Branch:** sandbox/main
- **Parent Plan:** [03-sso-authorization-server](../03-sso-authorization-server.md); master index [README](../README.md)
- **Canonical References:** [revocation and logout spec](../../docs/02-3_SAD_Revocation_and_Logout.md); plan P3, R3
- **Local Specs & ADRs:** ADR-001 D13
- **Prerequisites:** E03-T04 (done)
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective
Client revocation at `/oauth2/revoke` (also for public clients), `TokenRevocationContract` (all of an identity's tokens, sessions, and an access-token cutoff, `V012`), RP-initiated logout with the PostgreSQL session registry, and the documented access-token delay. Excluded: callers on credential/MFA/phone change (E04 and the account domain), the operator route and the cutoff check in chain 3 (E03-T08), back-channel logout (needs an ADR).

## Decisions
- **OD1 (confirmed by user decision 2026-12-03).** Logout revokes the refresh tokens of the logging-out client only; other clients keep theirs (spec §3).
- **OD2.** The cutoff is the next full second after the revocation (fail closed for tokens issued in that second).
- **OD3.** A public client may call `/oauth2/revoke` with `client_id` and no secret (RFC 7009 §2.1); the library still refuses a token that belongs to another client.
- **OD4.** The principal of a sign-in carries an `AUTHORIZATION_CODE` `FactorGrantedAuthority` with the sign-in time; with a session id the library needs it for `auth_time`, and the ID token now carries `sid` and `auth_time`.

## Acceptance Criteria
- [x] A revoked refresh token fails with `invalid_grant`, its access token is refused at UserInfo; `NOTICE audit.sso.token sso.token.invalidated`, no token in logs (`TokenRevocationPostgresTest`).
- [x] Another client cannot revoke a token; an unknown client is `401`.
- [x] `revokeAllForIdentity`: authorizations and sessions gone, cutoff raised, idempotent, `NOTICE sso.tokens.revoked` (asserted).
- [x] RP-initiated logout ends the session and the client's refresh tokens, not another client's; a hint of another client is `400`.
- [x] Revocation delay documented (spec §2).
- [x] Build: full `./run.sh test` with the PostgreSQL group on `app_test` (PostgreSQL 16): 349 run, 0 failures, 10 skipped (`BaselineSchemaPostgresTest`, host-only). `./run.sh verify` on PostgreSQL 18: PASSED on host `./run.sh verify` at `d5d6746` (orchestrator, 2026-12-02; PostgreSQL 18 Testcontainers): 375 run, 0 failures, 0 errors, 0 skipped (incl. `BaselineSchemaPostgresTest`); container `./run.sh test-fast` (JDK 25): 171/0.

## Session Notes & Progress Ledger
### 2026-12-02 (Session 1, autopilot run 3)
- **Verified:** `TokenRevocationPostgresTest` 5 tests, 0 failures; full `./run.sh test` 349 run, 0 failures, 10 skipped (host-only), scratch `app_test` PostgreSQL 16.
- **Findings:** (1) a session registry makes the library write `sid` and `auth_time` into the ID token and demands a `FactorGrantedAuthority` (fixed in `SignedInIdentity`); (2) the library's client authentication refused a secret-less `/oauth2/revoke` for public clients; extended `PublicClientRefresh`.
- **Changes:** `V012`, `sso.{service.TokenRevocationContract/Service, repository.TokenRevocationRepository, dto.RevocationReason/Result, config.LogoutTokenRevocation}`, `authentication.{service.SignInSessionContract/Service, repository.SignInSessionRepository, config.SessionRegistryConfiguration}`, `PublicClientRefresh`, `DigestingAuthorizationService` (audit), spec `02-3_SAD_Revocation_and_Logout.md`.
- **Blockers/Decisions:** OD1 needs user confirmation.
- **Next:** E03-T08.

### 2026-12-02 (autopilot run 4)
- **Verified:** host `JAVA_HOME=openjdk-25.0.2 ./run.sh verify` at `d5d6746` (orchestrator, 2026-12-02; PostgreSQL 18 Testcontainers): 375 run, 0 failures, 0 errors, 0 skipped, incl. `BaselineSchemaPostgresTest`. Container `./run.sh test-fast` (JDK 25): 171/0. Run 3 is merged: `main` = `sandbox/main` = `d5d6746`.
