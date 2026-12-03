# E03-T04 Browser and Mobile Clients

## Metadata
- **Owner:** not assigned and Claude Code (autopilot run 1)
- **Branch:** `sandbox/main`
- **Parent Plan:** [03 SSO Authorization Server](../03-sso-authorization-server.md); [extraction plan](../../plans/iam-sso-extraction-plan.md) M1 (critical path); master index [README](../README.md)
- **Canonical References:** [drift inventory](../../docs/STORE_API_IAM_DRIFT_2026-12-02.md) §2.5 (browser origins)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D3, D13, D16; [E03-T02 brief](E03-T02-signing-keys-and-jwks.md) F35 (access-token lifetime bound); OD3-B (access tokens 5 minutes)
- **Prerequisites:** E03-T02, E03-T03: approved
- **Status:** approved (autopilot, user decision 2026-12-02); host evidence recorded (orchestrator, 2026-12-02)

## Objective
Browser and mobile clients on chain 1:
1. **Client policy** (`sso.service.ClientPolicy`, applied on every save by `DigestingRegisteredClientRepository`): grants only `authorization_code`, `refresh_token`, `client_credentials`; exact redirect URIs (`https`; loopback IP literal over `http`; private-use scheme with a dot; `http://localhost` outside `prod`; no wildcard, fragment, user info, or script schemes); PKCE required for every authorization-code client; a public client has no secret and no `client_credentials`; access-token lifetime at most the key retention minus the 60 s skew (cap 1 h); refresh tokens at most 30 days and always rotating.
2. **Refresh for public clients:** the library issues no refresh token to a public authorization-code client and cannot authenticate one without PKCE. `TokenGeneratorConfiguration` issues rotating refresh tokens to every refresh-capable client; `PublicClientRefresh` authenticates a secret-less `grant_type=refresh_token` request from a registered public client.
3. **Reuse detection:** `V011` table `oauth2_refresh_token_rotated` (digests only). Presenting a rotated-out refresh token revokes the whole authorization (family), `WARNING sso.refresh_token.reuse_detected` and `NOTICE audit.sso.token sso.refresh_token.family_revoked`; the caller gets `invalid_grant`.
4. **CORS allow-list** (`BrowserOriginConfiguration`): exact origins in `iam.cors.allowed-origins` (`IAM_CORS_ALLOWED_ORIGINS`, empty by default) for the token, revocation, JWKS, UserInfo, and discovery endpoints; no wildcard, no credentials; a bad value stops startup.
5. **Chain 1 entry point** fix: only a request that explicitly accepts `text/html` is redirected to `/login`.

**Excluded:** the client registrations themselves for the admin, market, and system apps (E07-T04, data); machine clients (E03-T06); claims (E03-T05); revocation endpoint behavior beyond the library (E03-T07); chain-3 CORS (E03-T08); removal of expired authorizations and their rotation rows (E06 maintenance). No new dependency.

## Decisions (autopilot; none changes an approved ADR)
- **OD1. Refresh lifetime cap and default.** A: cap 30 days; each client sets its own (the library default is 60 minutes). **confirmed by user decision 2026-12-03:** 30 days.
- **OD2. Strict PKCE for confidential clients too.** A: required (OAuth 2.1). **confirmed by user decision 2026-12-03.**
- **OD3. Reuse is strict.** A: any reuse of a rotated-out token revokes the family, also an honest retry after a lost response (no grace window). **confirmed by user decision 2026-12-03:** strict, because a grace window is a security-policy choice.
- **OD4. Public-client refresh without PKCE.** A: allowed for registered public clients with the refresh grant, protected by rotation and reuse detection (OAuth 2.1 §4.3.1). Alternative: no refresh for public clients (forces re-authorization every 5 minutes): rejected as unusable for the apps. **confirmed by user decision 2026-12-03.**
- **OD5. CORS parity.** A: configured exact origins, empty by default, as store-api ADR-040. **confirmed by user decision 2026-12-03:** property name and the endpoint set.

## Acceptance Criteria
- [x] **Conformance of the code flow (public client, PKCE):** sign-in, code, token exchange; access and ID tokens verify against JWKS; `iss`, `aud`, `sub` (identity id), and the 5-minute lifetime checked (`CodeFlowConformancePostgresTest`, real HTTP).
- [x] **Bad inputs:** a wrong `code_verifier` and a replayed code are `invalid_grant`; a replay also invalidates the tokens issued from the code; an unregistered redirect URI is `400` without a redirect.
- [x] **Refresh:** rotation issues a new token; **reuse of the old token is `invalid_grant`, revokes the family (the new token fails too)**, logs `WARNING` and `NOTICE`, and no token appears in the log.
- [x] **Policy:** each rule of `ClientPolicy` has a test (21 cases); a violating client cannot be saved (`WARNING sso.client.save.rejected`, asserted).
- [x] **CORS:** the configured origin gets `Access-Control-Allow-Origin` on the token endpoint, another origin `403`; bad origin settings stop startup with `CRITICAL` (10 cases).
- [x] **Rotation store:** the replaced digest is recorded once, removed with its authorization; an unknown token is not a reuse (`AuthorizationStoresPostgresTest`).
- [x] **Migration gate:** `V011` forward-only; Hibernate `validate` passes; `ApplicationPostgresTest` lists `011`.
- [x] **Boundary gate:** `BoundaryTest` passes.
- [x] **Logging:** as above; `NOTICE audit.sso.client` on each registration unchanged; no secret, token, or digest logged.
- [x] **Build:** `./run.sh verify` on PostgreSQL 18: PASSED on host `./run.sh verify` at 2bee045 (orchestrator, 2026-12-02): 293 run, 0 failures, 0 skipped.
- [ ] **Conformance with an external suite** (for example the OpenID certification tests): not available here; the in-repo conformance test covers the flow.

## Implementation Steps
- [x] Read E03-T04's text, the E03-T01 stores, the library's refresh and public-client classes (findings below).
- [x] Hypothesis: a public client can refresh with rotation and reuse detection. Discriminating checks: the first run showed the library issues no refresh token to public clients (fixed by the generator), then that it cannot authenticate them (fixed by `PublicClientRefresh`), then that a replayed code invalidates its tokens (library behavior, now asserted).
- [x] `ClientPolicy`, `V011`, reuse detection, CORS, token generator, public refresh, entry-point fix.
- [x] Tests; gates; docs.

## Findings
- **F40.** The library does not issue refresh tokens to public clients on the authorization-code grant and authenticates a public client only with a PKCE code exchange. Both are replaced here (above).
- **F41.** The authorization store serializes the session principal; only the library's own types are on its Jackson allow-list. A custom principal class made every token request fail (`500`). `SignedInIdentity` is now a plain `DefaultOidcUser` factory, and claim values must be natural types (a `Long` was refused), so the sign-in time is an ISO string. E03-T05 must keep any added claim a `String`, `Integer`, `Boolean`, or `Double`, or register a mixin.
- **F42.** A `MediaTypeRequestMatcher` for `text/html` also matches a request without an `Accept` header unless `*/*` is ignored.

## Session Notes & Progress Ledger
### 2026-12-02 (Session 1, autopilot run 1; user decision 2026-12-02)
- **Verified** (JDK 25, no Docker; PostgreSQL group on a scratch PostgreSQL 16.15 database): `./run.sh test`: 293 tests, 0 failures, 10 skipped (`BaselineSchemaPostgresTest`, host-only). Focused: `CodeFlowConformancePostgresTest` 5, `ClientPolicyTest` 21, `BrowserOriginConfigurationTest` 10, `AuthorizationStoresPostgresTest` 12.
- **Changes:** `V011__refresh_token_rotation_history.sql`; `sso.service.ClientPolicy`; `sso.config.{TokenGeneratorConfiguration, PublicClientRefresh, BrowserOriginConfiguration}`; `AuthorizationServerConfiguration` (policy, CORS, public refresh, HTML-only entry point); `DigestingAuthorizationService` (rotation record and reuse revocation); `DigestingRegisteredClientRepository` (policy); `authentication.dto.SignedInIdentity` (F41); properties, `.env.example`, `CLAUDE.md`; tests above and fixes to `ApplicationPostgresTest`, `AuthorizationStoresPostgresTest`.
- **Blockers/Decisions:** assumptions (confirmed by user decision 2026-12-03) OD1–OD5 need user confirmation. E03-T04 handoffs: E03-T05 (F41, claims types), E06 (delete expired authorizations and their rotation rows), E07-T04 (client registrations must satisfy `ClientPolicy`).
- **Next:** E07-T02 needs E01-T04 and E02-T05 first.

### 2026-12-02 (orchestrator evidence)
- **Verified:** PASSED on host `./run.sh verify` at 2bee045 (orchestrator, 2026-12-02): 293 run, 0 failures, 0 errors, 0 skipped on PostgreSQL 18 (Testcontainers), including BaselineSchemaPostgresTest and the V009-V011 schema parity.
