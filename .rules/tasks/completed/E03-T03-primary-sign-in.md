# E03-T03 Primary Sign-In

## Metadata
- **Owner:** not assigned and Claude Code (autopilot run 1)
- **Branch:** `sandbox/main`
- **Parent Plan:** [03 SSO Authorization Server](../03-sso-authorization-server.md); [extraction plan](../../plans/iam-sso-extraction-plan.md) M1 (critical path), decision P2; master index [README](../README.md)
- **Canonical References:** [charter](../../docs/00_Project_Charter.md); [drift inventory](../../docs/STORE_API_IAM_DRIFT_2026-12-02.md) §2.4 (self-registration), §2.6 (dev upstream)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D7 (Thymeleaf), D13 (chain 2), D14 (Spring Session JDBC), D18 (federated sign-in); [ADR-002](../../adr/002-mock-upstream-oidc-provider.md) D3, D4 (mock upstream and the prod guard); [ADR-003](../../adr/003-store-directory.md) D0
- **Prerequisites:** E01-T02 (identity contracts), E03-T01 (chain 1), E03-T02 (signing keys): all approved
- **Status:** approved (autopilot, user decision 2026-12-02); host evidence recorded (orchestrator, 2026-12-02)

## Objective
Chain 2 and the browser sign-in in `com.mnd.iam.domain.authentication`:
1. security chain 2 (`@Order(2)`) for `/login`, `/oauth2/authorization/*`, `/login/oauth2/code/*`: session cookie, CSRF on, no form login, no remember-me, no password;
2. a Thymeleaf sign-in page that lists the configured upstream providers;
3. upstream federation through Spring Security OAuth2 Client for every registration configured under `spring.security.oauth2.client.registration.*` (OIDC providers such as Google; plain OAuth2 providers such as Facebook through their user-name attribute); the registration id is the stored `provider`;
4. sign-in resolves the identity by exact `(provider, subject)` (plan P2); an unknown subject is refused unless `iam.self-registration.enabled=true` (then provisioned); a deactivated identity is never revived;
5. the sign-in session in PostgreSQL (`V010`, Spring Session JDBC) holding only the identity id and provider: no upstream token, subject, or attribute;
6. chain 1 sends an unauthenticated browser (`Accept: text/html`) to `/login` and the saved request resumes after sign-in; other callers still get `401`;
7. the ADR-002 D4 startup guard: with `prod`, a provider named `mock` or an upstream on a loopback, private, link-local, or `localhost`-style address stops startup.

**Excluded (split, 2026-12-02):** Apple sign-in (its client secret is a signed JWT made from an Apple private key: a secret this run does not have) becomes **E03-T12**; the Zalo web adapter (R4; Zalo credentials and its own OAuth2 flow) becomes **E03-T13**; both are blocked on provider secrets. Zalo Mini App sign-in is E03-T10 (blocked, OD-Z1). Logout is E03-T07. Claims in tokens are E03-T05. The `mock` provider registration in `application-dev.properties` and the static client are E03-T09. No new dependency beyond ADR-001's list (Thymeleaf, OAuth2 Client, Spring Session JDBC).

## Decisions (autopilot; none changes an approved ADR)
- **OD1. Provider scope.** A: generic registrations by configuration; Apple and Zalo split out (above). **confirmed by user decision 2026-12-03:** the split, because the task text lists Apple and Zalo but they need secrets this run cannot hold.
- **OD2. Account linking (P2).** A: exact `(provider, subject)` only, as the plan recommends; no linking by email.
- **OD3. Unknown subject.** A: refused unless `iam.self-registration.enabled` (default `false`, env `IAM_SELF_REGISTRATION_ENABLED`). **confirmed by user decision 2026-12-03:** the flag and its default follow store-api ADR-049 D1/D6 (drift inventory §2.4).
- **OD4. After sign-in without a saved request.** A: back to `/login`, which then says "You are signed in". **confirmed by user decision 2026-12-03:** a neutral page, since no client is known.
- **OD5. Session timeout.** A: 30 minutes (`spring.session.timeout`), cookie `IAM_SESSION`, HttpOnly, SameSite=Lax, `Secure` with `prod`. **confirmed by user decision 2026-12-03:** the 30 minutes.
- **OD6. Failure page.** A: a generic "Sign-in failed" page for every failure (no account enumeration); the reason is only in the log.

## Acceptance Criteria
- [x] **Flow:** an authorization request goes to `/login`, signs in at a stubbed upstream OIDC provider, resumes, and gets an authorization code (`SignInPostgresTest.aKnownSubjectSignsInAndResumesTheAuthorizationRequest`, real HTTP and cookies).
- [x] **Session content:** the session is in PostgreSQL under the identity id; a scan of its attribute bytes finds no subject, upstream ID token, upstream access token, or client secret.
- [x] **Refusals:** an unknown subject, a forged state, and an unconfigured provider are refused with a generic page; the log has `WARNING auth.login.failed` with a reason and no subject.
- [x] **Self-registration:** off by default; on, an unknown subject is provisioned once and recognised on the next sign-in (`SignInSelfRegistrationPostgresTest`); deactivated and concurrent conflicts are refused (`FederatedSignInServiceTest`).
- [x] **Prod guard (ADR-002 D4):** a `mock` provider and local, private, link-local, and loopback upstreams are refused with `prod`; public hosts pass (`UpstreamProviderGuardTest`, 18 cases, `CRITICAL auth.startup.failed` asserted).
- [x] **Chains:** chain 1 redirects `text/html` callers to `/login` and answers `401` otherwise; chain 2 denies its other paths; health and other chains unchanged (endpoint tests).
- [x] **Page:** no password input and no form; `Cache-Control: no-store` and `X-Frame-Options: DENY`.
- [x] **Migration gate:** `V010` is forward-only and verbatim from `spring-session-jdbc` 4.2.0; Hibernate `validate` passes; no baseline table changes.
- [x] **Boundary gate:** `BoundaryTest` passes; the principal and DTOs are in `dto`, no entity leaves a service.
- [x] **Logging:** `NOTICE audit.authentication.login auth.login.succeeded`, `WARNING auth.login.failed`, `CRITICAL auth.startup.failed`; each asserted with LogCapture; a provider name with control characters cannot forge log lines; no subject or token logged.
- [ ] **Real providers:** a manual check against Google or Facebook with real credentials (needs secrets and a public redirect URI): host-only.
- [x] **Build:** `./run.sh verify` on PostgreSQL 18: PASSED on host `./run.sh verify` at 2bee045 (orchestrator, 2026-12-02): 293 run, 0 failures, 0 skipped.

## Implementation Steps
- [x] Read ADR-001 D7/D13/D14/D18, ADR-002 D3/D4, plan P2/R4, the E01-T02 identity contract, chain 1 and the last chain.
- [x] Hypothesis: a principal that carries only the identity id keeps every upstream token out of the session table; discriminating check: scan `spring_session_attributes` after a real sign-in (done, passes).
- [x] Dependencies (Thymeleaf, OAuth2 Client, Spring Session JDBC), `V010`, properties, template.
- [x] `authentication.{dto,service,config,api}`, chain 1 entry point.
- [x] Unit tests, stub upstream (`testsupport.StubOidcProvider`), `BrowserSession`, end-to-end tests; update `ApplicationPostgresTest` (V010) and the E03-T01 endpoint test.
- [x] Gates, `CLAUDE.md`, `.env.example`, roadmap, this ledger.

## Session Notes & Progress Ledger
### 2026-12-02 (Session 1, autopilot run 1; user decision 2026-12-02)
- **Verified** (JDK 25, no Docker; PostgreSQL group on a scratch database of the sandbox PostgreSQL 16.15, `-Diam.test.postgres.url`):
  - `./run.sh test`: 255 tests, 0 failures, 10 skipped (`BaselineSchemaPostgresTest`, host-only).
  - Focused: `FederatedSignInServiceTest` 7, `UpstreamProviderGuardTest` 18, `SignInPostgresTest` 5, `SignInSelfRegistrationPostgresTest` 1.
  - Discriminating checks: the unknown-subject test failed first at the redirect step until the callback path was right; the first end-to-end run found that `/login/anything` redirects an anonymous browser to `/login` instead of answering `401` (chain 2's entry point), and the test now says so.
- **References Consulted:** ADR-001, ADR-002, plan P2/P6/R4, drift inventory, E01-T02 contracts, `AuthorizationServerConfiguration`, `LastSecurityChainConfiguration`, spring-session-jdbc 4.2.0 schema.
- **Changes:** `pom.xml` (3 starters from ADR-001); `V010__spring_session.sql`; `application*.properties`; `templates/login.html`; `domain/authentication/{api/LoginController, config/{SignInSecurityConfiguration, FederatedUserConfiguration, SignInFailureHandler, DiscardingAuthorizedClientRepository}, dto/{SignedInIdentity, SignInProvider}, service/{FederatedSignInService, SignInProviders, SignInRefusedException, UpstreamProviderGuard}}`; chain 1 entry point; tests and `testsupport/{StubOidcProvider, BrowserSession}`; `CLAUDE.md`, `.env.example`.
- **Blockers/Decisions:** E03-T12 (Apple) and E03-T13 (Zalo web) need provider secrets: not started. assumptions (confirmed by user decision 2026-12-03) OD1, OD3, OD4, OD5 need user confirmation.
- **Next:** E03-T04 (browser and mobile clients).

### 2026-12-02 (orchestrator evidence)
- **Verified:** PASSED on host `./run.sh verify` at 2bee045 (orchestrator, 2026-12-02): 293 run, 0 failures, 0 errors, 0 skipped on PostgreSQL 18 (Testcontainers), including BaselineSchemaPostgresTest and the V009-V011 schema parity.
