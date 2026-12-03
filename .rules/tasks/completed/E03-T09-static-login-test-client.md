# E03-T09 Static HTML Login Test Client

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [03 SSO Authorization Server](../03-sso-authorization-server.md); [static login test plan](../../plans/static-login-test-plan.md); master index [README](../README.md)
- **Canonical References:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D13, D16, D18; [extraction plan](../../plans/iam-sso-extraction-plan.md) M1
- **Local Specs & ADRs:** ADR-001; [ADR-002](../../adr/002-mock-upstream-oidc-provider.md) mock upstream provider (APPROVED 2026-11-20)
- **Prerequisites:** ADR-002 (approved 2026-11-20); E03-T01, E03-T02, E03-T03 (federated sign-in, which the mock drives), E03-T04 (none started); E03-T07 for the Revoke and Sign-out checks
- **Status:** approved (autopilot run 6); the manual browser checklist is DEFERRED to the host (no browser, no Docker here)

## Objective

Deliver `tools/login-test/index.html` and its `README.md`: a dependency-free static page that is a public OAuth2/OIDC client of `mnd-iam-api` (authorization code with PKCE, UserInfo, refresh with rotation, revocation, RP-initiated logout), as specified in plan §2. Also deliver the development-only `login-test` client registration (TL4) and the test sign-in source chosen in TL3.

**Excluded:** the product sign-in pages (E03-T03); the web apps' own integration (E07-T04); browser-automation tests; any client registration or sign-in shortcut in production.

## Decisions (answered 2026-11-20: "do as recommendation")
- **TL1. Location:** **A.** `tools/login-test/`, outside the jar, served on its own origin.
- **TL2. Client code:** **A.** Plain JavaScript with Web Crypto; no third-party script.
- **TL3. Test sign-in:** **B.** A mock upstream OIDC provider in Docker, `mock-oauth2-server` 7.0.1 ([ADR-002](../../adr/002-mock-upstream-oidc-provider.md), approved). No test sign-in inside the service.
- **TL4. Client registration:** a public `login-test` client with PKCE, redirect URIs `http://localhost:5173/` and `http://127.0.0.1:5173/` only, created by development configuration at startup, never by a migration.

## Acceptance Criteria
- [~] The happy path works: sign in, decoded ID and access tokens shown, UserInfo answered.
- [~] A changed `state` is rejected by the page; a reused code and a reused old refresh token are rejected by the server and shown as errors.
- [~] Sign out ends the session (after E03-T07); the next sign-in asks for the identity again.
- [~] Cross-origin: a token request from an origin missing from the CORS allow-list is blocked.
- [~] Storage: only `state`, `nonce`, and the code verifier touch `sessionStorage`, and they are cleared after the callback; tokens are in memory only; `localStorage` is never used; no third-party request (CSP).
- [~] Production safety: with the `prod` profile the `login-test` client and the `mock` provider are absent, and configuring either fails startup with an `ERROR` naming the setting (ADR-002 D4); a test asserts this.
- [~] Logging: client registration at startup is `NOTICE`; a sign-in through the `mock` provider logs `NOTICE` on `audit.authentication.*` with the provider named (ADR-002); no token, code, or code verifier is logged (log-capture test).
- [ ] The plan §6 manual checklist is run and recorded in this ledger with date and results.

## Implementation Steps
- [x] Record TL1–TL4 (2026-11-20); draft ADR-002 for TL3-B.
- [x] ADR-002 approved (2026-11-20).
- [ ] Read E03-T01/T02/T04 as delivered: endpoints, client model, CORS configuration.
- [ ] Hypothesis: a public client with PKCE completes the code flow from `http://localhost:5173` once its origin is on the allow-list; check it with the page's discovery and token steps first.
- [ ] Add the development client registration and its `prod` guard, with tests.
- [ ] Document the mock container command (ADR-002 D2a) in the README and register the `mock` provider in `application-dev.properties` if E03-T03 has not already done so.
- [ ] Write the page and its README.
- [ ] Run the manual checklist; record the results; update `CLAUDE.md` Commands with how to run the page.

## Session Notes & Progress Ledger
### 2026-11-20 (Session 2)
- **Verified:** documentation only; no code.
- **References Consulted:** ADR-001; extraction plan; E03 epic.
- **Changes:** brief and [plan](../../plans/static-login-test-plan.md) created; E03 epic and roadmap list E03-T09.
- **Blockers/Decisions:** TL1–TL4 open; prerequisites E03-T01, E03-T02, E03-T04 not started.
- **Next:** user answers TL1–TL4.

### 2026-11-20 (Session 2, decisions)
- **Verified:** documentation only. `mock-oauth2-server`: Maven Central release 7.0.1 (metadata updated 2026-11-16), GitHub latest release `7.0.1` (2026-11-16), license MIT, not archived; `docker manifest inspect ghcr.io/navikt/mock-oauth2-server:7.0.1` succeeded.
- **Changes:** TL1-A, TL2-A, TL3-B, TL4 recorded; [ADR-002](../../adr/002-mock-upstream-oidc-provider.md) drafted (PROPOSED) and indexed; plan updated.
- **Blockers/Decisions:** ADR-002 approval. With TL3-B, this task now also needs E03-T03 (the mock drives the federated sign-in).
- **Next:** user approves ADR-002; the task stays in backlog until E03-T01 to E03-T04 are done.

### 2026-11-20 (Session 2, approval)
- **Changes:** ADR-002 approved and indexed; plan, E03 epic, roadmap updated.
- **Next:** stays in backlog until E03-T01 to E03-T04 are done.

### 2026-12-03 (Session 3, autopilot run 6)
- **Changes:** `sso.config.DevLoginTestClientRegistrar` (the `login-test` public PKCE client, created at startup only with `iam.dev.login-test-client.enabled=true`; with `prod` it stops startup, `ERROR` + `CRITICAL sso.startup.failed`); `src/main/resources/application-dev.properties` (client flag, CORS for the page origins, the `mock` upstream with explicit endpoints on `localhost:8090` so startup needs no discovery, `iam.self-registration.enabled=true`); `tools/login-test/index.html` and `README.md` (checklist, mock container command, how to serve).
- **Defect found and fixed (E03-T04):** a browser preflight (`OPTIONS`) on the CORS paths (UserInfo with `Authorization`, for example) was not matched by chain 1 and fell to the last chain's `401`; chain 1 now also matches `OPTIONS` on `BrowserOriginConfiguration.PATHS`. Plain form `POST`s to the token and revoke endpoints were never affected.
- **Verified (scratch `app_test`, PostgreSQL 16, no Docker/browser):** `DevLoginTestClientRegistrarTest` 4/0 (registers a public PKCE client with the two redirect URIs; idempotent; disabled does nothing; enabled with `prod` throws and logs `ERROR`/`CRITICAL`; NOTICE audit asserted); `DevProfilePostgresTest` 2/0 (dev profile: client and `mock` registered, `/oauth2/authorization/mock` redirects to `localhost:8090`, UserInfo preflight answered for `http://localhost:5173`); sso 206/0, authentication 42/0, architecture 7/0. Legend: `[~]` = covered by automated tests; the manual run is open.
- **DEFERRED (host-only):** the plan §6 manual checklist in a real browser against the mock container (needs Docker for `mock-oauth2-server` and a browser). The page was written against the discovery and token contracts but has not been run; the first manual run may find page bugs.
- **Decisions (confirmed by user decision 2026-12-03):** the page's CSP `connect-src` is fixed to `localhost:8081`/`127.0.0.1:8081`; dev profile turns self-registration on so a mock sign-in works; the client's TTLs (access 10 min, refresh 8 h) and registered `post_logout_redirect_uri`s are my choice.
- **Next:** E06-T01.

- **Host verify:** PASSED on host `./run.sh verify` at 659c23e (orchestrator, 2026-12-03): 462 run, 0 failures, 0 errors, 0 skipped (incl. BaselineSchemaPostgresTest on PostgreSQL 18).
