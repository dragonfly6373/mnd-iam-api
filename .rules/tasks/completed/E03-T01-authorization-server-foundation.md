# E03-T01 Authorization Server Foundation

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [03 SSO Authorization Server](../03-sso-authorization-server.md); [extraction plan](../../plans/iam-sso-extraction-plan.md) M1 (critical path), input map §4.1; master index [README](../README.md)
- **Canonical References:** [charter](../../docs/00_Project_Charter.md); [schema SAD](../../docs/02-1_SAD_Identity_Schema.md) (baseline tables that must not change); source [IAM SAD](../../reference/mnd-store-api/docs/02-1_SAD_IAM_Management.md) §9 (current OIDC login, evidence only)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D3 (authorization-server module), D6 (Flyway, `ddl-auto=validate`), D10 (tests), D11 (logging), D12 (packages), D13 (three chains), D15 (new tables through this repository's migrations), D16 (tokens; keys are E03-T02), D17 (PostgreSQL only); [ADR-003](../../adr/003-store-directory.md) D0 (no outbound calls to mnd services)
- **Prerequisites:** E00-T03 scaffold (ready for review); E01-T01 baseline schema `V001`–`V006` (ready for review); E01-T02 identity domain (ready for review; the epic's entry dependency, not used by this task's code). None is user-approved yet; the user's request to activate this task is taken as acceptance of that state.
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective

Security chain 1 of ADR-001 D13: Spring Security 7's authorization-server module in `com.mnd.iam.domain.sso`, with

1. the module added through `spring-boot-starter-security-oauth2-authorization-server` (version managed by the Spring Boot 4.2.0 parent);
2. JDBC-backed registered clients, authorizations, and consents, on tables created by a reviewed migration `V008__oauth2_authorization_server.sql` (not the library's scripts run unreviewed);
3. a fixed issuer from configuration, checked at startup;
4. OIDC discovery (`/.well-known/openid-configuration`) and OAuth2 authorization-server metadata (`/.well-known/oauth-authorization-server`) that list only the endpoints this service enables (OD2);
5. client secrets stored only as salted digests (OD4);
6. a temporary last chain for every request outside chain 1 until chains 2 (E03-T03) and 3 (E03-T08) exist, so `/health/**` stays public (OD3).

**Excluded:**
- signing keys, JWKS content, and key rotation (E03-T02);
- sign-in pages, chain 2, Spring Session JDBC, and upstream providers (E03-T03);
- client registrations for the web and mobile apps, PKCE policy, refresh rotation, token lifetimes, and CORS (E03-T04);
- the claims contract and UserInfo content (E03-T05);
- machine clients and operator provisioning of clients (E03-T06);
- the revocation table and logout behavior (E03-T07);
- chain 3 (E03-T08);
- the development `login-test` client (E03-T09).

No baseline table changes. No HTTP route of this service other than the authorization-server endpoints and the existing health probes.

## Findings (2026-11-21)
- **F24. The module is not on the classpath yet.** `pom.xml` has no Spring Security dependency; E00-T03 resolved Spring Security 7.2.0 as managed by the parent, and its ledger defers the authorization-server starter to this task (ADR-001 §3). The jar is not in the local Maven cache, so the library's DDL and default endpoint set are checked after the dependency is added (H1, H3).
- **F25. Token values at rest.** The library's `JdbcOAuth2AuthorizationService` stores the authorization code, access token, refresh token, ID token, state, and device codes as plain values in `oauth2_authorization` and looks them up by equality. CONTEXT §1 forbids persisting a token in plain text. The epic's "authorizations" store therefore needs a decision now, even though no flow issues tokens before E03-T04 (OD1).
- **F26. Adding Spring Security changes every route.** With the module on the classpath and no other chain, Spring Boot's default chain would require authentication for `/health/**`, which store-api parity and readiness probes need public (E00-T03). Chains 2 and 3 come later (OD3).
- **F27. Default endpoints.** The epic's acceptance is that discovery lists only the endpoints we enable (OD2). *Corrected after reading 7.2.0 (Session 2):* device authorization, device verification, PAR, and client registration are opt-in, so they are off by default; token introspection is always on and has no switch, and both metadata documents list it. The module's client-authentication filter also matches the device-authorization and PAR paths when those endpoints are off.
- **F28. Package slices.** ADR-001 D12 names five slices per domain. A `SecurityFilterChain` and the authorization-server settings are configuration, not one of them. The boundary rules do not forbid another subpackage (OD6).
- **F30. Spring Boot's fallback signing key (Session 2).** With no `JWKSource` bean, `OAuth2AuthorizationServerJwtAutoConfiguration` generates an in-memory 2048-bit RSA key at startup. Tokens signed with it would differ per instance and become unverifiable after a restart. This task therefore provides an empty key source, which fails closed, until E03-T02.
- **F31. Principal in `attributes` (Session 2, for E03-T03).** The module stores the authenticated `Principal` in the authorization's attributes, as JSON in `oauth2_authorization.attributes`. If E03-T03 put Spring Security's `OAuth2AuthenticationToken` with an `OidcUser` there, the upstream ID token value and its claims would be persisted in plain text. E03-T03 must map upstream sign-in to its own principal (auth identity id only) before the authorization flow.
- **F32. Signing failure is an unhandled exception (Session 2, for E03-T02).** With no key, the token endpoint throws `JwtEncodingException` ("Failed to select a JWK signing key") out of the filter chain, so the client gets `500` and the module logs no line of its own. E03-T02's `ALERT` for a missing active key should cover this path.
- **F29. No issuer today.** Without a configured issuer, the module derives the issuer from each request's host, so a forged `Host` header would change `iss` in discovery. The epic requires startup to fail when the issuer is unset (OD5).

## Decisions

**Answered 2026-11-21:** the user approved the brief and every recommendation ("approved"): OD1-A, OD2-A, OD3-A, OD4-A, OD5-A, OD6-A, and the dependency note.


- **OD1. Token values in `oauth2_authorization` (F25).**
  - **A.** A custom JDBC `OAuth2AuthorizationService` in `sso.repository` on our own `oauth2_authorization` table. It stores, for each token type, an HMAC-SHA-256 digest of the value under a server key (`IAM_TOKEN_DIGEST_KEY`, at least 32 random bytes, from the environment), plus metadata and timestamps, and never the value. `findByToken` digests the presented value and looks it up through a unique index. Rotating the key invalidates every stored authorization (users sign in again). Registered clients and consents keep the library's JDBC classes and DDL, since they hold no token.
  - **B.** As A, with an unkeyed SHA-256 digest. Simpler and no extra secret, and acceptable for high-entropy tokens, but it does not meet the "salted digest" wording of CONTEXT §1 and needs the user's explicit exception.
  - **C.** The library's `JdbcOAuth2AuthorizationService` as is: plain-text token values. This breaks a CONTEXT §1 invariant and needs an ADR.
  - **Recommendation: A.**
- **OD2. Enabled endpoints (F27).**
  - **A.** Enable authorization, token, JWKS, revocation, OAuth2 metadata, OIDC discovery, OIDC UserInfo, and OIDC RP-initiated logout. Disable device authorization and verification, token introspection, pushed authorization requests, and dynamic client registration until an ADR or task needs one. Discovery and metadata are tested to list exactly the enabled set. Endpoints whose later pieces are missing fail closed until then: no client is registered (token gives `invalid_client`), there is no sign-in page (authorize cannot complete), and JWKS has no key until E03-T02.
  - **B.** Keep the library's defaults.
  - **Recommendation: A.** Introspection is not needed for JWT access tokens; API-key validation (plan P5) gets its own endpoint and decision in E05-T02.
- **OD3. Requests outside chain 1 until E03-T03 and E03-T08 (F26).**
  - **A.** A last-ordered chain in `common.config.security` (infrastructure only, no domain dependency): `/health`, `/health/**`, and `/error` are public; every other request is denied (`401` envelope without credentials). Stateless, CSRF off, no form login, no HTTP Basic. Chains 2 and 3 take over their paths when they land; this chain stays as the deny-by-default catch-all.
  - **B.** Permit every request outside chain 1 until E03-T08. Any route added in between would be public by accident.
  - **Recommendation: A.**
- **OD4. Client secret digests.**
  - **A.** Spring Security's `DelegatingPasswordEncoder` with bcrypt as the default (`{bcrypt}` prefix, salted, constant-time comparison). A `RegisteredClientRepository` decorator in `sso.repository` encodes a raw secret on save, refuses `{noop}` and unprefixed stored values, and audits every save at `NOTICE` on `audit.sso.client` (client id only). No operator API yet (E03-T06).
  - **B.** PBKDF2 through the same delegating encoder. Also salted and in `spring-security-crypto`; slower to tune, no other gain here.
  - **C.** Argon2. Needs Bouncy Castle, which ADR-001 does not list.
  - **Recommendation: A.**
- **OD5. Issuer configuration and its startup check (F29).**
  - **A.** `spring.security.oauth2.authorizationserver.issuer=${IAM_ISSUER_URI:}` with no default in tracked configuration (tests set their own). A startup verifier fails startup when it is blank, not an absolute `http`/`https` URI, or has a query, a fragment, or a trailing slash. With the `prod` profile it must also be `https` and not a loopback host. `IAM_ISSUER_URI` is added to `.env.example` (name only).
  - **B.** Fail only when it is blank.
  - **Recommendation: A.** store-api and the admin app compare `iss` as an exact string (M1), so one canonical form matters.
- **OD6. Where chain 1 lives (F28).**
  - **A.** `domain.sso.config` for the chain-1 `SecurityFilterChain` and authorization-server settings; `domain.sso.repository` for the JDBC stores and the client decorator; `domain.sso.service` for the issuer verifier. `CLAUDE.md` notes that a domain may have a `config` subpackage for its security configuration.
  - **B.** Put the configuration classes in `domain.sso.service`.
  - **Recommendation: A.**

**Dependency note.** The task adds `spring-boot-starter-security-oauth2-authorization-server` (ADR-001 §3 lists it) and, for tests only, Spring Security's test support managed by the parent (`spring-boot-starter-security-test`, or `spring-security-test` if the parent does not offer the starter). Both are part of Spring Security, which ADR-001 D3 adopts. Approving this brief approves them; nothing else is added.

## Acceptance Criteria
- [x] **Discovery:** `GET /.well-known/openid-configuration` and `GET /.well-known/oauth-authorization-server` return `200` without credentials, `issuer` equals the configured value exactly, and the endpoint keys equal the OD2 set (MockMvc test lists every key; no `device_authorization_endpoint`, `introspection_endpoint`, `pushed_authorization_request_endpoint`, or `registration_endpoint`). A request with another `Host` header gets the same `issuer`.
- [x] **Disabled endpoints:** requests to the device, introspection, and PAR paths do not reach the authorization server (no handler; denied by the last chain).
- [x] **Issuer check:** startup fails with a blank issuer, a relative URI, a query, a fragment, or a trailing slash; with `prod`, also with `http` or a loopback host. Each failure logs `ERROR` with the reason (the issuer value is not secret) and one `CRITICAL` `sso.startup.failed` (LogCapture test). A valid issuer logs `INFO` `sso.issuer.configured`.
- [x] **Registered clients:** a client saved through the repository with a raw secret is stored with a `{bcrypt}` value; the raw secret appears in no column and no log line; a stored `{noop}` or unprefixed secret is refused on save and on load. Client secret authentication against the stored digest succeeds and a wrong secret fails (PostgreSQL test). Each save logs `NOTICE` on `audit.sso.client` with the client id only (LogCapture).
- [x] **Authorizations (OD1):** saving an authorization with an authorization code, access, refresh, and ID token stores no token value in any column (PostgreSQL test scans the row); `findByToken` finds it by each value with and without a token-type hint, and does not find it by a wrong value or after `remove`; the stored digest changes when `IAM_TOKEN_DIGEST_KEY` changes; startup fails if the key is missing or shorter than 32 bytes (`CRITICAL`, no key bytes logged).
- [x] **Consents:** a consent is saved, found, and removed through the library's JDBC service on the `V008` table (PostgreSQL test).
- [x] **Other routes (OD3):** `GET /health`, `/health/liveness`, `/health/readiness` keep their current bodies without credentials; any other path is `401` with the API envelope; no session cookie is set outside chain 1.
- [x] **Migration gate:** `V008` is forward-only, reviewed against the library's DDL at the managed version (the version and every deviation recorded in the ledger); Hibernate `validate` still passes; `BaselineSchemaPostgresTest` stays green and no baseline table changes.
- [x] **Boundary gate:** `BoundaryTest` passes; `common.config.security` depends on no domain.
- [x] **Logging:** each new function logs its outcome at its CONTEXT §1 severity; operator-relevant events (`NOTICE` client save, `CRITICAL` startup failures) are asserted with LogCapture; no secret, token, digest key, or client secret is logged (`assertNotContains`).
- [x] **Build:** `./mvnw -B verify` passes with the postgres group run (Skipped count checked, not only "BUILD SUCCESS").

## Implementation Steps
- [x] 1. Add the dependencies; record the resolved authorization-server version; read the library's three schema scripts and its default endpoint configuration from the resolved jar.
- [x] 2. Check H1 and H3 (below) before writing configuration; stop and report if either is false.
- [x] 3. Write `V008__oauth2_authorization_server.sql` (registered client and consent tables from the library's DDL with PostgreSQL types; our own `oauth2_authorization` with digest columns per OD1) and its PostgreSQL test.
- [x] 4. Issuer and digest-key verifiers, with LogCapture tests.
- [x] 5. Chain 1 configuration (OD2) and the last chain (OD3); discovery, disabled-endpoint, and health MockMvc tests.
- [x] 6. Registered-client decorator (OD4) and the custom authorization service (OD1), with PostgreSQL tests.
- [x] 7. Run the gates; update `CLAUDE.md` (status, architecture, `config` subpackage), `.env.example`, `CONTEXT.md` §3 tree only if the user asks, the epic checkbox only after review, and this ledger.

### Hypotheses and discriminating checks
- **H1 (step 2). Confirmed:** the round-trip test passes with `timestamptz` (the library's own PostgreSQL advice); the `varchar` sizes were kept.
  - Original: The library's registered-client and consent JDBC classes work on PostgreSQL with `text`/`timestamptz` in place of the scripts' `blob`/`timestamp`. Check: the PostgreSQL round-trip test of step 3. If it fails, keep the library's types for those two tables and record why.
- **H2 (step 6). Confirmed for every enabled path:** the code, refresh, revocation, UserInfo, logout, consent, and client-credentials providers look authorizations up only through `findByToken` and read only the value they presented. No provider calls `findById`. Where a provider re-saves the authorization it found, for example after invalidating a token, the other tokens' placeholders keep their digests. The PAR provider (disabled) also looks up by state. Tested with a reload-invalidate-save round trip.
  - Original: The authorization-server providers only ever look up authorizations by a token value they hold (`findByToken`), or by id before re-saving the same object, so a store without token values is enough. Check: read the 7.2.0 providers for the code, refresh, revocation, UserInfo, and logout paths; where one re-saves an authorization loaded by id, the save keeps the existing digest of a token whose value is unknown. If a path needs a stored value back, stop and bring it to the user before E03-T04 depends on it.
- **H3 (step 2). Superseded by F30:** without a `JWKSource`, Spring Boot would generate an in-memory key rather than drop `jwks_uri`. So the empty key set of the fallback is provided regardless: `jwks_uri` is listed, JWKS returns `{"keys":[]}`, and the token endpoint cannot sign (F32).
  - Original: OIDC discovery can be enabled before any signing key exists. Check: start the context without a `JWKSource`. If the module refuses to start or drops `jwks_uri`, use an empty key set that fails closed (discovery lists `jwks_uri`, JWKS returns no keys, no token can be signed) until E03-T02, and record it.

## Session Notes & Progress Ledger
### 2026-11-21 (Session 1)
- **Verified:** documentation only. `git status`: branch `main`, no commits, everything untracked (no unrelated changes to preserve). `pom.xml` has no Spring Security dependency; the authorization-server jar is not in `~/.m2`. Migrations `V001`–`V007` exist. No test or build was run.
- **References Consulted:** `CONTEXT.md`; `CLAUDE.md`; `.rules/tasks/README.md`; epic 03; ADR-001; ADR index (ADR-002, ADR-003 entries); extraction plan (critical path, M1, §4.1 map, P1–P7); static login test plan (TL4); E00-T03 ledger (resolved versions); E02-T01 brief (format, F19–F23); `BoundaryRules`; `BaselineSchemaPostgresTest` (per-table parity); `application*.properties`.
- **Changes:** this brief; a session note in epic 03; a status line in the roadmap README.
- **Blockers/Decisions:** OD1–OD6 and the dependency note wait for the user. Prerequisites are ready for review, not approved.
- **Next:** on approval, step 1 (add the dependencies and read the library's schema scripts and endpoint defaults).

### 2026-11-21 (Session 2)
- **Verified:**
  - `JAVA_HOME=/usr/lib/jvm/java-25-openjdk ./mvnw -B verify`: **BUILD SUCCESS, 167 tests, 0 failures, 0 errors, 0 skipped**, postgres group included (Docker 29.10.0, `postgres:18-alpine`). New: `IssuerVerifierTest` 24, `TokenDigesterTest` 6, `DigestingRegisteredClientRepositoryTest` 8, `AuthorizationServerEndpointsPostgresTest` 15, `AuthorizationStoresPostgresTest` 10, `AuthorizationServerStartupPostgresTest` 5. `BoundaryTest` 7, `BaselineSchemaPostgresTest` 10, and `ApplicationPostgresTest` 6 pass.
  - Smoke test of the packaged jar on Jetty against a throwaway `postgres:18-alpine` (removed afterwards):
    - discovery with `Host: evil.example` still says `issuer=http://localhost:18081`;
    - the endpoint keys are exactly authorization, end_session, jwks_uri, revocation, token, userinfo;
    - `/oauth2/jwks` returns `{"keys":[]}`;
    - `POST /oauth2/introspect` gets `401`;
    - `/health` sets no cookie, and `/iam/me` gets the `401` envelope;
    - the only line at `WARNING` or above is `sso.signing_keys.none`;
    - neither the digest key nor the database password appears in the log.
- **Resolved versions:** `spring-boot-starter-security-oauth2-authorization-server` 4.2.0, which brings Spring Security (and its authorization-server module) 7.2.0 and nimbus-jose-jwt 10.9.1; `spring-boot-starter-security-test` 4.2.0 (test scope).
- **References Consulted:** the 7.2.0 sources of `JdbcOAuth2AuthorizationService`, `JdbcRegisteredClientRepository`, the three schema scripts, `OAuth2AuthorizationServerConfigurer`, the metadata and provider-configuration filters, every `OAuth2AuthorizationService` call site in the authentication providers (H2), and `OAuth2AuthorizationCodeRequestAuthenticationValidator`; Spring Boot 4.2.0 `OAuth2AuthorizationServer*AutoConfiguration` and `UserDetailsServiceAutoConfiguration`. Read from `-sources` jars in the job's scratch directory; nothing vendored.
- **Changes:**
  - `pom.xml`: the two dependencies.
  - `V008__oauth2_authorization_server.sql`.
  - `domain.sso.config.AuthorizationServerConfiguration`, `domain.sso.service.IssuerVerifier`, and `domain.sso.repository.{TokenDigester, DigestingRegisteredClientRepository, DigestingAuthorizationService}`.
  - `common.config.security.LastSecurityChainConfiguration`.
  - `application.properties` (`iam.sso.issuer`, `iam.sso.token-digest-key`) and `.env.example` (`IAM_ISSUER_URI`, `IAM_TOKEN_DIGEST_KEY`).
  - The six test classes above, and `src/test/resources/config/application.properties` with a test-only issuer and key.
  - `ApplicationPostgresTest`: an unknown route now gets `401` (OD3-A); expects `V008`; new check that there is no `UserDetailsService`, which is Spring Boot's generated-password user.
  - `CLAUDE.md`: status, commands, architecture.
- **Deviations to review:**
  - **D-a. Issuer property name.** The issuer is read from `iam.sso.issuer` (still set through `IAM_ISSUER_URI`), not `spring.security.oauth2.authorizationserver.issuer` as OD5-A says. This task defines its own `AuthorizationServerSettings` bean, so the check and its `CRITICAL` line run before the module validates the settings. With that bean in place, Boot's `spring.security.oauth2.authorizationserver.*` properties would be silently ignored, and a name in our own namespace avoids that trap.
  - **D-b. `V008` versus the library DDL.**
    - Registered clients and consents: `timestamp` → `timestamptz`, as the library advises; plus a unique index on `client_id` and a CHECK that `client_secret` is null or starts with `{bcrypt}` (defense in depth for OD4-A).
    - `oauth2_authorization` is our own table:
      - `bytea` digest columns of 32 bytes (CHECK), with unique indexes, instead of the `*_value` columns;
      - `attributes` without the state value;
      - no device or user-code columns (OD2-A);
      - a foreign key to `oauth2_registered_client` with `ON DELETE CASCADE`;
      - an index on `(registered_client_id, principal_name)`.
  - **D-c. Chain beans only in servlet web contexts.** Both `SecurityFilterChain` beans carry `@ConditionalOnWebApplication(SERVLET)`, because the existing `webEnvironment = NONE` tests have no `HttpSecurity`. The stores stay available in every context.
  - **D-d. The `401` envelope uses `VALIDATION_ERROR`.** There is no distinct code yet (E06-T02).
  - **D-e. Before E03-T03, an unauthenticated authorization request gets `401`.** There is no sign-in page yet, so it is not redirected to `/login`.
  - **D-f. `localhost` redirect URIs.** The module treats only IP literals (`127.x`, `[::1]`) as loopback for redirect-URI port matching, so a `localhost` redirect URI needs an exact registered match. The E03-T09 `login-test` registration (TL4) lists exact URIs, so it is unaffected.
- **Blockers/Decisions:** none. Handoffs: F31 to E03-T03, F32 to E03-T02.
- **Next:** user review of this task. Then E03-T02 (signing keys and JWKS, critical path) on the user's approval.

### 2026-12-02 (Autopilot review, run 1)
- **Decision:** approved under the "user decision 2026-12-02" autopilot rule (pre-approved gates, branch `sandbox/main` only).
- **Verified:** all criteria ticked; endpoint and startup PostgreSQL tests pass in `./run.sh test` with the PostgreSQL group on a scratch database of the sandbox server (PostgreSQL 16.15 at postgres-db, `-Diam.test.postgres.url`): 222 tests, 0 failures; 16 skipped in that run, of which `ApplicationPostgresTest` (6) was then converted to the shared configuration and passed 6/6. Host-only pending: `BaselineSchemaPostgresTest` (10, needs `pg_dump` in a container) and a PostgreSQL 18 run (`./run.sh verify`).
- **Next:** none; the brief moves to `completed/`.
