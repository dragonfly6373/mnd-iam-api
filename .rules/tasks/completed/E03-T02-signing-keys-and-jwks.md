# E03-T02 Signing Keys and JWKS

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (last commit `5a99cd9`, worktree clean at activation)
- **Parent Plan:** [03 SSO Authorization Server](../03-sso-authorization-server.md); [extraction plan](../../plans/iam-sso-extraction-plan.md) M1 (critical path) and the Phase 2 exit gate (JWKS rotation conformance); master index [README](../README.md)
- **Canonical References:** [charter](../../docs/00_Project_Charter.md) (downstream verifies through JWKS); [schema SAD](../../docs/02-1_SAD_Identity_Schema.md) (baseline tables that must not change)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) D3 (authorization-server module), D6 (Flyway, `ddl-auto=validate`), D10 (tests), D11 (logging), D12 (packages), D16 (RS256, keys encrypted in the database, rotation with overlap, `kid`), D17 (PostgreSQL only; scheduled workers claim rows with `FOR UPDATE SKIP LOCKED`, no job-locking library); [ADR-003](../../adr/003-store-directory.md) D0 (no outbound calls to mnd services)
- **Prerequisites:** E03-T01 authorization-server foundation (ready for review, not yet user-approved; it provides chain 1, `V008`, and the empty `JWKSource` this task replaces). The user's request to activate this task is taken as acceptance of that state.
- **Status:** approved (autopilot, user decision 2026-12-02); host-only pending: `BaselineSchemaPostgresTest` and `./run.sh verify` on PostgreSQL 18

## Objective

Stored, encrypted, rotating RS256 signing keys for chain 1 in `com.mnd.iam.domain.sso`, replacing the empty key source of E03-T01 (F30):

1. a `V009__signing_keys.sql` table holding each key's public JWK in plain form and its private key only as ciphertext (OD1);
2. a key lifecycle `next` → `active` → `retired` → `expired`, plus `revoked`: exactly one active key, a pre-published next key, retired keys kept in JWKS until every token they signed has expired (OD2);
3. a scheduled, multi-instance-safe maintenance job that pre-publishes, promotes, retires, and expires keys (OD3);
4. a JWKS (`/oauth2/jwks`) that publishes the public part of every next, active, and retained retired key, each with its own `kid`;
5. signing of access and ID tokens with the active key only, its `kid` in the JWS header;
6. fail-closed issuance when no usable active key exists: `ALERT`, a handled OAuth2 error from the token endpoint, and JWKS still serving the stored public keys (OD4, closes handoff F32);
7. a `SigningKeyContract` with `rotateNow` and `revoke` for operators, without an HTTP route (OD6).

**Excluded:**
- token lifetimes, client registrations, and PKCE (E03-T04); this task only records the lifetimes that bound key retention (F35);
- the claims contract and token byte budget (E03-T05);
- HTTP routes for key operations and their platform permission (E03-T08; the operator runbook is E06);
- re-encrypting keys under a new key-encryption key (KEK rotation): a follow-up for E06; this task stores a KEK fingerprint so a later task can do it;
- an external KMS or HSM (needs an ADR and a library ADR-001 does not list);
- EdDSA or any algorithm other than RS256 (ADR-001 D16);
- downstream JWKS cache settings in store-api (E07-T01).

No baseline table changes. No new dependency: JDK crypto, nimbus-jose-jwt (already present through the starter), and Spring's scheduling (in `spring-context`). No new ADR: D16 already decides encrypted database storage, rotation with overlap, and `kid`; the answers below are recorded in this brief, as E03-T01 did for its digest key. If you prefer the encryption scheme (OD1) in an ADR of its own, say so and it becomes ADR-004.

## Findings (2026-11-21)
- **F33. How the module finds its encoder (read in 7.2.0).** `OAuth2ConfigurerUtils.getJwtEncoder` uses a `JwtEncoder` bean when one exists and only otherwise builds `new NimbusJwtEncoder(jwkSource)`. The JWKS endpoint and Spring Boot's `jwtDecoder` (used by UserInfo and logout in chain 1) read the `JWKSource` bean. Signing and publishing can therefore have separate key sets.
- **F34. Several keys break signing.** `NimbusJwtEncoder` (spring-security-oauth2-jose 7.2.0) refuses to sign when more than one key matches RS256 ("Failed to select a key since there are multiple for the signing algorithm [...]; please specify a selector"). JWKS must publish next, active, and retired keys together, so signing needs its own active-only path (F33), not the published set.
- **F35. Token lifetimes bound how long a retired key stays published.** In 7.2.0, `JwtGenerator` hard-codes the ID token lifetime to 30 minutes (`// TODO Allow configuration for ID Token time-to-live`); access tokens use each client's `TokenSettings.accessTokenTimeToLive` (module default 5 minutes; OD3-B keeps 5 minutes, set in E03-T04). Resource servers allow 60 seconds of clock skew by default. A retired key must stay in JWKS for at least 31 minutes; more is harmless. Refresh tokens are opaque and are not signed.
- **F36. Where the F32 failure surfaces.** `OAuth2TokenEndpointFilter` catches only `OAuth2AuthenticationException`; its failure handler (`OAuth2ErrorAuthenticationFailureHandler`) always answers `400`. A `JwtEncodingException` from `JwtGenerator.encode` escapes as an unlogged `500` (F32). An encoder that throws `OAuth2AuthenticationException` with an OAuth2 error, plus a token-endpoint `errorResponseHandler` that maps that error to its own status, gives a clean response without changing the module (H3).
- **F37. Downstream JWKS caches.** store-api (Spring Security 6.3) and other resource servers cache the JWKS; whether they refetch on an unknown `kid` depends on their configuration (E07-T01). Publishing the next key well before it signs anything makes rotation independent of those caches.
- **F38. No scheduler yet.** `src/main` has no `@EnableScheduling` or `@Scheduled`. ADR-001 D17 allows scheduled workers that claim rows with `FOR UPDATE SKIP LOCKED` and no job-locking library.
- **F39. No encryption key exists.** The only server secret is `IAM_TOKEN_DIGEST_KEY`, an HMAC key for token digests (E03-T01 OD1-A). Reusing it to encrypt private keys would tie two purposes to one secret, so rotating one would break the other.

## Decisions

**Answered 2026-11-21:** the user approved the brief and every recommendation ("approved"): OD1-A, OD2-A, OD3-A, OD4-A, OD5-A, OD6-A, OD7-A; no separate ADR.


- **OD1. Encryption of private keys at rest (F39).**
  - **A.** AES-256-GCM through the JDK (`javax.crypto`) under a separate key-encryption key `IAM_SIGNING_KEY_ENCRYPTION_KEY` (Base64 of exactly 32 random bytes, from the environment or secret store; name only in `.env.example`).
    - Each private key is stored as PKCS#8 DER, encrypted with a random 96-bit nonce and a 128-bit tag.
    - The associated data is `kid` and `alg`, so a ciphertext copied into another row does not decrypt.
    - Each row stores a KEK fingerprint (first 8 bytes of HMAC-SHA-256(KEK, `"iam-signing-kek"`)), so a wrong KEK is reported as `keyEncryptionKeyMismatch`, distinct from a corrupted row.
    - Startup fails (`ERROR` reason plus `CRITICAL sso.startup.failed`, no key bytes logged) when the KEK is missing, not Base64, or not 32 bytes, as with the digest key.
  - **B.** Spring Security's `Encryptors.stronger(password, salt)`: also AES-GCM, but the key is derived from a password through PBKDF2. Slower and password-shaped, with no gain over a random 32-byte key.
  - **C.** A cloud KMS. Needs a new library and an ADR.
  - **Recommendation: A.**
- **OD2. Lifecycle and timing (F35, F37).**
  - **A.** States and their rules:
    - `next`: published in JWKS, never signs; at most one.
    - `active`: the only signing key; exactly one (partial unique index).
    - `retired`: published until `retired_at + retired-retention`.
    - `expired`: not published; its private-key ciphertext is deleted and the row is kept for audit.
    - `revoked`: removed from JWKS at once, ciphertext deleted (OD6).

    Defaults, each a property under `iam.sso.signing-keys.*`:
    - rotation interval 90 days;
    - publish-ahead 24 hours (the next key is created that long before the active key is due to rotate);
    - retired-retention 24 hours.

    Startup fails (`CRITICAL`) when retired-retention is under 31 minutes (F35), when publish-ahead is under 1 hour, or when the rotation interval is not longer than publish-ahead. E03-T04 must keep every client's access-token lifetime under retired-retention minus the skew (handoff).
  - **B.** No pre-publication: create and activate the new key in one step. Simpler, but a downstream service that does not refetch on an unknown `kid` rejects the new tokens until its cache expires.
  - **Recommendation: A.**
- **OD3. Who runs rotation (F38).**
  - **A.** A maintenance job in every instance:
    - It is driven by `@EnableScheduling` and `@Scheduled(fixedDelay)` (default 5 minutes).
    - Each run is one transaction that claims the active row with `FOR UPDATE SKIP LOCKED`, so a second instance skips that run.
    - Each instance keeps the keys in memory and reloads them every 60 seconds and right after a change it made itself. A promotion is safe across instances, because the key it activates has been published for a full publish-ahead period and the old key stays published.
  - **B.** Rotation only at startup or through the contract. Keys would stop rotating on a long-running deployment.
  - **Recommendation: A.**
- **OD4. First key, and no usable active key (F32, F36).**
  - **A.** Startup behavior:
    - An **empty** key table gets one generated and activated key at startup, audited at `NOTICE`.
    - In every other case nothing is generated automatically.
    - If the active key is missing but a usable next key exists, maintenance promotes it (`NOTICE`).
    - If no usable active key remains, the service still starts and serves the stored public keys in JWKS, so tokens already issued keep verifying. Each reason (`missing`, `undecryptable`, `keyEncryptionKeyMismatch`) logs `ALERT sso.signing_key.unavailable`, both at startup and when issuance is blocked. To avoid flooding, it is logged at most once a minute per reason, with a count of suppressed attempts.
    - The token endpoint answers `503` with `{"error":"temporarily_unavailable"}` and no stack trace, and no token is signed.
    - Recovery is a one-shot setting, `IAM_SIGNING_KEY_RECOVER=generate`. It creates and activates a new key only when no active key is usable, is audited at `NOTICE`, and is ignored (`INFO`) otherwise.
  - **B.** Fail startup when no usable active key exists. This also takes JWKS down on that instance, so tokens already issued stop verifying during a rolling deploy.
  - **C.** Always generate a new key when none is usable. This hides a wrong KEK, because the new key is encrypted under the wrong KEK and every older key is silently abandoned.
  - **Recommendation: A.** RFC 6749 §5.2 has no "server unavailable" code for the token endpoint; `temporarily_unavailable` (defined for the authorization endpoint) with `503` is the common choice and tells clients to retry. The alternative is `500 server_error`.
- **OD5. Key parameters.**
  - **A.** RSA 2048 with public exponent 65537. `kid` is the RFC 7638 SHA-256 thumbprint (Base64url), and each published JWK carries `use=sig` and `alg=RS256`.
  - **B.** RSA 3072. Each token grows by 128 bytes of signature (about 170 Base64 characters), which counts against E03-T05's byte budget, and keys rotate every 90 days anyway.
  - **Recommendation: A.**
- **OD6. Emergency operations.**
  - **A.** `SigningKeyContract` in `sso.service`:
    - `rotateNow(actorId, reason)` starts a rotation now; the next key is promoted after publish-ahead unless the caller passes `immediate`.
    - `revoke(kid, actorId, reason)` removes a key from JWKS at once and deletes its ciphertext. Revoking the active key promotes the next key, or else generates one (tokens it signed stop verifying, which is the point of a compromise).
    - `listPublished()` returns `kid`, state, and timestamps, never key material.
    - Each operation is audited at `NOTICE` on `audit.sso.signing_key`. Revoking the active key also logs `ALERT`, because tokens in flight are now invalid.
    - The contract is tested at the service level. Its HTTP route waits for E03-T08 under a platform permission; until then the E06 runbook uses the recovery setting.
  - **B.** Defer both operations to E03-T07 or E06.
  - **Recommendation: A.** A compromised key is CONTEXT §1's own `ALERT` example, and the operations are small once the lifecycle exists.
- **OD7. Packages and persistence.**
  - **A.** The code goes in these packages:
    - `sso.model.SigningKey`, a JPA entity with explicit accessors;
    - `sso.repository.SigningKeyRepository` (Spring Data, with a native `FOR UPDATE SKIP LOCKED` query);
    - `sso.service`: `SigningKeyService` implementing the contract, `SigningKeyEncryptor`, `SigningKeyMaintenanceJob`, and `SigningKeySettings`, the validated properties;
    - `sso.config`: the published `JWKSource` and the active-only `JwtEncoder` bean (F33, F34), which raises the OD4 error, plus the token-endpoint error handler.

    `V009__signing_keys.sql` contains:
    - `kid` text primary key;
    - `algorithm` (CHECK `RS256`) and `state` (CHECK of the five states);
    - `public_jwk` jsonb, with a CHECK that it has no `d` member;
    - `private_key_ciphertext` bytea (null only when the state is expired or revoked);
    - `kek_fingerprint` bytea of 8 bytes;
    - the `created_at`, `published_at`, `activated_at`, `retired_at`, `expires_at`, and `revoked_at` timestamps (`timestamptz`);
    - partial unique indexes on `state` for `active` and for `next`.
  - **B.** Plain JDBC as in E03-T01's stores. That fits rows read in bulk, but loses Hibernate `validate` over the table.
  - **Recommendation: A.**

## Acceptance Criteria
- [x] **Storage (OD1):**
  - A stored key row contains no plaintext private key: a PostgreSQL test scans every column for the PKCS#8 bytes and for the private exponent `d` in Base64url.
  - `public_jwk` has no private member.
  - The ciphertext decrypts with the right KEK and `kid`, and fails with a different KEK (`keyEncryptionKeyMismatch`) or after being copied into another row (associated data).
- [x] **JWKS:**
  - `GET /oauth2/jwks` lists exactly the next, active, and retained retired keys, each with `kid`, `use=sig`, `alg=RS256`, and no `d`, `p`, `q`, `dp`, `dq`, or `qi`.
  - Expired and revoked keys are absent.
- [x] **Issuance:** a token from the token endpoint (client credentials, with a client registered by the test) has the active `kid` in its header and verifies against the JWKS document.
- [x] **Rotation (epic acceptance), with a controllable clock:**
  - token A is signed with key 1; a rotation pre-publishes key 2, then promotes it;
  - token B carries key 2's `kid`; both tokens verify through JWKS;
  - after retired-retention, key 1 is expired, its ciphertext is null, and token A no longer verifies (unknown `kid`).
- [x] **Concurrency:** two maintenance runs in parallel on the PostgreSQL test database leave exactly one active and at most one next key, and the losing run logs `INFO`, not an error.
- [x] **Bootstrap (OD4):** an empty table gets one active key at startup, audited at `NOTICE` on `audit.sso.signing_key`; a second startup generates nothing.
- [x] **Missing or undecryptable active key (epic acceptance, F32), for each of `missing`, a corrupted ciphertext (`undecryptable`), and a wrong KEK (`keyEncryptionKeyMismatch`):**
  - startup succeeds and logs `ALERT sso.signing_key.unavailable` with the reason;
  - the token endpoint answers `503 {"error":"temporarily_unavailable"}` and logs `ALERT`, rate-limited, with a count of suppressed attempts;
  - no token is signed, and JWKS still lists the stored public keys;
  - `IAM_SIGNING_KEY_RECOVER=generate` restores issuance with a new key (`NOTICE`), and is ignored (`INFO`) when a usable active key exists.
- [x] **Emergency operations (OD6):**
  - `revoke` of a retired key removes it from JWKS at once;
  - `revoke` of the active key promotes or generates a replacement and logs `ALERT`;
  - `rotateNow` creates a next key, or replaces the active key with `immediate`;
  - each operation is `NOTICE` on `audit.sso.signing_key` with `kid`, actor id, and reason only.
- [x] **Configuration checks:** startup fails (`ERROR` reason plus `CRITICAL sso.startup.failed`) for a missing, non-Base64, or wrong-length KEK, and for timing values outside OD2-A. No key bytes are logged.
- [x] **Never exposed:** no contract method, DTO, or log line carries private key material, ciphertext, or the KEK (`assertNotContains` with the generated key's PKCS#8 Base64, its `d`, and the KEK).
- [ ] **Migration gate:** `V009` is forward-only; Hibernate `validate` passes; `BaselineSchemaPostgresTest` stays green; no baseline or `V008` table changes. *(host-only pending: `V009` and Hibernate `validate` pass on PostgreSQL 16 here; `BaselineSchemaPostgresTest` needs `./run.sh test-postgres` on the host.)*
- [x] **Boundary gate:** `BoundaryTest` passes; the contract returns DTOs, not the entity.
- [x] **Logging:**
  - Lifecycle events (created, published, activated, retired, expired, revoked, recovered) are `NOTICE` on `audit.sso.signing_key`.
  - A routine maintenance run is `DEBUG` when nothing changes and `INFO` when it acts.
  - A key that fails to load is `ALERT`.
  - Each of these is asserted with LogCapture.
  - E03-T01's `WARNING sso.signing_keys.none` line is gone.
- [ ] **Build:** `./run.sh verify` passes with the postgres group run (`Skipped` count checked, not only "BUILD SUCCESS"). *(host-only pending: `./run.sh verify` on PostgreSQL 18; here `./run.sh test` with an external PostgreSQL 16 database: see the 2026-12-02 ledger.)*

## Implementation Steps
- [x] 1. Check H1–H3 against the 7.2.0 sources (the code reads for F33, F34, and F36 are done) and stop and report if one is false.
- [x] 2. `V009__signing_keys.sql`, the entity, and the repository, with a PostgreSQL round-trip and a CHECK/unique-index test.
- [x] 3. `SigningKeyEncryptor` and the KEK setting (OD1), with unit tests for round trip, wrong KEK, swapped associated data, and the startup check (LogCapture).
- [x] 4. `SigningKeyService`: generate, bootstrap, rotate, promote, retire, expire, revoke, recover, on an injected `Clock`, with PostgreSQL tests.
- [x] 5. Replace the empty `JWKSource` with the published source and add the active-only `JwtEncoder` and the token-endpoint error handler (F33, F34, F36). Endpoint tests for JWKS, issuance, rotation, and the `503` path.
- [x] 6. `SigningKeyMaintenanceJob` with `@EnableScheduling`; the concurrency test.
- [x] 7. Run the gates. Update `CLAUDE.md` (status, architecture, commands), `.env.example` (`IAM_SIGNING_KEY_ENCRYPTION_KEY`, `IAM_SIGNING_KEY_RECOVER`), `run.sh dev` (a random KEK for one run when none is set, as for the digest key), the test `application.properties` (a test-only KEK), this ledger, and the epic checkbox only after review.

### Hypotheses and discriminating checks
- **H1 (step 1, partly confirmed by F33).** A `JwtEncoder` bean over the active key alone signs both access and ID tokens, while the JWKS endpoint and the chain-1 `JwtDecoder` read the published `JWKSource`. Check: the issuance test sees the active `kid` while JWKS lists two keys, and no "multiple keys" error. If the module bypasses the bean for ID tokens, use `NimbusJwtEncoder.setJwkSelector` on the published source instead.
- **H2 (step 5).** Spring Boot's `jwtDecoder` built from the published `JWKSource` sees a newly published key without a restart, so UserInfo and logout accept tokens from a key promoted by another instance after at most one cache reload. Check: publish a key through the database alone, wait one reload, and decode a token signed with it. If the decoder caches the key set itself, provide our own `JwtDecoder` bean over the same source.
- **H3 (step 5, F36).** An `OAuth2AuthenticationException` thrown from our encoder reaches the token endpoint's failure path, and `tokenEndpoint.errorResponseHandler` can answer it with `503`. Check: the missing-key endpoint test. If the exception is wrapped on the way, map it in a filter placed before the token endpoint inside chain 1 and record the deviation.

## Session Notes & Progress Ledger
### 2026-11-21 (Session 1)
- **Verified:** documentation and library reading only; no build or test was run.
  - `git status`: branch `main`, clean worktree, last commit `5a99cd9`.
  - `src/main` has no scheduling annotations.
  - Migrations `V001`–`V008` exist; the next is `V009`.
- **References Consulted:**
  - Governance and plans: `CONTEXT.md`; `CLAUDE.md`; `.rules/tasks/README.md`; epic 03; the E03-T01 brief (F30, F32, D-a–D-f); ADR index; ADR-001 (D3, D6, D12, D16, D17, consequences); extraction plan (critical path, Phase 2 exit, R3).
  - Code: `AuthorizationServerConfiguration`; `TokenDigester` (key-handling pattern); `application.properties` and the test `application.properties`; `.env.example`.
  - Library sources, unpacked from `~/.m2` into this job's scratch directory (nothing vendored):
    - spring-security-config 7.2.0 `OAuth2ConfigurerUtils.getJwtEncoder`;
    - authorization-server 7.2.0 `JwtGenerator` (30-minute ID token) and `OAuth2TokenEndpointFilter`;
    - `OAuth2ErrorAuthenticationFailureHandler` (`400`);
    - Spring Boot 4.2.0 `OAuth2AuthorizationServerJwtAutoConfiguration`;
    - spring-security-oauth2-jose 7.2.0 `NimbusJwtEncoder`, as strings from the class file because no sources jar is cached; 6.3.3 sources for the same multiple-key rule.
- **Changes:** this brief; a session note in epic 03; a status line in the roadmap README.
- **Blockers/Decisions:** OD1–OD7 wait for the user. E03-T01, the prerequisite, is ready for review but not approved.
- **Next:** on approval, step 1 (H1–H3), then step 2 (`V009`).

### 2026-11-21/22 (Session 2, in progress; committed as a checkpoint at the user's request)
- **Verified:**
  - Step 1: H1–H3 hold. They were read in the 7.2.0 sources:
    - `OAuth2ConfigurerUtils` builds one `JwtGenerator` over the `JwtEncoder` bean, for access and ID tokens alike;
    - `OAuth2AuthorizationServerConfiguration.jwtDecoder` asks the `JWKSource` on every decode;
    - providers rethrow `OAuth2AuthenticationException` unchanged, and `OAuth2TokenEndpointConfigurer.errorResponseHandler` replaces the `400` handler.
  - `./run.sh test-fast -Dtest='SigningKey*Test,AlertThrottleTest'`: 21 tests, 0 failures. `BoundaryTest` passes.
  - `./run.sh test sso` before the new tests: 68 tests, 2 expected failures (empty JWKS, `JwtEncodingException`). Both tests were updated for real keys but not re-run.
  - **Not run yet:** `SigningKeyServicePostgresTest` (it compiles), the endpoint test, the startup cases, and `./run.sh verify`.
- **Changes:**
  - Migration and model: `V009__signing_keys.sql`; `sso.dto.{SigningKeyState, SigningKeyView}`; `sso.model.{SigningKey, SigningKeyStateConverter}`; `sso.repository.SigningKeyRepository`.
  - Services: `sso.service.{SigningKeyContract, SigningKeyRing, SigningKeyService, SigningKeyEncryptor, SigningKeySettings, SigningKeyMaintenanceJob, SigningKeyUnavailableException, AlertThrottle}`.
  - Configuration: `sso.config.{SigningKeyConfiguration, ActiveKeyJwtEncoder, TokenErrorResponseHandler}`; `common.config.scheduling.SchedulingConfiguration` (`iam.scheduling.enabled`).
  - `AuthorizationServerConfiguration`: the empty key source and its `WARNING` are removed; the token-endpoint error handler is added.
  - Properties, `.env.example`, and `run.sh dev` (random KEK plus `recover=generate`).
  - Tests: the unit tests above, `testsupport.MutableClock`, and the two E03-T01 tests.
- **Implementation notes (not deviations):**
  - `rotation_due_at` column: `rotateNow` can bring a rotation forward.
  - An unusable next key is revoked when an immediate rotation, a recovery, or an active-key revocation needs a replacement.
  - The scheduler is off in tests (`iam.scheduling.enabled=false`); tests call maintenance directly.
- **Next:**
  1. Run `./run.sh test -Dtest=SigningKeyServicePostgresTest` and fix.
  2. Write `SigningKeyEndpointsPostgresTest`: JWKS, issuance `kid`, token-level rotation, the `503` path, and H2 decoder reload.
  3. Add the startup cases to `AuthorizationServerStartupPostgresTest`: bootstrap, missing KEK, wrong KEK still starts, invalid settings and recover value.
  4. Add a scheduling-enabled context check.
  5. Run `./run.sh verify`; update `CLAUDE.md` and the ledger.

### 2026-12-02 (Session 3, autopilot run 1; user decision 2026-12-02)
- **Verified** (JDK 25, `MAVEN_OPTS=-Xmx1536m`, no Docker): the PostgreSQL group ran against a scratch database `iam_autopilot` on the sandbox PostgreSQL 16.15 (`-Diam.test.postgres.url=...`, a new opt-in mode of `PostgresTestConfiguration`; the default is still a PostgreSQL 18 container).
  - `SigningKeyServicePostgresTest`: 23/23 after one test fix (the expected audit `reason` kept its spaces; `LogSafe` replaces only control and line-separator characters).
  - New `SigningKeyEndpointsPostgresTest` (6): JWKS content and `kid` of issued tokens; rotation with a controllable clock (token A and B verify through JWKS, after retention A fails, ciphertext is null, state `expired`); the chain-1 decoder (H2) follows the published set, including a key promoted by another service instance; `503 temporarily_unavailable` for `missing`, `undecryptable`, and `keyEncryptionKeyMismatch`, with `ALERT` and JWKS still serving the stored keys.
  - `AuthorizationServerStartupPostgresTest` rewritten (12, a schema per test): bootstrap and no second key; wrong KEK still starts and generates nothing; `recover=generate` retires the unusable key and adds one; refusals for missing, non-Base64, and short KEK, retention/publish-ahead/rotation values, and an unknown recover value; the maintenance job exists only with `iam.scheduling.enabled=true`. Log lines are asserted in the service and unit tests: a started application resets logging, which drops `LogCapture`.
  - `ApplicationPostgresTest` moved to the shared configuration; its Flyway assertion now expects `V009` (it was stale).
  - Full run, `./run.sh test` with the option above: 222 tests, 0 failures, 16 skipped (`ApplicationPostgresTest` 6, which then passed 6/6 after the move, and `BaselineSchemaPostgresTest` 10). `./run.sh test-fast`: 98 tests, 0 failures.
  - Final full run after the last two endpoint tests: 224 tests, 0 failures, 10 skipped (only `BaselineSchemaPostgresTest`, host-only).
- **Host-only pending:** `BaselineSchemaPostgresTest` (`pg_dump` in a container; also proves `V009` leaves the baseline tables alone) and `./run.sh verify` on PostgreSQL 18. Criteria "Migration gate" and "Build" stay unticked for that.
- **Changes:** `CLAUDE.md` (status, signing-key architecture, external-database test option); the test files above; `PostgresTestConfiguration` and `RequiresDocker`.
- **Decision:** approved under the autopilot rule (see the status line); the host run decides whether anything must be reopened.
- **Next:** E03-T03 after the store-api drift inventory (autopilot order 4).
