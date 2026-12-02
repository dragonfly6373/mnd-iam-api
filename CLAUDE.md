# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Governance

@CONTEXT.md

CONTEXT.md holds the governing rules for this repo: the authority order, invariants, the `.rules/` layout, the new-session bootstrap order (§4.0), the session startup/teardown protocol, and the task-brief templates. Change it only when a human explicitly instructs you to.

## Status

- Scaffold (E00-T03), baseline schema (E01-T01: the 22 IAM tables of store-api, identical to its applied schema), the identity domain (E01-T02), the store directory (E01-T03, ADR-003: `V007`, the `rbac` port `StoreDirectory`), and store roles (E02-T01 service slice: catalog, templates, provisioning, role and grant service, startup verifier; routes wait for E03-T08), and the authorization-server foundation (E03-T01: chain 1, the last chain, `V008`), and signing keys with JWKS (E03-T02, `V009`; no sign-in page until E03-T03). No domain HTTP routes yet.
- The input [IAM & SSO SADD](.rules/input/IAM-SSO-SADD-2026-11-20.md) was processed in E00-T01 ([brief](.rules/tasks/completed/E00-T01-process-iam-sso-sadd.md), approved): decisions OD1–OD11 answered, [charter](.rules/docs/00_Project_Charter.md) confirmed, [processing summary](.rules/docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md) written. Plan: [IAM & SSO extraction plan](.rules/plans/iam-sso-extraction-plan.md) (confirmed 2026-11-20); E00, E01-T01..T03, and E03-T01 are approved and archived (autopilot, user decision 2026-12-02); E02-T01 service slice approved, its routes wait for E03-T08.
- [ADR-001](.rules/adr/001-stack-and-extraction-model.md) (approved 2026-11-20) fixes the stack and the extraction model. Add only the libraries it lists; anything else needs a new ADR.
- [ADR-003](.rules/adr/003-store-directory.md) D0 (the user's rule): `mnd-iam-api` never calls another mnd service; store-api and the other services call it or push to it. External identity providers and Zalo ZNS are not mnd services.
- Source system: `../mnd-store-api` (`com.mnd.store.modules.iam`). Read it only through paths a task names; never change it from this repository.

## Commands

Maven runs on JDK 25 (ADR-001 D1); the default `java` on this machine is 21, so set `JAVA_HOME` first. The enforcer fails the build with a clear message otherwise.

`run.sh` (adapted from mnd-store-api's) sets `JAVA_HOME` to `/data/tools/java/openjdk-25.0.2` unless it is already set, and wraps the commands below:

```bash
./run.sh verify                        # full gate (warns when Docker is missing: postgres tests would be skipped)
./run.sh test [structure]              # all tests, or one of identity|authentication|sso|rbac|mfa|apikey|common|health|architecture|migration
./run.sh test-fast [structure]         # without the postgres group; no Docker
./run.sh test-postgres [structure]     # only the postgres group
./run.sh test -Dtest=BoundaryTest      # Maven options pass through
./run.sh dev                           # spring-boot:run, dev profile; reads a git-ignored .env without executing it (the environment wins);
                                       #   IAM_DB_PASSWORD required; IAM_ISSUER_URI defaults to http://localhost:<port>;
                                       #   no IAM_TOKEN_DIGEST_KEY -> random key for this run only
./run.sh schema-parity <store-api migration dir> <commit>
```

The raw Maven commands:

```bash
export JAVA_HOME=/usr/lib/jvm/java-25-openjdk
./mvnw -B verify                                   # build + all tests (needs Docker for the postgres group)
./mvnw -B test -DexcludedGroups=postgres           # fast: unit, MockMvc, and boundary tests; no Docker
./mvnw -B test -Dgroups=postgres                   # PostgreSQL 18 tests through Testcontainers
./mvnw -B test -Dtest=HealthControllerTest         # one class (or -Dtest=Class#method)
IAM_DB_PASSWORD=... IAM_ISSUER_URI=http://localhost:8081 IAM_TOKEN_DIGEST_KEY=$(openssl rand -base64 32) \
  ./mvnw spring-boot:run                           # dev run on IAM_DB_URL (default jdbc:postgresql://localhost:5432/iam_db), port 8081
tools/schema-parity/dump-store-api-iam-schema.sh ../mnd-store-api/src/main/resources/db/migration <commit>   # regenerate the store-api schema snapshot (Docker)
```

- Tests tagged `@Tag("postgres")` need Docker. Without Docker they are reported as **skipped** (`@Testcontainers(disabledWithoutDocker = true)`), never as passed: before you claim a gate passed, check the `Skipped` count.
- Environment variables are listed in `.env.example`. `SPRING_PROFILES_ACTIVE=prod` switches logs to JSON at `NOTICE` and above and turns the banner off.

## Architecture

- **Packages (ADR-001 D12):** `com.mnd.iam.domain.{identity, authentication, sso, rbac, mfa, apikey}`, each with `api`, `dto`, `model`, `repository`, `service`, and a `config` subpackage where a domain owns security configuration (E03-T01 OD6-A: `sso.config`); plus `common` (infrastructure only) and `health`. `src/test/java/com/mnd/iam/architecture/BoundaryTest.java` enforces six rules (controllers do not use repositories; no use of another domain's repository or model; DTOs do not depend on models; `common` and `health` do not depend on domains; API methods do not return entities). Each rule is proven by fixtures in `src/test/java/com/mnd/archfixture/{good,bad}`, outside `com.mnd.iam` so Spring never scans them.
- **API envelope:** `common.api.ApiResponse` `{data, meta, errors[{code, message, field?}]}` and `ApiErrorCode`, the same shape and codes as mnd-store-api (a `404` is `VALIDATION_ERROR` there too). Throw a `common.exception` status subclass; `ApiExceptionHandler` maps it and logs `4xx` at `INFO`, server-side `ApiException` at `WARNING`, anything unhandled at `ERROR` with a generic client message.
- **Logging (CONTEXT §1, ADR-001 D11):** `common.logging.Severity` (the nine GCP severities), `SeverityMarkers` (`DEFAULT`/`NOTICE` on `info`; `CRITICAL`/`ALERT`/`EMERGENCY` on `error`), `AuditLoggers.get(domain, topic)` for `audit.<domain>.<topic>` (an `info` there is `NOTICE`), and `LogMasking` (email, phone, secrets). `logback-spring.xml` has one console appender: `ConsoleFormatEncoder` writes text (`%severity`) or GCP JSON (`GcpJsonEncoder`, field-compatible with store-api) per `iam.logging.format`, and `MinSeverityFilter` applies `iam.logging.min-severity`. Severity rules live in `common.config.logging.SeverityResolver`.
- **Log assertions:** `src/test/java/com/mnd/iam/testsupport/LogCapture.java` (`@RegisterExtension`): `assertLogged(severity, logger, messagePrefix)`, `assertNothingAtOrAbove`, `assertNotContains(secret...)`. Use it for every operator-relevant (`NOTICE`+) or security event.
- **Health:** `/health`, `/health/liveness`, `/health/readiness` (application state plus `SELECT 1`), same routes and bodies as store-api.
- **Persistence:** Flyway migrations in `src/main/resources/db/migration`. `V001`–`V006` are generated from store-api's IAM migrations and must stay identical to them: `migration/BaselineSchemaPostgresTest` compares a `pg_dump` with `src/test/resources/schema-parity/store-api-iam-schema.sql` and tests the kept quirks ([schema SAD](.rules/docs/02-1_SAD_Identity_Schema.md)). Changing a baseline table needs a new migration and a deliberate snapshot update. Hibernate `ddl-auto=validate`; `open-in-view=false`.
- **Persistence base:** `common.persistence.AuditedSoftDeleteEntity` (`created_at`/`updated_at` set by `AuditTimestampListener` in UTC; `deleted_at` and `softDelete()`) and `SoftDeleteRepository` (`findByIdAndDeletedAtIsNull`, `findAllByDeletedAtIsNull`). Entities use explicit accessors (no Lombok); ids are `UUID.randomUUID().toString()` in `text` columns, as in store-api; JSON columns are `@JdbcTypeCode(SqlTypes.JSON) String`.
- **Identity domain (`domain.identity`, E01-T02):** contracts `IdentityResolutionContract` (`resolveVerifiedIdentity`, `resolveActiveAccountHolder`, `provisionFederatedIdentity`: existing → idempotent, deactivated → `409`, race → `409`), `UserLookupContract`, `UserPreferenceContract`; implementations are package-private `@Service`s. Never log provider subjects (`entity_id`, `external_id`) or emails; pass caller-influenced ids through `common.logging.LogSafe.id`.
- **Store roles (`domain.rbac`, E02-T01):** `dto.StorePermission` (20 codes) and `service.DefaultStoreRoles` (5 templates) are copies of store-api's at `d2e6085`; parity tests compare them with `src/test/resources/rbac/*.txt`. Never edit those fixtures by hand: regenerate them from the source and note the commit. `StoreRoleProvisioningContract.provisionDefaultRoles(storeId, owner, storeChangedAt)` registers the store in the directory (ADR-003 D6) and is serialized by a `FOR UPDATE` on its `store_directory` row. `StoreRoleContract` methods take the acting identity id, lock the store's active roles, check the actor (`403`) before any target lookup, and keep one `store.roles.manage` holder (`409`). Changes are audited at `NOTICE` on `audit.rbac.store_role`. `StoreRbacStartupVerifier` fails startup on unknown template or stored codes.
- **Security chains (ADR-001 D13, E03-T01):** chain 1, `domain.sso.config.AuthorizationServerConfiguration` (`@Order(1)`), serves only the enabled authorization-server endpoints: authorize, token, JWKS, revocation, `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`, UserInfo, logout. Introspection, device, PAR, and client-registration paths are kept out of it, and the introspection keys are removed from the metadata (OD2-A). The last chain, `common.config.security.LastSecurityChainConfiguration` (lowest order), permits `/health/**` and `/error` and denies everything else with a `401` envelope, statelessly (OD3-A). Both chain beans exist only in a servlet web application. Chains 2 (E03-T03) and 3 (E03-T08) go between them.
- **Authorization server (`domain.sso`, E03-T01):** the issuer comes from `iam.sso.issuer` (`IAM_ISSUER_URI`) and is checked by `service.IssuerVerifier` (absolute, no query, fragment, or trailing slash; `https` and no loopback host with `prod`), else startup fails with `CRITICAL sso.startup.failed`. Registered clients go through `repository.DigestingRegisteredClientRepository` (bcrypt only, `{noop}` refused, `NOTICE` on `audit.sso.client`) over the library's JDBC repository; a `V008` CHECK enforces the `{bcrypt}` prefix. Authorizations use `repository.DigestingAuthorizationService` on our own `oauth2_authorization` table: only HMAC-SHA-256 digests of token values (`repository.TokenDigester`, key `iam.sso.token-digest-key` / `IAM_TOKEN_DIGEST_KEY`, Base64 of ≥ 32 bytes); tokens of a loaded authorization other than the presented one carry a `{digest}…` placeholder that `save` keeps. Consents use the library's JDBC service. Tests take an issuer and a test-only key from `src/test/resources/config/application.properties`.
- **Signing keys (`domain.sso`, E03-T02, `V009`):** RS256 keys in table `signing_key`: public JWK in plain form, private key (PKCS#8) only as AES-256-GCM ciphertext under `IAM_SIGNING_KEY_ENCRYPTION_KEY` (Base64 of 32 bytes; associated data `kid`+`alg`; a KEK fingerprint tells a wrong KEK from a corrupted row). Lifecycle `next` → `active` → `retired` → `expired`, plus `revoked`; one active key (partial unique index); timing in `iam.sso.signing-keys.*` (rotation 90 d, publish-ahead 24 h, retired-retention 24 h; startup refuses retention under 31 min). `SigningKeyService` (contract `SigningKeyContract`: `rotateNow`, `revoke`, `listPublished`; ring `SigningKeyRing`) bootstraps one key into an empty table, runs maintenance (`SigningKeyMaintenanceJob`, `@Scheduled`, `iam.scheduling.enabled`, claims the active row with `FOR UPDATE SKIP LOCKED`), and reloads every 60 s. JWKS and the chain-1 decoder read the published set (`SigningKeyConfiguration.jwkSource`); tokens are signed through `ActiveKeyJwtEncoder` with the active key only (the module refuses to choose among several keys). Without a usable active key: `ALERT sso.signing_key.unavailable` (throttled), the token endpoint answers `503 {"error":"temporarily_unavailable"}` (`TokenErrorResponseHandler`), JWKS keeps serving; `IAM_SIGNING_KEY_RECOVER=generate` creates a new key once. Audit on `audit.sso.signing_key` at `NOTICE`. No HTTP route for key operations until E03-T08.
- **PostgreSQL tests with Spring:** annotate with `@Tag("postgres")`, `@RequiresDocker` (skips without Docker), and `@Import(PostgresTestConfiguration.class)`; contexts and the container are shared, so use unique ids and never assume an empty database. Without Docker, name a scratch database that nothing else uses: `./run.sh test -Diam.test.postgres.url=jdbc:postgresql://host:5432/scratch -Diam.test.postgres.username=... -Diam.test.postgres.password=...` (`PostgresTestConfiguration` then uses it, `RequiresDocker` lets the tests run, the startup test makes a schema per test); only `BaselineSchemaPostgresTest` (`pg_dump` in a container of its own) still needs Docker. A started application resets logging, so `LogCapture` cannot assert logs inside `SpringApplicationBuilder` tests.
- **Not yet:** sign-in pages and chain 2, client registrations, chain 3 and domain HTTP routes, platform roles, permission resolution, invitations, and the remaining domains.

## Configuration

Secrets (database credentials, signing keys, provider secrets) come from git-ignored `.env` files or the deployment's secret store. Keep an `.env.example` with variable names only. Never print values from `.env`.
