# E00-T03 Scaffold

## Metadata
- **Owner:** not assigned and Claude Code
- **Branch:** `main` (no commits yet)
- **Parent Plan:** [00 Bootstrap](00-bootstrap.md); [extraction plan](../../plans/iam-sso-extraction-plan.md); master index [README](../README.md)
- **Canonical References:** `CONTEXT.md` §1 (invariants, logging), §4.B (verification)
- **Local Specs & ADRs:** [ADR-001](../../adr/001-stack-and-extraction-model.md) (approved)
- **Prerequisites:** E00-T02 (ADR-001 approved 2026-11-20)
- **Status:** approved (autopilot, user decision 2026-12-02)

## Objective

An empty, buildable, testable `com.mnd.iam` service with only what ADR-001 approves: the build file, `Application`, the domain package skeleton, `common` (API envelope, exception mapping, configuration), `health` probes, the logging setup, and the test gates. No domain features and no migrations beyond an empty Flyway setup.

**Excluded:** any IAM table (E01-T01); the authorization server configuration (E03-T01); deployment files (E06-T04).

## Decisions Needed
- None; ADR-001 fixes versions and libraries. If something needed is missing from ADR-001, stop and ask.

## Acceptance Criteria
- [x] The build compiles and its tests run with one command; skipped tests are reported.
- [x] Health liveness and readiness probes respond and do not depend on domain services.
- [x] A boundary test (library per ADR-001) fails on: a controller using a repository; a domain using another domain's repository; `common` depending on a domain; a JPA entity returned from an API.
- [x] Logging: the nine severities with SLF4J markers (`DEFAULT`/`NOTICE` on `info`; `CRITICAL`/`ALERT`/`EMERGENCY` on `error`); `audit.<domain>.<topic>` loggers; JSON output in production with `NOTICE` and above; a masking helper for email and phone.
- [x] A log-capture test helper asserts severity, logger, and that no secret or unmasked personal data appears; it is used by at least one test.
- [x] A PostgreSQL test path exists (per ADR-001) and Flyway runs on an empty database.
- [x] `CLAUDE.md` Commands section lists build, focused test, full test, PostgreSQL test, and dev run, and which tests need external services. `CONTEXT.md` §3 tree updated (with explicit user instruction).

## Implementation Steps
- [x] Read ADR-001 and `CONTEXT.md` §1 logging rules.
- [x] Hypothesis: the boundary test fails on a deliberately bad fixture class. Checked; the fixtures are kept as a permanent proof (good and bad fixture per rule) instead of being removed.
- [x] Create the build and skeleton; run the build.
- [x] Add logging, the log-capture helper, and the boundary test; run them.
- [x] Add the PostgreSQL test path; run it; record which gates ran or were skipped.
- [x] Update `CLAUDE.md` and the ledger.

## Session Notes & Progress Ledger
### 2026-11-20 (Session 1)
- **Verified:** documentation only.
- **Changes:** brief created from the extraction plan (refines the E00-T03 line in the epic).
- **Next:** wait for ADR-001.

### 2026-11-20 (Session 2)
- **Verified (JDK 25.0.5, Maven wrapper 3.3.4 → Maven 3.9.11, Docker 29.10):**
  - `JAVA_HOME=/usr/lib/jvm/java-25-openjdk ./mvnw -B verify`: BUILD SUCCESS, **39 tests, 0 failures, 0 errors, 0 skipped** (surefire reports summed), including the 5 `postgres` tests on `postgres:18-alpine` through Testcontainers 2.0.5. The skip-without-Docker path (`disabledWithoutDocker`) was not exercised; Docker was available.
  - `./mvnw -B test -DexcludedGroups=postgres`: 34 tests pass without Docker.
  - Dev run of the jar against a throwaway `postgres:18-alpine` container: text mode `GET /health/readiness` → `200 ready`, unknown route → `404` envelope; `SPRING_PROFILES_ACTIVE=prod`: one stdout line, JSON only, no Logback status lines; stopping the database gave `503 not ready` and `WARNING health.readiness.database_unavailable`; the database password appeared in no log line. Container removed.
  - Running `./mvnw` on the default JDK 21 fails at the enforcer with "mnd-iam-api needs JDK 25" (checked).
- **Resolved versions (pinned through the Spring Boot 4.2.0 parent):** Spring Framework 7.1.0, Spring Security 7.2.0 (managed; not yet a dependency), Jetty 12.1.15, Hibernate 7.4.15.Final, Flyway 12.11.0, PostgreSQL JDBC 42.7.14, Logback 1.6.6, Jackson 3.1.8, JUnit 6.1.3, Mockito 5.24.0, Testcontainers 2.0.5; ArchUnit 1.5.1 (pinned in `pom.xml`).
- **References Consulted:** ADR-001; `CONTEXT.md` §1; read-only store-api `common/api` (`ApiResponse`, `ApiError`, `ApiErrorCode`, `PaginationMetadata`), `common/exception` (`ApiException`, `ResourceNotFoundException`, handler head), `common/logging` (`Severity`, `SeverityMarkers`, `LogMasking`), `common/config/logging` (`SeverityResolver`, `GcpJsonEncoder`, `AuditLoggers`), `health/HealthController`, for envelope, code, and log-field parity. Nothing copied verbatim where behavior differs; nothing changed there.
- **Changes:** `pom.xml`, `mvnw`, `mvnw.cmd`, `.mvn/wrapper/`, `.env.example`, `.gitignore` comment; `src/main/java/com/mnd/iam/` (`Application`, `common.api`, `common.exception`, `common.logging`, `common.config.logging`, `health`, six `domain.*` package-infos); `src/main/resources/` (`application.properties`, `application-prod.properties`, `logback-spring.xml`, `db/migration/.gitkeep`); tests under `src/test/java/com/mnd/iam/` and fixtures under `src/test/java/com/mnd/archfixture/`; `CLAUDE.md` Commands and Architecture; `CONTEXT.md` §3 tree (the brief's criterion; the user approved starting this task); `README.md`.
- **Deviations and decisions:**
  - Two build plugins managed by the Spring Boot parent were added: `maven-enforcer-plugin` (JDK 25 check) and `maven-dependency-plugin` (`properties` goal, so Surefire loads Mockito as an agent). They are build tooling, not libraries.
  - Spring Security, the authorization server, Thymeleaf, Spring Session JDBC, and the OAuth2 starters are not added yet; each comes with the task that uses it (ADR-001 §3).
  - `404` uses `VALIDATION_ERROR`, as store-api does, for client parity; new codes are E06-T02's decision.
  - LogCapture sets `com.mnd.iam` and `audit` to `DEBUG` per test, so assertions do not depend on the run's logging configuration.
- **Blockers/Decisions for later tasks:**
  - `spring-boot-starter-validation` (Jakarta Validation) is not in ADR-001's library list, but CONTEXT §1 expects controllers to validate DTOs. The first task with request DTOs (E01-T02 or E02) needs a short ADR-002 to add it.
  - With the database down, readiness answers only after Hikari's default 30 s connection timeout; recorded for E06-T04.
  - Flyway logs `WARNING No migrations found` until E01-T01 adds `V001`.
- **Next:** user review; then E01-T01 (baseline schema) on the user's approval.

### 2026-12-02 (Autopilot review, run 1)
- **Decision:** approved under the "user decision 2026-12-02" autopilot rule (pre-approved gates, branch `sandbox/main` only).
- **Verified:** all criteria ticked; the scaffold's gates run in `./run.sh test` with the PostgreSQL group on a scratch database of the sandbox server (PostgreSQL 16.15 at postgres-db, `-Diam.test.postgres.url`): 222 tests, 0 failures; 16 skipped in that run, of which `ApplicationPostgresTest` (6) was then converted to the shared configuration and passed 6/6. Host-only pending: `BaselineSchemaPostgresTest` (10, needs `pg_dump` in a container) and a PostgreSQL 18 run (`./run.sh verify`).
- **Next:** none; the brief moves to `completed/`.
