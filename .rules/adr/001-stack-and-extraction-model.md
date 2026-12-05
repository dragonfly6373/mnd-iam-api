# ADR-001: Stack and Extraction Model

**Status:** APPROVED (2026-11-20)
**Date:** 2026-11-20
**Scope:** whole service: runtime, libraries, package layout, data model, token model, infrastructure, sign-in, cutover
**Inputs:** [IAM & SSO SADD](../input/IAM-SSO-SADD-2026-11-20.md) (input); [E00-T01](../tasks/completed/E00-T01-process-iam-sso-sadd.md) findings F1–F16 and the [approval record](../tasks/completed/E00-T01-process-iam-sso-sadd.md#approval-record-2026-11-20) of OD1–OD11; [processing summary](../docs/IAM_SSO_SADD_PROCESSING_SUMMARY.md); [extraction plan](../plans/iam-sso-extraction-plan.md)
**Related ADRs:** none in this repository. Source-system evidence: store-api ADR-028, 029, 036, 038, 039 (cited as "store-api ADR-NNN").
**Related tasks:** E00-T02 (this record), E00-T03 (scaffold), E00-T04 (roadmap)

---

## 1. Problem

The repository has governance only. Before the scaffold (E00-T03), it needs one record of the runtime, the libraries, the package layout, and the extraction model. Facts checked on 2026-11-20:

- **Spring Boot.** 4.2.0 was released on 2026-11-19 ([announcement](https://spring.io/blog/2026/11/19/spring-boot-4-2-0-available-now/)). The 4.1 line is in maintenance (4.1.1 on 2026-08-20) and the 4.0 line too (4.0.8). Spring Boot 4 needs Java 17 or later, supports Java up to 25, and is built on Jakarta EE 11 (Servlet 6.1) ([system requirements](https://docs.spring.io/spring-boot/4.2/system-requirements.html)). 4.2 deprecates `RestTemplate` in favor of `RestClient`.
- **Authorization server.** Spring Authorization Server moved into Spring Security 7.0 and keeps its Maven coordinates (`org.springframework.security:spring-security-oauth2-authorization-server`). The standalone 1.5.x line lost OSS support in June 2026 ([announcement](https://spring.io/blog/2025/09/11/spring-authorization-server-moving-to-spring-security-7-0)). The Spring Boot 4 starter is `spring-boot-starter-security-oauth2-authorization-server`. The input's "Spring Authorization Server 1.4+" therefore means the module inside Spring Security 7.
- **Spring Security.** 7.0 added multi-factor authentication support and enabled PKCE by default for the authorization server ([what's new 7.0](https://docs.spring.io/spring-security/reference/7.0/whats-new.html)). The latest stable release I could confirm is 7.1.2 (2026-10-23); 7.2.0-RC1 was out on 2026-10-23. The scaffold records the version that Spring Boot 4.2 actually manages.
- **Servlet container.** Spring Boot 4 supports Tomcat 11 and Jetty 12.1 and dropped Undertow ([embedded web servers](https://docs.spring.io/spring-boot/4.1/how-to/webserver.html)). store-api runs embedded Jetty (store-api `CONTEXT.md` §1).
- **PostgreSQL.** 18 is the current major (18.6 released 2026-08-13); 19 is at release candidate ([release notes](https://www.postgresql.org/docs/18/release-18-6.html)).
- **Testing.** Testcontainers 2.x with Spring Boot's `@ServiceConnection` replaces hand-written datasource properties. store-api's IAM tests run on H2 with a Hibernate-generated schema, which hid locking and mapping bugs (store-api SAD §14 #10).
- **Source system.** store-api runs Java 21, Spring Boot 3.3.4, embedded Jetty, Spring Data JPA, PostgreSQL, Flyway, and Lombok, with `text` ids and 22 IAM tables (F1, F3, F11). It trusts one external OIDC issuer and has no local passwords (F16).

## 2. Decisions

### 2.1 Runtime and libraries

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Java version | **A.** Java 21 (store-api's version; the draft charter). **B.** Java 25 LTS. | **B.** A new repository shares no build with store-api; 25 is the newest LTS and Spring Boot 4 supports it. The charter is updated if approved (Q1). |
| D2 | Spring Boot line | **A.** 4.2.x. **B.** 4.1.x. **C.** 3.5.x. | **A.** Longest support for a project that starts now. Pin the newest 4.2 patch at scaffold time. B if a .0 release is too fresh (Q2). C would put the authorization server on the standalone line that lost OSS support. |
| D3 | Authorization server | **A.** Spring Security's authorization-server module, version managed by Spring Boot. **B.** Another IdP product (Keycloak and others). | **A.** As the input asks. B moves the permission model out of our code and contradicts OD2-A. |
| D4 | Servlet container | **A.** Jetty 12.1 (store-api parity). **B.** Tomcat 11 (Spring Boot default). | **A.** One container to operate and tune across the two services (Q3). |
| D5 | Build | Maven with the Maven wrapper, as in store-api. | Adopted. |
| D6 | Persistence | PostgreSQL 18 in a dedicated `iam_db` database; Spring Data JPA with Hibernate (versions managed by Spring Boot); Flyway through Spring Boot 4's Flyway starter; `spring.jpa.hibernate.ddl-auto=validate`; no H2. | Adopted. This service supports PostgreSQL 16 and later; tests and Compose use 18. |
| D7 | Sign-in pages (OD11-A) | Thymeleaf through Spring Boot's starter; no front-end build. | Adopted. |
| D8 | Outbound HTTP | `RestClient` (upstream providers, Zalo, store-api's store directory). | Adopted; `RestTemplate` is deprecated in 4.2. |
| D9 | Lombok | **A.** Not used: records for DTOs, plain entities. **B.** Lombok, as in store-api. | **A.** Less annotation processing to keep compatible with new JDKs; records cover DTOs (Q4). |
| D10 | Tests | JUnit and Mockito as managed by Spring Boot; Testcontainers 2.x with `@ServiceConnection` on the PostgreSQL 18 image; ArchUnit for the boundary test; a Logback `ListAppender`-based log-capture helper. Tests that need Docker are reported as skipped when Docker is missing, never as passed. | Adopted. |
| D11 | Logging (CONTEXT §1) | Logback (Spring Boot default) behind SLF4J; markers for `DEFAULT`, `NOTICE`, `CRITICAL`, `ALERT`, `EMERGENCY`; production JSON output with a GCP `severity` field derived from level and marker; `audit.<domain>.<topic>` loggers; a masking helper for email and phone. | Adopted. |

Spring Boot 4 uses Jackson 3 by default, and the authorization-server module uses it too. JSON on the wire is unaffected. Code ported from store-api (Jackson 2) needs its imports changed.

### 2.2 Layout and security chains

| # | Question | Decision |
|---|---|---|
| D12 | Domains | `com.mnd.iam.domain.{identity, authentication, sso, rbac, mfa, apikey}`, each with `api`, `dto`, `model`, `repository`, `service` (a slice may be empty), plus `common` and `health`. Invitations belong to `rbac`; OTP, verification, trusted devices, and step-up belong to `mfa`. The ArchUnit test enforces CONTEXT §1 boundaries. |
| D13 | Security filter chains | Three ordered chains. **(1)** Authorization-server endpoints (authorize, token, JWKS, discovery, UserInfo, revoke, logout). **(2)** Browser sign-in pages: session cookie, CSRF on, form posts only on this origin. **(3)** The REST API (`/iam/**`, `/keys/**`, `/invites/**`, `/system/**`, `/auth/**` APIs): stateless, CSRF off, bearer tokens issued by this service and checked as a resource server, API keys as in store-api SAD §13. |
| D14 | Sign-in session store | The sign-in session lives in PostgreSQL through Spring Session JDBC, so several instances can serve the authorization flow without sticky sessions and without Redis (OD4-A). Session tables come from this repository's own Flyway migration. |

### 2.3 Extraction model (confirms E00-T01)

| # | Decision | Source |
|---|---|---|
| D15 | The source system's IAM schema and semantics are kept: table names, `text` ids (format verified in E01-T01), constraints, soft-delete rules, store and platform roles made of permission codes. Authorization-server, session, and revocation tables are added through this repository's migrations from `V001`. The input's example DDL is not used. | OD2-A; F1–F4, F7 |
| D16 | Access tokens are JWTs signed with RS256: `sub` (auth identity id), account holder, `amr`/`acr`, platform codes, the active store and its permission codes, a claims version. Lifetime per client kind (amended 2026-12-05, user decision Q14(a), see §5): browser clients 10 minutes, service and POS clients 5 minutes, Mini App 15 minutes; refresh-token rotation with reuse detection; re-issue on store switch; a byte budget (E03-T05). ID tokens are RS256 too, for compatibility with `oidc-client-ts` and store-api's decoder. EdDSA is not used until every consumer supports it. Signing keys are stored encrypted in the database, rotate with overlap, and are published by `kid` (E03-T02). | OD3-B; F10, F12 |
| D17 | PostgreSQL is the only infrastructure. Revocation uses a database table; events and OTP delivery use a database outbox with scheduled workers that claim rows with `FOR UPDATE SKIP LOCKED`; rate limits are stored in PostgreSQL. No Redis, broker, gateway, notification service, or job-locking library. | OD4-A, OD7; F5, F15 |
| D18 | Primary sign-in is federated: Spring Security OAuth2 Client for Google, Apple, and Facebook, and a custom adapter for Zalo. No local password storage or password grant. OTP is never a passwordless credential. | OD10-C; F16 |
| D19 | API keys follow store-api SAD §11 and ADR-038 D8: secret keys have no store scope and are operator-provisioned. POS terminals and services use OAuth2 client credentials; a POS client is bound to one store. | OD5-A; F6 |
| D20 | OTP uses Zalo ZNS with store-api ADR-029 values; step-up proofs are kept; SMS comes later behind the same contract. | OD6; F8 |
| D21 | The cutover is a strangler, issuer first; store-api stays the write master until parity; its changes are proposed through store-api ADR-042, never made from here. The input's "Epic 17" maps to E00–E07 here. | OD8, OD9; F9, F12–F15 |

## 3. Consequences

- **Charter:** `CONTEXT.md` §1 runtime baseline becomes the D1–D11 list once approved (Java 25 if Q1 is approved). The `CLAUDE.md` Architecture section is written by E00-T03 from §2.2.
- **E00-T03 scope:** Maven wrapper, Spring Boot 4.2 parent, Jetty, JPA, Flyway, PostgreSQL driver, Thymeleaf, the authorization-server starter, Spring Session JDBC, OAuth2 client and resource-server starters, Testcontainers, ArchUnit. Each is added only when the scaffold or a later task needs it, and nothing outside this list is added without a new ADR.
- **store-api compatibility:** store-api stays on Spring Boot 3.3.4. Its resource-server path (E07-T01) must verify RS256 JWTs from this service with Spring Security 6.3, which it supports. It is not required to upgrade.
- **Security:** sign-in pages carry CSRF and session-fixation protection (chain 2); the REST API stays stateless (chain 3). Signing keys, client secrets, MFA seeds, and OTP codes are stored only encrypted or digested (CONTEXT §1).
- **Logging:** the scaffold delivers the markers, JSON layout, audit loggers, masking, and the log-capture helper before any domain code exists.
- **Personal data:** email and phone are masked in logs; tokens carry no personal data beyond the E03-T05 claims contract.
- **Out of scope:** Redis, a gateway, a notification service, local passwords, store-scoped secret keys, EdDSA. Each needs its own ADR.

## 4. Open Questions

All answered (§5).

- **Q1 (D1):** Java 25 instead of the charter's Java 21? **Yes.**
- **Q2 (D2):** Spring Boot 4.2.x or 4.1.x? **4.2.x**, pinned to the newest patch at scaffold time.
- **Q3 (D4):** Jetty or Tomcat? **Jetty 12.1.**
- **Q4 (D9):** No Lombok? **No Lombok.**

## 5. Approval Record

- **2026-11-20:** approved by the user ("approved") with every recommendation: D1-B Java 25, D2-A Spring Boot 4.2.x, D3-A, D4-A Jetty 12.1, D9-A no Lombok, and D5–D8, D10–D21 as written. Library patch versions are pinned and recorded by E00-T03.

- **2026-12-05 (amendment, user decision "Q14(a), Q15(a)", `.rules/input/IAM-DECISION-2026-12-05-q14-q15-token-lifetime-api-key-creator.md`):** D16's access-token lifetime changes from a flat 5 minutes to the per-client lifetimes as built (`BrowserClientService.ACCESS_TOKEN_TTL` 10 minutes, `MachineClientService.ACCESS_TOKEN_TTL` 5 minutes for service and POS clients, Mini App 15 minutes). Refresh-token rules are unchanged. No code change.

## 6. Rejected Alternatives

- **Standalone Spring Authorization Server 1.x:** OSS support ended in June 2026; the project moved into Spring Security 7.
- **External IdP product as the issuer:** it would hold roles and permissions outside this service's code, against OD2-A, and still need custom store-scoped claims.
- **Redis for sessions, rate limits, and revocation (input §2):** rejected by OD4-A; PostgreSQL covers each need at the expected load. Revisit with measurements and a new ADR.
- **H2 for persistence tests:** it hid PostgreSQL locking and mapping behavior in store-api (SAD §14 #10).
- **Undertow:** not supported by Spring Boot 4.
