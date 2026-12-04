# Architecture Decision Records (ADR) Index

## Overview

This directory holds the Architecture Decision Records for mnd-iam-api (`com.mnd.iam`). Each ADR documents one decision, its options, and its trade-offs. ADRs are append-only: an approved ADR is immutable and is superseded by a new numbered record.

**Total ADRs:** 9
**Last Updated:** 2026-12-04 (ADR-009 added)
**Next number:** 010

---

## ADR Catalog

### ADR 001: Stack and Extraction Model (APPROVED)
**File:** [001-stack-and-extraction-model.md](./001-stack-and-extraction-model.md)

**Scope:** whole service: runtime, libraries, layout, security chains, data and token model, infrastructure, sign-in, cutover

**Key Decisions:**
1. Java 25 LTS, Spring Boot 4.2.x, Spring Security's authorization-server module, Jetty 12.1, Maven, PostgreSQL 18, JPA, Flyway, Thymeleaf, Spring Session JDBC; no Lombok, no H2.
2. Domains `identity`, `authentication`, `sso`, `rbac`, `mfa`, `apikey`; three security filter chains.
3. Faithful extraction of the source schema with `text` ids; RS256 JWT access tokens of 5 minutes with permission claims; PostgreSQL only; federated sign-in; strangler cutover (E00-T01 OD1–OD11).

**Status:** approved 2026-11-20 (E00-T02); not implemented (scaffold E00-T03).

### ADR 002: Mock Upstream OIDC Provider for Development and Tests (APPROVED)
**File:** [002-mock-upstream-oidc-provider.md](./002-mock-upstream-oidc-provider.md)

**Scope:** development and test tooling; upstream sign-in for E03-T03 tests and the E03-T09 static login test client

**Key Decisions:**
1. `mock-oauth2-server` (MIT), image `ghcr.io/navikt/mock-oauth2-server:7.0.1`, as a container locally and through Testcontainers in tests; no new Java dependency.
2. Registered as upstream provider `mock` only in `application-dev.properties`; same code path as the real providers.
3. Startup fails if a `mock` or local upstream issuer is configured with the `prod` profile.

**Status:** approved 2026-11-20 (TL3-B); not implemented (E03-T03, E03-T09).

### ADR 003: Store Directory (APPROVED)
**File:** [003-store-directory.md](./003-store-directory.md)

**Scope:** `rbac` store-id validation; store-api integration contract

**Key Decisions:**
0. Call direction (the user's rule): `mnd-iam-api` never calls another mnd service; store-api and the other services call IAM.
1. A local `store_directory` table pushed by store-api through its outbox, not IAM calling store-api, so there is no service cycle.
2. Ordered, idempotent changes by `source_changed_at`; the port `StoreDirectory.isActiveStore` keeps the source semantics.
3. The machine endpoint comes with E03-T06/T08; role provisioning registers the store (E02-T01).

**Status:** approved 2026-11-20 (Q1 → D1-B under D0); port, contract, and `V007` implemented in E01-T03 (done 2026-11-21); the machine endpoint waits for E03-T06/T08.

### ADR 004: MFA Step in the Sign-In Flow and Invitation Acceptance Inside the Authorization Flow (APPROVED)
**File:** [004-sign-in-mfa-step-and-invite-acceptance.md](./004-sign-in-mfa-step-and-invite-acceptance.md)

**Scope:** chain 2 MFA page, chain 1 gate, `amr`/`acr` claims, invitations

**Key Decisions:**
1. A TOTP or recovery-code step in chain 2 before the code is issued for identities with an enabled factor; `amr` `["fed","otp"]`, own `acr` values; platform codes need an MFA session (user decision 2026-12-02, E04-T01 OD3 = A).
2. A brand-new invitee accepts inside `/oauth2/authorize` carrying `invite_token`: identity, profile, roles and invite consumed in one locked transaction (user decision 2026-12-02, F14 = A).

**Status:** approved 2026-12-02; implemented by E04-T01 and E02-T04 (run 4).

### ADR 005: Trusting a Device Needs the User's Explicit Choice (APPROVED)
**File:** [005-trusted-device-needs-explicit-choice.md](./005-trusted-device-needs-explicit-choice.md)

**Scope:** trusted devices (`mfa`), new-device page and gate (`authentication`)

**Key Decisions:**
1. A device is trusted only through an unticked-by-default checkbox on the new-device page; without it no row and no `IAM_DEVICE` cookie.
2. No verified phone: no check, no registration (departs from store-api ADR-029 D1). A TOTP success does not register a device.

**Status:** approved 2026-12-03 (user decision 2026-12-03); implemented in E04-T04 (run 7).

### ADR 006: Zalo Mini App Sign-In by RFC 8693 Token Exchange (APPROVED in direction)
**File:** [006-zalo-mini-app-token-exchange.md](./006-zalo-mini-app-token-exchange.md)

**Scope:** token endpoint, client policy, claims (`sso`); Zalo verification port and location (`authentication`)

**Key Decisions:**
1. The Mini App sends its Zalo access token as `subject_token` of a token exchange; IAM verifies it with Zalo behind a port and issues its own 15-minute access token, no refresh token (user decision 2026-12-03, OD-Z1 = A).
2. Design details (autopilot run 8, marked in the ADR): exchange-only public client, TOTP-enabled identities refused, location route and scope names.

**Status:** direction approved 2026-12-03; implemented by E03-T10, E03-T11 (run 8).

<!-- Entry format:
### ADR NNN: <Title> (<PROPOSED | APPROVED | DEFERRED | REJECTED | SUPERSEDED by NNN>)
**File:** [NNN-<slug>.md](./NNN-<slug>.md)

**Scope:** <modules and concerns>

**Key Decisions:**
1. <decision>

**Status:** <date, implementation status, tasks>
-->

---

## Cross-Module Integration Matrix

Lists which module provides and which consumes each cross-module contract.

| Contract | Provider | Consumers | ADR / Task |
| --- | --- | --- | --- |
| `UserLookupContract.isActiveAuthIdentity` | `identity` | `rbac` (role provisioning and grants) | E02-T01 OD4 |
| `StoreRoleProvisioningContract` | `rbac` | store-api, through the machine endpoint (E03-T06, E03-T08; E07-T01 proposal) | ADR-003 D6; E02-T01 |
| `StoreRoleContract` | `rbac` | `rbac` API `/iam/stores/{storeId}/roles/**` (after E03-T08) | E02-T01 |

---

### ADR 007: spring-boot-starter-mail for Transactional Email (APPROVED)
**File:** [007-mail-dependency.md](./007-mail-dependency.md)

**Scope:** `mfa` email verification (E04-T03), account notifications

**Key Decisions:**
1. `spring-boot-starter-mail` approved (user decision 2026-12-03, Q19); no other mail library.
2. No password credentials are introduced; SMTP settings by environment variable names only; delivery behind a port with a dev sink.

**Status:** approved 2026-12-03; implemented by E04-T03 email part (run 12).

### ADR 008: Extra audiences on person access tokens (APPROVED)
**File:** [008-access-token-extra-audiences.md](./008-access-token-extra-audiences.md)

**Scope:** `sso` access-token `aud`, store-api `STORE_IAM_AUDIENCE`

**Key Decisions:**
1. Setting `iam.sso.access-token-extra-audiences` (`IAM_ACCESS_TOKEN_EXTRA_AUDIENCES`, default empty) adds audiences (here `store-api`) to person access tokens next to the client id (user decision 2026-12-03 (Q11)).
2. Machine and ID tokens unchanged (machine: ASSUMPTION).

**Status:** approved 2026-12-03; built in run 16.

### ADR 009: One exception to ADR-003 D0: send OTP and verification messages through mnd-notification-api (APPROVED)
**File:** [009-notification-api-exception-to-d0.md](./009-notification-api-exception-to-d0.md)

**Scope:** `mfa` delivery adapters, switch `iam.notification.client.enabled` (default OFF)

**Key Decisions:**
1. IAM may call mnd-notification-api only for `POST /messages` and the two status reads; one way; IAM stays healthy with the service down (user decision N1, 2026-12-04).
2. Switch default OFF (= today's behaviour), refuses to start ON without URL and key; same-key retries only inside the 5 s bound; the code is never kept at rest (user decision 2026-12-04 ~20:00).
3. Keys `otp:<challengeId>` and `otp-email:<verificationId>`; no schema change, no new dependency.

**Status:** approved 2026-12-04 (user decisions N1, retry); built in run 23 with the switch OFF.

## ADR Template

```markdown
# ADR-NNN: <Title>

**Status:** PROPOSED (<date>)
**Date:** <date>
**Scope:** <modules and concerns>
**Inputs:** <specification, input files, findings>
**Related ADRs:** <links or none>
**Related tasks:** <E##-T## IDs>

---

## 1. Problem

<Facts checked against the current repository and specifications, with sources.>

## 2. Decisions

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | <question> | **A.** <option> **B.** <option> | **A.** <reason> |

## 3. Consequences

- <what changes, what migrations or contracts follow, what stays out of scope>

## 4. Open Questions

- **Q1:** <question for the user>

## 5. Approval Record

- <date, who approved, answers to the open questions>

## 6. Rejected Alternatives

- <option and why it was rejected>
```

## Review Checklist

- [ ] Facts in §1 checked against the repository and cited.
- [ ] Each decision has options and a recommendation.
- [ ] Logging, security, and personal-data consequences stated (CONTEXT §1).
- [ ] Affected tasks and the integration matrix updated.
- [ ] Added to this index with its status.
