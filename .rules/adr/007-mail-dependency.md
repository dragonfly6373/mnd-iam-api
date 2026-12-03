# ADR-007: `spring-boot-starter-mail` for Transactional Email

**Status:** APPROVED (2026-12-03, by the user: "user decision 2026-12-03", Q19). Dependency approval under ADR-001 ("add only the libraries it lists; anything else needs a new ADR").
**Date:** 2026-12-03
**Scope:** `mfa` (E04-T03 email verification); account notifications
**Related:** [ADR-001](001-stack-and-extraction-model.md), [ADR-003](003-store-directory.md) D0 (an SMTP server is not an mnd service), E04-T03

## 1. Context

E04-T03's email part (verification of an account or contact email, as store-api SAD §9) needs an SMTP client. No approved ADR listed a mail library, so it was blocked.

## 2. Decisions

| # | Decision |
|---|---|
| D1 | `org.springframework.boot:spring-boot-starter-mail` (version managed by the Spring Boot BOM) is approved for transactional verification emails, password-reset emails and account notifications. No other mail library. |
| D2 | Password-reset mail applies only if IAM has password credentials. It has none (ADR-001 OD10); this decision does not introduce any. |
| D3 | SMTP host and credentials are supplied by the user on the host later. The repository wires environment variable NAMES only (`.env.example`); never a value. |
| D4 | Delivery sits behind a port so tests and `dev` use an in-process sink; the SMTP adapter is active only when its settings are present. The code is never logged; an address is logged only masked. |

## 3. Consequences

- `pom.xml` gains the starter; `.env.example` gains the variable names; email verification is built in E04-T03 (run 12).
- No broker, no template engine beyond what exists.

## 4. Approval Record

- 2026-12-03: approved by the user (decision file `IAM-DECISION-2026-12-03-q18-q23-user-decisions.md`, item 19).
