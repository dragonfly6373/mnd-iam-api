# Project Charter

**Status:** CONFIRMED (2026-11-20) through the E00-T01 decisions OD1–OD11 ([approval record](../tasks/completed/E00-T01-process-iam-sso-sadd.md#approval-record-2026-11-20)). Stack, library lines, and domain list: [ADR-001](../adr/001-stack-and-extraction-model.md) (approved 2026-11-20): Java 25, Spring Boot 4.2.x, Spring Security 7 authorization server, Jetty 12.1, PostgreSQL, Flyway, Thymeleaf. Source: the input [IAM & SSO SADD](../input/IAM-SSO-SADD-2026-11-20.md), as dispositioned in the [processing summary](IAM_SSO_SADD_PROCESSING_SUMMARY.md).

## 1. Purpose

Extract IAM from `mnd-store-api` into `mnd-iam-api` (`com.mnd.iam`): one identity provider and authorization authority for every mnd client and service. Plan: [IAM & SSO extraction plan](../plans/iam-sso-extraction-plan.md).

## 2. In Scope

- OAuth2 authorization server and OIDC identity provider: authorization code with PKCE, client credentials, refresh-token rotation, discovery, JWKS, UserInfo, revocation, RP-initiated logout.
- Primary sign-in by federation to upstream providers (Google, Apple, Facebook, Zalo), on server-rendered pages served by this service (OD10-C, OD11-A). No local passwords until a later ADR adds them.
- Identities with the source system's schema and `text` identifiers: account holders, auth identities, provider identities, users, preferences (OD2-A).
- MFA (TOTP, recovery codes), Zalo ZNS OTP for phone verification, new-device login, and step-up proofs (OD6). OTP is never a passwordless credential.
- API keys (publishable and secret) with store-api ADR-038 D8 kept: secret keys have no store scope and are operator-provisioned. POS terminals use client credentials bound to a store (OD5-A).
- Store-scoped and platform-scoped roles made of permission codes, grants, and staff invitations, equivalent to the source system (OD2-A).
- Access tokens with identity, MFA level, platform codes, and one active store's permission codes; 5-minute lifetime (OD3-B). Downstream services verify them through JWKS.
- A strangler cutover from `mnd-store-api`, issuer first (OD8).

## 3. Out of Scope Here

- Changes to `mnd-store-api` or the web apps. Their side is a proposal handed over through E07-T01 (store-api ADR-042).
- Redis, Redis Streams, a message broker, an API gateway service, and a notification service (OD4-A, OD7). Each needs its own ADR.
- Store-scoped secret API keys (OD5-A) and SMS OTP (later, behind the same OTP contract).

## 4. Open Questions

None at the charter level. Later decisions P1–P7 are owned by tasks in the [extraction plan](../plans/iam-sso-extraction-plan.md) §7.
