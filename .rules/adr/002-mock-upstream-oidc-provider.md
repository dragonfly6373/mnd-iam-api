# ADR-002: Mock Upstream OIDC Provider for Development and Tests

**Status:** APPROVED (2026-11-20)
**Date:** 2026-11-20
**Scope:** development and test tooling only: the upstream sign-in used by the static login test client and by the federated sign-in tests
**Inputs:** [static login test plan](../plans/static-login-test-plan.md) decision TL3 (answered B, "do as recommendation", 2026-11-20); [E03-T09 brief](../tasks/completed/E03-T09-static-login-test-client.md)
**Related ADRs:** [ADR-001](001-stack-and-extraction-model.md) D10 (Testcontainers), D18 (federated sign-in only, OD10-C)
**Related tasks:** E03-T03 (primary sign-in), E03-T09 (static login test client), E06-T04 (compose)

---

## 1. Problem

- Under ADR-001 D18 the service signs people in only through upstream providers (Google, Apple, Facebook, Zalo). A developer needs real accounts and registered apps at each provider before a single sign-in works locally, and automated tests cannot call those providers.
- The static login test client (E03-T09) needs someone to sign in as. The user chose a mock upstream provider (TL3-B) over a development-only test sign-in inside the service (TL3-C), so that no sign-in shortcut exists in the service code.
- CONTEXT §1 forbids adding an unlisted tool without an approved ADR.
- **The candidate** was checked on 2026-11-20. `navikt/mock-oauth2-server` is MIT-licensed and the repository is not archived. Its latest release is 7.0.1 (2026-11-16, also on Maven Central as `no.nav.security:mock-oauth2-server`), and the image `ghcr.io/navikt/mock-oauth2-server:7.0.1` exists. It serves standard OIDC discovery, JWKS, authorization code with PKCE, and an interactive sign-in form where the developer types the subject and claims.

## 2. Decisions

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | Which mock | **A.** `mock-oauth2-server`, image pinned to `7.0.1`. **B.** A Keycloak development container. **C.** WireMock stubs. **D.** An in-house stub. | **A.** A real OIDC flow in one small container. B is heavy and needs realm setup; C does not run a real authorization flow; D is code to maintain. |
| D2 | How it is used | **(a)** Locally as a Docker container next to PostgreSQL, started with the command in `tools/login-test/README.md`, later in E06-T04's compose under a development profile. **(b)** In tests through Testcontainers' generic container, which needs no new Java dependency. | Both. |
| D3 | How the service sees it | As one more upstream OIDC provider, named `mock`, registered through Spring Security OAuth2 Client only in `application-dev.properties`. It runs through the same code path as Google, so it tests the real federation (E03-T03). Identities created through it carry provider `mock` and exist only in development and test databases. | Adopted. |
| D4 | Production safety | The `mock` provider is absent from every non-dev configuration. A startup check fails with an `ERROR` naming the setting if a provider named `mock`, or an upstream issuer on `localhost`, `127.0.0.1`, or a private host, is configured while the `prod` profile is active. A test asserts it. | Adopted. |
| D5 | Updates | The exact image tag is pinned in the README, tests, and compose. It is updated deliberately, with the release notes checked. | Adopted. |

## 3. Consequences

- **E03-T03** gets an upstream stub for its automated tests, and it owns the D4 startup check.
- **E03-T09** uses the mock to sign in; its README documents the container command.
- **E06-T04** may add the mock to the development compose profile, never to a production one.
- **No library is added to the build.** Only a container image is used, in development and tests.
- **Security:** the mock issues tokens for any subject anyone types, so it must never be trusted outside development and tests (D4). Its port binds to `127.0.0.1` only.
- **Logging:** a sign-in through `mock` logs like any upstream sign-in, with `NOTICE` on `audit.authentication.*` and the provider named, so its use is visible.
- **Personal data:** none. Test subjects and claims are invented.

## 4. Open Questions

- None.

## 5. Approval Record

- **2026-11-20:** approved by the user ("approved"), D1–D5 as written.

## 6. Rejected Alternatives

- **TL3-C, a development-only test sign-in inside the service:** a sign-in path outside OD10 that lives in production code behind a flag. Rejected by the user's choice of TL3-B.
- **TL3-A, real upstream accounts only:** no automated tests and slow local setup. Real providers stay the final check in E03-T03.
