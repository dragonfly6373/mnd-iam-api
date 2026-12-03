# Plan: Static HTML Login Test Client

**Status:** DRAFT (2026-11-20), at the user's request ("new plans and task for simple static html test login"). Decisions TL1–TL4 answered 2026-11-20 with the recommendations (TL1-A, TL2-A, TL3-B, TL4); TL3-B is recorded as [ADR-002](../adr/002-mock-upstream-oidc-provider.md) (approved 2026-11-20). Planning does not authorize implementation (CONTEXT §5.6).

## 1. Scope & References

- **Owner:** not assigned and Claude Code
- **Parent Roadmap/Epic:** [Epic Implementation Index](../tasks/README.md); [03 SSO Authorization Server](../tasks/03-sso-authorization-server.md), task E03-T09 ([brief](../tasks/completed/E03-T09-static-login-test-client.md))
- **Objective:** a single static HTML page, with no build step and no third-party script, that acts as a public OAuth2/OIDC client of `mnd-iam-api`. With it a developer can sign in through the authorization-code flow with PKCE, see the ID and access token claims, call UserInfo, refresh (and see rotation), revoke, and sign out. It is the manual smoke test of milestone M1 and a working reference for client teams.
- **Boundaries:**
  - A **development and test tool only**. It is not packaged into the service jar, and it is never registered as a client in production.
  - It changes no production behavior. Its client registration and any test identity exist only under a development profile, and the service refuses to start if they are enabled together with `prod`.
  - Excluded: the product sign-in pages (E03-T03), the real web apps (E07-T04), and automated browser tests (no browser-automation tool is approved).
- **Canonical References:** [ADR-001](../adr/001-stack-and-extraction-model.md) D13 (security chains), D16 (tokens), D18 (federated sign-in); [extraction plan](iam-sso-extraction-plan.md) M1; E00-T01 F12 (the admin app uses `oidc-client-ts` with code + PKCE)
- **Associated ADRs:** ADR-001; [ADR-002](../adr/002-mock-upstream-oidc-provider.md) mock upstream OIDC provider (approved 2026-11-20).

## 2. What the Page Does

One file, `tools/login-test/index.html` (inline CSS and JavaScript; Web Crypto for PKCE), plus `tools/login-test/README.md`.

| Step | Behavior |
| --- | --- |
| Settings | Issuer URL (default `http://localhost:8081`), `client_id` (default `login-test`), scopes (default `openid profile`). The redirect URI is the page's own URL. |
| Discovery | `GET <issuer>/.well-known/openid-configuration`; shows the endpoints it will use. |
| Sign in | Generates `state`, `nonce`, and a PKCE `code_verifier`; sends `S256` `code_challenge`; redirects to `authorization_endpoint`. Only these three values go to `sessionStorage`, because they must survive the redirect. |
| Callback | Shows any `error` and `error_description` it receives. Checks `state`, exchanges the code at `token_endpoint` (form POST, no client secret), checks `nonce` in the ID token, then clears `sessionStorage` and the query string. |
| Tokens | Decoded header and payload of the ID and access tokens, expiry countdown, and the raw values behind a "show" toggle. Tokens are kept **in memory only**: a reload signs you out of the page. The page does not verify signatures; JWKS verification is tested in E03-T02. |
| Actions | UserInfo; Refresh (shows that the refresh token changed); Reuse the old refresh token (shows the server rejecting it, E03-T04); Revoke (E03-T07); Sign out through `end_session_endpoint` with `id_token_hint` and `post_logout_redirect_uri`. |
| Safety | A "development tool" banner; a Content-Security-Policy `meta` tag limiting scripts to the inline code and `connect-src` to the configured issuer; no analytics, fonts, or CDN requests; nothing written to `localStorage`. |

Served from any static server on another origin, for example `python3 -m http.server 5173 -d tools/login-test`. Being on another origin is deliberate: real SPAs are cross-origin, so the page also tests the CORS allow-list of the token endpoint (E03-T04).

## 3. Decisions Needed

- **TL1. Where the page lives.**
  - **A.** `tools/login-test/` in this repository, outside `src/`, so it never ships in the jar; served by any static server on its own origin.
  - **B.** Inside the service as a static resource, served only under a `dev` profile.
  - Recommended: **A**. Nothing in the production artifact, and it tests the cross-origin path that real clients use.
- **TL2. Client code.**
  - **A.** Plain JavaScript with Web Crypto (about 200 lines); no third-party script.
  - **B.** `oidc-client-ts` from a CDN, like the admin app.
  - Recommended: **A**. Every protocol step stays visible, there is no supply-chain risk, and it works offline. The admin app itself checks `oidc-client-ts` compatibility in E07-T03.
- **TL3. Who signs in before the upstream providers work.** E03-T03 signs people in only through Google, Apple, Facebook, and Zalo (OD10-C), which needs real accounts and registered apps.
  - **A.** Wait for E03-T03 and sign in with a real upstream account configured for development.
  - **B.** A mock upstream OIDC provider in Docker for development and tests (for example `mock-oauth2-server`). It exercises the real federated code path and also serves E03-T03's automated tests. Needs an ADR (a new development and test tool).
  - **C.** A development-only test sign-in: a few configured test identities chosen on a page without a password, enabled only by `iam.dev.test-login.enabled=true` outside the `prod` profile. Startup fails if it is enabled with `prod`. Needs an ADR, because it is a sign-in path outside OD10.
  - Recommended: **B**. No sign-in shortcut exists in the service code at all, and the same mock gives E03-T03 a stub upstream. **C** is the fastest way to a first login: it lets E03-T04 and this page work before E03-T03 is done.
- **TL4. Client registration.** The `login-test` public client (PKCE required, no secret, redirect URIs `http://localhost:5173/` and `http://127.0.0.1:5173/` only) is created by development configuration at startup, never by a Flyway migration, so it cannot reach production. Recommended as stated.

## 4. Dependency Graph & Critical Path

```text
E03-T01 auth server ─► E03-T02 keys ─► E03-T03 sign-in (+ `mock` upstream, ADR-002) ─► E03-T04 PKCE clients, refresh rotation, CORS ─► E03-T09 test client
E03-T07 revocation and logout: needed only for the Revoke and Sign-out buttons; until then they show "not available".
```

- **Entry:** E03-T01, E03-T02, E03-T03 (with the `mock` provider), and E03-T04 done. TL1–TL4 answered.

## 5. Work Breakdown Structure

- [x] **S1** Decisions TL1–TL4 recorded in the E03-T09 brief (2026-11-20); ADR-002 approved for TL3-B.
- [ ] **S2** `login-test` client registered by development configuration (TL4), with a startup guard against `prod`.
- [ ] **S3** The mock upstream provider (ADR-002): container command in the README; `mock` registered in `application-dev.properties`; the `prod` guard (E03-T03 owns the guard).
- [ ] **S4** `tools/login-test/index.html` and `README.md` (§2).
- [ ] **S5** The manual checklist (§6) run and recorded in the brief's ledger.

## 6. Phase Verification Gates

Manual checklist, run against a local service and recorded with date and results:

- [ ] Happy path: sign in, see the ID token (`sub`, `iss`, `aud`, `nonce`) and the access token claims of the E03-T05 contract (or the E03-T04 interim set).
- [ ] A changed `state` in the callback URL is rejected by the page; a reused authorization code is rejected by the server.
- [ ] Refresh returns a new refresh token; reusing the old one fails (rotation with reuse detection, E03-T04).
- [ ] Sign out ends the session: the next sign-in asks for the identity again (after E03-T07).
- [ ] From an origin missing from the CORS allow-list, the token request is blocked.
- [ ] After the callback, `sessionStorage` is empty, the URL has no `code`, and `localStorage` is untouched.
- [ ] The service log shows no token, code, or code verifier; sign-in events have their CONTEXT §1 severities.
- [ ] With the `prod` profile, the `login-test` client and any test sign-in are absent, and enabling them fails startup.

## 7. Decisions & Progress

- **2026-11-20:** plan and the E03-T09 backlog brief drafted. Next: the user answers TL1–TL4.
- **2026-11-20:** TL1-A, TL2-A, TL3-B, TL4 chosen ("do as recommendation"). ADR-002 proposed: `mock-oauth2-server` 7.0.1, MIT, image tag verified. With TL3-B the page waits for E03-T03 as well.
- **2026-11-20:** ADR-002 approved.
